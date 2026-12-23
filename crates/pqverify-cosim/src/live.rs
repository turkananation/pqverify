//! Live trace transports beside standard input and FIFOs.
//!
//! A console input path can be:
//!
//! - a regular file or FIFO: opened as a file (a FIFO blocks until a writer
//!   connects);
//! - a Unix stream socket: connected with `UnixStream::connect` when the path
//!   is a socket;
//! - `shm:PATH`: a shared-memory append log, read by [`SharedMemoryReader`].
//!
//! The shared-memory log is a flat file with a 24-byte header:
//!
//! | Offset | Length | Meaning |
//! | --- | --- | --- |
//! | 0 | 8 | Magic `PQSHM001` |
//! | 8 | 8 | Published payload length, little-endian `u64` |
//! | 16 | 8 | Closed flag, little-endian `u64` (`1` after the producer closed) |
//!
//! Payload bytes follow the header. A producer writes payload first and then
//! publishes the new length, so a reader never sees partially written bytes.
//! The protocol assumes a single producer. [`SharedMemoryWriter`] implements
//! the producer side for host tools and tests.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Prefix selecting the shared-memory append-log transport.
pub const SHARED_MEMORY_PREFIX: &str = "shm:";
/// Magic at the start of a shared-memory append log.
pub const SHARED_MEMORY_MAGIC: [u8; 8] = *b"PQSHM001";
/// Header length: magic, published length, and closed flag.
pub const SHARED_MEMORY_HEADER_BYTES: usize = 24;
/// Delay between polls while a shared-memory log has no new bytes.
pub const SHARED_MEMORY_POLL_INTERVAL: Duration = Duration::from_millis(2);

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn payload_start(offset: u64) -> io::Result<u64> {
    u64::try_from(SHARED_MEMORY_HEADER_BYTES)
        .ok()
        .and_then(|header| header.checked_add(offset))
        .ok_or_else(|| invalid("shared-memory offset overflow"))
}

fn shared_memory_name(path: &Path) -> Option<&Path> {
    let text = path.to_str()?;
    let name = text.strip_prefix(SHARED_MEMORY_PREFIX)?;
    if name.is_empty() {
        None
    } else {
        Some(Path::new(name))
    }
}

#[cfg(unix)]
fn is_unix_socket(path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::FileTypeExt as _;

    match std::fs::metadata(path) {
        Ok(metadata) => Ok(metadata.file_type().is_socket()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Opens a live input path for line-oriented reading.
///
/// Standard input (`-`) is handled by the caller. Shared-memory paths use the
/// [`SHARED_MEMORY_PREFIX`] scheme; Unix stream sockets are detected from the
/// path metadata; everything else is opened as a file or FIFO.
///
/// # Errors
///
/// Returns the underlying I/O error for unreadable paths, failed socket
/// connections, or a malformed shared-memory header.
pub fn open_live_input(path: &Path) -> io::Result<Box<dyn BufRead + Send>> {
    if let Some(name) = shared_memory_name(path) {
        let reader = SharedMemoryReader::open(name)?;
        return Ok(Box::new(BufReader::new(reader)));
    }
    #[cfg(unix)]
    if is_unix_socket(path)? {
        use std::os::unix::net::UnixStream;

        let stream = UnixStream::connect(path)?;
        return Ok(Box::new(BufReader::new(stream)));
    }
    File::open(path).map(|file| Box::new(BufReader::new(file)) as Box<dyn BufRead + Send>)
}

fn read_header(file: &mut File) -> io::Result<(u64, bool)> {
    file.seek(SeekFrom::Start(0))?;
    let mut header = [0_u8; SHARED_MEMORY_HEADER_BYTES];
    let mut filled = 0_usize;
    while filled < header.len() {
        let rest = header
            .get_mut(filled..)
            .ok_or_else(|| invalid("shared-memory header slice"))?;
        let read = file.read(rest)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short shared-memory header",
            ));
        }
        filled = filled.saturating_add(read);
    }
    let magic = header
        .get(..SHARED_MEMORY_MAGIC.len())
        .ok_or_else(|| invalid("shared-memory magic slice"))?;
    if magic != SHARED_MEMORY_MAGIC.as_slice() {
        return Err(invalid("bad shared-memory magic"));
    }
    let length = header
        .get(SHARED_MEMORY_MAGIC.len()..SHARED_MEMORY_MAGIC.len().saturating_add(8))
        .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
        .ok_or_else(|| invalid("shared-memory length slice"))?;
    let closed = header
        .get(SHARED_MEMORY_MAGIC.len().saturating_add(8)..)
        .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
        .ok_or_else(|| invalid("shared-memory flag slice"))?;
    Ok((u64::from_le_bytes(length), u64::from_le_bytes(closed) == 1))
}

fn write_header(file: &mut File, published: u64, closed: bool) -> io::Result<()> {
    let mut header = [0_u8; SHARED_MEMORY_HEADER_BYTES];
    let magic = header
        .get_mut(..SHARED_MEMORY_MAGIC.len())
        .ok_or_else(|| invalid("shared-memory magic slice"))?;
    magic.copy_from_slice(&SHARED_MEMORY_MAGIC);
    let length = header
        .get_mut(SHARED_MEMORY_MAGIC.len()..SHARED_MEMORY_MAGIC.len().saturating_add(8))
        .ok_or_else(|| invalid("shared-memory length slice"))?;
    length.copy_from_slice(&published.to_le_bytes());
    let flag = header
        .get_mut(SHARED_MEMORY_MAGIC.len().saturating_add(8)..)
        .ok_or_else(|| invalid("shared-memory flag slice"))?;
    flag.copy_from_slice(&u64::from(closed).to_le_bytes());
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&header)?;
    file.flush()
}

/// Reader for a shared-memory append log.
///
/// Reads block (polling at [`SHARED_MEMORY_POLL_INTERVAL`]) while the log is
/// open and no new bytes are published, and return end of file once the
/// producer closes it.
#[derive(Debug)]
pub struct SharedMemoryReader {
    file: File,
    path: PathBuf,
    read_offset: u64,
    published: u64,
    closed: bool,
}

impl SharedMemoryReader {
    /// Opens the shared-memory log at `path`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the file cannot be read or its header is not
    /// a valid shared-memory log.
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut file = File::open(path)?;
        let (published, closed) = read_header(&mut file)?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            read_offset: 0,
            published,
            closed,
        })
    }

    /// Returns the path the reader tails.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn refresh(&mut self) -> io::Result<()> {
        let (published, closed) = read_header(&mut self.file)?;
        if published < self.published {
            return Err(invalid("shared-memory length regressed"));
        }
        self.published = published;
        self.closed = closed;
        Ok(())
    }
}

impl Read for SharedMemoryReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            self.refresh()?;
            let available = self.published.saturating_sub(self.read_offset);
            if available > 0 {
                let want = usize::try_from(available)
                    .unwrap_or(usize::MAX)
                    .min(out.len());
                let target = out
                    .get_mut(..want)
                    .ok_or_else(|| invalid("shared-memory read slice"))?;
                self.file
                    .seek(SeekFrom::Start(payload_start(self.read_offset)?))?;
                let read = self.file.read(target)?;
                if read == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "shared-memory payload shorter than published",
                    ));
                }
                let consumed =
                    u64::try_from(read).map_err(|_| invalid("shared-memory read length"))?;
                self.read_offset = self.read_offset.saturating_add(consumed);
                return Ok(read);
            }
            if self.closed {
                return Ok(0);
            }
            std::thread::sleep(SHARED_MEMORY_POLL_INTERVAL);
        }
    }
}

/// Producer for a shared-memory append log.
#[derive(Debug)]
pub struct SharedMemoryWriter {
    file: File,
    published: u64,
}

impl SharedMemoryWriter {
    /// Creates (truncating) a shared-memory log at `path`.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error when the file cannot be created.
    pub fn create(path: &Path) -> io::Result<Self> {
        let mut file = File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(path)?;
        write_header(&mut file, 0, false)?;
        Ok(Self { file, published: 0 })
    }

    /// Returns how many payload bytes have been published.
    #[must_use]
    pub const fn published(&self) -> u64 {
        self.published
    }

    /// Appends payload bytes and publishes them.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error when the write or header update fails.
    pub fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.file
            .seek(SeekFrom::Start(payload_start(self.published)?))?;
        self.file.write_all(bytes)?;
        self.file.flush()?;
        let length =
            u64::try_from(bytes.len()).map_err(|_| invalid("shared-memory append length"))?;
        self.published = self.published.saturating_add(length);
        write_header(&mut self.file, self.published, false)
    }

    /// Publishes the closed flag after the last append.
    ///
    /// # Errors
    ///
    /// Returns the underlying I/O error when the header update fails.
    pub fn close(&mut self) -> io::Result<()> {
        write_header(&mut self.file, self.published, true)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        SHARED_MEMORY_MAGIC, SHARED_MEMORY_PREFIX, SharedMemoryReader, SharedMemoryWriter,
        open_live_input,
    };
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::path::PathBuf;

    fn unique_path(tag: &str) -> PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        std::env::temp_dir().join(format!(
            "pqverify-live-{tag}-{}-{stamp}",
            std::process::id()
        ))
    }

    #[test]
    fn shared_memory_log_streams_lines_and_closes() -> std::io::Result<()> {
        let path = unique_path("shm");
        let mut writer = SharedMemoryWriter::create(&path)?;
        writer.append(b"first line\nsecond ")?;

        let scheme_path = PathBuf::from(format!("{SHARED_MEMORY_PREFIX}{}", path.display()));
        let mut reader = BufReader::new(SharedMemoryReader::open(&path)?);
        let mut line = String::new();
        assert_eq!(reader.read_line(&mut line)?, 11);
        assert_eq!(line, "first line\n");

        writer.append(b"line\n")?;
        line.clear();
        assert_eq!(reader.read_line(&mut line)?, 12);
        assert_eq!(line, "second line\n");

        writer.close()?;
        line.clear();
        assert_eq!(reader.read_line(&mut line)?, 0);

        let mut via_scheme = BufReader::new(open_live_input(&scheme_path)?);
        let mut replay = String::new();
        via_scheme.read_to_string(&mut replay)?;
        assert_eq!(replay, "first line\nsecond line\n");

        std::fs::remove_file(&path)?;
        Ok(())
    }

    #[test]
    fn bad_magic_is_rejected() -> std::io::Result<()> {
        let path = unique_path("bad-magic");
        {
            let mut file = std::fs::File::create(&path)?;
            file.write_all(&[0_u8; 24])?;
        }
        let result = SharedMemoryReader::open(&path);
        std::fs::remove_file(&path)?;
        assert!(result.is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_path_streams_lines() -> std::io::Result<()> {
        use std::os::unix::net::UnixListener;

        let path = unique_path("socket");
        let listener = UnixListener::bind(&path)?;
        let producer = std::thread::spawn({
            move || -> std::io::Result<()> {
                let (mut stream, _) = listener.accept()?;
                stream.write_all(b"alpha\nbeta\n")?;
                stream.flush()?;
                drop(listener);
                Ok(())
            }
        });

        let mut reader = BufReader::new(open_live_input(&path)?);
        let mut collected = String::new();
        reader.read_to_string(&mut collected)?;
        producer
            .join()
            .map_err(|_| std::io::Error::other("socket producer panicked"))??;
        std::fs::remove_file(&path)?;
        assert_eq!(collected, "alpha\nbeta\n");
        Ok(())
    }

    #[test]
    fn magic_constant_is_stable() {
        assert_eq!(&SHARED_MEMORY_MAGIC, b"PQSHM001");
    }
}
