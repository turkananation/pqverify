//! Bounded file and directory loading for ACVP/KAT vector sets.

use std::ffi::OsStr;
use std::fs;
use std::path::Path;

use crate::error::{
    DETAIL_DIRECTORY_ENTRY, DETAIL_DIRECTORY_IO, DETAIL_FILE_IO, DETAIL_FILE_TOO_LARGE, Result,
    invalid,
};
use crate::schema::{VectorSet, parse_vector_set};

/// Maximum accepted vector-set file size in bytes.
pub const MAX_VECTOR_FILE_BYTES: u64 = 1_048_576;

/// Loaded collection of vector sets in sorted path order.
#[derive(Clone, Debug)]
pub struct Corpus {
    sets: Vec<VectorSet>,
}

impl Corpus {
    /// Returns the loaded vector sets.
    #[must_use]
    pub fn sets(&self) -> &[VectorSet] {
        &self.sets
    }

    /// Returns the number of loaded vector sets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sets.len()
    }

    /// Returns `true` when no vector sets were loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }
}

/// Loads and parses one bounded JSON vector-set file.
pub fn load_vector_set(path: &Path) -> Result<VectorSet> {
    let metadata = fs::metadata(path).map_err(|_| invalid(DETAIL_FILE_IO))?;
    if metadata.len() > MAX_VECTOR_FILE_BYTES {
        return Err(invalid(DETAIL_FILE_TOO_LARGE));
    }
    let text = fs::read_to_string(path).map_err(|_| invalid(DETAIL_FILE_IO))?;
    parse_vector_set(&text)
}

/// Loads every top-level `.json` vector-set file in `directory`.
pub fn load_corpus_dir(directory: &Path) -> Result<Corpus> {
    let entries = fs::read_dir(directory).map_err(|_| invalid(DETAIL_DIRECTORY_IO))?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| invalid(DETAIL_DIRECTORY_ENTRY))?;
        let path = entry.path();
        if path.extension() == Some(OsStr::new("json")) {
            paths.push(path);
        }
    }
    paths.sort();
    let mut sets = Vec::with_capacity(paths.len());
    for path in paths {
        sets.push(load_vector_set(&path)?);
    }
    Ok(Corpus { sets })
}
