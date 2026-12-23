//! Terminal lifecycle: raw mode, the alternate screen, panic-safe restore,
//! and the interactive event loop.

use std::io::{self, stdout};
use std::panic;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use crossterm::cursor::{Hide, Show};
use crossterm::event::{
    self as terminal_event, Event as CrosstermEvent, KeyCode, KeyEvent, KeyEventKind, KeyModifiers,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

use crate::app::{Action, App, Key};
use crate::headless::render_json;
use crate::reader::ReaderHandle;
use crate::render::{Theme, render};

static PANIC_HOOK: OnceLock<()> = OnceLock::new();

/// RAII guard for raw mode and the alternate screen.
///
/// [`Drop`] restores the terminal on normal return and on unwind. A panic
/// hook restores it before the panic message is printed, because `Drop` runs
/// after the default hook has already written to the screen.
#[derive(Debug)]
pub struct TerminalGuard {
    active: bool,
}

impl TerminalGuard {
    /// Enters raw mode and the alternate screen.
    ///
    /// # Errors
    ///
    /// Returns the crossterm I/O error when the terminal cannot be switched.
    pub fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut out = stdout();
        if let Err(error) = execute!(out, EnterAlternateScreen, Hide) {
            let _ = disable_raw_mode();
            return Err(error);
        }
        install_panic_hook();
        Ok(Self { active: true })
    }

    /// Restores the terminal exactly once.
    pub fn restore(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        restore_terminal();
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let mut out = stdout();
    let _ = execute!(out, LeaveAlternateScreen, Show);
}

fn install_panic_hook() {
    PANIC_HOOK.get_or_init(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            restore_terminal();
            previous(info);
        }));
    });
}

fn map_key(event: KeyEvent) -> Option<Key> {
    if event.code == KeyCode::Char('c') && event.modifiers.contains(KeyModifiers::CONTROL) {
        return Some(Key::CtrlC);
    }
    match event.code {
        KeyCode::Char(ch) => Some(Key::Char(ch)),
        KeyCode::Enter => Some(Key::Enter),
        KeyCode::Esc => Some(Key::Escape),
        KeyCode::Backspace => Some(Key::Backspace),
        KeyCode::Tab => Some(Key::Tab),
        KeyCode::Up => Some(Key::Up),
        KeyCode::Down => Some(Key::Down),
        KeyCode::PageUp => Some(Key::PageUp),
        KeyCode::PageDown => Some(Key::PageDown),
        KeyCode::Home => Some(Key::Home),
        KeyCode::End => Some(Key::End),
        _ => None,
    }
}

fn export(app: &mut App, path: &Path) {
    let result = match render_json(app) {
        Ok(document) => match std::fs::write(path, document) {
            Ok(()) => format!("wrote {}", path.display()),
            Err(error) => format!("export failed: {error}"),
        },
        Err(error) => format!("export failed: {error}"),
    };
    app.set_export_result(result);
}

/// Runs the interactive TUI until the operator quits.
///
/// # Errors
///
/// Returns terminal I/O errors (entering raw mode, drawing, reading keys).
pub fn run_tui(
    mut app: App,
    handle: &ReaderHandle,
    theme: Theme,
    export_path: &Path,
) -> io::Result<i32> {
    let mut guard = TerminalGuard::enter()?;
    let backend = CrosstermBackend::new(stdout());
    let mut terminal = Terminal::new(backend)?;
    loop {
        app.merge_snapshot(&handle.shared.snapshot());
        if !app.is_paused() {
            while let Some(event) = handle.channel.try_pop() {
                app.apply(event);
            }
        }
        terminal.draw(|frame| render(frame, &app, theme))?;
        if !terminal_event::poll(Duration::from_millis(80))? {
            continue;
        }
        let CrosstermEvent::Key(key) = terminal_event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        let Some(mapped) = map_key(key) else {
            continue;
        };
        match app.handle_key(mapped) {
            Action::Quit => break,
            Action::Step => {
                if let Some(event) = handle.channel.try_pop() {
                    app.apply(event);
                }
            }
            Action::Export => export(&mut app, export_path),
            Action::None | Action::Redraw => {}
        }
    }
    let code = app.exit_code();
    guard.restore();
    Ok(code)
}
