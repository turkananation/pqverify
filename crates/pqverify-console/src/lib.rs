//! Host-only console for PQVerify trace comparison, mismatch latching, and
//! ACVP summaries.
//!
//! The crate separates a pure state model ([`app::App`]) from three skins:
//! a ratatui terminal view, a line-oriented plain renderer, and a JSON
//! renderer. Reader threads feed the model through a bounded ring channel and
//! keep authoritative counters and the first mismatch in shared state, so
//! backpressure can never lose them.

#![forbid(unsafe_code)]

pub mod app;
pub mod cli;
pub mod event;
pub mod headless;
pub mod model;
pub mod reader;
pub mod render;
pub mod terminal;

pub use app::{Action, App, Key, PAGE_ROWS};
pub use event::Event;
pub use model::{
    AcvpSummary, AcvpTotals, Counters, Filter, Latch, Row, RowOutcome, RunState, SourceHealth,
    SourceState, Tab, acvp_totals,
};
pub use pqverify_cosim::LengthMismatch;
pub use reader::{ReaderConfig, ReaderHandle, RingChannel, Shared, SharedSnapshot, spawn_reader};
pub use render::{Theme, render};
