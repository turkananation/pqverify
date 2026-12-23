//! Semantic ratatui `TestBackend` snapshots: labels and row text, never whole
//! frames.

use pqverify_console::{
    AcvpSummary, App, Event, Latch, Row, RowOutcome, SourceHealth, SourceState, Theme, render,
};
use pqverify_trace::{Digest, MismatchKind, TraceRecord};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

fn record(stage: u16, seed: u8) -> TraceRecord {
    TraceRecord::new(
        stage,
        u32::from(stage),
        u8::try_from(stage & 0xFF).unwrap_or(0),
        Digest::from_bytes([seed; 32]),
    )
}

fn source(name: &str, state: SourceState) -> SourceHealth {
    SourceHealth {
        name: name.to_owned(),
        records: 3,
        malformed: 0,
        state,
    }
}

fn populated_app() -> App {
    let mut app = App::new(32);
    app.apply(Event::Row(Row::pair(
        0,
        record(1, 0x11),
        record(1, 0x11),
        RowOutcome::Match,
    )));
    app.apply(Event::Row(Row::pair(
        1,
        record(2, 0x22),
        record(2, 0xAA),
        RowOutcome::Mismatch(MismatchKind::Digest),
    )));
    app.apply(Event::FirstMismatch(Latch {
        index: 1,
        kind: MismatchKind::Digest,
        expected: record(2, 0x22),
        observed: record(2, 0xAA),
    }));
    app.apply(Event::Row(Row::pair(
        2,
        record(3, 0x33),
        record(3, 0x33),
        RowOutcome::Match,
    )));
    app.apply(Event::Row(Row::pair(
        3,
        record(4, 0x44),
        record(4, 0x45),
        RowOutcome::Mismatch(MismatchKind::Kind),
    )));
    app.apply(Event::Source(source("golden", SourceState::Eof)));
    app.apply(Event::Source(source("observed", SourceState::Eof)));
    app.apply(Event::Acvp(AcvpSummary {
        file: "testdata/acvp/ml_kem_reference.json".to_owned(),
        algorithm: "ML-KEM".to_owned(),
        groups: 1,
        cases: 3,
        passed: 3,
        failed: 0,
        unsupported: 0,
        errors: 0,
    }));
    app.apply(Event::Finished);
    app
}

fn draw(app: &App, width: u16, height: u16) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend)?;
    let theme = Theme::new(false, true);
    terminal.draw(|frame| render(frame, app, theme))?;
    let buffer = terminal.backend().buffer();
    let area = buffer.area();
    let width = usize::from(area.width);
    let mut lines = Vec::new();
    for chunk in buffer.content().chunks(width) {
        let mut line = String::new();
        for cell in chunk {
            line.push_str(cell.symbol());
        }
        lines.push(line.trim_end().to_owned());
    }
    Ok(lines)
}

fn text(lines: &[String]) -> String {
    lines.join("\n")
}

#[test]
fn main_view_at_120x40_shows_every_pane() -> Result<(), Box<dyn std::error::Error>> {
    let app = populated_app();
    let lines = draw(&app, 120, 40)?;
    let screen = text(&lines);
    for label in [
        "STATUS",
        "LOCKSTEP",
        "LATCH",
        "SOURCE HEALTH",
        "ACVP SUMMARY",
        "SUMMARY",
        "MISMATCH",
        "FIRST",
        "later",
    ] {
        assert!(screen.contains(label), "missing {label} in:\n{screen}");
    }
    assert!(screen.contains("golden records=3 malformed=0 state=eof"));
    assert!(screen.contains("testdata/acvp/ml_kem_reference.json"));
    Ok(())
}

#[test]
fn main_view_at_80x24_shows_status_and_table_only() -> Result<(), Box<dyn std::error::Error>> {
    let app = populated_app();
    let lines = draw(&app, 80, 24)?;
    let screen = text(&lines);
    assert!(screen.contains("STATUS"));
    assert!(screen.contains("LOCKSTEP"));
    assert!(screen.contains("FIRST"));
    assert!(screen.contains("later"));
    assert!(
        !screen.contains("SOURCE HEALTH"),
        "unexpected pane:\n{screen}"
    );
    assert!(
        !screen.contains("ACVP SUMMARY"),
        "unexpected pane:\n{screen}"
    );
    assert!(!screen.contains("LATCH"), "unexpected pane:\n{screen}");
    Ok(())
}

#[test]
fn empty_state_is_explicit_at_both_sizes() -> Result<(), Box<dyn std::error::Error>> {
    let app = App::new(8);
    for (width, height) in [(80_u16, 24_u16), (120, 40)] {
        let lines = draw(&app, width, height)?;
        let screen = text(&lines);
        assert!(
            screen.contains("EMPTY"),
            "missing EMPTY at {width}x{height}"
        );
        assert!(screen.contains("LOCKSTEP"));
        assert!(!screen.contains("MISMATCH"));
    }
    Ok(())
}

#[test]
fn error_state_is_a_word_not_a_colour() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = App::new(8);
    app.apply(Event::Failed("cannot open golden trace".to_owned()));
    for (width, height) in [(80_u16, 24_u16), (120, 40)] {
        let lines = draw(&app, width, height)?;
        let screen = text(&lines);
        assert!(
            screen.contains("ERROR"),
            "missing ERROR at {width}x{height}"
        );
    }
    let lines = draw(&app, 120, 40)?;
    assert!(text(&lines).contains("cannot open golden trace"));
    Ok(())
}

#[test]
fn latch_state_keeps_first_mismatch_visible() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = App::new(32);
    app.apply(Event::FirstMismatch(Latch {
        index: 3,
        kind: MismatchKind::Sequence,
        expected: record(7, 0x77),
        observed: record(8, 0x88),
    }));
    let lines = draw(&app, 120, 40)?;
    let screen = text(&lines);
    assert!(
        screen.contains("pair 3  kind sequence"),
        "screen:\n{screen}"
    );
    assert!(screen.contains("stage=7 seq=7 kind=7"), "screen:\n{screen}");
    assert!(screen.contains("stage=8 seq=8 kind=8"), "screen:\n{screen}");
    Ok(())
}

#[test]
fn acvp_tab_lists_every_file_and_the_total() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = populated_app();
    app.apply(Event::Acvp(AcvpSummary {
        file: "testdata/acvp/ml_dsa_reference.json".to_owned(),
        algorithm: "ML-DSA".to_owned(),
        groups: 2,
        cases: 5,
        passed: 4,
        failed: 1,
        unsupported: 0,
        errors: 0,
    }));
    let lines = draw(&app, 120, 40)?;
    let screen = text(&lines);
    assert!(
        screen.contains("testdata/acvp/ml_kem_reference.json"),
        "screen:\n{screen}"
    );
    assert!(
        screen.contains("testdata/acvp/ml_dsa_reference.json"),
        "screen:\n{screen}"
    );
    assert!(screen.contains("algorithm: ML-DSA"), "screen:\n{screen}");
    assert!(screen.contains("TOTAL files: 2"), "screen:\n{screen}");
    assert!(screen.contains("fail: 1"), "screen:\n{screen}");
    Ok(())
}

#[test]
fn ascii_and_unicode_borders_differ() -> Result<(), Box<dyn std::error::Error>> {
    let app = App::new(8);
    let backend = TestBackend::new(80, 24);
    let mut terminal = Terminal::new(backend)?;
    terminal.draw(|frame| render(frame, &app, Theme::new(false, true)))?;
    let ascii: String = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(ascii.contains('+'));

    let backend = TestBackend::new(80, 24);
    let mut terminal = Terminal::new(backend)?;
    terminal.draw(|frame| render(frame, &app, Theme::new(false, false)))?;
    let unicode: String = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(unicode.contains('╭'), "expected rounded border");
    Ok(())
}

#[test]
fn acvp_tab_scrolls_to_reports_beyond_the_pane_height() -> Result<(), Box<dyn std::error::Error>> {
    let mut app = App::new(8);
    for index in 0..4 {
        app.apply(Event::Acvp(AcvpSummary {
            file: format!("vector-file-{index}.json"),
            algorithm: "ML-KEM".to_owned(),
            groups: 1,
            cases: 1,
            passed: 1,
            failed: 0,
            unsupported: 0,
            errors: 0,
        }));
    }
    let first = text(&draw(&app, 120, 40)?);
    assert!(first.contains("vector-file-0.json"), "screen:\n{first}");
    assert!(!first.contains("TOTAL files: 4"), "screen:\n{first}");

    while app.handle_key(pqverify_console::Key::Char(']')) == pqverify_console::Action::Redraw
        && app.acvp_scroll() < app.acvp_line_count().saturating_sub(1)
    {}
    let last = text(&draw(&app, 120, 40)?);
    assert!(!last.contains("vector-file-0.json"), "screen:\n{last}");
    assert!(last.contains("TOTAL files: 4"), "screen:\n{last}");
    Ok(())
}
