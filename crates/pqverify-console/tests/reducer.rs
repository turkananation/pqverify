//! Pure reducer, filter, selection, and ring-channel tests.

use pqverify_console::{
    AcvpSummary, App, Counters, Event, Filter, Key, Latch, LengthMismatch, RingChannel, Row,
    RowOutcome, RunState, SharedSnapshot,
};
use pqverify_trace::{Digest, MismatchKind, TraceRecord};

fn record(seed: u8) -> TraceRecord {
    TraceRecord::new(
        u16::from(seed),
        u32::from(seed),
        seed,
        Digest::from_bytes([seed; 32]),
    )
}

fn latch(index: u64) -> Latch {
    Latch {
        index,
        kind: MismatchKind::Digest,
        expected: record(1),
        observed: record(2),
    }
}

fn pair_row(index: u64, outcome: RowOutcome) -> Row {
    Row::pair(index, record(1), record(2), outcome)
}

#[test]
fn empty_app_has_no_rows_and_clean_exit() {
    let app = App::new(16);
    assert_eq!(app.state(), RunState::Empty);
    assert_eq!(app.status_word(), "EMPTY");
    assert_eq!(app.exit_code(), 0);
    assert!(app.rows().is_empty());
    assert!(app.latch().is_none());
    assert_eq!(app.filter(), &Filter::All);
}

#[test]
fn first_mismatch_is_latched_once_and_never_overwritten() {
    let mut app = App::new(16);
    app.apply(Event::FirstMismatch(latch(1)));
    app.apply(Event::FirstMismatch(latch(7)));
    assert_eq!(app.latch().map(|value| value.index), Some(1));
    assert_eq!(app.selected(), Some(1));
    assert_eq!(app.status_word(), "MISMATCH");
    assert_eq!(app.exit_code(), 1);
}

#[test]
fn rows_are_bounded_but_the_latched_row_survives() {
    let mut app = App::new(3);
    app.apply(Event::FirstMismatch(latch(1)));
    for index in 0..10 {
        app.apply(Event::Row(pair_row(index, RowOutcome::Match)));
    }
    assert!(app.rows().len() <= 3);
    assert!(app.rows().iter().any(|row| row.index == 1));
    assert!(app.rows().iter().any(|row| row.index == 9));
}

#[test]
fn later_mismatches_do_not_replace_the_latch() {
    let mut app = App::new(16);
    app.apply(Event::Row(pair_row(
        0,
        RowOutcome::Mismatch(MismatchKind::Digest),
    )));
    app.apply(Event::FirstMismatch(latch(0)));
    app.apply(Event::Row(pair_row(
        3,
        RowOutcome::Mismatch(MismatchKind::Kind),
    )));
    assert_eq!(app.latch().map(|value| value.index), Some(0));
    assert_eq!(app.rows().len(), 2);
    assert!(app.rows().get(1).is_some_and(Row::is_mismatch));
}

#[test]
fn filter_parses_and_matches_rows() {
    assert_eq!(Filter::parse(""), Ok(Filter::All));
    assert_eq!(Filter::parse("all"), Ok(Filter::All));
    assert_eq!(Filter::parse("stage:258"), Ok(Filter::Stage(258)));
    assert_eq!(Filter::parse("stage=258"), Ok(Filter::Stage(258)));
    assert_eq!(
        Filter::parse("kind:checkpoint"),
        Ok(Filter::Kind("checkpoint".to_owned()))
    );
    assert!(Filter::parse("bogus").is_err());
    assert!(Filter::parse("stage:70000").is_err());

    let row = pair_row(0, RowOutcome::Match);
    assert!(Filter::All.matches(&row));
    assert!(Filter::Stage(row.stage().unwrap_or(0)).matches(&row));
    assert!(!Filter::Stage(999).matches(&row));
    assert!(Filter::Kind(row.record_kind().unwrap_or(0).to_string()).matches(&row));
    assert!(!Filter::Kind("checkpoint".to_owned()).matches(&row));
}

#[test]
fn filter_prompt_applies_and_rejects() {
    let mut app = App::new(16);
    app.apply(Event::Row(pair_row(0, RowOutcome::Match)));
    assert_eq!(
        app.handle_key(Key::Char('f')),
        pqverify_console::Action::Redraw
    );
    for ch in "stage:1".chars() {
        app.handle_key(Key::Char(ch));
    }
    assert_eq!(app.handle_key(Key::Enter), pqverify_console::Action::Redraw);
    assert_eq!(app.filter(), &Filter::Stage(1));
    assert!(app.filter_input().is_none());
    assert_eq!(app.visible_rows().len(), 1);

    app.handle_key(Key::Char('f'));
    for ch in "nonsense".chars() {
        app.handle_key(Key::Char(ch));
    }
    app.handle_key(Key::Enter);
    assert_eq!(app.filter(), &Filter::Stage(1));
    assert!(app.filter_input().is_some());
    assert!(app.message().is_some_and(|text| text.contains("filter:")));
    app.handle_key(Key::Escape);
    assert!(app.filter_input().is_none());
}

#[test]
fn pause_resume_and_step_are_keyboard_driven() {
    let mut app = App::new(16);
    app.apply(Event::Row(pair_row(0, RowOutcome::Match)));
    assert_eq!(
        app.handle_key(Key::Char('s')),
        pqverify_console::Action::Redraw
    );
    assert_eq!(
        app.handle_key(Key::Char(' ')),
        pqverify_console::Action::Redraw
    );
    assert!(app.is_paused());
    assert_eq!(app.run_word(), "PAUSED");
    assert_eq!(
        app.handle_key(Key::Char('s')),
        pqverify_console::Action::Step
    );
    assert_eq!(
        app.handle_key(Key::Char(' ')),
        pqverify_console::Action::Redraw
    );
    assert!(!app.is_paused());
    assert_eq!(app.state(), RunState::Running);
}

#[test]
fn jump_to_mismatch_resets_a_hiding_filter() {
    let mut app = App::new(16);
    app.apply(Event::Row(pair_row(
        5,
        RowOutcome::Mismatch(MismatchKind::Stage),
    )));
    app.apply(Event::FirstMismatch(latch(5)));
    app.handle_key(Key::Char('f'));
    for ch in "stage:999".chars() {
        app.handle_key(Key::Char(ch));
    }
    app.handle_key(Key::Enter);
    assert_eq!(app.filter(), &Filter::Stage(999));
    app.handle_key(Key::Char('m'));
    assert_eq!(app.filter(), &Filter::All);
    assert_eq!(app.selected(), Some(5));
    assert!(
        app.message()
            .is_some_and(|text| text.contains("first mismatch"))
    );
}

#[test]
fn keys_quit_export_help_and_tabs() {
    let mut app = App::new(16);
    assert_eq!(
        app.handle_key(Key::Char('e')),
        pqverify_console::Action::Export
    );
    assert_eq!(app.tab(), pqverify_console::Tab::Acvp);
    assert_eq!(app.handle_key(Key::Tab), pqverify_console::Action::Redraw);
    assert_eq!(app.tab(), pqverify_console::Tab::Summary);
    assert_eq!(
        app.handle_key(Key::Char('?')),
        pqverify_console::Action::Redraw
    );
    assert!(app.help_open());
    assert_eq!(
        app.handle_key(Key::Escape),
        pqverify_console::Action::Redraw
    );
    assert!(!app.help_open());
    assert_eq!(app.handle_key(Key::CtrlC), pqverify_console::Action::Quit);
}

#[test]
fn selection_moves_through_visible_rows() {
    let mut app = App::new(16);
    for index in 0..3 {
        app.apply(Event::Row(pair_row(index, RowOutcome::Match)));
    }
    app.handle_key(Key::Down);
    assert_eq!(app.selected(), Some(1));
    app.handle_key(Key::Down);
    app.handle_key(Key::Down);
    assert_eq!(app.selected(), Some(2));
    app.handle_key(Key::Up);
    assert_eq!(app.selected(), Some(1));
}

#[test]
fn acvp_failure_and_length_mismatch_are_errors() {
    let summary = AcvpSummary {
        file: "vectors.json".to_owned(),
        algorithm: "ML-KEM".to_owned(),
        groups: 1,
        cases: 2,
        passed: 1,
        failed: 1,
        unsupported: 0,
        errors: 0,
    };
    let mut app = App::new(16);
    app.apply(Event::Acvp(summary));
    assert_eq!(app.status_word(), "ERROR");
    assert_eq!(app.exit_code(), 1);

    let mut app = App::new(16);
    app.apply(Event::LengthMismatch(LengthMismatch::GoldenExtra {
        index: 2,
        record: record(3),
    }));
    assert_eq!(app.status_word(), "MISMATCH");
    assert_eq!(app.exit_code(), 1);
}

#[test]
fn sequence_anomalies_are_counted_and_make_the_run_fail() {
    let mut app = App::new(16);
    app.apply(Event::SequenceGap {
        stream: "run".to_owned(),
        expected: 2,
        actual: 4,
    });
    app.apply(Event::SequenceRegression {
        stream: "run".to_owned(),
        previous: 4,
        actual: 3,
    });
    assert_eq!(app.counters().seq_gaps, 1);
    assert_eq!(app.counters().seq_regressions, 1);
    assert_eq!(app.status_word(), "ERROR");
    assert_eq!(app.exit_code(), 1);
}

#[test]
fn merge_snapshot_is_authoritative_for_counters_and_latch() {
    let mut app = App::new(16);
    app.apply(Event::Row(pair_row(0, RowOutcome::Match)));
    let snapshot = SharedSnapshot {
        counters: Counters {
            pairs: 9,
            dropped_rows: 7,
            ..Counters::default()
        },
        latch: Some(latch(4)),
        length: None,
        transcript: Some(Digest::from_bytes([0xAB; 32])),
        acvp: None,
        sources: Vec::new(),
        finished: true,
        error: None,
    };
    app.merge_snapshot(&snapshot);
    assert_eq!(app.counters().pairs, 9);
    assert_eq!(app.counters().dropped_rows, 7);
    assert_eq!(app.latch().map(|value| value.index), Some(4));
    assert_eq!(app.state(), RunState::Finished);
    assert_eq!(
        app.transcript().map(|digest| digest.into_bytes()[0]),
        Some(0xAB)
    );
}

#[test]
fn failed_event_wins_over_finished() {
    let mut app = App::new(16);
    app.apply(Event::Failed("boom".to_owned()));
    app.apply(Event::Finished);
    assert_eq!(app.state(), RunState::Failed);
    assert_eq!(app.status_word(), "ERROR");
    assert_eq!(app.exit_code(), 1);
}

#[test]
fn ring_never_drops_a_pinned_entry() {
    let ring = RingChannel::new(2);
    assert!(!ring.push("first", true));
    assert!(!ring.push("b", false));
    assert!(ring.push("c", false));
    assert!(ring.push("d", false));
    assert_eq!(ring.pop(), Some("first"));
    assert_eq!(ring.pop(), Some("d"));
    assert_eq!(ring.try_pop(), None);

    let ring = RingChannel::new(1);
    assert!(!ring.push("pinned", true));
    assert!(!ring.push("refused", false));
    assert_eq!(ring.pop(), Some("pinned"));
}

#[test]
fn ring_closes_and_wakes_consumers() {
    let ring = RingChannel::new(4);
    ring.push(1_u32, false);
    ring.push(2_u32, false);
    assert_eq!(ring.try_pop(), Some(1));
    ring.close();
    assert_eq!(ring.pop(), Some(2));
    assert_eq!(ring.pop(), None);
    assert!(!ring.push(3, false));
    assert_eq!(ring.capacity(), 4);
}
