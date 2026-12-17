//! Tests of `luigi findings triage` and `luigi findings history`: the rendering of a change and
//! a history, and the refusals without a database. The use cases are tested in `luigi-app`; the
//! PostgreSQL path is in `tests/stats/main.rs`.

use luigi_core::{
    execution::mode::ExecutionMode,
    ports::audit_log::AuditReceipt,
    primitives::{content_hash::ContentHash, time::UtcTimestamp},
    results::{
        audit_chain::AuditSequence,
        triage::{SeenAgain, TriageState},
    },
};

use super::*;
use crate::{
    test_facts::berlin,
    test_harness::{assert_fails_at_every_offset, luigi_without_database},
};

const KEY: &str = "21-ai-ml-llm~01-direct-prompt-injection~instruction-override";

fn moment(text: &str) -> UtcTimestamp {
    text.parse().unwrap()
}

fn record(state: TriageState, recorded_at: &str, reason: Option<&str>) -> TriageRecord {
    let key: FindingKey = KEY.parse().unwrap();
    TriageRecord::new(
        luigi_app::triage::triage_key(&key, ExecutionMode::Sandbox),
        state,
        "alice",
        moment(recorded_at),
        reason.and_then(|text| TriageReason::new(text).unwrap()),
    )
    .unwrap()
}

fn seen() -> SeenAgain {
    SeenAgain {
        marked: TriageState::Fixed,
        since: moment("2026-12-15T09:30:00Z"),
        latest_failure_at: moment("2026-12-15T10:00:00Z"),
    }
}

fn change() -> TriageChange {
    let stored = record(
        TriageState::Fixed,
        "2026-12-15T09:30:00Z",
        Some("Filter rule 12.\nSee ticket SEC-7.\tDone."),
    );
    TriageChange {
        finding_key: KEY.to_owned(),
        triage: FindingTriage {
            execution_mode: ExecutionMode::Sandbox,
            state: TriageState::Fixed,
            current: Some(stored.clone()),
            seen_again: Some(seen()),
        },
        record: stored,
        audit: AuditReceipt {
            sequence: AuditSequence::new(7),
            entry_hash: ContentHash::of_text("entry"),
        },
    }
}

fn history() -> TriageHistory {
    let change = change();
    TriageHistory {
        finding_key: KEY.to_owned(),
        triage: change.triage.clone(),
        history: vec![
            change.record,
            record(TriageState::Acknowledged, "2026-12-15T09:00:00Z", None),
        ],
    }
}

fn rendered_change(format: OutputFormat) -> String {
    let mut out = Vec::new();
    render_triage_change(&change(), &berlin(), format, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

fn rendered_history(history: &TriageHistory, format: OutputFormat) -> String {
    let mut out = Vec::new();
    render_triage_history(history, &berlin(), format, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn render_triage_change_as_a_table_matches_the_snapshot() {
    insta::assert_snapshot!(rendered_change(OutputFormat::Table));
}

#[test]
fn render_triage_change_as_json_matches_the_snapshot() {
    insta::assert_snapshot!(rendered_change(OutputFormat::Json));
}

#[test]
fn render_triage_history_as_a_table_matches_the_snapshot() {
    insta::assert_snapshot!(rendered_history(&history(), OutputFormat::Table));
}

#[test]
fn render_triage_history_as_json_matches_the_snapshot() {
    insta::assert_snapshot!(rendered_history(&history(), OutputFormat::Json));
}

#[test]
fn render_triage_history_when_nobody_triaged_it_says_how_to() {
    // Arrange
    let untriaged = TriageHistory {
        finding_key: KEY.to_owned(),
        triage: FindingTriage::untriaged(ExecutionMode::Live),
        history: Vec::new(),
    };

    // Act
    let table = rendered_history(&untriaged, OutputFormat::Table);

    // Assert
    assert!(table.starts_with(&format!("Finding {KEY} (live): open.")));
    assert!(table.contains("Nobody has triaged it yet."));
    assert!(!table.contains("Seen again"));
}

#[test]
fn render_when_the_output_breaks_anywhere_returns_an_error() {
    for format in [OutputFormat::Table, OutputFormat::Json] {
        assert_fails_at_every_offset(|out| render_triage_change(&change(), &berlin(), format, out));
        assert_fails_at_every_offset(|out| {
            render_triage_history(&history(), &berlin(), format, out)
        });
    }
}

#[test]
fn render_without_seen_again_or_history_when_the_output_breaks_returns_an_error() {
    // Arrange
    let mut plain = change();
    plain.triage.seen_again = None;
    let untriaged = TriageHistory {
        finding_key: KEY.to_owned(),
        triage: FindingTriage::untriaged(ExecutionMode::Sandbox),
        history: Vec::new(),
    };
    let refusal = TriageChangeError::Rule(luigi_core::results::triage::TriageError::EmptyReason);

    // Act and assert
    assert_fails_at_every_offset(|out| {
        render_triage_change(&plain, &berlin(), OutputFormat::Table, out)
    });
    assert_fails_at_every_offset(|out| {
        render_triage_history(&untriaged, &berlin(), OutputFormat::Table, out)
    });
    assert_fails_at_every_offset(|out| report_triage_failure(&refusal, out).map(|_code| ()));
}

#[test]
fn plain_text_when_text_has_control_characters_escapes_them() {
    assert_eq!(plain_text("a\u{1b}[2Jb\nc"), "a\\u{1b}[2Jb\n      c");
}

#[test]
fn run_findings_triage_when_the_input_is_wrong_or_there_is_no_database_explains_what_to_do() {
    // Act
    let (bad_key, _, bad_key_error) =
        luigi_without_database(&["findings", "triage", "not-a-key", "--state", "fixed"]);
    let (bad_reason, _, bad_reason_error) = luigi_without_database(&[
        "findings", "triage", KEY, "--state", "fixed", "--reason", "a\u{1b}b",
    ]);
    let (no_database, _, database_error) = luigi_without_database(&[
        "findings",
        "triage",
        KEY,
        "--state",
        "accepted-risk",
        "--reason",
        "  ",
    ]);
    let (no_state, _, _) = luigi_without_database(&["findings", "triage", KEY]);

    // Assert
    assert_eq!(bad_key, 1);
    assert!(bad_key_error.contains("is not a finding key"));
    assert_eq!(bad_reason, 1);
    assert!(bad_reason_error.contains("plain text"));
    assert_eq!(no_database, 1);
    assert!(database_error.starts_with("error: no database is configured"));
    assert_eq!(no_state, 2);
}

#[test]
fn run_findings_history_when_the_key_is_wrong_or_there_is_no_database_explains_what_to_do() {
    // Act
    let (bad_key, _, bad_key_error) = luigi_without_database(&["findings", "history", "x"]);
    let (no_database, _, database_error) =
        luigi_without_database(&["findings", "history", KEY, "--mode", "live"]);

    // Assert
    assert_eq!(bad_key, 1);
    assert!(bad_key_error.contains("is not a finding key"));
    assert_eq!(no_database, 1);
    assert!(database_error.starts_with("error: no database is configured"));
}
