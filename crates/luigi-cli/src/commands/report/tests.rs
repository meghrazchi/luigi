//! Tests of `luigi report`: snapshots of both formats, formula neutralization and the reads on
//! the in-memory stats repository. The PostgreSQL path is in `tests/stats/main.rs`.

use luigi_core::stats::summary::RunSummary;

use super::*;
use crate::{
    test_events::{FIRST_RUN, FailingCall, SECOND_RUN, stored_runs},
    test_facts::{berlin, run_id, sample_facts},
    test_harness::{assert_fails_at_every_offset, block_on, luigi_without_database},
};

fn export() -> RunExport {
    let mut facts = sample_facts(2, 10);
    facts.truncate(3);
    facts.extend(sample_facts(2, 10).into_iter().rev().take(3));
    let mut unfinished_benign = sample_facts(2, 10)
        .into_iter()
        .find(|fact| fact.technique_id.is_none())
        .unwrap();
    unfinished_benign.outcome = None;
    unfinished_benign.duration = None;
    facts.push(unfinished_benign);
    RunExport {
        run_id: run_id(2),
        summary: SummaryView {
            summary: RunSummary::from_facts(&facts, None),
            previous_run_id: None,
        },
        facts,
    }
}

fn rendered(export: &RunExport, format: ReportFormat) -> String {
    let mut out = Vec::new();
    render_export(export, &berlin(), format, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn render_export_when_written_as_csv_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(&export(), ReportFormat::Csv));
}

#[test]
fn render_export_when_written_as_json_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(&export(), ReportFormat::Json));
}

#[test]
fn render_export_when_written_keeps_one_row_per_attempt_in_column_order() {
    // Arrange
    let export = export();

    // Act
    let csv = rendered(&export, ReportFormat::Csv);
    let json: serde_json::Value =
        serde_json::from_str(&rendered(&export, ReportFormat::Json)).unwrap();

    // Assert
    assert_eq!(csv.lines().count(), export.facts.len() + 1);
    assert_eq!(csv.lines().next().unwrap(), COLUMNS.join(","));
    let first = json["attempts"][0].as_object().unwrap();
    assert_eq!(first.keys().count(), COLUMNS.len());
    assert_eq!(json["columns"].as_array().unwrap().len(), COLUMNS.len());
}

#[test]
fn csv_cell_when_a_cell_could_run_as_a_formula_neutralizes_it() {
    // Arrange
    let cells = [
        "=1+1", "+cmd", "-2", "@SUM(A1)", "\tx", "\rx", "a\nb", "ok-ish",
    ];

    // Act
    let escaped: Vec<String> = cells.iter().map(|cell| csv_cell(cell)).collect();

    // Assert
    assert_eq!(
        escaped,
        [
            "'=1+1",
            "'+cmd",
            "'-2",
            "'@SUM(A1)",
            "'\tx",
            "\"'\rx\"",
            "\"a\nb\"",
            "ok-ish"
        ]
    );
}

#[test]
fn render_export_when_the_output_breaks_anywhere_returns_an_error() {
    // Arrange
    let export = export();

    // Act and assert
    for format in [ReportFormat::Csv, ReportFormat::Json] {
        assert_fails_at_every_offset(|out| render_export(&export, &berlin(), format, out));
    }
}

#[test]
fn read_export_when_the_run_is_stored_returns_its_attempts_and_summary() {
    // Act
    let export = block_on(read_export(&stored_runs(), run_id(SECOND_RUN))).unwrap();

    // Assert
    assert_eq!(export.facts.len(), 6);
    assert_eq!(export.summary.summary.attempts, 6);
    assert_eq!(export.summary.previous_run_id, Some(run_id(FIRST_RUN)));
}

#[test]
fn read_export_when_a_read_fails_returns_the_error() {
    // Act
    let summary_fails = block_on(read_export(&FailingCall::new(1), run_id(SECOND_RUN)));
    let facts_fail = block_on(read_export(&FailingCall::new(4), run_id(SECOND_RUN)));
    let no_failure = block_on(read_export(&FailingCall::new(99), run_id(SECOND_RUN)));

    // Assert
    assert!(summary_fails.is_err());
    assert!(facts_fail.is_err());
    assert_eq!(no_failure.unwrap().facts.len(), 6);
}

#[test]
fn run_report_when_no_database_is_configured_explains_how_to_set_one() {
    // Act
    let (code, _, err) = luigi_without_database(&[
        "report",
        "--run",
        "01J0000000000000000000000R",
        "--format",
        "csv",
    ]);

    // Assert
    assert_eq!(code, 1);
    assert!(err.starts_with("error: no database is configured"));
}
