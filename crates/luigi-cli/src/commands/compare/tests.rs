//! Tests of `luigi compare`: snapshots from fixed facts, and the reads on the in-memory stats
//! repository. The PostgreSQL path is in `tests/stats/main.rs`.

use luigi_core::{
    execution::{events::scenario_facts::DefensePosture, mode::ExecutionMode},
    stats::compare::RunComparison,
};
use luigi_test_support::attempt_facts::AttemptFactBuilder;

use super::*;
use crate::{
    test_facts::{at_second, berlin, run_id, sample_facts},
    test_harness::{assert_fails_at_every_offset, luigi_without_database},
};

/// Run 1 against run 2, where the filters-on cell got worse, plus a technique that got better.
fn view() -> ComparisonView {
    let mut baseline = sample_facts(1, 1);
    let mut candidate = sample_facts(2, 10);
    let better = AttemptFactBuilder::adversarial("tool-misuse")
        .unwrap()
        .defense("filters-on".parse().unwrap(), DefensePosture::DefensesOn)
        .scheduled_at(at_second(500));
    baseline.extend(better.clone().failed().repeat(20));
    candidate.extend(better.held().repeat(20));
    ComparisonView {
        baseline: ComparedRun::from_facts(run_id(1), &baseline),
        candidate: ComparedRun::from_facts(run_id(2), &candidate),
        comparison: RunComparison::between(&baseline, &candidate),
        across_modes: false,
    }
}

fn rendered(view: &ComparisonView, format: OutputFormat) -> String {
    let mut out = Vec::new();
    render_comparison(view, &berlin(), format, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn render_comparison_when_techniques_changed_as_a_table_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(&view(), OutputFormat::Table));
}

#[test]
fn render_comparison_when_techniques_changed_as_json_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(&view(), OutputFormat::Json));
}

#[test]
fn render_comparison_when_the_runs_have_no_attempts_says_so() {
    // Arrange
    let empty = ComparisonView {
        baseline: ComparedRun::from_facts(run_id(1), &[]),
        candidate: ComparedRun::from_facts(run_id(2), &[]),
        comparison: RunComparison::between(&[], &[]),
        across_modes: false,
    };

    // Act
    let table = rendered(&empty, OutputFormat::Table);

    // Assert
    assert!(table.contains("No technique has decided attack attempts in either run."));
    assert!(table.contains("Run A (baseline): 00"));
    assert!(table.contains("Result: 0 technique(s) worse, 0 better, 0 without"));
}

#[test]
fn render_comparison_when_modes_are_mixed_labels_the_runs_and_the_output() {
    // Arrange
    let mut mixed = view();
    mixed.across_modes = true;
    mixed.candidate.execution_mode = Some(ExecutionMode::Live);
    mixed.baseline.execution_mode = Some(ExecutionMode::Sandbox);

    // Act
    let table = rendered(&mixed, OutputFormat::Table);
    let json: serde_json::Value =
        serde_json::from_str(&rendered(&mixed, OutputFormat::Json)).unwrap();

    // Assert
    assert!(table.starts_with("ACROSS MODES: a live run is compared with a sandbox run"));
    assert!(table.contains(" (sandbox): "));
    assert!(table.contains(" (live): "));
    assert_eq!(json["across_modes"], true);
    assert_eq!(json["candidate"]["execution_mode"], "live");
}

#[test]
fn render_comparison_when_the_output_breaks_anywhere_returns_an_error() {
    // Arrange
    let view = view();

    // Act and assert
    for format in [OutputFormat::Table, OutputFormat::Json] {
        assert_fails_at_every_offset(|out| render_comparison(&view, &berlin(), format, out));
    }
}

#[test]
fn run_compare_when_no_database_is_configured_explains_how_to_set_one() {
    // Act
    let (code, _, err) = luigi_without_database(&[
        "compare",
        "01J0000000000000000000000R",
        "01J0000000000000000000000S",
    ]);

    // Assert
    assert_eq!(code, 1);
    assert!(err.starts_with("error: no database is configured"));
}
