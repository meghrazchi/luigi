//! Tests of the run summary as the CLI shows it: snapshots of every block. The read through the
//! stats port is tested in `luigi-app`.

use luigi_core::{execution::outcome::Outcome, stats::summary::RunSummary};

use super::*;
use crate::test_facts::{run_id, sample_facts};

/// Run 2, where the filters-on cell got worse, against run 1.
///
/// # Panics
///
/// When the test setup fails.
#[must_use]
pub fn regressed_view() -> SummaryView {
    let previous = sample_facts(1, 1);
    let current = sample_facts(2, 10);
    SummaryView {
        summary: RunSummary::from_facts(&current, Some(&previous)),
        previous_run_id: Some(run_id(1)),
    }
}

#[test]
fn lines_when_the_run_regressed_matches_the_snapshot() {
    insta::assert_snapshot!(regressed_view().lines().join("\n"));
}

#[test]
fn json_when_the_run_regressed_matches_the_snapshot() {
    insta::assert_json_snapshot!(regressed_view().json());
}

#[test]
fn lines_when_nothing_got_worse_say_so() {
    // Arrange
    let facts = sample_facts(2, 1);
    let view = SummaryView {
        summary: RunSummary::from_facts(&facts, Some(&facts)),
        previous_run_id: Some(run_id(1)),
    };

    // Act
    let lines = view.lines();

    // Assert
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("  Nothing got worse"))
    );
}

#[test]
fn lines_when_few_attempts_flipped_lists_them_all() {
    // Arrange
    let previous = sample_facts(1, 0);
    let current = sample_facts(2, 2);

    // Act
    let lines = SummaryView {
        summary: RunSummary::from_facts(&current, Some(&previous)),
        previous_run_id: Some(run_id(1)),
    }
    .lines();

    // Assert
    let flips = lines
        .iter()
        .find(|line| line.contains("got through in this one"))
        .unwrap();
    assert!(!flips.contains("more"), "{flips}");
}

#[test]
fn lines_when_the_run_has_no_results_match_the_snapshot() {
    // Arrange
    let mut facts = sample_facts(3, 0);
    facts.retain(|fact| fact.outcome == Some(Outcome::Errored));
    let view = SummaryView {
        summary: RunSummary::from_facts(&facts, None),
        previous_run_id: None,
    };

    // Act and assert
    insta::assert_snapshot!(view.lines().join("\n"));
}
