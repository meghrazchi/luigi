//! Tests of the run summary: snapshots of every block, and the read through the stats port.

use luigi_core::{execution::outcome::Outcome, ports::stats_repository::StatsRepositoryError};
use luigi_test_support::fakes::stats_repository::InMemoryStatsRepository;

use super::*;
use crate::{
    test_events::{FIRST_RUN, FailingCall, SECOND_RUN, stored_runs},
    test_facts::{run_id, sample_facts},
};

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

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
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

#[test]
fn load_summary_when_a_previous_run_exists_compares_with_it() {
    // Arrange
    let repository = stored_runs();

    // Act
    let view = block_on(load_summary(&repository, run_id(SECOND_RUN))).unwrap();

    // Assert
    assert_eq!(view.previous_run_id, Some(run_id(FIRST_RUN)));
    assert_eq!(view.summary.attempts, 6);
    let regressions = view.summary.regressions.unwrap();
    assert_eq!(regressions.flipped_attempts.len(), 1);
}

#[test]
fn load_summary_when_the_run_is_first_has_no_comparison() {
    // Arrange
    let repository = stored_runs();

    // Act
    let view = block_on(load_summary(&repository, run_id(FIRST_RUN))).unwrap();

    // Assert
    assert_eq!(view.previous_run_id, None);
    assert!(view.summary.regressions.is_none());
}

#[test]
fn load_summary_when_any_read_fails_returns_the_error() {
    // Arrange
    let unknown = InMemoryStatsRepository::new();

    // Act
    let missing = block_on(load_summary(&unknown, run_id(9)));
    let failures: Vec<bool> = (1..=3)
        .map(|call| block_on(load_summary(&FailingCall::new(call), run_id(SECOND_RUN))).is_err())
        .collect();
    let first = block_on(load_summary(&FailingCall::new(99), run_id(FIRST_RUN))).unwrap();
    let second = block_on(load_summary(&FailingCall::new(99), run_id(SECOND_RUN))).unwrap();

    // Assert
    assert_eq!(first.previous_run_id, None);
    assert_eq!(second.previous_run_id, Some(run_id(FIRST_RUN)));
    assert_eq!(
        missing.unwrap_err(),
        StatsRepositoryError::RunNotFound { run_id: run_id(9) }
    );
    assert_eq!(failures, [true, true, true]);
}
