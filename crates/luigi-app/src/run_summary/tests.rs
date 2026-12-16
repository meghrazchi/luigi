//! Tests of the run summary read through the stats port.

use luigi_core::ports::stats_repository::StatsRepositoryError;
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
fn serialize_when_written_as_json_flattens_the_summary_with_the_previous_run() {
    // Act
    let value = serde_json::to_value(regressed_view()).unwrap();
    let schema = serde_json::to_value(schemars::schema_for!(SummaryView)).unwrap();

    // Assert
    assert_eq!(value["previous_run_id"], run_id(1).to_string());
    assert!(value["attack_success"].is_object());
    assert!(schema["properties"]["previous_run_id"].is_object());
    assert_eq!(GetRunSummary::NAME, "get_run_summary");
    assert_eq!(GetRunSummary::REQUIRED_ROLE, RequiredRole::Viewer);
}

#[test]
fn run_when_the_run_is_stored_or_not_summarizes_it_or_says_so() {
    // Arrange
    let repository = stored_runs();
    let input = |run| GetRunSummaryInput {
        run_id: run_id(run),
    };

    // Act
    let view = block_on(GetRunSummary::run(&repository, input(SECOND_RUN))).unwrap();
    let missing = block_on(GetRunSummary::run(&repository, input(9))).unwrap_err();

    // Assert
    assert_eq!(view.previous_run_id, Some(run_id(FIRST_RUN)));
    assert!(
        missing
            .to_string()
            .contains("list the stored runs with `luigi runs`")
    );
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
