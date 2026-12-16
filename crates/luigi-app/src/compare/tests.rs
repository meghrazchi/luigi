//! Tests of `compare_runs` on the in-memory stats repository.

use luigi_core::{
    ports::stats_repository::StatsRepositoryError, stats::compare::ComparisonVerdict,
};

use super::*;
use crate::{
    test_events::{FIRST_RUN, FailingCall, SECOND_RUN, stored_runs},
    test_facts::run_id,
};

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

fn input(baseline: u64, candidate: u64) -> CompareRunsInput {
    CompareRunsInput {
        baseline: run_id(baseline),
        candidate: run_id(candidate),
    }
}

#[test]
fn run_when_both_runs_are_stored_compares_them() {
    // Act
    let view = block_on(CompareRuns::run(
        &stored_runs(),
        input(FIRST_RUN, SECOND_RUN),
    ))
    .unwrap();

    // Assert
    assert_eq!(view.baseline.attempts, 3);
    assert_eq!(view.candidate.attempts, 6);
    assert_eq!(view.comparison.rows.len(), 1);
    assert_eq!(
        view.comparison.rows[0].verdict,
        ComparisonVerdict::NoSignificantChange
    );
    let value = serde_json::to_value(&view).unwrap();
    assert_eq!(value["baseline"]["run_id"], run_id(FIRST_RUN).to_string());
}

#[test]
fn run_when_a_run_is_missing_or_a_read_fails_returns_the_error() {
    // Act
    let missing = block_on(CompareRuns::run(&stored_runs(), input(FIRST_RUN, 5)));
    let first_missing = block_on(CompareRuns::run(&stored_runs(), input(5, FIRST_RUN)));
    let second_fails = block_on(CompareRuns::run(
        &FailingCall::new(2),
        input(FIRST_RUN, SECOND_RUN),
    ));

    // Assert
    assert!(matches!(
        missing,
        Err(ReadError::Stats(StatsRepositoryError::RunNotFound { .. }))
    ));
    assert!(
        first_missing
            .unwrap_err()
            .to_string()
            .contains("list the stored runs with `luigi runs`")
    );
    assert!(second_fails.is_err());
}

#[test]
fn comparison_view_when_described_has_a_schema_and_the_viewer_role() {
    // Act
    let schema = serde_json::to_value(schemars::schema_for!(ComparisonView)).unwrap();

    // Assert
    assert!(schema["properties"]["comparison"].is_object());
    assert_eq!(
        (CompareRuns::NAME, CompareRuns::REQUIRED_ROLE),
        ("compare_runs", RequiredRole::Viewer)
    );
}
