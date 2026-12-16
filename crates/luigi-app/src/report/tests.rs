//! Tests of the run report on the in-memory stats repository.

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

fn second_run() -> ExportRunReportInput {
    ExportRunReportInput {
        run_id: run_id(SECOND_RUN),
    }
}

#[test]
fn run_when_the_run_is_stored_returns_its_attempts_and_summary() {
    // Act
    let export = block_on(ExportRunReport::run(&stored_runs(), second_run())).unwrap();

    // Assert
    assert_eq!(export.facts.len(), 6);
    assert_eq!(export.summary.summary.attempts, 6);
    assert_eq!(export.summary.previous_run_id, Some(run_id(FIRST_RUN)));
    let value = serde_json::to_value(&export).unwrap();
    assert_eq!(value["facts"].as_array().map(Vec::len), Some(6));
}

#[test]
fn run_when_a_read_fails_returns_the_error() {
    // Act
    let summary_fails = block_on(ExportRunReport::run(&FailingCall::new(1), second_run()));
    let facts_fail = block_on(ExportRunReport::run(&FailingCall::new(4), second_run()));
    let no_failure = block_on(ExportRunReport::run(&FailingCall::new(99), second_run()));

    // Assert
    assert!(summary_fails.is_err());
    assert!(facts_fail.is_err());
    assert_eq!(no_failure.unwrap().facts.len(), 6);
}

#[test]
fn run_export_when_described_has_a_schema_and_the_viewer_role() {
    // Act
    let schema = serde_json::to_value(schemars::schema_for!(RunExport)).unwrap();

    // Assert
    assert!(schema["properties"]["facts"].is_object());
    assert_eq!(
        (ExportRunReport::NAME, ExportRunReport::REQUIRED_ROLE),
        ("export_run_report", RequiredRole::Viewer)
    );
}
