//! Tests of `list_runs` and `get_run` on the in-memory repositories.

use luigi_test_support::fakes::stats_repository::InMemoryStatsRepository;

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

fn input(
    limit: u32,
    execution_mode: Option<ExecutionMode>,
    status: Option<RunStatus>,
) -> ListRunsInput {
    ListRunsInput {
        limit: NonZeroU32::new(limit).unwrap(),
        execution_mode,
        status,
        after_run: None,
    }
}

#[test]
fn list_runs_when_filtered_returns_the_matching_runs_newest_first() {
    // Arrange
    let repository = stored_runs();

    // Act
    let all = block_on(ListRuns::run(&repository, ListRunsInput::default())).unwrap();
    let live = block_on(ListRuns::run(
        &repository,
        input(20, Some(ExecutionMode::Live), None),
    ))
    .unwrap();
    let completed = block_on(ListRuns::run(
        &repository,
        input(1, Some(ExecutionMode::Sandbox), Some(RunStatus::Completed)),
    ))
    .unwrap();

    // Assert
    let ids: Vec<RunId> = all.runs.iter().map(|listing| listing.run_id).collect();
    assert_eq!(ids, [run_id(SECOND_RUN), run_id(FIRST_RUN)]);
    assert_eq!(live.runs, Vec::new());
    assert_eq!(completed.runs.len(), 1);
}

#[test]
fn list_runs_when_a_cursor_is_given_returns_the_runs_after_it() {
    // Arrange
    let repository = stored_runs();
    let after_second = ListRunsInput {
        after_run: Some(run_id(SECOND_RUN)),
        ..ListRunsInput::default()
    };

    // Act
    let page = block_on(ListRuns::run(&repository, after_second)).unwrap();

    // Assert
    let ids: Vec<RunId> = page.runs.iter().map(|listing| listing.run_id).collect();
    assert_eq!(ids, [run_id(FIRST_RUN)]);
}

#[test]
fn list_runs_when_the_limit_is_too_high_or_the_read_fails_returns_the_error() {
    // Act
    let too_many = block_on(ListRuns::run(&stored_runs(), input(1001, None, None)));
    let failed = block_on(ListRuns::run(&FailingCall::new(1), input(20, None, None)));
    let worked = block_on(ListRuns::run(&FailingCall::new(2), input(20, None, None)));

    // Assert
    assert!(
        too_many
            .unwrap_err()
            .to_string()
            .contains("above the maximum of 1000")
    );
    assert!(failed.unwrap_err().to_string().contains("unavailable"));
    assert_eq!(worked.unwrap().runs.len(), 2);
}

#[test]
fn get_run_when_the_run_is_stored_matches_its_listing() {
    // Arrange
    let repository = stored_runs();
    let listed = block_on(ListRuns::run(&repository, ListRunsInput::default())).unwrap();

    // Act
    let run = block_on(GetRun::run(
        repository.run_repository().as_ref(),
        GetRunInput {
            run_id: run_id(FIRST_RUN),
        },
    ))
    .unwrap();

    // Assert
    assert_eq!(Some(&run), listed.runs.last());
}

#[test]
fn get_run_when_the_run_is_unknown_or_the_read_fails_says_so() {
    // Arrange
    let empty = InMemoryStatsRepository::new();
    let broken = stored_runs();
    broken.run_repository().fail_next_calls(1);
    let request = GetRunInput {
        run_id: run_id(FIRST_RUN),
    };

    // Act
    let unknown = block_on(GetRun::run(empty.run_repository().as_ref(), request)).unwrap_err();
    let failed = block_on(GetRun::run(broken.run_repository().as_ref(), request)).unwrap_err();

    // Assert
    assert!(
        unknown
            .to_string()
            .contains("list the stored runs with `luigi runs`")
    );
    assert!(failed.to_string().contains("unavailable"), "{failed}");
}

#[test]
fn outputs_when_described_have_a_schema_and_the_viewer_role() {
    // Act
    let list = serde_json::to_value(schemars::schema_for!(RunList)).unwrap();
    let run = serde_json::to_value(schemars::schema_for!(RunListing)).unwrap();
    let value = serde_json::to_value(
        block_on(ListRuns::run(&stored_runs(), ListRunsInput::default())).unwrap(),
    )
    .unwrap();

    // Assert
    assert!(list["properties"]["runs"].is_object());
    assert!(run["properties"]["finished_attempts"].is_object());
    assert_eq!(value["runs"][0]["status"], "completed");
    assert_eq!(
        (ListRuns::NAME, ListRuns::REQUIRED_ROLE),
        ("list_runs", RequiredRole::Viewer)
    );
    assert_eq!(
        (GetRun::NAME, GetRun::REQUIRED_ROLE),
        ("get_run", RequiredRole::Viewer)
    );
}
