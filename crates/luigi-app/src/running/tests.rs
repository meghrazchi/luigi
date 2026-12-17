//! Tests of what starting and resuming a run share.

use std::sync::atomic::{AtomicBool, Ordering};

use luigi_core::ports::run_lock::{HeldRunLock, RunLockPort};
use luigi_test_support::fakes::run_lock::InMemoryRunLocks;

use super::*;
use crate::{
    progress::OutcomeTally,
    test_harness::{CATEGORY, block_on, real_sources, repository_root},
};

fn category() -> CategoryId {
    CategoryId::new(CATEGORY).unwrap()
}

fn run_id() -> RunId {
    RunId::from_ulid(ulid::Ulid::from_parts(7, 7))
}

#[test]
fn load_sources_when_the_catalog_is_missing_points_at_catalog_dir() {
    // Arrange
    let sources = SourcePaths {
        catalog_dir: repository_root().join("no-such-catalog"),
        ..real_sources()
    };

    // Act
    let error = load_sources(&sources, &category()).unwrap_err();

    // Assert
    assert!(matches!(error, RunError::Catalog(_)));
    assert!(error.to_string().contains("--catalog-dir"));
}

#[test]
fn load_sources_when_the_scenario_folder_is_missing_points_at_scenario_dir() {
    // Arrange
    let sources = SourcePaths {
        scenario_dir: repository_root().join("no-such-scenarios"),
        ..real_sources()
    };

    // Act
    let error = load_sources(&sources, &category()).unwrap_err();

    // Assert
    assert!(matches!(error, RunError::Scenarios(_)));
    assert!(error.to_string().contains("--scenario-dir"));
}

#[test]
fn load_sources_when_a_manifest_is_invalid_lists_it_and_runs_nothing() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let plan_folder = folder.path().join("21-ai-ml-llm/14-system-prompt-leakage");
    std::fs::create_dir_all(&plan_folder).unwrap();
    std::fs::write(plan_folder.join("broken.toml"), "this is = not [valid").unwrap();
    let sources = SourcePaths {
        scenario_dir: folder.path().to_path_buf(),
        ..real_sources()
    };

    // Act
    let error = load_sources(&sources, &category()).unwrap_err();

    // Assert
    assert!(
        matches!(error, RunError::InvalidScenarios { count: 1, .. }),
        "{error}"
    );
    assert!(error.to_string().contains("broken.toml"));
}

#[test]
fn summary_state_when_the_summary_cannot_be_read_keeps_the_reason() {
    // Arrange
    let failed = Err(StatsRepositoryError::Unavailable {
        reason: "timeout".to_owned(),
    });

    // Act
    let state = summary_state(failed);

    // Assert
    assert_eq!(
        state,
        SummaryState::Unavailable(
            "stats repository unavailable: timeout; check the database and retry".to_owned()
        )
    );
}

#[test]
fn summary_state_when_the_summary_was_read_is_ready() {
    // Arrange
    let view = crate::run_summary::tests::regressed_view();

    // Act
    let state = summary_state(Ok(view.clone()));

    // Assert
    assert_eq!(state, SummaryState::Ready(Box::new(view)));
}

#[test]
fn lock_run_when_the_run_is_free_held_or_unreachable_takes_refuses_or_reports() {
    // Arrange
    let locks = InMemoryRunLocks::new();

    // Act
    let (first, second, unreachable) = block_on(async {
        let first = lock_run(&locks, run_id()).await;
        let second = lock_run(&locks, run_id()).await;
        locks.fail_next_calls(1);
        let unreachable = lock_run(&locks, run_id()).await;
        (first, second, unreachable)
    });

    // Assert
    assert_eq!(first.unwrap().run_id(), run_id());
    assert!(matches!(second, Err(RunError::StillDriven { .. })));
    assert!(matches!(unreachable, Err(RunError::Lock(_))));
}

#[test]
fn with_run_lock_when_the_run_is_free_runs_the_work_and_frees_the_run() {
    // Arrange
    let locks = InMemoryRunLocks::new();

    // Act
    let result = block_on(with_run_lock(&locks, run_id(), async {
        Ok(locks.held_runs())
    }));

    // Assert
    assert_eq!(result.unwrap(), vec![run_id()]);
    assert_eq!(locks.held_runs(), Vec::<RunId>::new());
}

#[test]
fn with_run_lock_when_the_run_is_held_or_the_lock_fails_never_starts_the_work() {
    // Arrange
    let locks = InMemoryRunLocks::new();
    let is_started = AtomicBool::new(false);
    let work = || async {
        is_started.store(true, Ordering::SeqCst);
        Ok(())
    };

    // Act
    let (held, unreachable) = block_on(async {
        let holder = locks.try_lock_run(run_id()).await.unwrap().unwrap();
        let held = with_run_lock(&locks, run_id(), work()).await;
        holder.release().await.unwrap();
        locks.fail_next_calls(1);
        let unreachable = with_run_lock(&locks, run_id(), work()).await;
        (held, unreachable)
    });

    // Assert
    assert!(matches!(held, Err(RunError::StillDriven { .. })));
    assert!(matches!(unreachable, Err(RunError::Lock(_))));
    assert!(!is_started.load(Ordering::SeqCst));
}

#[test]
fn run_result_when_serialized_tags_the_stop_reason_and_the_summary_state() {
    // Arrange
    let result = RunResult {
        run_id: run_id(),
        status: RunStatus::Interrupted,
        execution_mode: ExecutionMode::Sandbox,
        profile: "loopback-fixtures".to_owned(),
        sandbox_backend: Some(SandboxBackend::Loopback),
        started_at: "2026-12-15T10:00:00Z".parse().unwrap(),
        duration_milliseconds: 10,
        seed: ShuffleSeed::new(1),
        scheduled: 2,
        finished: 1,
        outcomes: OutcomeTally::default(),
        stopped_by: Some(StopReason::Interrupt),
        summary: SummaryState::Unavailable("gone".to_owned()),

        live: None,
    };

    // Act
    let json = serde_json::to_value(&result).unwrap();
    let schema = serde_json::to_value(schemars::schema_for!(RunResult)).unwrap();

    // Assert
    assert_eq!(json["stopped_by"], "interrupt");
    assert_eq!(json["summary"]["unavailable"], "gone");
    assert_eq!(json["status"], "interrupted");
    assert!(schema["properties"]["summary"].is_object());
}

#[test]
fn run_status_name_when_each_status_is_named_is_lowercase() {
    // Assert
    assert_eq!(run_status_name(RunStatus::Running), "running");
    assert_eq!(run_status_name(RunStatus::Completed), "completed");
    assert_eq!(run_status_name(RunStatus::Aborted), "aborted");
    assert_eq!(run_status_name(RunStatus::Interrupted), "interrupted");
}
