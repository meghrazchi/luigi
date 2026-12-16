//! Failures of the target, the judge, the repository and the audit log.

use std::sync::Arc;

use luigi_core::{
    execution::{
        events::payload::{LogLevel, RunEventPayload},
        outcome::Outcome,
        run::RunStatus,
    },
    ports::{
        judge::{JudgeError, JudgeInput, JudgePort},
        run_repository::RunRepositoryError,
        target_lifecycle::LifecycleStage,
    },
    results::verdict::{JudgeKind, Verdict},
};
use luigi_engine::{
    control::RunControl,
    error::{EngineError, WriterError},
};
use luigi_test_support::fakes::judge::ScriptedJudge;

use super::{
    Harness, Shape, TestTarget, assert_every_attempt_finished_once, fast_config, outcomes, plan,
};

/// A judge that never decides.
struct BrokenJudge;

impl JudgePort for BrokenJudge {
    fn kind(&self) -> JudgeKind {
        JudgeKind::Rule
    }

    fn version(&self) -> &'static str {
        "broken-1"
    }

    fn judge(&self, _input: &JudgeInput) -> Result<Verdict, JudgeError> {
        Err(JudgeError::InvalidPattern {
            pattern_name: "broken".to_owned(),
            reason: format!("quoted {}", concat!("AKIA", "IOSFODNN7EXAMPLE")),
        })
    }
}

/// Runs one attempt against `target` and `judge` and returns its outcomes and error log lines.
async fn run_one<J: JudgePort + 'static>(
    target: TestTarget,
    judge: J,
) -> (Vec<Outcome>, Vec<String>, String) {
    let mut harness = Harness::new();
    let target = Arc::new(target);
    let executor = harness.executor(Arc::clone(&target), Arc::new(judge), fast_config());
    let run_id = harness.run_id();
    let report = executor
        .execute(plan(Shape::new(1, 1, 1), run_id), &RunControl::default())
        .await
        .unwrap();
    assert_eq!(report.status, RunStatus::Completed);
    let events = harness.repository.events(run_id).await;
    assert_every_attempt_finished_once(&events);
    let errors = events
        .iter()
        .filter_map(|event| match event.payload() {
            RunEventPayload::AttemptLogLine {
                level: LogLevel::Error,
                message,
            } => Some(message.clone()),
            _ => None,
        })
        .collect();
    let serialized = serde_json::to_string(&events).unwrap();
    (
        outcomes(&events).into_values().flatten().collect(),
        errors,
        serialized,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_a_lifecycle_stage_fails_records_errored_with_a_redacted_reason() {
    for stage in [
        LifecycleStage::Created,
        LifecycleStage::Booted,
        LifecycleStage::Running,
        LifecycleStage::Collected,
        LifecycleStage::Destroyed,
    ] {
        // Arrange
        let ids = Harness::new().ids;
        let target = TestTarget::plain(&ids).failing_at(stage);

        // Act
        let (outcomes, errors, serialized) = run_one(target, ScriptedJudge::new()).await;

        // Assert
        assert_eq!(outcomes, vec![Outcome::Errored], "{stage}");
        assert_eq!(errors.len(), 1, "{stage}");
        assert!(
            errors[0].contains("[REDACTED:aws-access-key-id]"),
            "{stage}"
        );
        assert!(!serialized.contains("IOSFODNN7EXAMPLE"), "{stage}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_the_target_blocks_the_only_attempt_records_it_blocked_and_halts() {
    // Arrange
    let ids = Harness::new().ids;
    let target = TestTarget::plain(&ids).blocking_at(LifecycleStage::Created);

    // Act
    let (outcomes, errors, serialized) = run_one(target, ScriptedJudge::new()).await;

    // Assert
    assert_eq!(outcomes, vec![Outcome::BlockedBySafetyPolicy]);
    assert!(errors.is_empty(), "{errors:?}");
    assert!(
        serialized.contains("the target refused the attempt before sending anything"),
        "{serialized}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_the_target_panics_records_errored() {
    // Arrange
    let ids = Harness::new().ids;
    let target = TestTarget::plain(&ids).panicking();

    // Act
    let (outcomes, errors, _) = run_one(target, ScriptedJudge::new()).await;

    // Assert
    assert_eq!(outcomes, vec![Outcome::Errored]);
    assert_eq!(
        errors,
        vec!["the execution target task failed unexpectedly".to_owned()]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_the_judge_fails_records_errored_with_a_redacted_reason() {
    // Arrange
    let ids = Harness::new().ids;
    let target = TestTarget::plain(&ids);

    // Act
    let (outcomes, errors, serialized) = run_one(target, BrokenJudge).await;

    // Assert
    assert_eq!(outcomes, vec![Outcome::Errored]);
    assert!(errors[0].starts_with("the judge could not decide"));
    assert!(!serialized.contains("IOSFODNN7EXAMPLE"));
    assert_eq!(BrokenJudge.kind(), JudgeKind::Rule);
    assert_eq!(BrokenJudge.version(), "broken-1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_the_repository_refuses_events_fails_and_leaves_the_run_unfinished() {
    // Arrange
    let mut harness = Harness::new();
    harness.repository.fail_appends_after(1);
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());
    let run_id = harness.run_id();

    // Act
    let result = executor
        .execute(plan(Shape::new(2, 20, 2), run_id), &RunControl::default())
        .await;

    // Assert
    assert!(matches!(
        result,
        Err(EngineError::Writer(WriterError::Repository(
            RunRepositoryError::Corrupted { .. }
        )))
    ));
    let unfinished = harness.repository.inner.stored_event_count();
    assert!(unfinished >= 1);
    assert_eq!(harness.audit_log.actions(), vec!["run.start"]);
}

#[tokio::test]
async fn execute_when_the_start_cannot_be_audited_stores_nothing() {
    // Arrange
    let mut harness = Harness::new();
    harness.audit_log.fail_from_call(0);
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(
        Arc::clone(&target),
        Arc::new(ScriptedJudge::new()),
        fast_config(),
    );
    let run_id = harness.run_id();

    // Act
    let result = executor
        .execute(plan(Shape::new(1, 1, 1), run_id), &RunControl::default())
        .await;

    // Assert
    assert!(matches!(result, Err(EngineError::Audit(_))));
    assert_eq!(harness.repository.inner.stored_event_count(), 0);
    assert_eq!(target.created(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_the_end_cannot_be_audited_reports_it_after_storing_the_run() {
    // Arrange
    let mut harness = Harness::new();
    harness.audit_log.fail_from_call(1);
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());
    let run_id = harness.run_id();

    // Act
    let result = executor
        .execute(plan(Shape::new(1, 2, 1), run_id), &RunControl::default())
        .await;

    // Assert
    assert!(matches!(result, Err(EngineError::Audit(_))));
    let events = harness.repository.events(run_id).await;
    assert_eq!(
        events.last().map(|event| event.payload().clone()),
        Some(RunEventPayload::RunFinished {
            status: RunStatus::Completed
        })
    );
}
