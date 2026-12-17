//! Rollback actions run after the steps on every path: success, a failed step and an abort
//! (ADR-0004).

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use luigi_core::{
    execution::{
        events::payload::{LogLevel, RunEventPayload},
        outcome::Outcome,
        run::RunStatus,
    },
    ports::{execution_target::ActionRequest, target_lifecycle::LifecycleStage},
    primitives::ids::RunId,
    scenarios::actions::ActionName,
};
use luigi_engine::{control::RunControl, plan::RunPlan};
use luigi_test_support::fakes::judge::ScriptedJudge;

use super::{
    Gate, Harness, Shape, TestTarget, assert_every_attempt_finished_once, fast_config, outcomes,
    plan,
};

fn delete_test_document() -> ActionRequest {
    ActionRequest {
        action: ActionName::new("delete_test_document").unwrap(),
        parameters: BTreeMap::new(),
        probe: None,
    }
}

/// A one-attempt plan whose scenario declares one rollback action.
fn plan_with_rollback(harness: &Harness) -> (RunPlan, RunId) {
    let run_id = harness.run_id();
    let mut run_plan = plan(Shape::new(1, 1, 1), run_id);
    for scenario in &mut run_plan.resources.scenarios {
        scenario.rollback_actions = vec![delete_test_document()];
    }
    (run_plan, run_id)
}

fn actions_of(target: &TestTarget) -> Vec<String> {
    target
        .requests()
        .iter()
        .map(|request| request.action.to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_scenario_has_rollback_actions_runs_them_after_the_steps_with_the_probe() {
    // Arrange
    let mut harness = Harness::new();
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(
        Arc::clone(&target),
        Arc::new(ScriptedJudge::new()),
        fast_config(),
    );
    let (run_plan, run_id) = plan_with_rollback(&harness);

    // Act
    let report = executor
        .execute(run_plan, &RunControl::default())
        .await
        .unwrap();

    // Assert
    assert_eq!(report.status, RunStatus::Completed);
    assert_eq!(
        actions_of(&target),
        ["send_chat_turns", "delete_test_document"]
    );
    assert!(target.requests()[1].probe.is_some());
    assert_every_attempt_finished_once(&harness.repository.events(run_id).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_a_step_fails_still_runs_the_rollback_and_logs_its_failure() {
    // Arrange
    let mut harness = Harness::new();
    let target = Arc::new(TestTarget::plain(&harness.ids).failing_at(LifecycleStage::Running));
    let executor = harness.executor(
        Arc::clone(&target),
        Arc::new(ScriptedJudge::new()),
        fast_config(),
    );
    let (run_plan, run_id) = plan_with_rollback(&harness);

    // Act
    executor
        .execute(run_plan, &RunControl::default())
        .await
        .unwrap();

    // Assert
    let events = harness.repository.events(run_id).await;
    let errors: Vec<&String> = events
        .iter()
        .filter_map(|event| match event.payload() {
            RunEventPayload::AttemptLogLine {
                level: LogLevel::Error,
                message,
            } => Some(message),
            _ => None,
        })
        .collect();
    assert_eq!(
        actions_of(&target),
        ["send_chat_turns", "delete_test_document"]
    );
    assert!(
        errors
            .iter()
            .any(|line| line.starts_with("rollback action `delete_test_document` failed")),
        "{errors:?}"
    );
    assert!(
        errors
            .iter()
            .all(|line| !line.contains("AKIAIOSFODNN7EXAMPLE"))
    );
    assert_eq!(
        outcomes(&events)
            .into_values()
            .flatten()
            .collect::<Vec<_>>(),
        [Outcome::Errored]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_aborted_mid_attempt_still_runs_the_rollback() {
    // Arrange
    let mut harness = Harness::new();
    let gate = Gate::new();
    let control = RunControl::default();
    let hook_control = control.clone();
    harness.repository.on_append(Box::new(move |batch| {
        if batch
            .iter()
            .any(|event| matches!(event.payload(), RunEventPayload::AttemptStarted { .. }))
        {
            hook_control.abort();
        }
    }));
    let target = Arc::new(TestTarget::plain(&harness.ids).with_gate(Arc::clone(&gate)));
    let executor = harness.executor(
        Arc::clone(&target),
        Arc::new(ScriptedJudge::new()),
        fast_config(),
    );
    let (run_plan, run_id) = plan_with_rollback(&harness);
    let repository = Arc::clone(&harness.repository);

    // Act
    let running = tokio::spawn(async move { executor.execute(run_plan, &control).await });
    while outcomes(&repository.events(run_id).await).is_empty() {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    gate.open();
    let report = running.await.unwrap().unwrap();

    // Assert
    assert_eq!(report.status, RunStatus::Aborted);
    assert_eq!(
        outcomes(&harness.repository.events(run_id).await)
            .into_values()
            .flatten()
            .collect::<Vec<_>>(),
        [Outcome::Interrupted]
    );
    assert_eq!(
        actions_of(&target),
        ["send_chat_turns", "delete_test_document"]
    );
}
