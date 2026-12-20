//! Abort and graceful shutdown.

use std::{
    num::NonZeroU32,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use luigi_core::{
    execution::{
        events::{envelope::RunEventEnvelope, payload::RunEventPayload},
        outcome::Outcome,
        run::RunStatus,
        scheduling::limits::{Budget, GlobalLimits},
    },
    primitives::ids::RunId,
};
use luigi_engine::control::RunControl;
use luigi_test_support::fakes::judge::ScriptedJudge;

use super::{
    AppendHook, Gate, Harness, Shape, TestRepository, TestTarget,
    assert_every_attempt_finished_once, fast_config, outcomes, plan, started,
};

/// Calls `action` once, when the second `AttemptStarted` event is stored.
fn on_second_start(action: impl Fn() + Send + Sync + 'static) -> AppendHook {
    let seen = AtomicUsize::new(0);
    Box::new(move |batch| {
        let starts = batch
            .iter()
            .filter(|event| matches!(event.payload(), RunEventPayload::AttemptStarted { .. }))
            .count();
        let before = seen.fetch_add(starts, Ordering::SeqCst);
        if before < 2 && before.saturating_add(starts) >= 2 {
            action();
        }
    })
}

/// A plan with a global concurrency of two, so exactly two attempts are in flight.
fn two_at_a_time(harness: &Harness) -> (luigi_engine::plan::RunPlan, RunId) {
    let run_id = harness.run_id();
    let mut run_plan = plan(Shape::new(2, 5, 1), run_id);
    run_plan.resources.global_limits =
        GlobalLimits::new(NonZeroU32::new(2).unwrap(), Budget::UNLIMITED).unwrap();
    (run_plan, run_id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_aborted_mid_run_interrupts_every_unfinished_attempt() {
    // Arrange
    let mut harness = Harness::new();
    let gate = Gate::new();
    let control = RunControl::default();
    let hook_control = control.clone();
    harness
        .repository
        .on_append(on_second_start(move || hook_control.abort()));
    let target = Arc::new(TestTarget::plain(&harness.ids).with_gate(Arc::clone(&gate)));
    let executor = harness.executor(
        Arc::clone(&target),
        Arc::new(ScriptedJudge::new()),
        fast_config(),
    );
    let (run_plan, run_id) = two_at_a_time(&harness);
    let repository = Arc::clone(&harness.repository);

    // Act
    let running = tokio::spawn(async move { executor.execute(run_plan, &control).await });
    wait_until(&repository, run_id, starts_are_finished).await;
    gate.open();
    let report = running.await.unwrap().unwrap();

    // Assert
    let events = harness.repository.events(run_id).await;
    assert_eq!(report.status, RunStatus::Aborted);
    assert_eq!(started(&events).len(), 2);
    // The abort fires while the second start is written, so the second attempt may see it before
    // its first step and never reach the target. Both attempts still end `Interrupted` below.
    assert!((1..=2).contains(&target.executions()));
    assert_every_attempt_finished_once(&events);
    assert!(
        outcomes(&events)
            .values()
            .all(|outcomes| outcomes == &vec![Outcome::Interrupted])
    );
    assert_eq!(harness.audit_log.actions(), vec!["run.start", "run.abort"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_shut_down_and_attempts_finish_in_time_interrupts_only_unstarted_ones() {
    // Arrange
    let mut harness = Harness::new();
    let gate = Gate::new();
    let control = RunControl::new(Duration::from_secs(30));
    let hook_control = control.clone();
    let hook_gate = Arc::clone(&gate);
    harness.repository.on_append(on_second_start(move || {
        hook_control.begin_shutdown();
        hook_gate.open();
    }));
    let target = Arc::new(TestTarget::plain(&harness.ids).with_gate(Arc::clone(&gate)));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());
    let (run_plan, run_id) = two_at_a_time(&harness);

    // Act
    let report = executor.execute(run_plan, &control).await.unwrap();

    // Assert
    let events = harness.repository.events(run_id).await;
    let finished = outcomes(&events);
    assert_eq!(report.status, RunStatus::Interrupted);
    assert_every_attempt_finished_once(&events);
    for attempt_id in started(&events) {
        assert_eq!(finished[&attempt_id], vec![Outcome::Inconclusive]);
    }
    assert_eq!(
        finished
            .values()
            .filter(|outcomes| outcomes == &&vec![Outcome::Interrupted])
            .count(),
        8
    );
    assert_eq!(
        harness.audit_log.actions(),
        vec!["run.start", "run.interrupt"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_shutdown_grace_runs_out_cancels_the_attempts_in_flight() {
    // Arrange
    let mut harness = Harness::new();
    let gate = Gate::new();
    let control = RunControl::new(Duration::from_millis(20));
    let hook_control = control.clone();
    harness
        .repository
        .on_append(on_second_start(move || hook_control.begin_shutdown()));
    let target = Arc::new(TestTarget::plain(&harness.ids).with_gate(Arc::clone(&gate)));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());
    let (run_plan, run_id) = two_at_a_time(&harness);
    let opener = Arc::clone(&gate);
    let repository = Arc::clone(&harness.repository);

    // Act
    let running = tokio::spawn(async move { executor.execute(run_plan, &control).await });
    wait_until(&repository, run_id, starts_are_finished).await;
    opener.open();
    let report = running.await.unwrap().unwrap();

    // Assert
    let events = harness.repository.events(run_id).await;
    assert_eq!(report.status, RunStatus::Interrupted);
    assert_eq!(started(&events).len(), 2);
    assert_every_attempt_finished_once(&events);
    assert!(
        outcomes(&events)
            .values()
            .all(|outcomes| outcomes == &vec![Outcome::Interrupted])
    );
}

/// Whether both started attempts are stored as finished.
fn starts_are_finished(events: &[RunEventEnvelope]) -> bool {
    let finished = outcomes(events);
    let starts = started(events);
    starts.len() == 2
        && starts
            .iter()
            .all(|attempt_id| finished.contains_key(attempt_id))
}

/// Whether the eight attempts that never started are stored as interrupted.
fn unstarted_are_interrupted(events: &[RunEventEnvelope]) -> bool {
    outcomes(events).len() >= 8
}

/// Waits until the stored events of `run_id` satisfy `condition`.
async fn wait_until(
    repository: &TestRepository,
    run_id: RunId,
    condition: fn(&[RunEventEnvelope]) -> bool,
) {
    while !condition(&repository.events(run_id).await) {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_aborted_during_shutdown_ends_aborted() {
    // Arrange
    let mut harness = Harness::new();
    let gate = Gate::new();
    let control = RunControl::new(Duration::from_secs(30));
    let hook_control = control.clone();
    harness
        .repository
        .on_append(on_second_start(move || hook_control.begin_shutdown()));
    let aborter = control.clone();
    let target = Arc::new(TestTarget::plain(&harness.ids).with_gate(Arc::clone(&gate)));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());
    let (run_plan, run_id) = two_at_a_time(&harness);
    let opener = Arc::clone(&gate);
    let repository = Arc::clone(&harness.repository);

    // Act
    let running = tokio::spawn(async move { executor.execute(run_plan, &control).await });
    wait_until(&repository, run_id, unstarted_are_interrupted).await;
    aborter.abort();
    wait_until(&repository, run_id, starts_are_finished).await;
    opener.open();
    let report = running.await.unwrap().unwrap();

    // Assert
    let events = harness.repository.events(run_id).await;
    assert_eq!(report.status, RunStatus::Aborted);
    assert_every_attempt_finished_once(&events);
}
