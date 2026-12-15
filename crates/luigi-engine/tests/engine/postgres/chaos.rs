//! Chaos tests (ADR-0034): the database dies mid-run, and the engine dies mid-run.

use std::{collections::BTreeSet, num::NonZeroUsize, sync::Arc, time::Duration};

use luigi_core::{
    execution::{
        events::{
            envelope::RunEventEnvelope,
            payload::{RunEventKind, RunEventPayload},
        },
        outcome::Outcome,
        run::RunStatus,
    },
    ports::run_repository::RunRepositoryPort,
    primitives::ids::{AttemptId, EventId},
};
use luigi_engine::{
    clock::TokioClock,
    control::RunControl,
    executor::{ExecutorConfig, ResumeRequest},
    recovery::reconcile_on_startup,
    writer::{EventStamps, WriterConfig},
};
use luigi_judge::rules::judge::RuleJudge;

use super::{
    PgHarness, PgServer, mock_llm_plan, mock_llm_target, outage_backoff, stored_turns, wait_until,
};
use crate::{Gate, Shape, TestTarget, actor, assert_every_attempt_finished_once, count, outcomes};

/// A writer with small batches, so a run makes many appends, that rides out an outage.
fn outage_config() -> ExecutorConfig {
    ExecutorConfig {
        writer: WriterConfig::new(
            NonZeroUsize::new(1_024).unwrap(),
            NonZeroUsize::new(64).unwrap(),
            Duration::from_millis(1),
            outage_backoff(),
        )
        .unwrap(),
        storage_backoff: outage_backoff(),
    }
}

fn event_ids(events: &[RunEventEnvelope]) -> BTreeSet<EventId> {
    events.iter().map(RunEventEnvelope::event_id).collect()
}

/// Attempts that finished with a real outcome.
fn decided(events: &[RunEventEnvelope]) -> BTreeSet<AttemptId> {
    outcomes(events)
        .into_iter()
        .filter(|(_, outcomes)| outcomes != &vec![Outcome::Interrupted])
        .map(|(attempt_id, _)| attempt_id)
        .collect()
}

/// Attempts that a later attempt retries.
fn retried(events: &[RunEventEnvelope]) -> BTreeSet<AttemptId> {
    events
        .iter()
        .filter_map(|event| match event.payload() {
            RunEventPayload::AttemptScheduled { retry_of, .. } => *retry_of,
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn execute_when_the_database_is_killed_mid_run_retries_and_loses_nothing_acknowledged() {
    // Arrange
    let server = PgServer::start().await;
    let mut harness = PgHarness::new(&server, true).await;
    let gate = Gate::new();
    let target = Arc::new(
        TestTarget::new(mock_llm_target(&harness.ids)).with_gate_after(Arc::clone(&gate), 40),
    );
    let executor = harness.executor(target, Arc::new(RuleJudge::new()), outage_config());
    let run_id = harness.run_id();
    let shape = Shape::new(4, 25, 2);
    let run_plan = mock_llm_plan(shape, run_id, 8, 16);
    let running =
        tokio::spawn(async move { executor.execute(run_plan, &RunControl::default()).await });
    let repository = Arc::clone(&harness.repository);
    wait_until("the first 40 attempts to be stored", || {
        repository.acknowledged_finishes() >= 40
    })
    .await;
    let acknowledged_before_outage = repository.acknowledged();

    // Act
    server.kill().await;
    gate.open();
    wait_until("the writer to retry", || repository.failed_appends() >= 3).await;
    server.restart().await;
    let report = running.await.unwrap().unwrap();

    // Assert
    let events = repository.events(run_id).await;
    let stored = event_ids(&events);
    assert_eq!(report.status, RunStatus::Completed);
    assert_eq!(report.finished_attempts, 200);
    assert!(repository.failed_appends() >= 3);
    assert!(acknowledged_before_outage.is_subset(&stored));
    assert_eq!(stored, repository.acknowledged());
    assert_every_attempt_finished_once(&events);
    assert_eq!(count(&events, RunEventKind::RunFinished), 1);
    let turns = stored_turns(&events);
    assert_eq!(turns.len(), 200);
    assert!(
        turns
            .iter()
            .all(|turn| turn.contains('\u{FFFD}') && !turn.contains('\0'))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resume_after_an_engine_crash_finishes_every_cell_once_without_rerunning_finished_ones() {
    // Arrange
    let server = PgServer::start().await;
    let mut harness = PgHarness::new(&server, true).await;
    let shape = Shape::new(3, 10, 2);
    let gate = Gate::new();
    let crashed_target = Arc::new(
        TestTarget::new(mock_llm_target(&harness.ids)).with_gate_after(Arc::clone(&gate), 10),
    );
    let executor = harness.executor(
        crashed_target,
        Arc::new(RuleJudge::new()),
        ExecutorConfig::default(),
    );
    let run_id = harness.run_id();
    let run_plan = mock_llm_plan(shape, run_id, 4, 8);
    let running = tokio::spawn(async move {
        drop(executor.execute(run_plan, &RunControl::default()).await);
    });
    wait_until("the first 10 attempts to be stored", || {
        harness.repository.acknowledged_finishes() >= 10
    })
    .await;
    running.abort();
    drop(running.await);
    wait_until("the crashed engine to stop writing", || {
        Arc::strong_count(&harness.repository) == 1
    })
    .await;
    gate.open();
    let acknowledged_before_crash = harness.repository.acknowledged();
    let stamps = EventStamps {
        id_source: harness.ids.clone(),
        clock: Arc::new(TokioClock::from_system_time()),
    };
    let target = Arc::new(TestTarget::new(mock_llm_target(&harness.ids)));
    let executor = harness.executor(
        Arc::clone(&target),
        Arc::new(RuleJudge::new()),
        ExecutorConfig::default(),
    );

    // Act
    let reconciled = reconcile_on_startup(
        harness.repository.as_ref(),
        harness.audit_log.as_ref(),
        &stamps,
        outage_backoff(),
    )
    .await
    .unwrap();
    let before = harness.repository.events(run_id).await;
    let report = executor
        .resume(
            ResumeRequest {
                run_id,
                resources: mock_llm_plan(shape, run_id, 4, 8).resources,
                actor: actor(),
            },
            &RunControl::default(),
        )
        .await
        .unwrap();

    // Assert
    let after = harness.repository.events(run_id).await;
    let progress = harness
        .repository
        .load_run_progress(run_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reconciled.interrupted_runs, vec![run_id]);
    assert_eq!(report.status, RunStatus::Completed);
    assert_eq!(progress.final_status(), Some(RunStatus::Completed));
    assert_eq!(harness.run_status(run_id).await, "completed");
    assert!(progress.all_attempts_persisted());
    assert!(acknowledged_before_crash.is_subset(&event_ids(&before)));
    assert_every_attempt_finished_once(&after);
    let finished_before = decided(&before);
    assert!(finished_before.len() >= 10);
    assert!(finished_before.is_disjoint(&retried(&after)));
    assert_eq!(decided(&after).len(), 60);
    assert_eq!(
        target.executions(),
        60_usize.checked_sub(finished_before.len()).unwrap()
    );
}
