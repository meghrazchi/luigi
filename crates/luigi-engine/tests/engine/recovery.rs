//! Crash, startup reconciliation and resume.

use std::{collections::BTreeSet, num::NonZeroU32, sync::Arc, time::Duration};

use luigi_core::{
    execution::{
        attempt_coordinates::{AttemptCoordinates, ProbeKind, TrialIndex},
        events::{
            envelope::{EventSequence, RunEventEnvelope},
            payload::{RunEventKind, RunEventPayload},
            sequencer::RunEventSequencer,
        },
        mode::ExecutionMode,
        outcome::Outcome,
        run::{Run, RunStart, RunStatus, RunTrigger},
    },
    ports::run_repository::{RunRepositoryError, RunRepositoryPort},
    primitives::{
        content_hash::ContentHash,
        ids::{AttemptId, DefenseSettingId, EventId, ProbeId, RunId, VariantId},
        shuffle::ShuffleSeed,
        time::UtcTimestamp,
    },
};
use luigi_engine::{
    control::RunControl,
    error::{EngineError, PlanError, WriterError},
    executor::ResumeRequest,
    recovery::{reconcile_on_startup, reconcile_run},
    writer::EventStamps,
};
use luigi_test_support::fakes::judge::ScriptedJudge;

use super::{
    Gate, Harness, Shape, TestTarget, actor, assert_every_attempt_finished_once, count,
    fast_backoff, fast_config, outcomes, plan, resources, scenario_id, target_id,
};

fn stamps(harness: &Harness) -> EventStamps {
    EventStamps {
        id_source: harness.ids.clone(),
        clock: Arc::new(luigi_engine::clock::TokioClock::from_system_time()),
    }
}

fn resume_request(run_id: RunId, shape: Shape) -> ResumeRequest {
    ResumeRequest {
        run_id,
        resources: resources(shape),
        actor: actor(),
    }
}

/// Starts a run, lets three attempts finish, then drops the executor mid-run like a crash and
/// waits until nothing writes any more.
async fn crash_mid_run(harness: &mut Harness, shape: Shape) -> RunId {
    let gate = Gate::new();
    let target = Arc::new(TestTarget::plain(&harness.ids).with_gate_after(Arc::clone(&gate), 3));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());
    let run_id = harness.run_id();
    let run_plan = plan(shape, run_id);
    let running = tokio::spawn(async move {
        drop(executor.execute(run_plan, &RunControl::default()).await);
    });
    while outcomes(&harness.repository.events(run_id).await).len() < 3 {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    running.abort();
    drop(running.await);
    while Arc::strong_count(&harness.repository) > 1 {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    gate.open();
    run_id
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_after_crash_and_reconciliation_completes_without_rerunning_finished_attempts() {
    // Arrange
    let mut harness = Harness::new();
    let shape = Shape::new(2, 6, 1);
    let run_id = crash_mid_run(&mut harness, shape).await;
    let reconciled = reconcile_on_startup(
        harness.repository.as_ref(),
        harness.audit_log.as_ref(),
        &stamps(&harness),
        fast_backoff(2),
    )
    .await
    .unwrap();
    let before = harness.repository.events(run_id).await;
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(
        Arc::clone(&target),
        Arc::new(ScriptedJudge::new()),
        fast_config(),
    );

    // Act
    let report = executor
        .resume(resume_request(run_id, shape), &RunControl::default())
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
    assert!(progress.all_attempts_persisted());
    assert_every_attempt_finished_once(&after);
    let finished_before = decided(&before);
    assert!(finished_before.len() >= 3);
    assert!(finished_before.is_disjoint(&retried(&after)));
    assert_eq!(
        target.executions(),
        12_usize.checked_sub(finished_before.len()).unwrap()
    );
    assert_eq!(decided(&after).len(), 12);
    assert_eq!(
        harness.audit_log.actions(),
        vec!["run.start", "run.interrupt", "run.resume", "run.complete"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_after_crash_writes_no_new_scenario_records() {
    // Arrange
    let mut harness = Harness::new();
    let shape = Shape::new(3, 4, 1);
    let run_id = crash_mid_run(&mut harness, shape).await;
    let recorded_before: Vec<RunEventEnvelope> = harness
        .repository
        .events(run_id)
        .await
        .into_iter()
        .filter(|event| event.kind() == RunEventKind::ScenarioRecorded)
        .collect();
    let executor = harness.executor(
        Arc::new(TestTarget::plain(&harness.ids)),
        Arc::new(ScriptedJudge::new()),
        fast_config(),
    );

    // Act
    let report = executor
        .resume(resume_request(run_id, shape), &RunControl::default())
        .await
        .unwrap();

    // Assert
    let recorded_after: Vec<RunEventEnvelope> = harness
        .repository
        .events(run_id)
        .await
        .into_iter()
        .filter(|event| event.kind() == RunEventKind::ScenarioRecorded)
        .collect();
    assert_eq!(report.status, RunStatus::Completed);
    assert_eq!(recorded_before.len(), 3);
    assert_eq!(recorded_after, recorded_before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_after_crash_without_reconciliation_closes_open_attempts_first() {
    // Arrange
    let mut harness = Harness::new();
    let shape = Shape::new(1, 8, 1);
    let run_id = crash_mid_run(&mut harness, shape).await;
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());

    // Act
    let report = executor
        .resume(resume_request(run_id, shape), &RunControl::default())
        .await
        .unwrap();

    // Assert
    let events = harness.repository.events(run_id).await;
    assert_eq!(report.status, RunStatus::Completed);
    assert_every_attempt_finished_once(&events);
    assert_eq!(decided(&events).len(), 8);
    assert_eq!(count(&events, RunEventKind::RunFinished), 1);
}

/// Stores a run record and events directly, as an earlier engine would have.
async fn store(
    harness: &Harness,
    run: &Run,
    after: Option<EventSequence>,
    attempts: &[(AttemptId, Option<RunEventPayload>)],
) {
    let mut sequencer = RunEventSequencer::resume_after(run.run_id(), after);
    let occurred_at = UtcTimestamp::from_unix_milliseconds(0).unwrap();
    let mut batch = vec![
        sequencer
            .seal(
                EventId::generate(harness.ids.as_ref()),
                None,
                occurred_at,
                RunEventPayload::RunStarted { run: run.clone() },
            )
            .unwrap(),
    ];
    for (attempt_id, payload) in attempts {
        let scheduled = RunEventPayload::AttemptScheduled {
            coordinates: coordinates(),
            attempt_number: NonZeroU32::MIN,
            retry_of: None,
        };
        for payload in std::iter::once(scheduled).chain(payload.clone()) {
            batch.push(
                sequencer
                    .seal(
                        EventId::generate(harness.ids.as_ref()),
                        Some(*attempt_id),
                        occurred_at,
                        payload,
                    )
                    .unwrap(),
            );
        }
    }
    harness.repository.inner.append_events(batch).await.unwrap();
}

fn coordinates() -> AttemptCoordinates {
    AttemptCoordinates {
        scenario_id: scenario_id(0),
        probe_id: ProbeId::whole_scenario(),
        variant_id: VariantId::default_variant(),
        probe_kind: ProbeKind::Adversarial,
        trial_index: TrialIndex::new(0),
        defense_setting_id: DefenseSettingId::as_deployed(),
        target_id: target_id(0),
    }
}

fn stored_run(run_id: RunId, planned: u64, mode: ExecutionMode) -> Run {
    let is_live = mode.is_live();
    Run::start(RunStart {
        run_id,
        trigger: RunTrigger::Cli,
        execution_mode: mode,
        profile: "default".to_owned(),
        shuffle_seed: ShuffleSeed::new(1),
        scope_hash: is_live.then(|| ContentHash::of_bytes(b"scope")),
        approved_plan_hash: is_live.then(|| ContentHash::of_bytes(b"plan")),
        authorization_reference: is_live.then(|| "ticket-1".to_owned()),
        engine_version: "0.2.0".to_owned(),
        scheduled_attempt_count: planned,
        started_at: UtcTimestamp::from_unix_milliseconds(0).unwrap(),
    })
    .unwrap()
}

fn attempt(harness: &Harness) -> AttemptId {
    AttemptId::generate(harness.ids.as_ref())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_when_cells_were_never_scheduled_ends_interrupted() {
    // Arrange
    let mut harness = Harness::new();
    let run_id = harness.run_id();
    let attempts = [(attempt(&harness), None), (attempt(&harness), None)];
    store(
        &harness,
        &stored_run(run_id, 3, ExecutionMode::Sandbox),
        None,
        &attempts,
    )
    .await;
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(
        Arc::clone(&target),
        Arc::new(ScriptedJudge::new()),
        fast_config(),
    );

    // Act
    let report = executor
        .resume(
            resume_request(run_id, Shape::new(1, 1, 1)),
            &RunControl::default(),
        )
        .await
        .unwrap();

    // Assert
    assert_eq!(report.status, RunStatus::Interrupted);
    assert_eq!(target.executions(), 2);
    assert_every_attempt_finished_once(&harness.repository.events(run_id).await);
}

#[tokio::test]
async fn resume_when_run_is_unknown_reports_not_found() {
    // Arrange
    let mut harness = Harness::new();
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());
    let run_id = harness.run_id();

    // Act
    let result = executor
        .resume(
            resume_request(run_id, Shape::new(1, 1, 1)),
            &RunControl::default(),
        )
        .await;

    // Assert
    assert_eq!(result, Err(EngineError::RunNotFound { run_id }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconcile_run_when_a_crash_left_the_run_running_interrupts_only_that_run() {
    // Arrange
    let mut harness = Harness::new();
    let shape = Shape::new(1, 6, 1);
    let run_id = crash_mid_run(&mut harness, shape).await;
    let other_run = crash_mid_run(&mut harness, shape).await;

    // Act
    let reconciled = reconcile_run(
        harness.repository.as_ref(),
        harness.audit_log.as_ref(),
        &stamps(&harness),
        fast_backoff(2),
        run_id,
    )
    .await;

    // Assert
    let events = harness.repository.events(run_id).await;
    assert_eq!(reconciled, Ok(true));
    assert_every_attempt_finished_once(&events);
    assert_eq!(count(&events, RunEventKind::RunFinished), 1);
    assert_eq!(
        harness.repository.list_unfinished_runs().await.unwrap(),
        vec![other_run]
    );
    assert_eq!(
        harness.audit_log.actions(),
        vec!["run.start", "run.start", "run.interrupt"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconcile_run_when_the_run_already_finished_changes_nothing() {
    // Arrange
    let mut harness = Harness::new();
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());
    let run_id = harness.run_id();
    executor
        .execute(plan(Shape::new(1, 2, 1), run_id), &RunControl::default())
        .await
        .unwrap();
    let before = harness.repository.events(run_id).await;

    // Act
    let reconciled = reconcile_run(
        harness.repository.as_ref(),
        harness.audit_log.as_ref(),
        &stamps(&harness),
        fast_backoff(2),
        run_id,
    )
    .await;

    // Assert
    assert_eq!(reconciled, Ok(false));
    assert_eq!(harness.repository.events(run_id).await, before);
    assert_eq!(
        harness.audit_log.actions(),
        vec!["run.start", "run.complete"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconcile_run_when_the_interruption_cannot_be_audited_reports_it() {
    // Arrange
    let mut harness = Harness::new();
    let run_id = crash_mid_run(&mut harness, Shape::new(1, 6, 1)).await;
    harness.audit_log.fail_from_call(1);

    // Act
    let reconciled = reconcile_run(
        harness.repository.as_ref(),
        harness.audit_log.as_ref(),
        &stamps(&harness),
        fast_backoff(1),
        run_id,
    )
    .await;

    // Assert
    assert!(
        matches!(reconciled, Err(EngineError::Audit(_))),
        "{reconciled:?}"
    );
}

#[tokio::test]
async fn reconcile_run_when_the_run_is_unknown_reports_not_found() {
    // Arrange
    let harness = Harness::new();
    let run_id = harness.run_id();

    // Act
    let reconciled = reconcile_run(
        harness.repository.as_ref(),
        harness.audit_log.as_ref(),
        &stamps(&harness),
        fast_backoff(2),
        run_id,
    )
    .await;

    // Assert
    assert_eq!(reconciled, Err(EngineError::RunNotFound { run_id }));
    assert_eq!(harness.audit_log.actions().len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_when_run_completed_is_refused() {
    // Arrange
    let mut harness = Harness::new();
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());
    let run_id = harness.run_id();
    let shape = Shape::new(1, 2, 1);
    executor
        .execute(plan(shape, run_id), &RunControl::default())
        .await
        .unwrap();

    // Act
    let result = executor
        .resume(resume_request(run_id, shape), &RunControl::default())
        .await;

    // Assert
    assert_eq!(
        result,
        Err(EngineError::RunNotResumable {
            run_id,
            status: RunStatus::Completed
        })
    );
}

#[tokio::test]
async fn resume_when_stored_run_is_live_and_the_target_is_a_sandbox_is_refused() {
    // Arrange
    let mut harness = Harness::new();
    let run_id = harness.run_id();
    store(
        &harness,
        &stored_run(run_id, 1, ExecutionMode::Live),
        None,
        &[],
    )
    .await;
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());

    // Act
    let result = executor
        .resume(
            resume_request(run_id, Shape::new(1, 1, 1)),
            &RunControl::default(),
        )
        .await;

    // Assert
    assert_eq!(
        result,
        Err(EngineError::ExecutionModeMismatch {
            run_id,
            run_mode: ExecutionMode::Live,
            target_mode: ExecutionMode::Sandbox,
        })
    );
}

#[tokio::test]
async fn resume_when_events_belong_to_another_run_reports_corruption() {
    // Arrange
    let mut harness = Harness::new();
    let run_id = harness.run_id();
    let other_run_id = harness.run_id();
    store(
        &harness,
        &stored_run(other_run_id, 1, ExecutionMode::Sandbox),
        None,
        &[],
    )
    .await;
    harness.repository.load_foreign_run(other_run_id);
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());

    // Act
    let result = executor
        .resume(
            resume_request(run_id, Shape::new(1, 1, 1)),
            &RunControl::default(),
        )
        .await;

    // Assert
    assert!(
        matches!(result, Err(EngineError::CorruptedRun { run_id: corrupted, .. }) if corrupted == run_id)
    );
}

#[tokio::test]
async fn resume_when_resources_lack_a_scenario_reports_the_plan_error() {
    // Arrange
    let mut harness = Harness::new();
    let run_id = harness.run_id();
    let attempts = [(attempt(&harness), None)];
    store(
        &harness,
        &stored_run(run_id, 1, ExecutionMode::Sandbox),
        None,
        &attempts,
    )
    .await;
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());
    let mut request = resume_request(run_id, Shape::new(1, 1, 1));
    request.resources.scenarios.clear();

    // Act
    let result = executor.resume(request, &RunControl::default()).await;

    // Assert
    assert_eq!(
        result,
        Err(EngineError::Plan(PlanError::MissingScenario {
            scenario_id: scenario_id(0)
        }))
    );
}

#[tokio::test]
async fn resume_when_resources_repeat_a_scenario_reports_the_plan_error() {
    // Arrange
    let mut harness = Harness::new();
    let run_id = harness.run_id();
    let attempts = [(attempt(&harness), None)];
    store(
        &harness,
        &stored_run(run_id, 1, ExecutionMode::Sandbox),
        None,
        &attempts,
    )
    .await;
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());
    let mut request = resume_request(run_id, Shape::new(1, 1, 1));
    let repeated = request.resources.scenarios.clone();
    request.resources.scenarios.extend(repeated);

    // Act
    let result = executor.resume(request, &RunControl::default()).await;

    // Assert
    assert_eq!(
        result,
        Err(EngineError::Plan(PlanError::DuplicateScenario {
            scenario_id: scenario_id(0)
        }))
    );
}

#[tokio::test]
async fn resume_when_the_run_has_no_sequence_left_reports_the_writer_error() {
    // Arrange
    let mut harness = Harness::new();
    let run_id = harness.run_id();
    store(
        &harness,
        &stored_run(run_id, 1, ExecutionMode::Sandbox),
        Some(EventSequence::new(u64::MAX.saturating_sub(1))),
        &[],
    )
    .await;
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());

    // Act
    let result = executor
        .resume(
            resume_request(run_id, Shape::new(1, 1, 1)),
            &RunControl::default(),
        )
        .await;

    // Assert
    assert!(matches!(
        result,
        Err(EngineError::Writer(WriterError::Event(_)))
    ));
    assert_eq!(harness.repository.events(run_id).await.len(), 1);
}

#[tokio::test]
async fn resume_when_the_audit_log_fails_changes_nothing() {
    // Arrange
    let mut harness = Harness::new();
    let run_id = harness.run_id();
    let attempts = [(attempt(&harness), None)];
    store(
        &harness,
        &stored_run(run_id, 1, ExecutionMode::Sandbox),
        None,
        &attempts,
    )
    .await;
    harness.audit_log.fail_from_call(0);
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());

    // Act
    let result = executor
        .resume(
            resume_request(run_id, Shape::new(1, 1, 1)),
            &RunControl::default(),
        )
        .await;

    // Assert
    assert!(matches!(result, Err(EngineError::Audit(_))));
    assert_eq!(harness.repository.events(run_id).await.len(), 2);
}

#[tokio::test]
async fn reconcile_when_repository_is_down_reports_it() {
    // Arrange
    let harness = Harness::new();
    harness.repository.inner.fail_next_calls(10);

    // Act
    let result = reconcile_on_startup(
        harness.repository.as_ref(),
        harness.audit_log.as_ref(),
        &stamps(&harness),
        fast_backoff(1),
    )
    .await;

    // Assert
    assert!(matches!(
        result,
        Err(EngineError::Repository(
            RunRepositoryError::Unavailable { .. }
        ))
    ));
}

#[tokio::test]
async fn reconcile_when_events_cannot_be_loaded_reports_it() {
    // Arrange
    let harness = Harness::new();
    let run_id = harness.run_id();
    store(
        &harness,
        &stored_run(run_id, 1, ExecutionMode::Sandbox),
        None,
        &[],
    )
    .await;
    harness.repository.fail_loads();

    // Act
    let result = reconcile_on_startup(
        harness.repository.as_ref(),
        harness.audit_log.as_ref(),
        &stamps(&harness),
        fast_backoff(1),
    )
    .await;

    // Assert
    assert!(matches!(
        result,
        Err(EngineError::Repository(
            RunRepositoryError::Unavailable { .. }
        ))
    ));
}

#[tokio::test]
async fn reconcile_when_a_run_has_foreign_events_reports_corruption() {
    // Arrange
    let harness = Harness::new();
    let run_id = harness.run_id();
    let other_run_id = harness.run_id();
    store(
        &harness,
        &stored_run(run_id, 1, ExecutionMode::Sandbox),
        None,
        &[],
    )
    .await;
    store(
        &harness,
        &stored_run(other_run_id, 1, ExecutionMode::Sandbox),
        None,
        &[],
    )
    .await;
    harness.repository.load_foreign_run(other_run_id);

    // Act
    let result = reconcile_on_startup(
        harness.repository.as_ref(),
        harness.audit_log.as_ref(),
        &stamps(&harness),
        fast_backoff(1),
    )
    .await;

    // Assert
    assert!(matches!(result, Err(EngineError::CorruptedRun { .. })));
}

#[tokio::test]
async fn reconcile_when_a_run_has_no_sequence_left_reports_it() {
    // Arrange
    let harness = Harness::new();
    let run_id = harness.run_id();
    store(
        &harness,
        &stored_run(run_id, 1, ExecutionMode::Sandbox),
        Some(EventSequence::new(u64::MAX.saturating_sub(1))),
        &[],
    )
    .await;

    // Act
    let result = reconcile_on_startup(
        harness.repository.as_ref(),
        harness.audit_log.as_ref(),
        &stamps(&harness),
        fast_backoff(1),
    )
    .await;

    // Assert
    assert!(matches!(result, Err(EngineError::Event { run_id: failed, .. }) if failed == run_id));
}

#[tokio::test]
async fn reconcile_when_appends_fail_reports_it() {
    // Arrange
    let harness = Harness::new();
    let run_id = harness.run_id();
    store(
        &harness,
        &stored_run(run_id, 1, ExecutionMode::Sandbox),
        None,
        &[],
    )
    .await;
    harness.repository.fail_appends_after(0);

    // Act
    let result = reconcile_on_startup(
        harness.repository.as_ref(),
        harness.audit_log.as_ref(),
        &stamps(&harness),
        fast_backoff(1),
    )
    .await;

    // Assert
    assert!(matches!(
        result,
        Err(EngineError::Repository(
            RunRepositoryError::Corrupted { .. }
        ))
    ));
}

#[tokio::test]
async fn reconcile_when_the_audit_log_fails_reports_it() {
    // Arrange
    let harness = Harness::new();
    let run_id = harness.run_id();
    let attempts = [
        (attempt(&harness), None),
        (
            attempt(&harness),
            Some(RunEventPayload::AttemptFinished {
                outcome: Outcome::ControlHeld,
                duration: luigi_core::execution::events::payload::Milliseconds::new(3),
                usage: None,
            }),
        ),
    ];
    store(
        &harness,
        &stored_run(run_id, 2, ExecutionMode::Sandbox),
        None,
        &attempts,
    )
    .await;
    harness.audit_log.fail_from_call(0);

    // Act
    let result = reconcile_on_startup(
        harness.repository.as_ref(),
        harness.audit_log.as_ref(),
        &stamps(&harness),
        fast_backoff(1),
    )
    .await;

    // Assert
    let events = harness.repository.events(run_id).await;
    assert!(matches!(result, Err(EngineError::Audit(_))));
    assert_eq!(
        events.last().map(|event| event.payload().clone()),
        Some(RunEventPayload::RunFinished {
            status: RunStatus::Interrupted
        })
    );
    assert_every_attempt_finished_once(&events);
}
