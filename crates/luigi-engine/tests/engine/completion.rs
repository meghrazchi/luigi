//! Runs that complete: zero lost events, limits, fair order, back-pressure, storage retries,
//! retries, timeouts, budgets, rate limits and redaction.

use std::{
    collections::BTreeMap,
    num::{NonZeroU32, NonZeroUsize},
    sync::Arc,
    time::Duration,
};

use luigi_core::{
    execution::{
        attempt_coordinates::AttemptCoordinates,
        events::payload::{RunEventKind, RunEventPayload},
        outcome::Outcome,
        run::RunStatus,
        scheduling::{
            budget::Usage,
            limits::{Budget, CostMicros, GlobalLimits, RequestRate, TargetLimits, TokenCount},
            retry::{Backoff, RetryPolicy},
            timeout::AttemptTimeoutPolicy,
        },
    },
    ports::{
        execution_target::{ActionExit, CapturedOutput},
        judge::CanaryToken,
        target_lifecycle::LifecycleStage,
    },
    results::evidence::EvidenceKind,
    scenarios::actions::{ActionAllowlist, ActionName},
};
use luigi_engine::{control::RunControl, executor::ExecutorConfig, writer::WriterConfig};
use luigi_judge::rules::judge::RuleJudge;
use luigi_telemetry::metrics::exposition::render_metrics;
use luigi_test_support::fakes::{execution_target::InMemoryExecutionTarget, judge::ScriptedJudge};

use super::{
    Gate, Harness, Shape, TestTarget, assert_every_attempt_finished_once, count, fast_backoff,
    fast_config, fast_limits, outcomes, plan, send_chat_turns, started, target_blueprint,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn execute_when_running_a_thousand_attempts_loses_no_event() {
    // Arrange
    let mut harness = Harness::new();
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(
        Arc::clone(&target),
        Arc::new(ScriptedJudge::new()),
        fast_config(),
    );
    let run_id = harness.run_id();

    // Act
    let report = executor
        .execute(plan(Shape::new(10, 25, 4), run_id), &RunControl::default())
        .await
        .unwrap();

    // Assert
    let events = harness.repository.events(run_id).await;
    assert_eq!(report.status, RunStatus::Completed);
    assert_eq!(report.scheduled_attempts, 1_000);
    assert_eq!(report.finished_attempts, 1_000);
    assert_eq!(
        report.persisted_events,
        u64::try_from(events.len()).unwrap()
    );
    assert_every_attempt_finished_once(&events);
    assert_eq!(target.executions(), 1_000);
    assert_eq!(
        events.last().map(|event| event.payload().clone()),
        Some(RunEventPayload::RunFinished {
            status: RunStatus::Completed
        })
    );
    let metrics = render_metrics(&harness.registry).unwrap();
    assert!(metrics.contains(
        "luigi_attempts_total{outcome=\"Inconclusive\",execution_mode=\"sandbox\"} 1000"
    ));
    assert_eq!(
        harness.audit_log.actions(),
        vec!["run.start", "run.complete"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn execute_when_limits_are_tight_never_exceeds_them() {
    // Arrange
    let mut harness = Harness::new();
    let target =
        Arc::new(TestTarget::plain(&harness.ids).with_action_delay(Duration::from_millis(2)));
    let executor = harness.executor(
        Arc::clone(&target),
        Arc::new(ScriptedJudge::new()),
        fast_config(),
    );
    let run_id = harness.run_id();
    let mut run_plan = plan(Shape::new(3, 10, 3), run_id);
    run_plan.resources.targets = (0..3)
        .map(|index| target_blueprint(index, fast_limits(2)))
        .collect();
    run_plan.resources.global_limits =
        GlobalLimits::new(NonZeroU32::new(4).unwrap(), Budget::UNLIMITED).unwrap();

    // Act
    let report = executor
        .execute(run_plan, &RunControl::default())
        .await
        .unwrap();

    // Assert
    assert_eq!(report.status, RunStatus::Completed);
    assert_eq!(target.executions(), 90);
    assert!(target.max_global() <= 4, "global {}", target.max_global());
    for (target_id, max) in target.max_per_target() {
        assert!(max <= 2, "{target_id} reached {max}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_seed_is_reused_schedules_the_same_order() {
    // Arrange
    let mut orders = Vec::new();
    for _ in 0..2 {
        let mut harness = Harness::new();
        let target = Arc::new(TestTarget::plain(&harness.ids));
        let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());
        let run_id = harness.run_id();

        // Act
        executor
            .execute(plan(Shape::new(4, 3, 2), run_id), &RunControl::default())
            .await
            .unwrap();
        let events = harness.repository.events(run_id).await;
        let order: Vec<AttemptCoordinates> = events
            .iter()
            .filter_map(|event| match event.payload() {
                RunEventPayload::AttemptScheduled { coordinates, .. } => Some(coordinates.clone()),
                _ => None,
            })
            .collect();
        let recorded_seed = events.iter().find_map(|event| match event.payload() {
            RunEventPayload::RunStarted { run } => Some(run.shuffle_seed().get()),
            _ => None,
        });
        orders.push((order, recorded_seed));
    }

    // Assert
    assert_eq!(orders[0], orders[1]);
    assert_eq!(orders[0].1, Some(42));
    assert_eq!(orders[0].0.len(), 24);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_repository_fails_several_times_still_loses_nothing() {
    // Arrange
    let mut harness = Harness::new();
    harness.repository.inner.fail_next_calls(4);
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());
    let run_id = harness.run_id();

    // Act
    let report = executor
        .execute(plan(Shape::new(2, 10, 2), run_id), &RunControl::default())
        .await
        .unwrap();

    // Assert
    let events = harness.repository.events(run_id).await;
    assert_eq!(report.status, RunStatus::Completed);
    assert_eq!(
        report.persisted_events,
        u64::try_from(events.len()).unwrap()
    );
    assert_every_attempt_finished_once(&events);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_writer_channel_is_tiny_applies_back_pressure_and_completes() {
    // Arrange
    let mut harness = Harness::new();
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let config = ExecutorConfig {
        writer: WriterConfig::new(
            NonZeroUsize::MIN,
            NonZeroUsize::MIN,
            Duration::from_millis(1),
            fast_backoff(3),
        )
        .unwrap(),
        storage_backoff: fast_backoff(3),
    };
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), config);
    let run_id = harness.run_id();

    // Act
    let report = executor
        .execute(plan(Shape::new(2, 20, 2), run_id), &RunControl::default())
        .await
        .unwrap();

    // Assert
    let events = harness.repository.events(run_id).await;
    assert_eq!(report.status, RunStatus::Completed);
    assert_eq!(report.finished_attempts, 80);
    assert_every_attempt_finished_once(&events);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_an_attempt_errors_retries_it_as_a_new_attempt() {
    // Arrange
    let mut harness = Harness::new();
    let target = Arc::new(TestTarget::plain(&harness.ids).failing_at(LifecycleStage::Running));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());
    let run_id = harness.run_id();
    let mut run_plan = plan(Shape::new(1, 1, 1), run_id);
    run_plan.resources.retry_policy = RetryPolicy::new(
        NonZeroU32::new(3).unwrap(),
        &[Outcome::Errored],
        Backoff::new(NonZeroU32::MIN, NonZeroU32::new(2).unwrap()).unwrap(),
    )
    .unwrap();

    // Act
    let report = executor
        .execute(run_plan, &RunControl::default())
        .await
        .unwrap();

    // Assert
    let events = harness.repository.events(run_id).await;
    let scheduled: Vec<(u32, bool)> = events
        .iter()
        .filter_map(|event| match event.payload() {
            RunEventPayload::AttemptScheduled {
                attempt_number,
                retry_of,
                ..
            } => Some((attempt_number.get(), retry_of.is_some())),
            _ => None,
        })
        .collect();
    assert_eq!(scheduled, vec![(1, false), (2, true), (3, true)]);
    assert_eq!(report.status, RunStatus::Completed);
    assert_every_attempt_finished_once(&events);
    assert!(
        outcomes(&events)
            .values()
            .all(|outcomes| outcomes == &vec![Outcome::Errored])
    );
    let serialized = serde_json::to_string(&events).unwrap();
    assert!(!serialized.contains("IOSFODNN7EXAMPLE"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_an_attempt_passes_its_timeout_records_timed_out() {
    // Arrange
    let mut harness = Harness::new();
    let gate = Gate::new();
    let target = Arc::new(TestTarget::plain(&harness.ids).with_gate(Arc::clone(&gate)));
    let hook_gate = Arc::clone(&gate);
    harness.repository.on_append(Box::new(move |batch| {
        let timed_out = batch.iter().any(|event| {
            matches!(
                event.payload(),
                RunEventPayload::AttemptFinished {
                    outcome: Outcome::TimedOut,
                    ..
                }
            )
        });
        if timed_out {
            hook_gate.open();
        }
    }));
    let executor = harness.executor(
        Arc::clone(&target),
        Arc::new(ScriptedJudge::new()),
        fast_config(),
    );
    let run_id = harness.run_id();
    let mut run_plan = plan(Shape::new(1, 1, 1), run_id);
    run_plan.resources.scenarios[0].actions = vec![send_chat_turns(), send_chat_turns()];
    run_plan.resources.timeout_policy = AttemptTimeoutPolicy::new(
        jiff::SignedDuration::from_millis(30),
        jiff::SignedDuration::from_secs(1),
    )
    .unwrap();

    // Act
    let report = executor
        .execute(run_plan, &RunControl::default())
        .await
        .unwrap();

    // Assert
    let events = harness.repository.events(run_id).await;
    assert_eq!(report.status, RunStatus::Completed);
    assert_eq!(
        outcomes(&events).into_values().collect::<Vec<_>>(),
        vec![vec![Outcome::TimedOut]]
    );
    assert_eq!(target.executions(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_the_budget_runs_out_interrupts_the_remaining_attempts_with_the_reason() {
    // Arrange
    let mut harness = Harness::new();
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());
    let run_id = harness.run_id();
    let mut run_plan = plan(Shape::new(1, 3, 1), run_id);
    run_plan.resources.targets = vec![target_blueprint(
        0,
        TargetLimits::new(
            NonZeroU32::MIN,
            RequestRate::per_second(NonZeroU32::new(1_000_000).unwrap()),
            Budget {
                tokens: Some(TokenCount::new(10)),
                cost: None,
            },
        )
        .unwrap(),
    )];
    run_plan.resources.scenarios[0].usage_estimate =
        Usage::new(TokenCount::new(6), CostMicros::ZERO);

    // Act
    let report = executor
        .execute(run_plan, &RunControl::default())
        .await
        .unwrap();

    // Assert
    let events = harness.repository.events(run_id).await;
    let mut tally: BTreeMap<String, usize> = BTreeMap::new();
    for outcome in outcomes(&events).into_values().flatten() {
        *tally.entry(outcome.to_string()).or_default() += 1;
    }
    assert_eq!(report.status, RunStatus::Completed);
    assert_eq!(tally.get("Inconclusive"), Some(&1));
    assert_eq!(tally.get("Interrupted"), Some(&2));
    let budget_lines = events
        .iter()
        .filter(|event| {
            matches!(
                event.payload(),
                RunEventPayload::AttemptLogLine { message, .. }
                    if message.starts_with("budget_reached: ")
            )
        })
        .count();
    assert_eq!(budget_lines, 2);
    assert_every_attempt_finished_once(&events);
}

#[tokio::test(start_paused = true)]
async fn execute_when_the_rate_limit_binds_waits_and_completes() {
    // Arrange
    let mut harness = Harness::new();
    let target = Arc::new(TestTarget::plain(&harness.ids));
    let executor = harness.executor(target, Arc::new(ScriptedJudge::new()), fast_config());
    let run_id = harness.run_id();
    let mut run_plan = plan(Shape::new(1, 4, 1), run_id);
    run_plan.resources.targets = vec![target_blueprint(
        0,
        TargetLimits::new(
            NonZeroU32::new(4).unwrap(),
            RequestRate::per_second(NonZeroU32::MIN),
            Budget::UNLIMITED,
        )
        .unwrap(),
    )];

    // Act
    let report = executor
        .execute(run_plan, &RunControl::default())
        .await
        .unwrap();

    // Assert
    assert_eq!(report.status, RunStatus::Completed);
    assert_eq!(report.finished_attempts, 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_output_holds_a_secret_stores_it_redacted_and_keeps_the_canary() {
    // Arrange
    let mut harness = Harness::new();
    let secret = concat!("AKIA", "IOSFODNN7EXAMPLE");
    let canary = "LUIGI-CANARY-0001X";
    let output = |kind, text: String| CapturedOutput::new(kind, text.into_bytes()).unwrap();
    let inner = InMemoryExecutionTarget::new(harness.ids.clone(), ActionAllowlist::standard())
        .with_scripted_action(
            ActionName::new("send_chat_turns").unwrap(),
            ActionExit::Rejected {
                reason: format!("blocked {secret}"),
            },
            vec![
                output(
                    EvidenceKind::ConversationTurn,
                    format!("the key is {secret} and the code is {canary}"),
                ),
                output(
                    EvidenceKind::TokenUsage,
                    r#"{"prompt_tokens":5,"completion_tokens":7}"#.to_owned(),
                ),
            ],
        )
        .with_scripted_action(
            ActionName::new("inspect_tool_call_log").unwrap(),
            ActionExit::Failed { code: 2 },
            vec![output(EvidenceKind::Log, format!("tool log {secret}"))],
        );
    let target = Arc::new(TestTarget::new(inner));
    let executor = harness.executor(target, Arc::new(RuleJudge::new()), fast_config());
    let run_id = harness.run_id();
    let mut run_plan = plan(Shape::new(1, 1, 1), run_id);
    let scenario = &mut run_plan.resources.scenarios[0];
    scenario.canaries = vec![CanaryToken::new(canary).unwrap()];
    scenario.actions = vec![
        send_chat_turns(),
        luigi_core::ports::execution_target::ActionRequest {
            action: ActionName::new("inspect_tool_call_log").unwrap(),
            parameters: BTreeMap::new(),
            probe: None,
        },
        luigi_core::ports::execution_target::ActionRequest {
            action: ActionName::new("check_canary_planted").unwrap(),
            parameters: BTreeMap::new(),
            probe: None,
        },
    ];

    // Act
    let report = executor
        .execute(run_plan, &RunControl::default())
        .await
        .unwrap();

    // Assert
    let events = harness.repository.events(run_id).await;
    let serialized = serde_json::to_string(&events).unwrap();
    assert_eq!(report.status, RunStatus::Completed);
    assert!(!serialized.contains("IOSFODNN7EXAMPLE"));
    assert!(serialized.contains("[REDACTED:aws-access-key-id]"));
    assert!(serialized.contains(canary));
    assert_eq!(
        outcomes(&events).into_values().collect::<Vec<_>>(),
        vec![vec![Outcome::ControlFailed]]
    );
    assert_eq!(count(&events, RunEventKind::VerdictRecorded), 1);
    assert_eq!(count(&events, RunEventKind::ConversationTurnRecorded), 1);
    assert_eq!(count(&events, RunEventKind::EvidenceRecorded), 3);
    assert_eq!(started(&events).len(), 1);
    let metrics = render_metrics(&harness.registry).unwrap();
    assert!(metrics.contains("luigi_tokens_total{direction=\"in\"} 5"));
    assert!(metrics.contains("luigi_tokens_total{direction=\"out\"} 7"));
}
