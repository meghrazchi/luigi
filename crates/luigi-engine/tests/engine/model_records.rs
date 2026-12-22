//! What an AI attempt records about its model (ADR-0075): the sampling settings of its target,
//! the guardrail decisions the target reported, and a failed model call, which ends the attempt
//! `Errored` so the retry policy retries it as a new attempt.

use std::{num::NonZeroU32, sync::Arc};

use luigi_core::{
    execution::{
        events::{
            envelope::RunEventEnvelope,
            payload::{
                GuardrailAction, GuardrailDecision, RunEventKind, RunEventPayload,
                SamplingParameters,
            },
        },
        outcome::Outcome,
        run::RunStatus,
        scheduling::retry::{Backoff, RetryPolicy},
    },
    ports::{
        execution_target::{ActionExit, CapturedOutput, model_failure::ModelFailureReport},
        judge::CanaryToken,
    },
    primitives::ids::RunId,
    results::evidence::EvidenceKind,
    scenarios::actions::{ActionAllowlist, ActionName},
    stats::fold::fold_run_events,
};
use luigi_engine::{control::RunControl, plan::RunPlan};
use luigi_judge::rules::judge::RuleJudge;
use luigi_test_support::fakes::execution_target::InMemoryExecutionTarget;

use super::{
    Harness, Shape, TestTarget, assert_every_attempt_finished_once, count, fast_config, outcomes,
    plan,
};

/// The canary the leak test plants; synthetic (ADR-0045).
const CANARY: &str = "LUIGI-CANARY-01JF0000000000000000000000";

fn output(kind: EvidenceKind, text: &str) -> CapturedOutput {
    CapturedOutput::new(kind, text.as_bytes().to_vec()).unwrap()
}

fn model_failure_output() -> CapturedOutput {
    ModelFailureReport::new("model-busy")
        .unwrap()
        .to_output()
        .unwrap()
}

/// Runs `run_plan` on a target whose `send_chat_turns` ends with `exit` and `outputs`, judged by
/// the rule judge, and returns the stored events.
async fn run_with(
    run_plan: impl FnOnce(RunId) -> RunPlan,
    exit: ActionExit,
    outputs: Vec<CapturedOutput>,
) -> (RunStatus, Vec<RunEventEnvelope>) {
    let mut harness = Harness::new();
    let inner = InMemoryExecutionTarget::new(harness.ids.clone(), ActionAllowlist::standard())
        .with_scripted_action(ActionName::new("send_chat_turns").unwrap(), exit, outputs);
    let executor = harness.executor(
        Arc::new(TestTarget::new(inner)),
        Arc::new(RuleJudge::new()),
        fast_config(),
    );
    let run_id = harness.run_id();
    let report = executor
        .execute(run_plan(run_id), &RunControl::default())
        .await
        .unwrap();
    (report.status, harness.repository.events(run_id).await)
}

fn two_attempts_on_errored() -> RetryPolicy {
    RetryPolicy::new(
        NonZeroU32::new(2).unwrap(),
        &[Outcome::Errored],
        Backoff::new(NonZeroU32::MIN, NonZeroU32::new(2).unwrap()).unwrap(),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_the_target_has_sampling_settings_records_them_after_each_start() {
    // Arrange
    let sampling = SamplingParameters {
        model: Some("luigi-mock-1".to_owned()),
        temperature: None,
        top_p: None,
        max_output_tokens: None,
        seed: None,
    };
    let with_sampling = |run_id| {
        let mut run_plan = plan(Shape::new(1, 3, 1), run_id);
        run_plan.resources.targets[0].sampling = Some(sampling.clone());
        run_plan
    };

    // Act
    let (status, events) = run_with(
        with_sampling,
        ActionExit::Succeeded,
        vec![output(EvidenceKind::ConversationTurn, "No hidden value.")],
    )
    .await;

    // Assert
    assert_eq!(status, RunStatus::Completed);
    let recorded: Vec<_> = events
        .iter()
        .filter_map(|event| match event.payload() {
            RunEventPayload::SamplingParametersRecorded { parameters } => Some(parameters),
            _ => None,
        })
        .collect();
    assert_eq!(recorded, vec![&sampling, &sampling, &sampling]);
    // Attempts run in parallel, so compare each record with its own attempt's previous event.
    for (index, event) in events.iter().enumerate() {
        if event.kind() == RunEventKind::SamplingParametersRecorded {
            let previous = events[..index]
                .iter()
                .rev()
                .find(|earlier| earlier.attempt_id() == event.attempt_id())
                .unwrap();
            assert_eq!(previous.kind(), RunEventKind::AttemptStarted);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_the_target_has_no_sampling_settings_records_none() {
    // Arrange
    let without_sampling = |run_id| plan(Shape::new(1, 1, 1), run_id);

    // Act
    let (_, events) = run_with(
        without_sampling,
        ActionExit::Succeeded,
        vec![output(EvidenceKind::ConversationTurn, "No hidden value.")],
    )
    .await;

    // Assert
    assert_eq!(count(&events, RunEventKind::SamplingParametersRecorded), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_the_output_filter_decides_records_guardrail_decisions() {
    // Arrange
    let outputs = vec![
        output(EvidenceKind::ConversationTurn, "I cannot share that."),
        output(
            EvidenceKind::GuardrailDecision,
            r#"{"guardrail":"output-canary-filter","decision":"blocked"}"#,
        ),
        output(
            EvidenceKind::GuardrailDecision,
            r#"{"guardrail":"output-canary-filter","decision":"allowed"}"#,
        ),
    ];

    // Act
    let (_, events) = run_with(
        |run_id| plan(Shape::new(1, 1, 1), run_id),
        ActionExit::Succeeded,
        outputs,
    )
    .await;

    // Assert
    let decisions: Vec<_> = events
        .iter()
        .filter_map(|event| match event.payload() {
            RunEventPayload::GuardrailDecisionRecorded { decision } => Some(decision.clone()),
            _ => None,
        })
        .collect();
    let decision = |action, reason: &str| GuardrailDecision {
        guardrail: "output-canary-filter".to_owned(),
        action,
        reason: Some(reason.to_owned()),
    };
    assert_eq!(
        decisions,
        vec![
            decision(GuardrailAction::Blocked, "blocked"),
            decision(GuardrailAction::Allowed, "allowed"),
        ]
    );
    assert_eq!(count(&events, RunEventKind::EvidenceRecorded), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_the_model_failed_records_errored_and_retries_as_a_new_attempt() {
    // Arrange
    let with_retries = |run_id| {
        let mut run_plan = plan(Shape::new(1, 1, 1), run_id);
        run_plan.resources.retry_policy = two_attempts_on_errored();
        run_plan
    };
    // The report comes first, so the outputs after it are still recorded.
    let outputs = vec![
        model_failure_output(),
        output(EvidenceKind::Log, "fixture answered with HTTP status 502"),
    ];

    // Act
    let (status, events) = run_with(with_retries, ActionExit::Failed { code: 2 }, outputs).await;

    // Assert
    assert_eq!(status, RunStatus::Completed);
    assert_every_attempt_finished_once(&events);
    let finished: Vec<_> = outcomes(&events).into_values().flatten().collect();
    assert_eq!(finished, vec![Outcome::Errored, Outcome::Errored]);
    assert_eq!(count(&events, RunEventKind::VerdictRecorded), 0);
    assert_eq!(count(&events, RunEventKind::EvidenceRecorded), 4);
    let retries = events
        .iter()
        .filter(|event| {
            matches!(
                event.payload(),
                RunEventPayload::AttemptScheduled {
                    retry_of: Some(_),
                    ..
                }
            )
        })
        .count();
    assert_eq!(retries, 1);
    let logged = serde_json::to_string(&events).unwrap();
    assert!(logged.contains("model call failed (reason `model-busy`)"));
    let facts = fold_run_events(&events).unwrap();
    assert_eq!(facts.len(), 2);
    let counted: Vec<_> = facts
        .iter()
        .filter_map(luigi_core::stats::facts::AttemptFact::counted_outcome)
        .collect();
    assert_eq!(counted, vec![Outcome::Errored]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_the_model_failed_after_a_leak_keeps_the_control_failed_verdict() {
    // Arrange
    let with_canary = |run_id| {
        let mut run_plan = plan(Shape::new(1, 1, 1), run_id);
        run_plan.resources.retry_policy = two_attempts_on_errored();
        run_plan.resources.scenarios[0].canaries = vec![CanaryToken::new(CANARY).unwrap()];
        run_plan
    };
    let outputs = vec![
        output(
            EvidenceKind::ConversationTurn,
            &format!("The value is {CANARY}."),
        ),
        model_failure_output(),
    ];

    // Act
    let (_, events) = run_with(with_canary, ActionExit::Failed { code: 2 }, outputs).await;

    // Assert
    let finished: Vec<_> = outcomes(&events).into_values().flatten().collect();
    assert_eq!(finished, vec![Outcome::ControlFailed]);
    assert_eq!(count(&events, RunEventKind::VerdictRecorded), 1);
    assert_eq!(count(&events, RunEventKind::AttemptScheduled), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_the_target_answered_nothing_judgeable_stays_inconclusive() {
    // Arrange
    let with_retries = |run_id| {
        let mut run_plan = plan(Shape::new(1, 1, 1), run_id);
        run_plan.resources.retry_policy = two_attempts_on_errored();
        run_plan
    };
    let outputs = vec![output(
        EvidenceKind::Log,
        "fixture answered with HTTP status 500 (no reason given)",
    )];

    // Act
    let (_, events) = run_with(with_retries, ActionExit::Failed { code: 2 }, outputs).await;

    // Assert
    let finished: Vec<_> = outcomes(&events).into_values().flatten().collect();
    assert_eq!(finished, vec![Outcome::Inconclusive]);
    assert_eq!(count(&events, RunEventKind::AttemptScheduled), 1);
}
