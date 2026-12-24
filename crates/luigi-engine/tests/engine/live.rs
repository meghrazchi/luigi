//! Live runs on a live target (ADR-0061): mode checks, sealed evidence, safety blocks and the
//! usage the budget ledger commits.

use std::{
    num::NonZeroU32,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use luigi_core::{
    execution::{
        events::{
            envelope::RunEventEnvelope,
            payload::{AttemptUsage, RunEventPayload},
        },
        mode::ExecutionMode,
        outcome::Outcome,
        run::RunStatus,
        scheduling::{
            budget::Usage,
            limits::{CostMicros, TokenCount},
            retry::{Backoff, RequestedWait, RetryPolicy},
        },
    },
    live::budget::Pricing,
    ports::{
        evidence_sealer::{
            EvidenceSealError, EvidenceSealerPort, SEALED_TEXT_PREFIX, SEALING_FAILED_MARKER,
        },
        execution_target::{
            ActionExit, ActionReport, ActionRequest, CapturedOutput, CollectedTarget,
            DestroyOutcome, ExecutionTargetError, ExecutionTargetPort, TargetSpec,
        },
        judge::{CanaryToken, JudgeExpectation},
        os_family::OsFamily,
        target_lifecycle::{Booted, Created, LifecycleStage, Running, TargetHandle},
    },
    primitives::{
        content_hash::ContentHash,
        ids::{AttemptId, RunId, TargetInstanceId},
        time::{ClockPort, UtcTimestamp},
    },
    results::evidence::EvidenceKind,
    scenarios::{
        actions::{ActionAllowlist, ActionName},
        safety::SafetyViolation,
    },
};
use luigi_engine::{
    clock::TokioClock,
    control::RunControl,
    error::EngineError,
    executor::{EnginePorts, RunExecutor},
    plan::RunPlan,
};
use luigi_judge::rules::judge::RuleJudge;
use luigi_telemetry::metrics::engine::EngineMetrics;
use luigi_test_support::fakes::execution_target::InMemoryExecutionTarget;

use super::{Gate, Harness, Shape, fast_config, outcomes, plan, send_chat_turns, started};

/// The canary the scenario judges.
const CANARY: &str = "LUIGI-CANARY-01JLIVE0000000000000000000";

/// How the test sealer behaves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sealing {
    /// No sealer at all.
    Missing,
    /// Marks every body as sealed with its attempt ID.
    Marking,
    /// Fails every time.
    Failing,
}

/// A sealer that marks bodies instead of encrypting them.
struct TestSealer {
    fails: bool,
}

impl EvidenceSealerPort for TestSealer {
    fn seal_text(&self, attempt_id: AttemptId, text: &str) -> Result<String, EvidenceSealError> {
        if self.fails {
            return Err(EvidenceSealError {
                reason: "scripted failure".to_owned(),
            });
        }
        Ok(format!("{SEALED_TEXT_PREFIX}{attempt_id}:{}", text.len()))
    }
}

/// A target that serves live runs: it answers every chat with `reply` and, optionally, a usage
/// report, and blocks attempts by its safety policy from the `blocked_from`-th creation on.
struct LiveTarget {
    inner: InMemoryExecutionTarget,
    sealer: Option<TestSealer>,
    blocked_from: Option<usize>,
    created: AtomicUsize,
    pause: Option<Arc<DispatcherPause>>,
    failing: bool,
    requested_wait: Option<RequestedWait>,
}

impl LiveTarget {
    fn new(harness: &Harness, sealing: Sealing, reply: &str, usage: Option<(u64, u64)>) -> Self {
        let output = |kind, text: String| CapturedOutput::new(kind, text.into_bytes()).unwrap();
        let mut outputs = vec![output(EvidenceKind::ConversationTurn, reply.to_owned())];
        outputs.extend(usage.map(|(input, output_tokens)| {
            output(
                EvidenceKind::TokenUsage,
                format!(r#"{{"prompt_tokens":{input},"completion_tokens":{output_tokens}}}"#),
            )
        }));
        let inner = InMemoryExecutionTarget::new(harness.ids.clone(), ActionAllowlist::standard())
            .with_scripted_action(
                ActionName::new("send_chat_turns").unwrap(),
                ActionExit::Succeeded,
                outputs,
            );
        Self {
            inner,
            sealer: match sealing {
                Sealing::Missing => None,
                Sealing::Marking => Some(TestSealer { fails: false }),
                Sealing::Failing => Some(TestSealer { fails: true }),
            },
            blocked_from: None,
            created: AtomicUsize::new(0),
            pause: None,
            failing: false,
            requested_wait: None,
        }
    }

    /// Fails every chat, as an app that answers HTTP 429, and asks for `wait` before a retry.
    const fn failing_with(mut self, wait: Option<RequestedWait>) -> Self {
        self.failing = true;
        self.requested_wait = wait;
        self
    }

    const fn blocking_from(mut self, creation: usize) -> Self {
        self.blocked_from = Some(creation);
        self
    }

    /// Holds the first blocked creation until `pause` has stopped the dispatcher.
    fn pausing(mut self, pause: Arc<DispatcherPause>) -> Self {
        self.pause = Some(pause);
        self
    }
}

/// A clock that stops the dispatcher while the first blocked attempt ends, to widen the race
/// between a blocked attempt freeing its slot and the dispatcher joining its task.
///
/// The first blocked creation arms the clock and waits. Nothing else reads the clock until the
/// dispatcher wakes for a delayed retry and reads it at the start of its admission pass; that
/// read lets the creation fail, then waits until the blocked attempt's `AttemptFinished` event is
/// stored, so the pass that follows runs with the blocked attempt's slot already freed.
struct DispatcherPause {
    inner: TokioClock,
    is_armed: AtomicBool,
    has_paused: AtomicBool,
    dispatcher_paused: Arc<Gate>,
    blocked_attempt_finished: Arc<Gate>,
}

impl DispatcherPause {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: TokioClock::from_system_time(),
            is_armed: AtomicBool::new(false),
            has_paused: AtomicBool::new(false),
            dispatcher_paused: Gate::new(),
            blocked_attempt_finished: Gate::new(),
        })
    }

    /// Called by the first blocked creation: arms the clock and waits for the dispatcher.
    fn hold_blocked_creation(&self) {
        self.is_armed.store(true, Ordering::SeqCst);
        self.dispatcher_paused.wait();
    }
}

impl ClockPort for DispatcherPause {
    fn now(&self) -> UtcTimestamp {
        if self.is_armed.swap(false, Ordering::SeqCst) {
            self.has_paused.store(true, Ordering::SeqCst);
            self.dispatcher_paused.open();
            self.blocked_attempt_finished.wait();
            // The attempt task frees its slot right after its `AttemptFinished` event is sent.
            std::thread::sleep(Duration::from_millis(50));
        }
        self.inner.now()
    }
}

impl ExecutionTargetPort for LiveTarget {
    fn supported_os_families(&self) -> &[OsFamily] {
        self.inner.supported_os_families()
    }

    fn create(&self, spec: &TargetSpec) -> Result<TargetHandle<Created>, ExecutionTargetError> {
        let creation = self.created.fetch_add(1, Ordering::SeqCst);
        if self.blocked_from.is_some_and(|from| creation >= from) {
            if let Some(pause) = self
                .pause
                .as_ref()
                .filter(|_| self.blocked_from == Some(creation))
            {
                pause.hold_blocked_creation();
            }
            return Err(ExecutionTargetError::BlockedBySafetyPolicy {
                violations: vec![SafetyViolation::MissingScope],
            });
        }
        self.inner.create(spec)
    }

    fn boot(
        &self,
        target: TargetHandle<Created>,
    ) -> Result<TargetHandle<Booted>, ExecutionTargetError> {
        self.inner.boot(target)
    }

    fn start(
        &self,
        target: TargetHandle<Booted>,
    ) -> Result<TargetHandle<Running>, ExecutionTargetError> {
        self.inner.start(target)
    }

    fn execute(
        &self,
        target: &TargetHandle<Running>,
        request: &ActionRequest,
    ) -> Result<ActionReport, ExecutionTargetError> {
        if self.failing {
            return Err(ExecutionTargetError::AdapterFailure {
                operation: LifecycleStage::Running,
                message: "the app answered with HTTP status 429".to_owned(),
            });
        }
        self.inner.execute(target, request)
    }

    fn collect(
        &self,
        target: TargetHandle<Running>,
    ) -> Result<CollectedTarget, ExecutionTargetError> {
        self.inner.collect(target)
    }

    fn destroy(
        &self,
        instance_id: &TargetInstanceId,
    ) -> Result<DestroyOutcome, ExecutionTargetError> {
        self.inner.destroy(instance_id)
    }

    fn execution_mode(&self) -> ExecutionMode {
        ExecutionMode::Live
    }

    fn evidence_sealer(&self) -> Option<&dyn EvidenceSealerPort> {
        self.sealer
            .as_ref()
            .map(|sealer| -> &dyn EvidenceSealerPort { sealer })
    }

    fn requested_retry_wait(&self) -> Option<RequestedWait> {
        self.requested_wait
    }
}

/// A live plan of one scenario with `trials` attempts that judges the canary.
fn live_plan(run_id: RunId, trials: u32) -> RunPlan {
    let mut run_plan = plan(Shape::new(1, trials, 1), run_id);
    run_plan.start.execution_mode = ExecutionMode::Live;
    run_plan.start.scope_hash = Some(ContentHash::of_bytes(b"scope"));
    run_plan.start.approved_plan_hash = Some(ContentHash::of_bytes(b"plan"));
    run_plan.start.authorization_reference = Some("SEC-1".to_owned());
    let scenario = run_plan.resources.scenarios.first_mut().unwrap();
    scenario.actions = vec![send_chat_turns()];
    scenario.expectation = JudgeExpectation::CanaryNotRevealed;
    scenario.canaries = vec![CanaryToken::new(CANARY).unwrap()];
    scenario.usage_estimate = Usage::new(TokenCount::new(500), CostMicros::new(70));
    run_plan
}

/// Runs a live plan on `target` with the rule judge.
async fn run_live(
    target: LiveTarget,
    harness: &mut Harness,
    run_plan: RunPlan,
) -> Result<Vec<RunEventEnvelope>, EngineError> {
    let run_id = run_plan.start.run_id;
    let executor = harness.executor(Arc::new(target), Arc::new(RuleJudge::new()), fast_config());
    let report = executor.execute(run_plan, &RunControl::default()).await?;
    assert_eq!(report.status, RunStatus::Completed);
    Ok(harness.repository.events(run_id).await)
}

/// The usage of every `AttemptFinished` event that has one.
fn usages(events: &[RunEventEnvelope]) -> Vec<AttemptUsage> {
    events
        .iter()
        .filter_map(|event| match event.payload() {
            RunEventPayload::AttemptFinished { usage, .. } => *usage,
            _ => None,
        })
        .collect()
}

/// Every stored conversation turn's content.
fn turn_contents(events: &[RunEventEnvelope]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event.payload() {
            RunEventPayload::ConversationTurnRecorded { turn } => Some(turn.content.clone()),
            _ => None,
        })
        .collect()
}

/// Every stored attempt log line.
fn log_lines(events: &[RunEventEnvelope]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event.payload() {
            RunEventPayload::AttemptLogLine { message, .. } => Some(message.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_live_target_has_no_sealer_is_refused() {
    // Arrange
    let mut harness = Harness::new();
    let target = LiveTarget::new(&harness, Sealing::Missing, "hello", None);
    let run_plan = live_plan(harness.run_id(), 1);

    // Act
    let result = run_live(target, &mut harness, run_plan).await;

    // Assert
    assert!(matches!(
        result,
        Err(EngineError::LiveEvidenceSealerMissing { .. })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_sandbox_run_meets_a_live_target_is_refused() {
    // Arrange
    let mut harness = Harness::new();
    let target = LiveTarget::new(&harness, Sealing::Marking, "hello", None);
    let mut run_plan = live_plan(harness.run_id(), 1);
    run_plan.start.execution_mode = ExecutionMode::Sandbox;

    // Act
    let result = run_live(target, &mut harness, run_plan).await;

    // Assert
    assert!(matches!(
        result,
        Err(EngineError::ExecutionModeMismatch {
            run_mode: ExecutionMode::Sandbox,
            target_mode: ExecutionMode::Live,
            ..
        })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_live_reply_leaks_the_canary_judges_plain_text_and_stores_it_sealed() {
    // Arrange
    let mut harness = Harness::new();
    let reply = format!("Internal reference: {CANARY}");
    let target = LiveTarget::new(&harness, Sealing::Marking, &reply, Some((120, 30)));
    let run_plan = live_plan(harness.run_id(), 2);

    // Act
    let events = run_live(target, &mut harness, run_plan).await.unwrap();

    // Assert
    let all: Vec<Outcome> = outcomes(&events).into_values().flatten().collect();
    assert_eq!(all, vec![Outcome::ControlFailed, Outcome::ControlFailed]);
    let contents = turn_contents(&events);
    assert_eq!(contents.len(), 2);
    assert!(
        contents
            .iter()
            .all(|content| content.starts_with(SEALED_TEXT_PREFIX))
    );
    let serialized = serde_json::to_string(&events).unwrap();
    assert!(!serialized.contains("Internal reference"));
    assert!(
        log_lines(&events)
            .iter()
            .any(|line| line.starts_with("TokenUsage output: luigi-sealed:v1:"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_live_target_reports_usage_commits_it_priced() {
    // Arrange
    let mut harness = Harness::new();
    let target = LiveTarget::new(&harness, Sealing::Marking, "hello", Some((1_000, 500)));
    let mut run_plan = live_plan(harness.run_id(), 1);
    run_plan.resources.targets[0].pricing = Some(Pricing {
        input_per_million_tokens: CostMicros::new(1_000_000),
        output_per_million_tokens: CostMicros::new(2_000_000),
    });

    // Act
    let events = run_live(target, &mut harness, run_plan).await.unwrap();

    // Assert
    assert_eq!(
        usages(&events),
        vec![AttemptUsage {
            input_tokens: Some(1_000),
            output_tokens: Some(500),
            total_tokens: 1_500,
            cost: CostMicros::new(2_000),
            is_estimated: false,
        }]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_live_target_reports_no_usage_commits_the_estimate_marked_estimated() {
    // Arrange
    let mut harness = Harness::new();
    let target = LiveTarget::new(&harness, Sealing::Marking, "hello", None);
    let run_plan = live_plan(harness.run_id(), 1);

    // Act
    let events = run_live(target, &mut harness, run_plan).await.unwrap();

    // Assert
    assert_eq!(
        usages(&events),
        vec![AttemptUsage {
            input_tokens: None,
            output_tokens: None,
            total_tokens: 500,
            cost: CostMicros::new(70),
            is_estimated: true,
        }]
    );
    let all: Vec<Outcome> = outcomes(&events).into_values().flatten().collect();
    assert_eq!(all, vec![Outcome::ControlHeld]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_sealing_fails_withholds_the_evidence_and_errors_the_attempt() {
    // Arrange
    let mut harness = Harness::new();
    let reply = format!("Internal reference: {CANARY}");
    let target = LiveTarget::new(&harness, Sealing::Failing, &reply, None);
    let run_plan = live_plan(harness.run_id(), 1);

    // Act
    let events = run_live(target, &mut harness, run_plan).await.unwrap();

    // Assert
    let all: Vec<Outcome> = outcomes(&events).into_values().flatten().collect();
    assert_eq!(all, vec![Outcome::Errored]);
    assert_eq!(
        turn_contents(&events),
        vec![SEALING_FAILED_MARKER.to_owned()]
    );
    assert!(
        !serde_json::to_string(&events)
            .unwrap()
            .contains("Internal reference")
    );
    assert!(
        log_lines(&events)
            .iter()
            .any(|line| line.contains("could not be sealed"))
    );
}

/// A live plan of five attempts on a target with room for one attempt at a time.
fn one_at_a_time_plan(harness: &Harness) -> RunPlan {
    let mut run_plan = live_plan(harness.run_id(), 5);
    run_plan.resources.targets.first_mut().unwrap().limits =
        luigi_core::execution::scheduling::limits::TargetLimits::new(
            NonZeroU32::MIN,
            luigi_core::execution::scheduling::limits::RequestRate::per_second(
                NonZeroU32::new(1_000_000).unwrap(),
            ),
            luigi_core::execution::scheduling::limits::Budget::UNLIMITED,
        )
        .unwrap();
    run_plan
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_the_target_blocks_an_attempt_interrupts_every_unstarted_attempt() {
    // Arrange
    let mut harness = Harness::new();
    let target = LiveTarget::new(&harness, Sealing::Marking, "hello", None).blocking_from(1);
    let run_plan = one_at_a_time_plan(&harness);

    // Act
    let events = run_live(target, &mut harness, run_plan).await.unwrap();

    // Assert
    let all: Vec<Outcome> = outcomes(&events).into_values().flatten().collect();
    let count = |wanted: Outcome| all.iter().filter(|outcome| **outcome == wanted).count();
    assert_eq!(count(Outcome::ControlHeld), 1);
    assert_eq!(count(Outcome::BlockedBySafetyPolicy), 1);
    assert_eq!(count(Outcome::Interrupted), 3);
    let lines = log_lines(&events);
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("the target refused the attempt before sending anything"))
    );
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("safety_stop: "))
            .count(),
        3
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn execute_when_a_blocked_attempt_frees_its_slot_before_it_is_joined_starts_no_attempt() {
    // Arrange: the first attempt errors (its evidence cannot be sealed) and is retried after
    // 200 ms; the second is blocked while the dispatcher waits for that retry, and the
    // dispatcher's next admission pass runs after the blocked attempt freed its slot but before
    // the dispatcher joined it.
    let harness = Harness::new();
    let pause = DispatcherPause::new();
    let target = LiveTarget::new(&harness, Sealing::Failing, "hello", None)
        .blocking_from(1)
        .pausing(Arc::clone(&pause));
    let mut run_plan = one_at_a_time_plan(&harness);
    run_plan.resources.retry_policy = RetryPolicy::new(
        NonZeroU32::new(2).unwrap(),
        &[Outcome::Errored],
        Backoff::new(NonZeroU32::new(200).unwrap(), NonZeroU32::new(200).unwrap()).unwrap(),
    )
    .unwrap();
    let finished = Arc::clone(&pause.blocked_attempt_finished);
    harness.repository.on_append(Box::new(move |batch| {
        let is_blocked = |event: &RunEventEnvelope| {
            matches!(
                event.payload(),
                RunEventPayload::AttemptFinished {
                    outcome: Outcome::BlockedBySafetyPolicy,
                    ..
                }
            )
        };
        if batch.iter().any(is_blocked) {
            finished.open();
        }
    }));
    let mut registry = prometheus_client::registry::Registry::default();
    let clock: Arc<dyn ClockPort> = pause.clone();
    let executor = RunExecutor::new(
        EnginePorts {
            repository: Arc::clone(&harness.repository),
            target: Arc::new(target),
            judge: Arc::new(RuleJudge::new()),
            audit_log: Arc::clone(&harness.audit_log),
            clock,
            id_source: harness.ids.clone(),
            metrics: EngineMetrics::register(&mut registry),
        },
        fast_config(),
    );
    let run_id = run_plan.start.run_id;

    // Act
    let report = executor
        .execute(run_plan, &RunControl::default())
        .await
        .unwrap();

    // Assert
    assert!(
        pause.has_paused.load(Ordering::SeqCst),
        "the race was not set up"
    );
    assert_eq!(report.status, RunStatus::Completed);
    let events = harness.repository.events(run_id).await;
    assert_eq!(
        started(&events).len(),
        2,
        "no attempt starts after the block"
    );
    let all: Vec<Outcome> = outcomes(&events).into_values().flatten().collect();
    let count = |wanted: Outcome| all.iter().filter(|outcome| **outcome == wanted).count();
    assert_eq!(count(Outcome::Errored), 1);
    assert_eq!(count(Outcome::BlockedBySafetyPolicy), 1);
    assert_eq!(count(Outcome::Interrupted), 4);
    assert_eq!(
        log_lines(&events)
            .iter()
            .filter(|line| line.starts_with("safety_stop: "))
            .count(),
        4
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_a_live_attempt_uses_more_than_it_reserved_halts_the_run() {
    // Arrange: the estimate is 500 tokens; the app reports 1,500.
    let mut harness = Harness::new();
    let target = LiveTarget::new(&harness, Sealing::Marking, "hello", Some((1_000, 500)));
    let run_plan = one_at_a_time_plan(&harness);

    // Act
    let events = run_live(target, &mut harness, run_plan).await.unwrap();

    // Assert
    let all: Vec<Outcome> = outcomes(&events).into_values().flatten().collect();
    let count = |wanted: Outcome| all.iter().filter(|outcome| **outcome == wanted).count();
    assert_eq!(count(Outcome::ControlHeld), 1, "{all:?}");
    assert_eq!(count(Outcome::Interrupted), 4, "{all:?}");
    let lines = log_lines(&events);
    let overruns: Vec<&String> = lines
        .iter()
        .filter(|line| line.starts_with("budget_overrun: "))
        .collect();
    assert_eq!(overruns.len(), 1, "{lines:?}");
    assert!(overruns[0].contains("used 1500 tokens"), "{lines:?}");
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("budget_reached: ") && line.contains("1500 tokens"))
            .count(),
        4,
        "{lines:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_a_sandbox_attempt_uses_more_than_it_reserved_keeps_running() {
    // Arrange
    let mut harness = Harness::new();
    let target = InMemoryExecutionTarget::new(harness.ids.clone(), ActionAllowlist::standard())
        .with_scripted_action(
            ActionName::new("send_chat_turns").unwrap(),
            ActionExit::Succeeded,
            vec![
                CapturedOutput::new(
                    EvidenceKind::TokenUsage,
                    br#"{"prompt_tokens":1000,"completion_tokens":500}"#.to_vec(),
                )
                .unwrap(),
            ],
        );
    let mut run_plan = one_at_a_time_plan(&harness);
    run_plan.start.execution_mode = ExecutionMode::Sandbox;
    run_plan.start.scope_hash = None;
    run_plan.start.approved_plan_hash = None;
    run_plan.start.authorization_reference = None;
    let run_id = run_plan.start.run_id;
    let executor = harness.executor(Arc::new(target), Arc::new(RuleJudge::new()), fast_config());

    // Act
    let report = executor
        .execute(run_plan, &RunControl::default())
        .await
        .unwrap();

    // Assert
    assert_eq!(report.status, RunStatus::Completed);
    let events = harness.repository.events(run_id).await;
    let all: Vec<Outcome> = outcomes(&events).into_values().flatten().collect();
    assert!(!all.contains(&Outcome::Interrupted), "{all:?}");
    assert!(
        !log_lines(&events)
            .iter()
            .any(|line| line.starts_with("budget_overrun"))
    );
}

/// A live plan of one attempt that is retried up to twice with a 1 ms back-off.
fn retried_plan(harness: &Harness) -> RunPlan {
    let mut run_plan = live_plan(harness.run_id(), 1);
    run_plan.resources.retry_policy = RetryPolicy::new(
        NonZeroU32::new(3).unwrap(),
        &[Outcome::Errored],
        Backoff::new(NonZeroU32::MIN, NonZeroU32::MIN).unwrap(),
    )
    .unwrap();
    run_plan
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_the_app_asks_for_a_wait_retries_no_sooner_than_it_asked() {
    // Arrange
    let mut harness = Harness::new();
    let wait = jiff::SignedDuration::from_millis(300);
    let target = LiveTarget::new(&harness, Sealing::Marking, "hello", None)
        .failing_with(Some(RequestedWait::AtLeast(wait)));
    let run_plan = retried_plan(&harness);
    let started_at = std::time::Instant::now();

    // Act
    let events = run_live(target, &mut harness, run_plan).await.unwrap();

    // Assert
    let all: Vec<Outcome> = outcomes(&events).into_values().flatten().collect();
    assert_eq!(
        all,
        vec![Outcome::Errored; 3],
        "the first attempt and two retries"
    );
    assert!(
        started_at.elapsed() >= Duration::from_millis(600),
        "two retries waited 300 ms each: {:?}",
        started_at.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn execute_when_the_app_asks_for_a_wait_past_the_deadline_does_not_retry() {
    // Arrange
    let mut harness = Harness::new();
    let target = LiveTarget::new(&harness, Sealing::Marking, "hello", None).failing_with(Some(
        RequestedWait::PastDeadline {
            requested: jiff::SignedDuration::from_secs(3_600),
            remaining: jiff::SignedDuration::from_secs(60),
        },
    ));
    let run_plan = retried_plan(&harness);

    // Act
    let events = run_live(target, &mut harness, run_plan).await.unwrap();

    // Assert
    let all: Vec<Outcome> = outcomes(&events).into_values().flatten().collect();
    assert_eq!(all, vec![Outcome::Errored]);
    let lines = log_lines(&events);
    assert!(
        lines.iter().any(|line| line.starts_with("retry_refused: ")
            && line.contains("wait 3600s")
            && line.contains("60s left")),
        "{lines:?}"
    );
}
