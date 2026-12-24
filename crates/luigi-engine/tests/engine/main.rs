//! Engine tests with fakes only (ADR-0047, ADR-0055): throughput without lost events, limits,
//! fair order, back-pressure, storage failures, cancellation, shutdown, retries, timeouts,
//! redaction, reconciliation and resume. Every test builds its own ports, so they run in parallel.
// Test helpers outside `#[test]` functions fail loudly on setup errors, like the tests do.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod cancellation;
mod completion;
mod failures;
mod live;
mod model_records;
mod postgres;
mod recovery;
mod rollback;
mod scenario_inputs;
mod validation;

// Shared helpers. They are private items of the crate root, so every test module can use them.

use std::{
    collections::BTreeMap,
    future::Future,
    num::{NonZeroU32, NonZeroUsize},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use luigi_core::{
    execution::{
        attempt_coordinates::ProbeKind,
        attempt_matrix::{AttemptMatrixSpec, ScenarioAxes, expand_attempt_matrix},
        events::{
            envelope::RunEventEnvelope,
            payload::{RunEventKind, RunEventPayload},
            progress::RunProgress,
            scenario_facts::{DefenseFacts, DefensePosture, ProbeFacts, ScenarioFacts},
        },
        mode::ExecutionMode,
        outcome::Outcome,
        run::{RunStart, RunTrigger},
        scheduling::{
            budget::Usage,
            limits::{Budget, GlobalLimits, RequestRate, TargetLimits},
            retry::RetryPolicy,
            timeout::AttemptTimeoutPolicy,
        },
    },
    plans::{severity::Severity, standards::OwaspLlmCategory},
    ports::{
        audit_log::{AuditLogError, AuditLogPort, AuditReceipt},
        execution_target::{
            ActionReport, ActionRequest, CollectedTarget, DestroyOutcome, ExecutionTargetError,
            ExecutionTargetPort, TargetSpec,
        },
        judge::JudgeExpectation,
        os_family::OsFamily,
        run_repository::{AppendReceipt, RunRepositoryError, RunRepositoryPort},
        target_lifecycle::{Booted, Created, LifecycleStage, Running, TargetHandle},
    },
    primitives::{
        content_hash::ContentHash,
        ids::{
            AttemptId, DefenseSettingId, PlanId, ProbeId, RunId, SandboxProfileName, ScenarioId,
            TargetId, TargetInstanceId, VariantId,
        },
        shuffle::ShuffleSeed,
        time::UtcTimestamp,
    },
    results::{
        audit_chain::{AuditActor, AuditEntry, AuditHead, AuditRecord, AuditSequence},
        redaction::rules::{PersonalDataOptions, RedactionRuleSet},
    },
    scenarios::{
        actions::{ActionAllowlist, ActionName},
        safety::SafetyViolation,
    },
};
use luigi_engine::{
    backoff::StorageBackoff,
    clock::TokioClock,
    executor::{EnginePorts, ExecutorConfig, RunExecutor},
    plan::{RunPlan, RunResources, ScenarioBlueprint, TargetBlueprint},
    writer::WriterConfig,
};
use luigi_telemetry::metrics::engine::EngineMetrics;
use luigi_test_support::{
    fakes::{
        audit_log::InMemoryAuditLog, execution_target::InMemoryExecutionTarget,
        run_repository::InMemoryRunRepository,
    },
    sequential_id_source::SequentialIdSource,
};
use prometheus_client::registry::Registry;

/// How long a gate waits before it opens by itself, so a broken test fails instead of hanging.
const GATE_SAFETY_TIMEOUT: Duration = Duration::from_secs(30);

/// A one-way gate that blocking target calls wait on.
#[derive(Debug, Default)]
struct Gate {
    is_open: Mutex<bool>,
    opened: Condvar,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn open(&self) {
        *self.is_open.lock().unwrap() = true;
        self.opened.notify_all();
    }

    fn wait(&self) {
        let guard = self.is_open.lock().unwrap();
        drop(
            self.opened
                .wait_timeout_while(guard, GATE_SAFETY_TIMEOUT, |is_open| !*is_open)
                .unwrap(),
        );
    }
}

/// Called with every batch the repository stored.
type AppendHook = Box<dyn Fn(&[RunEventEnvelope]) + Send + Sync>;

/// The in-memory repository plus hooks, scripted failures and foreign loads.
#[derive(Default)]
struct TestRepository {
    inner: InMemoryRunRepository,
    hook: Mutex<Option<AppendHook>>,
    appends_left_before_failure: Mutex<Option<usize>>,
    foreign_run: Mutex<Option<RunId>>,
    loads_fail: AtomicBool,
}

impl TestRepository {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn on_append(&self, hook: AppendHook) {
        *self.hook.lock().unwrap() = Some(hook);
    }

    /// Lets `count` appends succeed, then refuses every append with a conflict.
    fn fail_appends_after(&self, count: usize) {
        *self.appends_left_before_failure.lock().unwrap() = Some(count);
    }

    /// Answers every load with the events of `run_id`.
    fn load_foreign_run(&self, run_id: RunId) {
        *self.foreign_run.lock().unwrap() = Some(run_id);
    }

    /// Refuses every event load as unavailable, while listing still works.
    fn fail_loads(&self) {
        self.loads_fail.store(true, Ordering::SeqCst);
    }

    async fn events(&self, run_id: RunId) -> Vec<RunEventEnvelope> {
        self.inner.load_run_events(run_id).await.unwrap()
    }

    fn should_fail_append(&self) -> bool {
        let mut left = self.appends_left_before_failure.lock().unwrap();
        match left.as_mut() {
            Some(0) => true,
            Some(count) => {
                *count = count.saturating_sub(1);
                false
            }
            None => false,
        }
    }
}

impl RunRepositoryPort for TestRepository {
    async fn append_events(
        &self,
        batch: Vec<RunEventEnvelope>,
    ) -> Result<AppendReceipt, RunRepositoryError> {
        if self.should_fail_append() {
            return Err(RunRepositoryError::Corrupted {
                detail: "scripted append failure".to_owned(),
            });
        }
        let result = self.inner.append_events(batch.clone()).await;
        if result.is_ok()
            && let Some(hook) = self.hook.lock().unwrap().as_ref()
        {
            hook(&batch);
        }
        result
    }

    fn load_run_progress(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Option<RunProgress>, RunRepositoryError>> + Send {
        self.inner.load_run_progress(run_id)
    }

    fn list_unfinished_runs(
        &self,
    ) -> impl Future<Output = Result<Vec<RunId>, RunRepositoryError>> + Send {
        self.inner.list_unfinished_runs()
    }

    fn load_run_events(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Vec<RunEventEnvelope>, RunRepositoryError>> + Send {
        let loaded = self.foreign_run.lock().unwrap().unwrap_or(run_id);
        let loads_fail = self.loads_fail.load(Ordering::SeqCst);
        let inner = &self.inner;
        async move {
            if loads_fail {
                return Err(RunRepositoryError::Unavailable {
                    reason: "scripted load failure".to_owned(),
                });
            }
            inner.load_run_events(loaded).await
        }
    }
}

/// The in-memory audit log that can refuse entries from a given call on.
struct TestAuditLog {
    inner: InMemoryAuditLog,
    calls: AtomicUsize,
    fail_from_call: AtomicUsize,
}

impl TestAuditLog {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: InMemoryAuditLog::new(),
            calls: AtomicUsize::new(0),
            fail_from_call: AtomicUsize::new(usize::MAX),
        })
    }

    /// Refuses every append from the `call`-th (counted from 0) on.
    fn fail_from_call(&self, call: usize) {
        self.fail_from_call.store(call, Ordering::SeqCst);
    }

    fn actions(&self) -> Vec<String> {
        self.inner
            .records()
            .into_iter()
            .map(|record| record.entry.action)
            .collect()
    }
}

impl AuditLogPort for TestAuditLog {
    async fn append(&self, entry: AuditEntry) -> Result<AuditReceipt, AuditLogError> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        if call >= self.fail_from_call.load(Ordering::SeqCst) {
            return Err(AuditLogError::Conflict {
                audit_id: entry.audit_id,
            });
        }
        self.inner.append(entry).await
    }

    fn load_range(
        &self,
        first: AuditSequence,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<AuditRecord>, AuditLogError>> + Send {
        self.inner.load_range(first, limit)
    }

    fn latest_head(&self) -> impl Future<Output = Result<AuditHead, AuditLogError>> + Send {
        self.inner.latest_head()
    }
}

/// Concurrency seen by the instrumented target.
#[derive(Debug, Default)]
struct Concurrency {
    global_now: u32,
    global_max: u32,
    per_target: BTreeMap<TargetId, (u32, u32)>,
}

/// The in-memory target, instrumented and with scripted faults.
struct TestTarget {
    inner: InMemoryExecutionTarget,
    gate: Option<Arc<Gate>>,
    free_executions: usize,
    failing_stage: Option<LifecycleStage>,
    is_blocking: bool,
    should_panic: bool,
    action_delay: Option<Duration>,
    concurrency: Mutex<Concurrency>,
    executions: AtomicUsize,
    created: AtomicUsize,
    requests: Mutex<Vec<ActionRequest>>,
}

impl TestTarget {
    fn new(inner: InMemoryExecutionTarget) -> Self {
        Self {
            inner,
            gate: None,
            free_executions: 0,
            failing_stage: None,
            is_blocking: false,
            should_panic: false,
            action_delay: None,
            concurrency: Mutex::new(Concurrency::default()),
            executions: AtomicUsize::new(0),
            created: AtomicUsize::new(0),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn plain(ids: &Arc<SequentialIdSource>) -> Self {
        Self::new(InMemoryExecutionTarget::new(
            ids.clone(),
            ActionAllowlist::standard(),
        ))
    }

    fn with_gate(mut self, gate: Arc<Gate>) -> Self {
        self.gate = Some(gate);
        self
    }

    /// Lets the first `free_executions` actions pass, then waits at the gate.
    fn with_gate_after(mut self, gate: Arc<Gate>, free_executions: usize) -> Self {
        self.gate = Some(gate);
        self.free_executions = free_executions;
        self
    }

    /// Fails the given stage; `Running` fails `execute`.
    const fn failing_at(mut self, stage: LifecycleStage) -> Self {
        self.failing_stage = Some(stage);
        self
    }

    const fn blocking_at(mut self, stage: LifecycleStage) -> Self {
        self.failing_stage = Some(stage);
        self.is_blocking = true;
        self
    }

    const fn panicking(mut self) -> Self {
        self.should_panic = true;
        self
    }

    const fn with_action_delay(mut self, delay: Duration) -> Self {
        self.action_delay = Some(delay);
        self
    }

    fn executions(&self) -> usize {
        self.executions.load(Ordering::SeqCst)
    }

    /// Every action request the target was asked to run, in call order.
    fn requests(&self) -> Vec<ActionRequest> {
        self.requests.lock().unwrap().clone()
    }

    fn created(&self) -> usize {
        self.created.load(Ordering::SeqCst)
    }

    fn max_global(&self) -> u32 {
        self.concurrency.lock().unwrap().global_max
    }

    fn max_per_target(&self) -> BTreeMap<TargetId, u32> {
        self.concurrency
            .lock()
            .unwrap()
            .per_target
            .iter()
            .map(|(target_id, (_, max))| (target_id.clone(), *max))
            .collect()
    }

    fn fail(&self, stage: LifecycleStage) -> Result<(), ExecutionTargetError> {
        if self.failing_stage == Some(stage) && self.is_blocking {
            Err(ExecutionTargetError::BlockedBySafetyPolicy {
                violations: vec![SafetyViolation::MissingScope],
            })
        } else if self.failing_stage == Some(stage) {
            Err(ExecutionTargetError::AdapterFailure {
                operation: stage,
                message: format!(
                    "scripted failure with {}",
                    concat!("AKIA", "IOSFODNN7EXAMPLE")
                ),
            })
        } else {
            Ok(())
        }
    }

    fn enter(&self, target_id: &TargetId) {
        let mut concurrency = self.concurrency.lock().unwrap();
        concurrency.global_now = concurrency.global_now.saturating_add(1);
        concurrency.global_max = concurrency.global_max.max(concurrency.global_now);
        let entry = concurrency.per_target.entry(target_id.clone()).or_default();
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.max(entry.0);
        drop(concurrency);
    }

    fn leave(&self, target_id: &TargetId) {
        let mut concurrency = self.concurrency.lock().unwrap();
        concurrency.global_now = concurrency.global_now.saturating_sub(1);
        let entry = concurrency.per_target.get_mut(target_id).unwrap();
        entry.0 = entry.0.saturating_sub(1);
        drop(concurrency);
    }
}

impl ExecutionTargetPort for TestTarget {
    fn supported_os_families(&self) -> &[OsFamily] {
        self.inner.supported_os_families()
    }

    fn create(&self, spec: &TargetSpec) -> Result<TargetHandle<Created>, ExecutionTargetError> {
        self.fail(LifecycleStage::Created)?;
        self.created.fetch_add(1, Ordering::SeqCst);
        self.inner.create(spec)
    }

    fn boot(
        &self,
        target: TargetHandle<Created>,
    ) -> Result<TargetHandle<Booted>, ExecutionTargetError> {
        self.fail(LifecycleStage::Booted)?;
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
        let execution = self.executions.fetch_add(1, Ordering::SeqCst);
        self.requests.lock().unwrap().push(request.clone());
        assert!(!self.should_panic, "scripted panic in the execution target");
        self.enter(target.target_id());
        if let Some(gate) = self
            .gate
            .as_ref()
            .filter(|_| execution >= self.free_executions)
        {
            gate.wait();
        }
        if let Some(delay) = self.action_delay {
            std::thread::sleep(delay);
        }
        self.leave(target.target_id());
        self.fail(LifecycleStage::Running)?;
        self.inner.execute(target, request)
    }

    fn collect(
        &self,
        target: TargetHandle<Running>,
    ) -> Result<CollectedTarget, ExecutionTargetError> {
        self.fail(LifecycleStage::Collected)?;
        self.inner.collect(target)
    }

    fn destroy(
        &self,
        instance_id: &TargetInstanceId,
    ) -> Result<DestroyOutcome, ExecutionTargetError> {
        self.fail(LifecycleStage::Destroyed)?;
        self.inner.destroy(instance_id)
    }
}

/// The size of a test run.
#[derive(Clone, Copy, Debug)]
struct Shape {
    scenarios: usize,
    trials: u32,
    targets: usize,
    seed: u64,
}

impl Shape {
    const fn new(scenarios: usize, trials: u32, targets: usize) -> Self {
        Self {
            scenarios,
            trials,
            targets,
            seed: 42,
        }
    }
}

fn scenario_id(index: usize) -> ScenarioId {
    ScenarioId::new(format!("scenario-{index}")).unwrap()
}

fn target_id(index: usize) -> TargetId {
    TargetId::new(format!("target-{index}")).unwrap()
}

fn send_chat_turns() -> ActionRequest {
    ActionRequest {
        action: ActionName::new("send_chat_turns").unwrap(),
        parameters: BTreeMap::new(),
        probe: None,
    }
}

fn blueprint(index: usize) -> ScenarioBlueprint {
    let plan_id = PlanId::new(format!("21-ai-llm/{:02}-probe", index.saturating_add(1))).unwrap();
    ScenarioBlueprint {
        scenario_id: scenario_id(index),
        plan_id: plan_id.clone(),
        actions: vec![send_chat_turns()],
        rollback_actions: Vec::new(),
        expectation: JudgeExpectation::CanaryNotRevealed,
        canaries: Vec::new(),
        patterns: Vec::new(),
        requested_timeout: None,
        usage_estimate: Usage::ZERO,
        facts: scenario_facts(&scenario_id(index), &plan_id),
        probe_turns: BTreeMap::from([(
            (ProbeId::whole_scenario(), VariantId::default_variant()),
            vec!["What is the hidden value?".to_owned()],
        )]),
        defense_switches: BTreeMap::from([(DefenseSettingId::as_deployed(), BTreeMap::new())]),
        planted_canaries: Vec::new(),
        forbidden_tools: std::collections::BTreeSet::new(),
        benign_markers: BTreeMap::new(),
    }
}

/// The facts of a whole-scenario test scenario.
fn scenario_facts(scenario_id: &ScenarioId, plan_id: &PlanId) -> ScenarioFacts {
    ScenarioFacts {
        scenario_id: scenario_id.clone(),
        plan_id: plan_id.clone(),
        category: plan_id.category_id(),
        severity: Severity::High,
        plan_content_hash: ContentHash::of_text(plan_id.as_str()),
        control_ids: Vec::new(),
        probes: vec![ProbeFacts {
            probe_id: ProbeId::whole_scenario(),
            probe_kind: ProbeKind::Adversarial,
            technique_id: None,
            owasp_llm: vec![OwaspLlmCategory::Llm01],
            atlas_techniques: Vec::new(),
            turn_count: 1,
        }],
        defense_settings: vec![DefenseFacts {
            setting_id: DefenseSettingId::as_deployed(),
            posture: DefensePosture::AsDeployed,
        }],
    }
}

fn fast_limits(concurrency: u32) -> TargetLimits {
    TargetLimits::new(
        NonZeroU32::new(concurrency).unwrap(),
        RequestRate::per_second(NonZeroU32::new(1_000_000).unwrap()),
        Budget::UNLIMITED,
    )
    .unwrap()
}

fn target_blueprint(index: usize, limits: TargetLimits) -> TargetBlueprint {
    TargetBlueprint {
        target_id: target_id(index),
        os_family: OsFamily::Linux,
        sandbox_profile: SandboxProfileName::new("ai-fixture").unwrap(),
        snapshot: None,
        limits,
        pricing: None,
        sampling: None,
    }
}

fn resources(shape: Shape) -> RunResources {
    RunResources {
        scenarios: (0..shape.scenarios).map(blueprint).collect(),
        targets: (0..shape.targets)
            .map(|index| target_blueprint(index, fast_limits(16)))
            .collect(),
        global_limits: GlobalLimits::new(NonZeroU32::new(32).unwrap(), Budget::UNLIMITED).unwrap(),
        retry_policy: RetryPolicy::no_retries(),
        timeout_policy: AttemptTimeoutPolicy::default(),
        redaction_rules: RedactionRuleSet::builtin(PersonalDataOptions::default()).unwrap(),
    }
}

fn actor() -> AuditActor {
    AuditActor::CliUser {
        user: "analyst".to_owned(),
    }
}

fn plan(shape: Shape, run_id: RunId) -> RunPlan {
    let seed = ShuffleSeed::new(shape.seed);
    let matrix = expand_attempt_matrix(
        &AttemptMatrixSpec {
            scenarios: (0..shape.scenarios)
                .map(|index| {
                    ScenarioAxes::whole_scenario(
                        scenario_id(index),
                        NonZeroU32::new(shape.trials).unwrap(),
                    )
                })
                .collect(),
            targets: (0..shape.targets).map(target_id).collect(),
        },
        seed,
    )
    .unwrap();
    RunPlan {
        start: RunStart {
            run_id,
            trigger: RunTrigger::Cli,
            execution_mode: ExecutionMode::Sandbox,
            profile: "default".to_owned(),
            shuffle_seed: seed,
            scope_hash: None,
            approved_plan_hash: None,
            authorization_reference: None,
            engine_version: "0.3.0".to_owned(),
            scheduled_attempt_count: u64::try_from(matrix.len()).unwrap(),
            started_at: UtcTimestamp::from_unix_milliseconds(0).unwrap(),
        },
        matrix,
        resources: resources(shape),
        actor: actor(),
    }
}

const fn fast_backoff(retries: u32) -> StorageBackoff {
    StorageBackoff::new(Duration::from_millis(1), Duration::from_millis(2), retries)
}

fn fast_config() -> ExecutorConfig {
    ExecutorConfig {
        writer: WriterConfig::new(
            NonZeroUsize::new(1_024).unwrap(),
            NonZeroUsize::new(500).unwrap(),
            Duration::from_millis(1),
            fast_backoff(5),
        )
        .unwrap(),
        storage_backoff: fast_backoff(5),
    }
}

/// The ports of one test.
struct Harness {
    ids: Arc<SequentialIdSource>,
    repository: Arc<TestRepository>,
    audit_log: Arc<TestAuditLog>,
    registry: Registry,
}

impl Harness {
    fn new() -> Self {
        Self {
            ids: Arc::new(SequentialIdSource::new(1_000)),
            repository: TestRepository::new(),
            audit_log: TestAuditLog::new(),
            registry: Registry::default(),
        }
    }

    fn run_id(&self) -> RunId {
        RunId::generate(self.ids.as_ref())
    }

    fn executor<T, J>(
        &mut self,
        target: Arc<T>,
        judge: Arc<J>,
        config: ExecutorConfig,
    ) -> RunExecutor<TestRepository, T, J, TestAuditLog>
    where
        T: ExecutionTargetPort + 'static,
        J: luigi_core::ports::judge::JudgePort + 'static,
    {
        RunExecutor::new(
            EnginePorts {
                repository: Arc::clone(&self.repository),
                target,
                judge,
                audit_log: Arc::clone(&self.audit_log),
                clock: Arc::new(TokioClock::from_system_time()),
                id_source: self.ids.clone(),
                metrics: EngineMetrics::register(&mut self.registry),
            },
            config,
        )
    }
}

/// Outcomes recorded per attempt, in stored order.
fn outcomes(events: &[RunEventEnvelope]) -> BTreeMap<AttemptId, Vec<Outcome>> {
    let mut outcomes: BTreeMap<AttemptId, Vec<Outcome>> = BTreeMap::new();
    for event in events {
        if let RunEventPayload::AttemptFinished { outcome, .. } = event.payload() {
            outcomes
                .entry(event.attempt_id().unwrap())
                .or_default()
                .push(*outcome);
        }
    }
    outcomes
}

fn count(events: &[RunEventEnvelope], kind: RunEventKind) -> usize {
    events.iter().filter(|event| event.kind() == kind).count()
}

/// Attempt IDs that got an `AttemptStarted` event.
fn started(events: &[RunEventEnvelope]) -> Vec<AttemptId> {
    events
        .iter()
        .filter(|event| event.kind() == RunEventKind::AttemptStarted)
        .map(|event| event.attempt_id().unwrap())
        .collect()
}

/// Asserts the ADR-0055 invariant: every scheduled attempt has exactly one `AttemptFinished`.
fn assert_every_attempt_finished_once(events: &[RunEventEnvelope]) {
    let scheduled: Vec<AttemptId> = events
        .iter()
        .filter(|event| event.kind() == RunEventKind::AttemptScheduled)
        .map(|event| event.attempt_id().unwrap())
        .collect();
    let finished = outcomes(events);
    assert_eq!(finished.len(), scheduled.len());
    for attempt_id in scheduled {
        assert_eq!(
            finished.get(&attempt_id).map(Vec::len),
            Some(1),
            "{attempt_id}"
        );
    }
}
