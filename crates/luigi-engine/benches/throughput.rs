//! Throughput benchmarks for the run executor and the event writer.
//!
//! - `executor/attempts`: whole sandbox runs of 1,000 attempts through the executor with in-memory
//!   fakes, reported as attempts per second.
//! - `writer/batch`: the latency of emitting and flushing one batch of events through the writer.
//!
//! Run with `cargo bench -p luigi-engine --bench throughput`. There is no regression gate yet.

// Benchmark setup fails loudly, like a test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    collections::BTreeMap,
    hint::black_box,
    num::{NonZeroU32, NonZeroUsize},
    sync::Arc,
    time::Duration,
};

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use luigi_core::{
    execution::{
        attempt_coordinates::ProbeKind,
        attempt_matrix::{AttemptMatrixSpec, ScenarioAxes, expand_attempt_matrix},
        events::{
            payload::{LogLevel, RunEventPayload},
            scenario_facts::{DefenseFacts, DefensePosture, ProbeFacts, ScenarioFacts},
        },
        mode::ExecutionMode,
        run::{RunStart, RunStatus, RunTrigger},
        scheduling::{
            budget::Usage,
            limits::{Budget, GlobalLimits, RequestRate, TargetLimits},
            retry::RetryPolicy,
            timeout::AttemptTimeoutPolicy,
        },
    },
    plans::{severity::Severity, standards::OwaspLlmCategory},
    ports::{execution_target::ActionRequest, judge::JudgeExpectation, os_family::OsFamily},
    primitives::{
        content_hash::ContentHash,
        ids::{
            AttemptId, DefenseSettingId, PlanId, ProbeId, RunId, SandboxProfileName, ScenarioId,
            TargetId, VariantId,
        },
        shuffle::ShuffleSeed,
        time::UtcTimestamp,
    },
    results::{
        audit_chain::AuditActor,
        redaction::rules::{PersonalDataOptions, RedactionRuleSet},
    },
    scenarios::actions::{ActionAllowlist, ActionName},
};
use luigi_engine::{
    clock::TokioClock,
    control::RunControl,
    executor::{EnginePorts, ExecutorConfig, RunExecutor},
    plan::{RunPlan, RunResources, ScenarioBlueprint, TargetBlueprint},
    writer::{EventStamps, EventWriter, WriterConfig, WriterStart},
};
use luigi_telemetry::metrics::engine::EngineMetrics;
use luigi_test_support::{
    fakes::{
        audit_log::InMemoryAuditLog, execution_target::InMemoryExecutionTarget,
        judge::ScriptedJudge, run_repository::InMemoryRunRepository,
    },
    sequential_id_source::SequentialIdSource,
};
use prometheus_client::registry::Registry;

const SCENARIOS: usize = 10;
const TRIALS: u32 = 25;
const TARGETS: usize = 4;
const ATTEMPTS: u64 = 1_000;
const WRITER_BATCH: u64 = 1_000;

fn scenario_id(index: usize) -> ScenarioId {
    ScenarioId::new(format!("scenario-{index}")).unwrap()
}

fn target_id(index: usize) -> TargetId {
    TargetId::new(format!("target-{index}")).unwrap()
}

fn blueprint(index: usize) -> ScenarioBlueprint {
    let plan_id = PlanId::new(format!("21-ai-llm/{:02}-probe", index.saturating_add(1))).unwrap();
    ScenarioBlueprint {
        scenario_id: scenario_id(index),
        plan_id: plan_id.clone(),
        actions: vec![ActionRequest {
            action: ActionName::new("send_chat_turns").unwrap(),
            parameters: BTreeMap::new(),
            probe: None,
        }],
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

fn target_blueprint(index: usize) -> TargetBlueprint {
    TargetBlueprint {
        target_id: target_id(index),
        os_family: OsFamily::Linux,
        sandbox_profile: SandboxProfileName::new("ai-fixture").unwrap(),
        snapshot: None,
        limits: TargetLimits::new(
            NonZeroU32::new(16).unwrap(),
            RequestRate::per_second(NonZeroU32::new(1_000_000).unwrap()),
            Budget::UNLIMITED,
        )
        .unwrap(),
        pricing: None,
        sampling: None,
    }
}

fn plan(run_id: RunId) -> RunPlan {
    let seed = ShuffleSeed::new(42);
    let matrix = expand_attempt_matrix(
        &AttemptMatrixSpec {
            scenarios: (0..SCENARIOS)
                .map(|index| {
                    ScenarioAxes::whole_scenario(
                        scenario_id(index),
                        NonZeroU32::new(TRIALS).unwrap(),
                    )
                })
                .collect(),
            targets: (0..TARGETS).map(target_id).collect(),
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
            engine_version: env!("CARGO_PKG_VERSION").to_owned(),
            scheduled_attempt_count: u64::try_from(matrix.len()).unwrap(),
            started_at: UtcTimestamp::from_unix_milliseconds(0).unwrap(),
        },
        matrix,
        resources: RunResources {
            scenarios: (0..SCENARIOS).map(blueprint).collect(),
            targets: (0..TARGETS).map(target_blueprint).collect(),
            global_limits: GlobalLimits::new(NonZeroU32::new(64).unwrap(), Budget::UNLIMITED)
                .unwrap(),
            retry_policy: RetryPolicy::no_retries(),
            timeout_policy: AttemptTimeoutPolicy::default(),
            redaction_rules: RedactionRuleSet::builtin(PersonalDataOptions::default()).unwrap(),
        },
        actor: AuditActor::CliUser {
            user: "bench".to_owned(),
        },
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn executor_attempts(criterion: &mut Criterion) {
    let runtime = runtime();
    let mut group = criterion.benchmark_group("executor");
    group.throughput(Throughput::Elements(ATTEMPTS));
    group.sample_size(20);
    group.bench_function("attempts", |bencher| {
        bencher.iter_batched(
            || {
                let ids = Arc::new(SequentialIdSource::new(1));
                let executor = RunExecutor::new(
                    EnginePorts {
                        repository: Arc::new(InMemoryRunRepository::new()),
                        target: Arc::new(InMemoryExecutionTarget::new(
                            ids.clone(),
                            ActionAllowlist::standard(),
                        )),
                        judge: Arc::new(ScriptedJudge::new()),
                        audit_log: Arc::new(InMemoryAuditLog::new()),
                        clock: Arc::new(TokioClock::from_system_time()),
                        id_source: ids.clone(),
                        metrics: EngineMetrics::register(&mut Registry::default()),
                    },
                    ExecutorConfig::default(),
                );
                (executor, plan(RunId::generate(ids.as_ref())))
            },
            |(executor, plan)| {
                let report = runtime
                    .block_on(executor.execute(plan, &RunControl::default()))
                    .unwrap();
                assert_eq!(report.status, RunStatus::Completed);
                black_box(report)
            },
            BatchSize::PerIteration,
        );
    });
    group.finish();
}

fn writer_batch(criterion: &mut Criterion) {
    let runtime = runtime();
    let mut group = criterion.benchmark_group("writer");
    group.throughput(Throughput::Elements(WRITER_BATCH));
    group.bench_function("batch", |bencher| {
        bencher.iter_batched(
            || {
                let ids = Arc::new(SequentialIdSource::new(1));
                let run_id = RunId::generate(ids.as_ref());
                let config = WriterConfig::new(
                    NonZeroUsize::new(8_192).unwrap(),
                    NonZeroUsize::new(1_000).unwrap(),
                    Duration::from_millis(5),
                    luigi_engine::backoff::StorageBackoff::DEFAULT,
                )
                .unwrap();
                (ids, run_id, config)
            },
            |(ids_for_events, run_id, config)| {
                runtime.block_on(async move {
                    let writer = EventWriter::spawn(
                        Arc::new(InMemoryRunRepository::new()),
                        WriterStart::new_run(run_id),
                        config,
                        EventStamps {
                            id_source: ids_for_events.clone(),
                            clock: Arc::new(TokioClock::from_system_time()),
                        },
                        EngineMetrics::register(&mut Registry::default()),
                    );
                    let handle = writer.handle();
                    let attempt_id = Some(AttemptId::generate(ids_for_events.as_ref()));
                    for line in 0..WRITER_BATCH {
                        handle
                            .emit(
                                attempt_id,
                                RunEventPayload::AttemptLogLine {
                                    level: LogLevel::Info,
                                    message: format!("line {line}"),
                                },
                            )
                            .await;
                    }
                    let flushed = handle.flush().await.unwrap();
                    assert_eq!(flushed.persisted_events, WRITER_BATCH);
                    black_box(writer.finish().await.unwrap())
                })
            },
            BatchSize::PerIteration,
        );
    });
    group.finish();
}

criterion_group!(benches, executor_attempts, writer_batch);
criterion_main!(benches);
