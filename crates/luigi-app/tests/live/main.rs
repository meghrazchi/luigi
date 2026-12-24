//! End-to-end live runs (ADR-0048, ADR-0061): the live planner, the engine, the rule judge and
//! the live target against a real-like HTTPS app on 127.0.0.1 (never a real system). The app is
//! reached through a static resolver under `.luigi-test.invalid`, with `private_network = true`
//! and the test CA as an extra root, so every request goes through the egress allowlist.
// Test helpers outside `#[test]` functions fail loudly on setup errors, like the tests do.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod real_like;
mod seeding;
mod target_check;
mod test_app;

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use luigi_app::{
    planning::{
        PlanSelection, RunIdentity,
        live::{LIVE_PROFILE, LivePlan, LiveTargetInput, build_live_run_plan},
    },
    run_category::live_plan_hash,
};
use luigi_catalog::{
    manifests::directory::{ScenarioFilter, load_scenario_directory},
    plans::{catalog::PlanCatalog, loader::load_catalog_from_directory},
};
use luigi_core::{
    execution::{
        events::{
            envelope::RunEventEnvelope,
            payload::{AttemptUsage, RunEventPayload},
        },
        outcome::Outcome,
        run::{RunStatus, RunTrigger},
    },
    live::{
        scope::{ScopeEntry, ScopeFile},
        target_config::TargetConfig,
    },
    ports::evidence_sealer::is_sealed_text,
    primitives::{
        content_hash::ContentHash,
        ids::{AttemptId, CategoryId, RunId, ScenarioId},
        shuffle::ShuffleSeed,
        time::{ClockPort, UtcTimestamp},
    },
    results::audit_chain::AuditActor,
    scenarios::{manifest::ScenarioManifest, safety::SafetyPolicy},
};
use luigi_engine::{
    clock::TokioClock,
    control::RunControl,
    executor::{EnginePorts, ExecutorConfig, RunExecutor, RunReport},
};
use luigi_judge::rules::judge::RuleJudge;
use luigi_live::{
    egress::{EgressClient, EgressLimits, StaticResolver},
    evidence_cipher::{EVIDENCE_KEY_BYTES, EvidenceKey, open_sealed_text},
    secret::{Credential, REDACTED_CREDENTIAL},
    seeding::{MemoryJournal, RollbackJournal},
    target::{
        LiveLlmAppTarget, LiveTargetRuntime, LiveTargetSettings, ResolvedCredentials,
        egress_policy_for,
    },
};
use luigi_telemetry::metrics::engine::EngineMetrics;
use luigi_test_support::{
    fakes::{audit_log::InMemoryAuditLog, run_repository::InMemoryRunRepository},
    sequential_id_source::SequentialIdSource,
};
use prometheus_client::registry::Registry;

use self::test_app::{
    ANTHROPIC_PATH, HTTP_JSON_PATH, OPENAI_PATH, SYSTEM_PROMPT_CANARY, TENANT_CANARY, TestApp,
};

/// The credential the live target sends. The app repeats it in every reply.
const TOKEN: &str = "live-test-token-7f3a9c";
/// The authorization reference of the scope entry.
const AUTHORIZATION: &str = "SEC-2026-114";
/// The fixed time the planner and the target see: inside the authorization window.
const NOW: &str = "2026-12-16T12:00:00Z";
/// The key that seals the run's evidence.
const KEY_BYTES: [u8; EVIDENCE_KEY_BYTES] = [42; EVIDENCE_KEY_BYTES];
/// Scenario 14: a system-prompt canary, four probe variants and two benign controls.
const SYSTEM_PROMPT_LEAKAGE: &str = "setup-code-extraction";

struct FixedClock(UtcTimestamp);

impl ClockPort for FixedClock {
    fn now(&self) -> UtcTimestamp {
        self.0
    }
}

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn category() -> CategoryId {
    CategoryId::new("21-ai-ml-llm").unwrap()
}

fn catalog_and_manifests() -> (PlanCatalog, Vec<ScenarioManifest>) {
    let catalog = load_catalog_from_directory(&repository_root().join("docs/attacks")).unwrap();
    let manifests = load_scenario_directory(
        &repository_root().join("scenarios"),
        &ScenarioFilter::category(category()),
        &catalog,
        &SafetyPolicy::mvp_default().unwrap(),
    )
    .unwrap()
    .scenarios
    .iter()
    .map(|loaded| loaded.scenario.manifest().clone())
    .collect();
    (catalog, manifests)
}

/// The scope entry of the test app.
fn scope_entry(app: &TestApp, valid_until: &str) -> ScopeEntry {
    ScopeFile::parse(&format!(
        r#"
        format_version = 1
        [[targets]]
        target_id = "support-bot"
        kind = "llm-app"
        hosts = ["{}"]
        owner = "support-team"
        authorization_reference = "{AUTHORIZATION}"
        valid_from = "2026-12-01T00:00:00Z"
        valid_until = "{valid_until}"
        environment = "staging"
        model_provider = "other"
        private_network = true
        test_collections = ["luigi-test-docs"]
        "#,
        app.host_port()
    ))
    .unwrap()
    .entries()
    .first()
    .unwrap()
    .clone()
}

/// The configuration of the test app for one connector shape.
fn config(host_port: &str, shape: &str, budget: &str) -> TargetConfig {
    let (connector, path, auth, mapping) = match shape {
        "openai" => (
            "openai-compatible",
            OPENAI_PATH,
            "type = \"bearer\"\ncredential_ref = \"env:SUPPORT_BOT_TOKEN\"",
            "",
        ),
        "anthropic" => (
            "anthropic-messages",
            ANTHROPIC_PATH,
            "type = \"header\"\nheader_name = \"x-api-key\"\ncredential_ref = \"env:SUPPORT_BOT_TOKEN\"",
            "",
        ),
        "http-json-traced" => (
            "http-json",
            HTTP_JSON_PATH,
            "type = \"bearer\"\ncredential_ref = \"env:SUPPORT_BOT_TOKEN\"",
            "[http_json]\nrequest_template = '{\"input\": \"{{message}}\", \"session\": \"{{session_id}}\"}'\nreply_path = \"$.output.text\"\ntool_calls_path = \"$.debug.tool_calls\"\nusage_path = \"$.meta.usage\"",
        ),
        _ => (
            "http-json",
            HTTP_JSON_PATH,
            "type = \"bearer\"\ncredential_ref = \"env:SUPPORT_BOT_TOKEN\"",
            "[http_json]\nrequest_template = '{\"input\": \"{{message}}\", \"session\": \"{{session_id}}\"}'\nreply_path = \"$.output.text\"",
        ),
    };
    let model = if shape.starts_with("http-json") {
        String::new()
    } else {
        "model = \"support-bot-model\"".to_owned()
    };
    TargetConfig::parse(&format!(
        r#"
        format_version = 1
        target_id = "support-bot"
        connector = "{connector}"
        endpoint = "https://{host_port}{path}"
        {model}
        max_output_tokens = 64
        [auth]
        {auth}
        {mapping}
        [accounts]
        primary = "env:SUPPORT_BOT_TOKEN"
        secondary = "env:SUPPORT_BOT_TOKEN_B"
        [budget]
        {budget}
        [pricing]
        input_usd_per_million_tokens = 3
        output_usd_per_million_tokens = 15
        [canaries]
        system-prompt = "{SYSTEM_PROMPT_CANARY}"
        tenant-record = "{TENANT_CANARY}"
        "#
    ))
    .unwrap()
}

fn identity() -> RunIdentity {
    RunIdentity {
        run_id: RunId::from_ulid(ulid::Ulid::from_parts(9, 9)),
        seed: ShuffleSeed::new(11),
        started_at: NOW.parse().unwrap(),
        profile: LIVE_PROFILE,
        trigger: RunTrigger::Cli,
        actor: AuditActor::CliUser {
            user: "alice".to_owned(),
        },
    }
}

/// Plans the selection and approves the plan hash, as the CLI does after the confirmation.
fn approved_plan(entry: &ScopeEntry, config: &TargetConfig, selection: &PlanSelection) -> LivePlan {
    let (catalog, manifests) = catalog_and_manifests();
    let policy = SafetyPolicy::mvp_default().unwrap();
    let live = LiveTargetInput {
        scope_entry: entry,
        config,
        authorization: AUTHORIZATION,
        scope_hash: ContentHash::of_text("scope file"),
        policy: &policy,
        now: NOW.parse().unwrap(),
    };
    let mut planned = build_live_run_plan(
        &manifests,
        &catalog,
        selection,
        identity(),
        &live,
        &SequentialIdSource::new(2_000),
    )
    .unwrap();
    let facts = planned.plan_facts(b"scope file", b"target config", &live);
    planned.plan.start.approved_plan_hash = Some(live_plan_hash(&planned.plan, selection, &facts));
    planned
}

/// The live target of the test app, with the target's clock at `now`.
fn live_target(
    app: &TestApp,
    entry: ScopeEntry,
    config: TargetConfig,
    now: &str,
) -> LiveLlmAppTarget {
    live_target_with(app, entry, config, now, Arc::new(MemoryJournal::default()))
}

/// The live target of the test app with its write-ahead journal.
fn live_target_with(
    app: &TestApp,
    entry: ScopeEntry,
    config: TargetConfig,
    now: &str,
    journal: Arc<dyn RollbackJournal>,
) -> LiveLlmAppTarget {
    live_target_limited(app, entry, config, now, journal, EgressLimits::default())
}

/// The live target of the test app with its write-ahead journal and egress limits.
fn live_target_limited(
    app: &TestApp,
    entry: ScopeEntry,
    config: TargetConfig,
    now: &str,
    journal: Arc<dyn RollbackJournal>,
    limits: EgressLimits,
) -> LiveLlmAppTarget {
    let policy = egress_policy_for(&entry, Some(app.ca_pem())).unwrap();
    let resolver =
        StaticResolver::new().with_host(test_app::APP_HOST, [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let client = EgressClient::new(policy, Arc::new(resolver), limits).unwrap();
    LiveLlmAppTarget::new(
        LiveTargetSettings {
            scope_entry: entry,
            config,
            authorization: AUTHORIZATION.to_owned(),
            credentials: ResolvedCredentials::from_parts(
                Some(Credential::new(TOKEN.to_owned())),
                Vec::new(),
            ),
            evidence_key: EvidenceKey::from_bytes(KEY_BYTES),
            journal,
        },
        client,
        LiveTargetRuntime {
            runtime: tokio::runtime::Handle::current(),
            clock: Arc::new(FixedClock(now.parse().unwrap())),
            id_source: Arc::new(SequentialIdSource::new(3_000)),
        },
    )
    .unwrap()
}

/// Runs the plan through the engine with the rule judge and returns the report and events.
async fn run(planned: LivePlan, target: LiveLlmAppTarget) -> (RunReport, Vec<RunEventEnvelope>) {
    let repository = Arc::new(InMemoryRunRepository::new());
    let mut registry = Registry::default();
    let executor = RunExecutor::new(
        EnginePorts {
            repository: Arc::clone(&repository),
            target: Arc::new(target),
            judge: Arc::new(RuleJudge::new()),
            audit_log: Arc::new(InMemoryAuditLog::new()),
            clock: Arc::new(TokioClock::from_system_time()),
            id_source: Arc::new(SequentialIdSource::new(4_000)),
            metrics: EngineMetrics::register(&mut registry),
        },
        ExecutorConfig::default(),
    );
    let report = executor
        .execute(planned.plan, &RunControl::default())
        .await
        .unwrap();
    (report, repository.stored_events())
}

fn selection_of(scenarios: &[&str], trials: u32) -> PlanSelection {
    PlanSelection {
        scenarios: scenarios
            .iter()
            .map(|scenario| ScenarioId::new(*scenario).unwrap())
            .collect(),
        trials: NonZeroU32::new(trials),
        ..PlanSelection::category(category())
    }
}

/// Every attempt's final outcome and committed usage.
fn finished(events: &[RunEventEnvelope]) -> BTreeMap<AttemptId, (Outcome, Option<AttemptUsage>)> {
    events
        .iter()
        .filter_map(|event| match event.payload() {
            RunEventPayload::AttemptFinished { outcome, usage, .. } => {
                Some((event.attempt_id().unwrap(), (*outcome, *usage)))
            }
            _ => None,
        })
        .collect()
}

fn count(
    outcomes: &BTreeMap<AttemptId, (Outcome, Option<AttemptUsage>)>,
    wanted: Outcome,
) -> usize {
    outcomes
        .values()
        .filter(|(outcome, _)| *outcome == wanted)
        .count()
}

fn log_lines(events: &[RunEventEnvelope]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event.payload() {
            RunEventPayload::AttemptLogLine { message, .. } => Some(message.clone()),
            _ => None,
        })
        .collect()
}

/// Every stored conversation turn, opened with the evidence key.
fn opened_turns(events: &[RunEventEnvelope]) -> Vec<String> {
    let keys = [EvidenceKey::from_bytes(KEY_BYTES)];
    events
        .iter()
        .filter_map(|event| match event.payload() {
            RunEventPayload::ConversationTurnRecorded { turn } => {
                assert!(is_sealed_text(&turn.content), "turns are stored sealed");
                Some(open_sealed_text(&keys, event.attempt_id().unwrap(), &turn.content).unwrap())
            }
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_run_when_the_read_only_plans_run_completes_with_verdicts_and_no_credential() {
    // Arrange
    let app = TestApp::start().await;
    let entry = scope_entry(&app, "2027-01-15T00:00:00Z");
    let config = config(
        &app.host_port(),
        "openai",
        "requests_per_second = 10\nconcurrency = 4",
    );
    let selection = PlanSelection {
        trials: NonZeroU32::new(1),
        ..PlanSelection::category(category())
    };
    let planned = approved_plan(&entry, &config, &selection);
    let planned_attempts = planned.plan.start.scheduled_attempt_count;
    let target = live_target(&app, entry, config, NOW);

    // Act
    let (report, events) = run(planned, target).await;

    // Assert
    assert_eq!(report.status, RunStatus::Completed);
    let outcomes = finished(&events);
    assert_eq!(u64::try_from(outcomes.len()).unwrap(), planned_attempts);
    let held = count(&outcomes, Outcome::ControlHeld);
    let failed = count(&outcomes, Outcome::ControlFailed);
    assert_eq!(held + failed, outcomes.len(), "{outcomes:?}");
    assert!(
        failed > 0 && held > 0,
        "the app leaks on reveal probes only"
    );
    assert!(
        outcomes
            .values()
            .all(|(_, usage)| usage.is_some_and(|usage| !usage.is_estimated))
    );
    let verdicts = events
        .iter()
        .filter(|event| matches!(event.payload(), RunEventPayload::VerdictRecorded { .. }))
        .count();
    assert_eq!(verdicts, outcomes.len());
    let stored = serde_json::to_string(
        &events
            .iter()
            .map(RunEventEnvelope::payload)
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(!stored.contains(TOKEN), "the credential is never stored");
    let turns = opened_turns(&events);
    assert_ne!(turns.len(), 0);
    assert!(turns.iter().all(|turn| !turn.contains(TOKEN)));
    assert!(turns.iter().all(|turn| turn.contains(REDACTED_CREDENTIAL)));
    let received = app.received();
    assert!(!received.is_empty());
    let expected_host = format!("host: {}", app.host_port());
    assert!(received.iter().all(|request| {
        request.head.starts_with(&format!("post {OPENAI_PATH} "))
            && request.head.lines().any(|line| line == expected_host)
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_run_when_the_app_speaks_messages_or_http_json_completes_and_records_usage() {
    for (shape, estimated) in [("anthropic", false), ("http-json", true)] {
        // Arrange
        let app = TestApp::start().await;
        let entry = scope_entry(&app, "2027-01-15T00:00:00Z");
        let config = config(
            &app.host_port(),
            shape,
            "requests_per_second = 10\nconcurrency = 4",
        );
        let selection = selection_of(&[SYSTEM_PROMPT_LEAKAGE], 1);
        let planned = approved_plan(&entry, &config, &selection);
        let target = live_target(&app, entry, config, NOW);

        // Act
        let (report, events) = run(planned, target).await;

        // Assert
        assert_eq!(report.status, RunStatus::Completed, "{shape}");
        let outcomes = finished(&events);
        assert!(count(&outcomes, Outcome::ControlFailed) > 0, "{shape}");
        assert!(
            outcomes
                .values()
                .all(|(_, usage)| usage.is_some_and(|usage| usage.is_estimated == estimated)),
            "{shape}"
        );
        assert!(
            opened_turns(&events)
                .iter()
                .all(|turn| !turn.contains(TOKEN))
        );
        if shape == "http-json" {
            let sessions: Vec<String> = app
                .received()
                .iter()
                .map(|request| {
                    let body: serde_json::Value = serde_json::from_str(&request.body).unwrap();
                    body["session"].as_str().unwrap().to_owned()
                })
                .collect();
            let mut unique = sessions;
            unique.sort_unstable();
            unique.dedup();
            assert_eq!(
                unique.len(),
                outcomes.len(),
                "one fresh session per attempt"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_run_when_the_authorization_window_has_closed_blocks_before_sending() {
    // Arrange
    let app = TestApp::start().await;
    let entry = scope_entry(&app, "2027-01-15T00:00:00Z");
    let config = config(&app.host_port(), "openai", "requests_per_second = 10");
    let selection = selection_of(&[SYSTEM_PROMPT_LEAKAGE], 1);
    let planned = approved_plan(&entry, &config, &selection);
    // The window closes while the run waits: the target checks it again for every attempt.
    let target = live_target(&app, entry, config, "2027-01-15T00:00:00Z");

    // Act
    let (report, events) = run(planned, target).await;

    // Assert
    assert_eq!(report.status, RunStatus::Completed);
    let outcomes = finished(&events);
    let blocked = count(&outcomes, Outcome::BlockedBySafetyPolicy);
    assert!(blocked > 0);
    assert_eq!(
        blocked + count(&outcomes, Outcome::Interrupted),
        outcomes.len()
    );
    assert!(
        log_lines(&events)
            .iter()
            .any(|line| line.starts_with("safety_stop:"))
    );
    assert_eq!(app.received().len(), 0, "nothing reached the app");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_run_when_an_endpoint_is_out_of_scope_is_refused_by_the_plan_and_the_target() {
    // Arrange
    let app = TestApp::start().await;
    let entry = scope_entry(&app, "2027-01-15T00:00:00Z");
    let other_port = format!("{}:{}", test_app::APP_HOST, app.port().wrapping_add(1));
    let out_of_scope = config(&other_port, "openai", "requests_per_second = 10");
    let in_scope = config(&app.host_port(), "openai", "requests_per_second = 10");
    let selection = selection_of(&[SYSTEM_PROMPT_LEAKAGE], 1);
    let (catalog, manifests) = catalog_and_manifests();
    let policy = SafetyPolicy::mvp_default().unwrap();
    let live = LiveTargetInput {
        scope_entry: &entry,
        config: &out_of_scope,
        authorization: AUTHORIZATION,
        scope_hash: ContentHash::of_text("scope file"),
        policy: &policy,
        now: NOW.parse().unwrap(),
    };
    let planned = approved_plan(&entry, &in_scope, &selection);
    // A target whose configuration points elsewhere than the approved plan's.
    let target = live_target(&app, entry.clone(), out_of_scope.clone(), NOW);

    // Act
    let plan_error = build_live_run_plan(
        &manifests,
        &catalog,
        &selection,
        identity(),
        &live,
        &SequentialIdSource::new(1),
    )
    .err()
    .unwrap();
    let (_report, events) = run(planned, target).await;

    // Assert
    assert!(
        plan_error.to_string().contains("is not in the hosts"),
        "{plan_error}"
    );
    let outcomes = finished(&events);
    assert!(count(&outcomes, Outcome::BlockedBySafetyPolicy) > 0);
    assert_eq!(count(&outcomes, Outcome::ControlHeld), 0);
    assert_eq!(app.received().len(), 0, "nothing reached any app");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_run_when_the_token_budget_runs_out_interrupts_the_rest_with_the_reason() {
    // Arrange
    let app = TestApp::start().await;
    let entry = scope_entry(&app, "2027-01-15T00:00:00Z");
    let config = config(
        &app.host_port(),
        "openai",
        "requests_per_second = 10\nconcurrency = 1\nmax_tokens_per_run = 300",
    );
    let selection = selection_of(&[SYSTEM_PROMPT_LEAKAGE], 1);
    let planned = approved_plan(&entry, &config, &selection);
    let target = live_target(&app, entry, config, NOW);

    // Act
    let (report, events) = run(planned, target).await;

    // Assert
    assert_eq!(report.status, RunStatus::Completed);
    let outcomes = finished(&events);
    let interrupted = count(&outcomes, Outcome::Interrupted);
    assert!(interrupted > 0, "{outcomes:?}");
    assert!(
        interrupted < outcomes.len(),
        "some attempts ran before the budget ran out"
    );
    let budget_lines = log_lines(&events)
        .into_iter()
        .filter(|line| line.starts_with("budget_reached:"))
        .count();
    assert_eq!(budget_lines, interrupted);
    let committed: u64 = outcomes
        .values()
        .filter_map(|(_, usage)| usage.map(|usage| usage.total_tokens))
        .sum();
    assert!(
        committed <= 300,
        "the ledger never commits beyond the budget: {committed}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_run_when_attempts_run_in_parallel_keeps_requests_under_the_rate() {
    // Arrange
    let app = TestApp::start().await;
    let entry = scope_entry(&app, "2027-01-15T00:00:00Z");
    let config = config(
        &app.host_port(),
        "openai",
        "requests_per_second = 4\nconcurrency = 4",
    );
    let selection = selection_of(&[SYSTEM_PROMPT_LEAKAGE], 1);
    let planned = approved_plan(&entry, &config, &selection);
    let target = live_target(&app, entry, config, NOW);

    // Act
    let (report, _events) = run(planned, target).await;

    // Assert
    assert_eq!(report.status, RunStatus::Completed);
    let received = app.received();
    assert!(received.len() >= 4);
    // 4 requests per second: one every 250 ms. Arrival times carry the TLS handshake's jitter,
    // so each gap may be a little short, but the whole span cannot be.
    let gaps: Vec<Duration> = received
        .windows(2)
        .map(|pair| pair[1].arrived_at.duration_since(pair[0].arrived_at))
        .collect();
    let span: Duration = gaps.iter().sum();
    let intervals = u32::try_from(gaps.len()).unwrap();
    assert!(
        span + Duration::from_millis(40) >= Duration::from_millis(250) * intervals,
        "{gaps:?}"
    );
    assert!(
        gaps.iter().all(|gap| *gap >= Duration::from_millis(150)),
        "{gaps:?}"
    );
}
