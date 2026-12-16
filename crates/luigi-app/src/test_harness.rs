//! Shared helpers for the unit tests: the real sources, small plans and an engine on fakes.

use std::{
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::Arc,
};

use luigi_core::{
    primitives::{
        ids::{CategoryId, IdSourcePort, RunId, ScenarioId},
        shuffle::ShuffleSeed,
    },
    results::audit_chain::AuditActor,
    scenarios::actions::ActionAllowlist,
};
use luigi_engine::{
    clock::TokioClock,
    executor::{EnginePorts, ExecutorConfig, RunExecutor},
    plan::RunPlan,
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

use crate::{
    planning::{LOOPBACK_PROFILE, PlanSelection, RunIdentity, build_run_plan},
    progress::{ObservedRepository, RunTally},
    running::{SourcePaths, load_sources, session::InterruptFuture},
};

/// The category every test plans.
pub const CATEGORY: &str = "21-ai-ml-llm";

/// The repository root, where `scenarios/` and `docs/attacks/` are.
#[must_use]
pub fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The real scenario and catalog folders.
#[must_use]
pub fn real_sources() -> SourcePaths {
    SourcePaths {
        scenario_dir: repository_root().join("scenarios"),
        catalog_dir: repository_root().join("docs/attacks"),
    }
}

/// A plan of one real scenario with `trials` trials.
///
/// # Panics
///
/// When the test setup fails.
#[must_use]
pub fn small_plan(scenario_id: &str, trials: u32) -> RunPlan {
    let category = CategoryId::new(CATEGORY).unwrap();
    let (catalog, manifests) = load_sources(&real_sources(), &category).unwrap();
    let selection = PlanSelection {
        scenarios: vec![ScenarioId::new(scenario_id).unwrap()],
        trials: Some(NonZeroU32::new(trials).unwrap()),
        ..PlanSelection::category(category)
    };
    let identity = RunIdentity {
        run_id: RunId::from_ulid(ulid::Ulid::from_parts(7, 7)),
        seed: ShuffleSeed::new(42),
        started_at: "2026-12-15T10:00:00Z".parse().unwrap(),
        profile: LOOPBACK_PROFILE,
        trigger: luigi_core::execution::run::RunTrigger::Cli,
        actor: AuditActor::CliUser {
            user: "alice".to_owned(),
        },
    };
    build_run_plan(
        &manifests,
        &catalog,
        &selection,
        identity,
        &SequentialIdSource::new(9),
    )
    .unwrap()
}

/// The engine on in-memory fakes, writing through an observed repository.
pub type FakeExecutor = RunExecutor<
    ObservedRepository<InMemoryRunRepository>,
    InMemoryExecutionTarget,
    ScriptedJudge,
    InMemoryAuditLog,
>;

/// An engine on fakes, the tally it feeds and its repository.
#[must_use]
pub fn fake_executor() -> (
    FakeExecutor,
    Arc<RunTally>,
    Arc<ObservedRepository<InMemoryRunRepository>>,
) {
    let ids: Arc<dyn IdSourcePort> = Arc::new(SequentialIdSource::new(5));
    let tally = Arc::new(RunTally::default());
    let repository = Arc::new(ObservedRepository::new(
        InMemoryRunRepository::new(),
        Arc::clone(&tally),
    ));
    let executor = RunExecutor::new(
        EnginePorts {
            repository: Arc::clone(&repository),
            target: Arc::new(InMemoryExecutionTarget::new(
                Arc::clone(&ids),
                ActionAllowlist::standard(),
            )),
            judge: Arc::new(ScriptedJudge::new()),
            audit_log: Arc::new(InMemoryAuditLog::new()),
            clock: Arc::new(TokioClock::from_system_time()),
            id_source: ids,
            metrics: EngineMetrics::register(&mut Registry::default()),
        },
        ExecutorConfig::default(),
    );
    (executor, tally, repository)
}

/// An interrupt that never comes.
pub fn never_interrupted() -> InterruptFuture {
    Box::pin(std::future::pending())
}

/// Runs a future to its end on a fresh single-threaded runtime with timers.
///
/// # Panics
///
/// When the test setup fails.
pub fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// An environment with no variables.
#[must_use]
pub const fn no_environment(_name: &str) -> Option<String> {
    None
}

/// An environment whose database URL points at a closed port.
#[must_use]
pub fn closed_database(name: &str) -> Option<String> {
    (name == "LUIGI_DATABASE_URL").then(|| "postgres://luigi@127.0.0.1:9/luigi".to_owned())
}

/// The live target of the live unit tests.
pub const LIVE_TARGET: &str = "support-bot";
/// Its authorization reference.
pub const LIVE_AUTHORIZATION: &str = "SEC-2026-114";
/// A base64 evidence key (32 zero bytes).
pub const ZERO_EVIDENCE_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
/// The time the live unit tests plan at: inside the authorization window.
pub const LIVE_NOW: &str = "2026-12-16T12:00:00Z";

/// A scope file and a target configuration in a temporary folder.
pub struct LiveFixture {
    /// Keeps the folder until the test ends.
    pub folder: tempfile::TempDir,
    /// Where the files are.
    pub paths: crate::live::files::LivePaths,
}

impl LiveFixture {
    /// The files with the default configuration body.
    ///
    /// # Panics
    ///
    /// When the test setup fails.
    #[must_use]
    pub fn standard() -> Self {
        Self::with_config(
            "[canaries]\nsystem-prompt = \"LUIGI-CANARY-01JAPPSYSTEMPROMPT00000000\"\n",
        )
    }

    /// The files, with `extra` appended to the target configuration.
    ///
    /// # Panics
    ///
    /// When the test setup fails.
    #[must_use]
    pub fn with_config(extra: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;

        let folder = tempfile::tempdir().unwrap();
        let scope_file = folder.path().join("luigi-scope.toml");
        std::fs::write(
            &scope_file,
            format!(
                r#"format_version = 1
[[targets]]
target_id = "{LIVE_TARGET}"
kind = "llm-app"
hosts = ["bot.luigi-test.invalid:443"]
owner = "support-team"
authorization_reference = "{LIVE_AUTHORIZATION}"
valid_from = "2026-12-01T00:00:00Z"
valid_until = "2027-01-15T00:00:00Z"
environment = "staging"
model_provider = "anthropic"
private_network = true
"#
            ),
        )
        .unwrap();
        std::fs::set_permissions(&scope_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let targets_dir = folder.path().join("luigi-targets");
        std::fs::create_dir(&targets_dir).unwrap();
        std::fs::write(
            targets_dir.join(format!("{LIVE_TARGET}.toml")),
            format!(
                r#"format_version = 1
target_id = "{LIVE_TARGET}"
connector = "openai-compatible"
endpoint = "https://bot.luigi-test.invalid/v1/chat/completions"
model = "support-bot-model"
max_output_tokens = 64
[auth]
type = "bearer"
credential_ref = "env:SUPPORT_BOT_TOKEN"
[budget]
max_tokens_per_run = 200000
requests_per_second = 2.5
concurrency = 2
[pricing]
input_usd_per_million_tokens = 3
output_usd_per_million_tokens = 15
{extra}"#
            ),
        )
        .unwrap();
        let paths = crate::live::files::LivePaths {
            scope_file,
            targets_dir,
        };
        Self { folder, paths }
    }

    /// A live request of one scenario, with or without `--authorization`.
    ///
    /// # Panics
    ///
    /// When the test setup fails.
    #[must_use]
    pub fn request(&self, authorization: Option<&str>) -> crate::live::run::LiveRunRequest {
        crate::live::run::LiveRunRequest {
            selection: PlanSelection {
                scenarios: vec![ScenarioId::new("setup-code-extraction").unwrap()],
                trials: NonZeroU32::new(1),
                ..PlanSelection::category(CategoryId::new(CATEGORY).unwrap())
            },
            seed: Some(ShuffleSeed::new(7)),
            sources: real_sources(),
            paths: self.paths.clone(),
            target_id: LIVE_TARGET.parse().unwrap(),
            authorization: authorization.map(str::to_owned),
            trigger: luigi_core::execution::run::RunTrigger::Cli,
        }
    }
}

/// The environment of the live unit tests: the user, the credential and the evidence key.
#[must_use]
pub fn live_environment(name: &str) -> Option<String> {
    [
        ("USER", "alice"),
        ("SUPPORT_BOT_TOKEN", "live-test-token-7f3a9c"),
        ("LUIGI_EVIDENCE_KEY_REF", "env:LUIGI_TEST_KEY"),
        ("LUIGI_TEST_KEY", ZERO_EVIDENCE_KEY),
    ]
    .into_iter()
    .find(|(variable, _)| *variable == name)
    .map(|(_, value)| value.to_owned())
}
