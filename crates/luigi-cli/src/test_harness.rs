//! Shared helpers for the unit tests: the real sources, small plans and an engine on fakes.

use std::{
    io::Write,
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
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
use luigi_sandbox::preflight::host_probe::{HostProbe, SystemHostProbe};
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
    arguments::SourceArguments,
    commands::{CliContext, InterruptFuture, run::load_sources},
    planning::{LOOPBACK_PROFILE, PlanSelection, RunIdentity, build_run_plan},
    progress::{ObservedRepository, ProgressSink, RunTally},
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
pub fn real_sources() -> SourceArguments {
    SourceArguments {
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

/// A Ctrl-C that never comes.
pub fn never_interrupted() -> InterruptFuture {
    Box::pin(std::future::pending())
}

/// A host probe for the real host; the run commands never use it.
#[must_use]
pub fn host_probe(_boot_canary: bool) -> Box<dyn HostProbe> {
    Box::new(SystemHostProbe::new(".".into()))
}

/// Runs `body` with a context on a fresh runtime, the given environment and progress buffer.
///
/// # Panics
///
/// When the test setup fails.
pub fn with_context<T>(
    environment: &dyn Fn(&str) -> Option<String>,
    progress: &SharedBuffer,
    body: impl FnOnce(&CliContext<'_>) -> T,
) -> T {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let progress_sink = || progress.sink(false);
    let context = CliContext {
        make_probe: &host_probe,
        environment,
        runtime: &runtime,
        interrupt: &never_interrupted,
        progress_sink: &progress_sink,
    };
    body(&context)
}

/// A writer whose bytes the test reads afterwards.
#[derive(Clone, Default)]
pub struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl SharedBuffer {
    /// Everything written so far.
    ///
    /// # Panics
    ///
    /// When the test setup fails.
    pub fn text(&self) -> String {
        String::from_utf8(
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
        .unwrap()
    }

    /// A progress sink writing here.
    #[must_use]
    pub fn sink(&self, is_terminal: bool) -> ProgressSink {
        ProgressSink {
            writer: Box::new(self.clone()),
            is_terminal,
        }
    }
}

impl Write for SharedBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A writer that accepts `remaining` bytes, then refuses every write and flush.
pub struct FailAfter {
    /// Bytes still accepted.
    pub remaining: usize,
}

impl Write for FailAfter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            return Err(std::io::Error::other("closed"));
        }
        let accepted = bytes.len().min(self.remaining);
        self.remaining = self.remaining.saturating_sub(accepted);
        Ok(accepted)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Checks that `render` fails when the output breaks at any byte of what it writes.
///
/// # Panics
///
/// When the test setup fails.
pub fn assert_fails_at_every_offset<E: std::fmt::Debug>(
    render: impl Fn(&mut dyn Write) -> Result<(), E>,
) {
    let mut full = Vec::new();
    render(&mut full).unwrap();
    for remaining in 0..full.len() {
        assert!(
            render(&mut FailAfter { remaining }).is_err(),
            "no error with {remaining} bytes accepted"
        );
    }
    assert!(FailAfter { remaining: 0 }.flush().is_ok());
}

/// Runs the CLI with `args` (without the program name) and no database configured, and returns
/// the exit code, standard output and standard error.
///
/// # Panics
///
/// When the test setup fails.
#[must_use]
pub fn luigi_without_database(args: &[&str]) -> (u8, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = with_context(&|_name| None, &SharedBuffer::default(), |context| {
        crate::execute(
            std::iter::once("luigi").chain(args.iter().copied()),
            context,
            &mut out,
            &mut err,
        )
    });
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// Runs a future to its end on a fresh single-threaded runtime.
///
/// # Panics
///
/// When the test setup fails.
pub fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}
