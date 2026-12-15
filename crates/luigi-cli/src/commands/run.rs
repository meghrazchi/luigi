//! `luigi run`: a sandbox run of a category on the loopback fixture targets (ADR-0057 f, h).
//!
//! Required role: `runner`, the ADR-0027 role that runs sandbox scenarios (ADR-0057 h calls it
//! "operator"). The steps:
//!
//! 1. Load the plan catalog and the scenario manifests of the category, and build the run plan
//!    ([`crate::planning`]). Nothing runs when a manifest is invalid.
//! 2. Start the loopback fixture target, the mock model and the fixture apps on `127.0.0.1`.
//! 3. Connect with `LUIGI_DATABASE_URL`, check that the schema is at this binary's migration
//!    (as `luigi doctor` does) and prepare this month's partitions.
//! 4. Execute with the rule judge, `PgRunRepository` and `PgAuditLog`, writing progress to
//!    standard error in table mode. Ctrl-C and `luigi abort <run-id>` abort the run.
//! 5. Stop the fixtures and print the result.
//!
//! The execution mode is always `sandbox`. Live mode does not exist here: `--live` only explains
//! that it arrives in Phase 8 with the ADR-0004 guardrails.

pub mod session;

use std::{future::Future, io::Write, pin::Pin, sync::Arc};

use luigi_ai_targets::loopback_target::{LoopbackFixtureTarget, LoopbackTargetError};
use luigi_catalog::{
    manifests::directory::{ScenarioDirectoryError, ScenarioFilter, load_scenario_directory},
    plans::{
        catalog::PlanCatalog,
        loader::{CatalogLoadError, load_catalog_from_directory},
    },
};
use luigi_core::{
    execution::run::RunStatus,
    ports::stats_repository::StatsRepositoryError,
    primitives::{
        ids::{CategoryId, IdSourcePort, RunId},
        shuffle::{ShuffleSeed, SplitMix64Sequence},
        time::UtcTimestamp,
    },
    results::audit_chain::AuditActor,
    scenarios::{
        manifest::ScenarioManifest,
        safety::{SafetyPolicy, SafetyPolicyError},
    },
};
use luigi_engine::{
    clock::TokioClock,
    error::EngineError,
    executor::{EnginePorts, ExecutorConfig, RunExecutor},
    plan::RunPlan,
};
use luigi_judge::rules::judge::RuleJudge;
use luigi_sandbox::host::instance_ids::SystemIdSource;
use luigi_store::{
    abort::PgAbortRequests, audit::PgAuditLog, config::StoreConfig, doctor::doctor_check,
    error::StoreError, pool::StorePool, repository::PgRunRepository, stats::PgStatsRepository,
};
use luigi_telemetry::metrics::engine::EngineMetrics;
use prometheus_client::registry::Registry;

use self::session::{ABORT_POLL_INTERVAL, SessionHooks, drive};
use crate::{
    arguments::{DisplayArguments, OutputFormat, RunArguments, SourceArguments},
    commands::{
        CHECK_FAILED, CliContext, Environment, ExitStatusCode, InterruptFuture, SUCCESS,
        USAGE_ERROR,
        database::{as_fix, store_config},
    },
    output::{
        OutputError,
        run_report::{ISOLATION_LABEL, RunResult, SummaryState, render_run_result},
        summary::{SummaryView, load_summary},
    },
    planning::{LOOPBACK_PROFILE, PlanBuildError, PlanSelection, RunIdentity, build_run_plan},
    progress::{ObservedRepository, ProgressPrinter, RunTally},
};

/// What `luigi run --live` prints. Live mode never runs from this command.
pub const LIVE_MODE_REFUSAL: &str = "live mode is not available: it arrives in Phase 8 with the \
     ADR-0004 guardrails (scope file, live-safe scenarios, plan-hash confirmation, four-eyes \
     approval and rollback); run without --live to use the sandbox fixture targets";

/// The user name recorded in the audit log when `USER` is not set.
pub const UNKNOWN_USER: &str = "unknown-local-user";

/// Why a run could not start or finish. Every message says what to do next.
#[derive(Debug, thiserror::Error)]
pub enum RunCommandError {
    /// The plan catalog could not be read.
    #[error("{0}; check --catalog-dir (the plan catalog is docs/attacks in the Luigi repository)")]
    Catalog(#[source] CatalogLoadError),
    /// The scenario folder could not be listed.
    #[error("{0}; check --scenario-dir (the scenarios folder of the Luigi repository)")]
    Scenarios(#[source] ScenarioDirectoryError),
    /// Some manifests of the category are invalid.
    #[error(
        "{count} scenario file(s) of the category are invalid, so nothing ran:\n{details}\nfix \
         them, or point --scenario-dir at a folder of valid scenarios"
    )]
    InvalidScenarios {
        /// How many files failed.
        count: usize,
        /// One message per file.
        details: String,
    },
    /// The built-in safety policy failed to build.
    #[error("{0}; this is a Luigi bug, please report it")]
    Policy(#[source] SafetyPolicyError),
    /// The plan could not be built.
    #[error(transparent)]
    Plan(PlanBuildError),
    /// The database settings, connection or schema failed.
    #[error(transparent)]
    Store(StoreError),
    /// The database is reachable but not ready.
    #[error("the database is not ready for Luigi: {fixes}")]
    NotReady {
        /// What to do, as `luigi doctor` says it.
        fixes: String,
    },
    /// The loopback fixture target did not start.
    #[error("{0}")]
    Target(#[source] LoopbackTargetError),
    /// The thread that starts the fixtures failed.
    #[error("the fixture start-up thread failed ({0}); try the run again")]
    TargetThread(#[source] tokio::task::JoinError),
    /// The engine stopped the run.
    #[error(transparent)]
    Engine(EngineError),
}

/// Everything `luigi run` and `luigi demo` need to plan and show a run.
#[derive(Clone, Debug)]
pub struct RunSettings<'settings> {
    /// Which scenarios, how often and how parallel.
    pub selection: PlanSelection,
    /// The seed to repeat, or `None` for a new one.
    pub seed: Option<ShuffleSeed>,
    /// Where scenarios and plans are read from.
    pub sources: &'settings SourceArguments,
    /// How the result is shown.
    pub display: &'settings DisplayArguments,
    /// The run profile that labels the run.
    pub profile: &'static str,
    /// Whether to add the demo explanation.
    pub is_demo: bool,
}

/// Runs `luigi run`.
///
/// Required role: `runner` (ADR-0027; see [`crate::roles`]). The result goes to `out`; progress
/// (table format only) and errors go to `err`. Exit code `0` when the run completed, `1` when it
/// was aborted or could not run, `2` for `--live`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
///
/// # Examples
///
/// ```
/// use clap::Parser;
/// use luigi_cli::arguments::{CliArguments, Command};
/// use luigi_cli::commands::{CliContext, ctrl_c, run::run_run};
/// use luigi_sandbox::preflight::host_probe::{HostProbe, SystemHostProbe};
///
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// let make_probe = |_boot_canary: bool| -> Box<dyn HostProbe> { Box::new(SystemHostProbe::new(".".into())) };
/// let context = CliContext {
///     make_probe: &make_probe,
///     environment: &|_| None,
///     runtime: &runtime,
///     interrupt: &ctrl_c,
///     progress_sink: &luigi_cli::progress::ProgressSink::stderr,
/// };
/// let Command::Run(arguments) = CliArguments::try_parse_from(["luigi", "run", "--category", "21-ai-ml-llm", "--live"])?.command else {
///     return Ok(());
/// };
/// let (mut out, mut err) = (Vec::new(), Vec::new());
/// assert_eq!(run_run(&arguments, &context, &mut out, &mut err)?, 2);
/// assert!(String::from_utf8(err)?.contains("arrives in Phase 8"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_run(
    arguments: &RunArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    if arguments.live {
        writeln!(err, "error: {LIVE_MODE_REFUSAL}")?;
        return Ok(USAGE_ERROR);
    }
    let settings = RunSettings {
        selection: PlanSelection {
            plans: arguments.plans.clone(),
            scenarios: arguments.scenarios.clone(),
            trials: arguments.trials,
            parallel_attempts: arguments.parallel,
            ..PlanSelection::category(arguments.category.clone())
        },
        seed: arguments.seed,
        sources: &arguments.sources,
        display: &arguments.display,
        profile: LOOPBACK_PROFILE,
        is_demo: false,
    };
    execute_local_run(&settings, context, out, err)
}

/// Plans, executes and shows one local fixture run; shared by `luigi run` and `luigi demo`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
pub(crate) fn execute_local_run(
    settings: &RunSettings<'_>,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    match plan_and_run(settings, context, &start_loopback_target) {
        Ok(result) => {
            render_run_result(
                &result,
                &settings.display.time_zone,
                settings.display.format,
                settings.is_demo,
                out,
            )?;
            Ok(exit_code(result.status))
        }
        Err(error) => {
            writeln!(err, "error: {error}")?;
            Ok(CHECK_FAILED)
        }
    }
}

/// `0` for a completed run, `1` otherwise.
const fn exit_code(status: RunStatus) -> ExitStatusCode {
    match status {
        RunStatus::Completed => SUCCESS,
        RunStatus::Running | RunStatus::Aborted | RunStatus::Interrupted => CHECK_FAILED,
    }
}

/// A started loopback fixture target, or why it did not start.
pub(crate) type TargetStart =
    Pin<Box<dyn Future<Output = Result<LoopbackFixtureTarget, RunCommandError>> + Send>>;

/// Starts the loopback fixture target; tests pass one that fails.
pub(crate) type TargetStarter = dyn Fn(Arc<dyn IdSourcePort>) -> TargetStart;

/// The production [`TargetStarter`]: starts the fixtures on a blocking thread, as they require.
fn start_loopback_target(ids: Arc<dyn IdSourcePort>) -> TargetStart {
    let handle = tokio::runtime::Handle::current();
    Box::pin(async move {
        tokio::task::spawn_blocking(move || LoopbackFixtureTarget::start(&handle, ids))
            .await
            .map_err(RunCommandError::TargetThread)
            .and_then(|started| started.map_err(RunCommandError::Target))
    })
}

/// Loads the catalog and the valid manifests of the category.
pub(crate) fn load_sources(
    sources: &SourceArguments,
    category: &CategoryId,
) -> Result<(PlanCatalog, Vec<ScenarioManifest>), RunCommandError> {
    let catalog =
        load_catalog_from_directory(&sources.catalog_dir).map_err(RunCommandError::Catalog)?;
    let filter = ScenarioFilter::category(category.clone());
    let report = SafetyPolicy::mvp_default()
        .map_err(RunCommandError::Policy)
        .and_then(|policy| {
            load_scenario_directory(&sources.scenario_dir, &filter, &catalog, &policy)
                .map_err(RunCommandError::Scenarios)
        })?;
    if !report.is_clean() {
        let details: Vec<String> = report.errors.iter().map(ToString::to_string).collect();
        return Err(RunCommandError::InvalidScenarios {
            count: details.len(),
            details: details.join("\n"),
        });
    }
    let manifests = report
        .scenarios
        .iter()
        .map(|loaded| loaded.scenario.manifest().clone())
        .collect();
    Ok((catalog, manifests))
}

/// A fresh shuffle seed, mixed from a new ULID.
fn fresh_seed(ids: &dyn IdSourcePort) -> ShuffleSeed {
    let bits = ids.next_ulid().0;
    let high = u64::try_from(bits >> 64_u32).unwrap_or_default();
    let low = u64::try_from(bits & u128::from(u64::MAX)).unwrap_or_default();
    ShuffleSeed::new(SplitMix64Sequence::new(ShuffleSeed::new(high ^ low)).next_u64())
}

/// Who runs the command, for the audit log: the host account until `luigi login` exists.
pub(crate) fn cli_actor(environment: Environment<'_>) -> AuditActor {
    AuditActor::CliUser {
        user: environment("USER")
            .filter(|user| !user.trim().is_empty())
            .unwrap_or_else(|| UNKNOWN_USER.to_owned()),
    }
}

/// Builds the plan, then starts the fixtures, runs on the database and stops the fixtures.
fn plan_and_run(
    settings: &RunSettings<'_>,
    context: &CliContext<'_>,
    start_target: &TargetStarter,
) -> Result<RunResult, RunCommandError> {
    let (catalog, manifests) = load_sources(settings.sources, &settings.selection.category)?;
    let ids: Arc<dyn IdSourcePort> = Arc::new(SystemIdSource);
    let identity = RunIdentity {
        run_id: RunId::generate(ids.as_ref()),
        seed: settings.seed.unwrap_or_else(|| fresh_seed(ids.as_ref())),
        started_at: UtcTimestamp::from_jiff(jiff::Timestamp::now()),
        profile: settings.profile,
        actor: cli_actor(context.environment),
    };
    let plan = build_run_plan(
        &manifests,
        &catalog,
        &settings.selection,
        identity,
        ids.as_ref(),
    )
    .map_err(RunCommandError::Plan)?;
    let config = store_config(context.environment).map_err(RunCommandError::Store)?;
    context.runtime.block_on(async {
        let target = Arc::new(start_target(Arc::clone(&ids)).await?);
        let hooks = Hooks {
            interrupt: (context.interrupt)(),
            progress: (settings.display.format == OutputFormat::Table)
                .then(|| ProgressPrinter::new((context.progress_sink)())),
        };
        let result = run_on_database(&config, plan, Arc::clone(&target), ids, hooks).await;
        stop_target(target).await;
        result
    })
}

/// The watchers of one run, made before the database work starts.
struct Hooks {
    interrupt: InterruptFuture,
    progress: Option<ProgressPrinter>,
}

/// Stops the fixtures when nothing else holds the target. They listen on loopback only and end
/// with the process anyway, so a failed stop is not reported.
async fn stop_target(target: Arc<LoopbackFixtureTarget>) {
    tokio::task::spawn_blocking(move || {
        Arc::into_inner(target).map(LoopbackFixtureTarget::shutdown)
    })
    .await
    .ok();
}

/// Connects and checks that the database is at this binary's migration with its roles.
///
/// # Errors
///
/// [`RunCommandError::Store`] when the connection or the check fails, and
/// [`RunCommandError::NotReady`] with `luigi doctor`'s fixes when the database is not ready.
pub(crate) async fn ready_pool(config: &StoreConfig) -> Result<StorePool, RunCommandError> {
    let pool = luigi_store::pool::connect(config)
        .await
        .map_err(RunCommandError::Store)?;
    doctor_check(&pool)
        .await
        .map_err(RunCommandError::Store)
        .and_then(|report| {
            let fixes: Vec<String> = report
                .problems()
                .iter()
                .map(|problem| as_fix(&problem.to_string()))
                .collect();
            if fixes.is_empty() {
                Ok(pool)
            } else {
                Err(RunCommandError::NotReady {
                    fixes: fixes.join(" "),
                })
            }
        })
}

/// Executes the plan against the database and returns the result.
async fn run_on_database(
    config: &StoreConfig,
    plan: RunPlan,
    target: Arc<LoopbackFixtureTarget>,
    ids: Arc<dyn IdSourcePort>,
    hooks: Hooks,
) -> Result<RunResult, RunCommandError> {
    let pool = ready_pool(config).await?;
    let repository = PgRunRepository::new(pool.clone());
    repository
        .prepare_partitions(plan.start.started_at)
        .await
        .map_err(RunCommandError::Store)?;
    let tally = Arc::new(RunTally::default());
    let executor = RunExecutor::new(
        EnginePorts {
            repository: Arc::new(ObservedRepository::new(repository, Arc::clone(&tally))),
            target,
            judge: Arc::new(RuleJudge::new()),
            audit_log: Arc::new(PgAuditLog::new(pool.clone())),
            clock: Arc::new(TokioClock::from_system_time()),
            id_source: ids,
            metrics: EngineMetrics::register(&mut Registry::default()),
        },
        ExecutorConfig::default(),
    );
    let start = plan.start.clone();
    let announcement = format!(
        "Run {} started: {} attempts, {ISOLATION_LABEL}.\nStop it with Ctrl-C, or with `luigi \
         abort {}` from another terminal.",
        start.run_id, start.scheduled_attempt_count, start.run_id
    );
    let stats = PgStatsRepository::new(pool.clone());
    let abort_requests = PgAbortRequests::new(pool);
    let session_hooks = SessionHooks {
        abort_requests: &abort_requests,
        abort_poll_interval: ABORT_POLL_INTERVAL,
        interrupt: hooks.interrupt,
        progress: hooks.progress,
        announcement,
    };
    let outcome = Box::pin(drive(&executor, plan, &tally, session_hooks))
        .await
        .map_err(RunCommandError::Engine);
    // Read even when the engine failed: the result is then dropped, and one read is cheaper to
    // keep than a second, untestable branch.
    let summary = summary_state(load_summary(&stats, start.run_id).await);
    outcome.map(|end| RunResult {
        run_id: start.run_id,
        status: end.report.status,
        profile: start.profile,
        started_at: start.started_at,
        duration_milliseconds: end.duration_milliseconds,
        seed: start.shuffle_seed,
        scheduled: u64::try_from(end.report.scheduled_attempts).unwrap_or(u64::MAX),
        finished: u64::try_from(end.report.finished_attempts).unwrap_or(u64::MAX),
        outcomes: tally.outcomes(),
        stopped_by: end.stopped_by,
        summary,
    })
}

/// The summary of a finished run, or why it could not be read.
pub(crate) fn summary_state(loaded: Result<SummaryView, StatsRepositoryError>) -> SummaryState {
    match loaded {
        Ok(view) => SummaryState::Ready(Box::new(view)),
        Err(error) => SummaryState::Unavailable(error.to_string()),
    }
}

#[cfg(test)]
mod tests;
