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
//!
//! The process holds the run's lock (ADR-0059 d) from before the run's start is stored until the
//! run ends, so `luigi run resume` can tell a run that is still driven from one a crash left
//! `Running`. `luigi run resume` lives in [`resume`].

pub mod resume;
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
    ports::{
        run_lock::{HeldRunLock, RunLockError, RunLockPort},
        run_repository::RunRepositoryError,
        stats_repository::StatsRepositoryError,
    },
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
    error::StoreError, pool::StorePool, repository::PgRunRepository, run_lock::PgRunLocks,
    stats::PgStatsRepository,
};
use luigi_telemetry::metrics::engine::EngineMetrics;
use prometheus_client::registry::Registry;

use self::{
    resume::run_resume,
    session::{ABORT_POLL_INTERVAL, SessionAbortRequests, SessionHooks, SessionWork, drive},
};
use crate::{
    arguments::{
        DisplayArguments, OutputFormat, RunAction, RunArguments, RunCommand, SourceArguments,
    },
    commands::{
        CHECK_FAILED, CliContext, Environment, ExitStatusCode, InterruptFuture, SUCCESS,
        USAGE_ERROR,
        database::{as_fix, store_config},
        runs::status_name,
    },
    output::{
        OutputError,
        run_report::{ISOLATION_LABEL, RunResult, SummaryState, render_run_result},
        summary::{SummaryView, load_summary},
    },
    planning::{
        LOOPBACK_PROFILE, PlanBuildError, PlanSelection, RunIdentity, build_run_plan,
        resume::RebuildError,
    },
    progress::{ObservedRepository, ProgressPrinter, RunTally},
};

/// What `luigi run --live` prints. Live mode never runs from this command.
pub const LIVE_MODE_REFUSAL: &str = "live mode is not available: it arrives in Phase 8 with the \
     ADR-0004 guardrails (scope file, live-safe scenarios, plan-hash confirmation, four-eyes \
     approval and rollback); run without --live to use the sandbox fixture targets";

/// What `luigi run` prints when it has no category. Parsing requires `--category` for a new run,
/// so only hand-built [`RunArguments`] can lack it.
pub const MISSING_RUN_ARGUMENTS: &str =
    "`luigi run` needs --category, or `resume <RUN-ID>`; see `luigi run --help`";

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
    /// The run's lock could not be taken or checked.
    #[error(transparent)]
    Lock(RunLockError),
    /// Another process holds the run's lock, so it still drives the run (ADR-0059 d).
    #[error(
        "run {run_id} is still being driven by another process; abort it with `luigi abort \
         {run_id}` or wait"
    )]
    StillDriven {
        /// The run.
        run_id: RunId,
    },
    /// The run's events could not be read.
    #[error(transparent)]
    Repository(RunRepositoryError),
    /// No run with this ID was started on this database.
    #[error(
        "run {run_id} is not known to this database; check the run ID that `luigi run` printed \
         (`luigi runs` lists the stored runs) and that LUIGI_DATABASE_URL points at the database \
         the run writes to"
    )]
    UnknownRun {
        /// The run.
        run_id: RunId,
    },
    /// The run is a live run, which cannot be resumed until live mode exists.
    #[error(
        "run {run_id} is a live run, and live mode is not available: it arrives in Phase 8 with \
         the ADR-0004 guardrails; only sandbox runs can be resumed, and nothing was changed"
    )]
    LiveRun {
        /// The run.
        run_id: RunId,
    },
    /// The run ended `Completed` or `Aborted`, so nothing is left to resume.
    #[error(
        "run {run_id} already ended {}, and a finished run is never run again; start a new run \
         with `luigi run --category <category>`",
        status_name(*status)
    )]
    RunFinished {
        /// The run.
        run_id: RunId,
        /// How it ended.
        status: RunStatus,
    },
    /// The run's resources cannot be rebuilt from today's manifests.
    #[error("run {run_id} cannot be resumed: {source}")]
    Rebuild {
        /// The run.
        run_id: RunId,
        /// Why, with what to do next.
        #[source]
        source: Box<RebuildError>,
    },
}

impl RunCommandError {
    /// The exit code of this error: `2` (usage) for a live run, as `luigi run --live`; `1` for
    /// everything else, as for an unknown or finished run in `luigi abort`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_cli::commands::run::RunCommandError;
    /// use luigi_core::primitives::ids::RunId;
    ///
    /// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 1));
    /// assert_eq!(RunCommandError::LiveRun { run_id }.exit_code(), 2);
    /// assert_eq!(RunCommandError::UnknownRun { run_id }.exit_code(), 1);
    /// ```
    #[must_use]
    pub const fn exit_code(&self) -> ExitStatusCode {
        match self {
            Self::LiveRun { .. } => USAGE_ERROR,
            _ => CHECK_FAILED,
        }
    }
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

/// Runs `luigi run` or `luigi run resume`, whichever was parsed.
///
/// Required role: `runner` (ADR-0027, ADR-0059 a).
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
pub fn run_run_command(
    command: &RunCommand,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    match &command.action {
        Some(RunAction::Resume(arguments)) => run_resume(arguments, context, out, err),
        None => run_run(&command.arguments, context, out, err),
    }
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
/// let Command::Run(command) = CliArguments::try_parse_from(["luigi", "run", "--category", "21-ai-ml-llm", "--live"])?.command else {
///     return Ok(());
/// };
/// let arguments = command.arguments;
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
    let Some(category) = arguments.category.clone() else {
        writeln!(err, "error: {MISSING_RUN_ARGUMENTS}")?;
        return Ok(USAGE_ERROR);
    };
    let settings = RunSettings {
        selection: PlanSelection {
            plans: arguments.plans.clone(),
            scenarios: arguments.scenarios.clone(),
            trials: arguments.trials,
            parallel_attempts: arguments.parallel,
            ..PlanSelection::category(category)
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
    let outcome = plan_and_run(settings, context, &start_loopback_target);
    report_outcome(outcome, settings.display, settings.is_demo, out, err)
}

/// Prints the result of a run session, or the error that stopped it, and returns the exit code.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
pub(crate) fn report_outcome(
    outcome: Result<RunResult, RunCommandError>,
    display: &DisplayArguments,
    is_demo: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    match outcome {
        Ok(result) => {
            render_run_result(&result, &display.time_zone, display.format, is_demo, out)?;
            Ok(exit_code(result.status))
        }
        Err(error) => {
            writeln!(err, "error: {error}")?;
            Ok(error.exit_code())
        }
    }
}

/// `0` for a completed run, `1` otherwise.
pub(crate) const fn exit_code(status: RunStatus) -> ExitStatusCode {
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
pub(crate) fn start_loopback_target(ids: Arc<dyn IdSourcePort>) -> TargetStart {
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
        let hooks = Hooks::new(context, settings.display);
        let result = run_on_database(&config, plan, Arc::clone(&target), ids, hooks).await;
        stop_target(target).await;
        result
    })
}

/// The watchers of one run session, made before the database work starts.
pub(crate) struct Hooks {
    interrupt: InterruptFuture,
    progress: Option<ProgressPrinter>,
}

impl Hooks {
    /// Ctrl-C, and progress in table format only. Call it inside the runtime.
    pub(crate) fn new(context: &CliContext<'_>, display: &DisplayArguments) -> Self {
        Self {
            interrupt: (context.interrupt)(),
            progress: (display.format == OutputFormat::Table)
                .then(|| ProgressPrinter::new((context.progress_sink)())),
        }
    }
}

/// Takes the run's lock, or says that another process drives the run.
///
/// # Errors
///
/// [`RunCommandError::StillDriven`] when another holder has the lock, and
/// [`RunCommandError::Lock`] when it cannot be checked.
pub(crate) async fn lock_run<Locks: RunLockPort>(
    locks: &Locks,
    run_id: RunId,
) -> Result<Locks::Lock, RunCommandError> {
    locks
        .try_lock_run(run_id)
        .await
        .map_err(RunCommandError::Lock)?
        .ok_or(RunCommandError::StillDriven { run_id })
}

/// Holds the run's lock while `work` runs, then releases it. `work` does not start when the
/// lock cannot be taken.
///
/// # Errors
///
/// The errors of [`lock_run`], or the error of `work`.
pub(crate) async fn with_run_lock<Locks, Output>(
    locks: &Locks,
    run_id: RunId,
    work: impl Future<Output = Result<Output, RunCommandError>> + Send,
) -> Result<Output, RunCommandError>
where
    Locks: RunLockPort,
    Output: Send,
{
    let lock = lock_run(locks, run_id).await?;
    let result = work.await;
    // Dropping the lock ends its session, which frees it as well.
    lock.release().await.ok();
    result
}

/// Stops the fixtures when nothing else holds the target. They listen on loopback only and end
/// with the process anyway, so a failed stop is not reported.
pub(crate) async fn stop_target(target: Arc<LoopbackFixtureTarget>) {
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

/// Executes the plan against the database, holding the run's lock, and returns the result.
async fn run_on_database(
    config: &StoreConfig,
    plan: RunPlan,
    target: Arc<LoopbackFixtureTarget>,
    ids: Arc<dyn IdSourcePort>,
    hooks: Hooks,
) -> Result<RunResult, RunCommandError> {
    let pool = ready_pool(config).await?;
    PgRunRepository::new(pool.clone())
        .prepare_partitions(plan.start.started_at)
        .await
        .map_err(RunCommandError::Store)?;
    let start = plan.start.clone();
    let session = DriveSession {
        header: RunHeader {
            run_id: start.run_id,
            profile: start.profile,
            started_at: start.started_at,
            seed: start.shuffle_seed,
        },
        announcement: format!(
            "Run {} started: {} attempts, {ISOLATION_LABEL}.\nStop it with Ctrl-C, or with \
             `luigi abort {}` from another terminal.",
            start.run_id, start.scheduled_attempt_count, start.run_id
        ),
        work: SessionWork::Start(Box::new(plan)),
        tally: Arc::new(RunTally::default()),
    };
    let locks = PgRunLocks::new(pool.clone());
    with_run_lock(
        &locks,
        start.run_id,
        drive_on_database(&pool, session, target, ids, hooks),
    )
    .await
}

/// What the result shows about the run itself.
pub(crate) struct RunHeader {
    /// The run.
    pub(crate) run_id: RunId,
    /// Its profile.
    pub(crate) profile: String,
    /// When it started.
    pub(crate) started_at: UtcTimestamp,
    /// Its recorded seed.
    pub(crate) seed: ShuffleSeed,
}

/// One session of a run, ready to drive.
pub(crate) struct DriveSession {
    /// Start or resume.
    pub(crate) work: SessionWork,
    /// The run, for the result.
    pub(crate) header: RunHeader,
    /// The tally, already holding the stored events of a resumed run.
    pub(crate) tally: Arc<RunTally>,
    /// The line written once the run can be aborted.
    pub(crate) announcement: String,
}

/// Drives one session on the database with the rule judge and reads the run summary.
pub(crate) async fn drive_on_database(
    pool: &StorePool,
    session: DriveSession,
    target: Arc<LoopbackFixtureTarget>,
    ids: Arc<dyn IdSourcePort>,
    hooks: Hooks,
) -> Result<RunResult, RunCommandError> {
    let DriveSession {
        work,
        header,
        tally,
        announcement,
    } = session;
    let executor = RunExecutor::new(
        EnginePorts {
            repository: Arc::new(ObservedRepository::new(
                PgRunRepository::new(pool.clone()),
                Arc::clone(&tally),
            )),
            target,
            judge: Arc::new(RuleJudge::new()),
            audit_log: Arc::new(PgAuditLog::new(pool.clone())),
            clock: Arc::new(TokioClock::from_system_time()),
            id_source: ids,
            metrics: EngineMetrics::register(&mut Registry::default()),
        },
        ExecutorConfig::default(),
    );
    let stats = PgStatsRepository::new(pool.clone());
    let abort_requests = SessionAbortRequests {
        requests: PgAbortRequests::new(pool.clone()),
        session_started_at: UtcTimestamp::from_jiff(jiff::Timestamp::now()),
    };
    let session_hooks = SessionHooks {
        abort_requests: &abort_requests,
        abort_poll_interval: ABORT_POLL_INTERVAL,
        interrupt: hooks.interrupt,
        progress: hooks.progress,
        announcement,
    };
    let outcome = Box::pin(drive(&executor, work, &tally, session_hooks))
        .await
        .map_err(RunCommandError::Engine);
    // Read even when the engine failed: the result is then dropped, and one read is cheaper to
    // keep than a second, untestable branch.
    let summary = summary_state(load_summary(&stats, header.run_id).await);
    outcome.map(|end| RunResult {
        run_id: header.run_id,
        status: end.report.status,
        profile: header.profile,
        started_at: header.started_at,
        duration_milliseconds: end.duration_milliseconds,
        seed: header.seed,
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
