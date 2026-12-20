//! What starting and resuming a run share: the sources, the fixtures, the run lock, the
//! driver on the database and the result (ADR-0057 f, g, ADR-0059 d).
//!
//! Sandbox runs drive a [`RunTarget`] on the selected backend (ADR-0068 f); live runs
//! (ADR-0061) use the team's app through the same driver, so abort, progress and the summary work the same way. The
//! process that drives a run holds its lock
//! (ADR-0059 d) from before the run's start is stored until the run ends, so a resume can tell
//! a run that is still driven from one a crash left `Running`.

pub mod run_target;
pub mod session;

use std::{future::Future, path::PathBuf, sync::Arc};

use luigi_ai_targets::fixture_runtime::FixtureRuntimeError;
use luigi_catalog::{
    manifests::directory::{ScenarioDirectoryError, ScenarioFilter, load_scenario_directory},
    plans::{
        catalog::PlanCatalog,
        loader::{CatalogLoadError, load_catalog_from_directory},
    },
};
use luigi_core::{
    execution::{
        mode::ExecutionMode,
        run::RunStatus,
        sandbox_backend::{BackendSelectionError, SandboxBackend},
    },
    live::scope::LiveEnvironment,
    ports::{
        execution_target::ExecutionTargetPort,
        run_lock::{HeldRunLock, RunLockError, RunLockPort},
        run_repository::RunRepositoryError,
        stats_repository::StatsRepositoryError,
    },
    primitives::{
        content_hash::ContentHash,
        ids::{CategoryId, IdSourcePort, PlanId, RunId, TargetId},
        shuffle::ShuffleSeed,
        time::UtcTimestamp,
    },
    scenarios::{
        manifest::ScenarioManifest,
        safety::{SafetyPolicy, SafetyPolicyError},
    },
};
use luigi_engine::{
    clock::TokioClock,
    error::EngineError,
    executor::{EnginePorts, ExecutorConfig, RunExecutor},
};
use luigi_judge::rules::judge::RuleJudge;
use luigi_store::{
    abort::PgAbortRequests, audit::PgAuditLog, error::StoreError, pool::StorePool,
    repository::PgRunRepository, stats::PgStatsRepository,
};
use luigi_telemetry::metrics::engine::EngineMetrics;
use prometheus_client::registry::Registry;
use schemars::JsonSchema;
use serde::Serialize;

pub use self::run_target::{RunTarget, TargetChoice, TargetStart, TargetStarter, start_run_target};
use self::session::{
    ABORT_POLL_INTERVAL, InterruptFuture, RunAnnouncement, RunObserver, SessionAbortRequests,
    SessionHooks, SessionWork, drive,
};
use crate::{
    live::rollback::RollbackSummary,
    planning::{PlanBuildError, resume::RebuildError},
    progress::{ObservedRepository, OutcomeTally, RunTally, UsageTotals},
    run_summary::{SummaryView, load_summary},
};

/// How a live run's targets are described: a real system, not a fixture.
pub const LIVE_ISOLATION_LABEL: &str = "LIVE: a real app inside its scope file entry, through the \
     egress allowlist";

/// The lowercase status name, as the run record stores it.
///
/// # Examples
///
/// ```
/// use luigi_app::running::run_status_name;
/// use luigi_core::execution::run::RunStatus;
///
/// assert_eq!(run_status_name(RunStatus::Interrupted), "interrupted");
/// ```
#[must_use]
pub const fn run_status_name(status: RunStatus) -> &'static str {
    match status {
        RunStatus::Running => "running",
        RunStatus::Completed => "completed",
        RunStatus::Aborted => "aborted",
        RunStatus::Interrupted => "interrupted",
    }
}

/// Why a run could not start or finish. Every message says what to do next.
#[derive(Debug, thiserror::Error)]
pub enum RunError {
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
    /// No sandbox backend could be used (ADR-0068 f).
    #[error("{0}")]
    Backend(#[source] BackendSelectionError),
    /// A resume would run on another backend than the run recorded; it never silently changes.
    #[error(
        "run {run_id} ran on the {} sandbox backend, but this resume selected {}; set \
         LUIGI_SANDBOX_BACKEND={} to resume it, or start a new run",
        recorded.display_name(),
        selected.display_name(),
        recorded.as_str()
    )]
    BackendChanged {
        /// The run.
        run_id: RunId,
        /// The backend its profile records.
        recorded: SandboxBackend,
        /// The backend this resume selected.
        selected: SandboxBackend,
    },
    /// `--model local` on a backend other than Firecracker (ADR-0069 e).
    #[error(
        "--model local needs the Firecracker sandbox backend, but this run selected {}; run on \
         Linux with KVM and the model image (`luigi doctor` checks both) with \
         LUIGI_SANDBOX_BACKEND unset or firecracker, or use --model mock",
        selected.display_name()
    )]
    LocalModelNeedsFirecracker {
        /// The backend this run selected.
        selected: SandboxBackend,
    },
    /// A local-model run cannot be resumed: its model guest is not restarted (ADR-0069 e).
    #[error(
        "run {run_id} used the local model, and local-model runs cannot be resumed yet; start a \
         new run with `luigi run --model local`"
    )]
    LocalModelResume {
        /// The run.
        run_id: RunId,
    },
    /// The loopback fixture target did not start.
    #[error("{0}")]
    Target(#[source] FixtureRuntimeError),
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
    /// The run is a live run, which is never resumed (ADR-0062 (m), (n)).
    #[error(
        "run {run_id} is a live run, and live runs are not resumed: first run `luigi run \
         rollback {run_id}` to roll back and verify any test item it seeded, then start a new \
         live run with `luigi run --mode live` and confirm its plan hash again; nothing was \
         changed"
    )]
    LiveRun {
        /// The run.
        run_id: RunId,
    },
    /// The run ended `Completed` or `Aborted`, so nothing is left to resume.
    #[error(
        "run {run_id} already ended {}, and a finished run is never run again; start a new run \
         with `luigi run --category <category>`",
        run_status_name(*status)
    )]
    RunFinished {
        /// The run.
        run_id: RunId,
        /// How it ended.
        status: RunStatus,
    },
    /// The catalog has no plan with this ID.
    #[error(
        "the catalog has no plan {plan_id}; list the plans of its category to see the plan IDs"
    )]
    UnknownPlan {
        /// The plan.
        plan_id: PlanId,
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

/// Where scenarios and plans are read from.
///
/// # Examples
///
/// ```
/// use luigi_app::running::SourcePaths;
///
/// let sources = SourcePaths { scenario_dir: "scenarios".into(), catalog_dir: "docs/attacks".into() };
/// assert!(sources.catalog_dir.ends_with("attacks"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourcePaths {
    /// The folder of scenario manifests.
    pub scenario_dir: PathBuf,
    /// The plan catalog, `docs/attacks` in the Luigi repository.
    pub catalog_dir: PathBuf,
}

/// Why a run stopped before all its attempts finished.
///
/// # Examples
///
/// ```
/// use luigi_app::running::StopReason;
///
/// assert_eq!(serde_json::to_string(&StopReason::AbortRequest)?, "\"abort-request\"");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum StopReason {
    /// The adapter's interrupt: Ctrl-C in the CLI, a cancelled request over MCP.
    Interrupt,
    /// An abort request, such as `luigi abort` from another process.
    AbortRequest,
}

/// The run summary, or why it could not be read.
///
/// # Examples
///
/// ```
/// use luigi_app::running::SummaryState;
///
/// let state = SummaryState::Unavailable("the database went away".to_owned());
/// assert!(matches!(state, SummaryState::Unavailable(_)));
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SummaryState {
    /// The summary, read back from the stored run.
    Ready(Box<SummaryView>),
    /// The run is stored, but its summary could not be read; the message says why.
    Unavailable(String),
}

/// The result of a run session: a new run or a resume.
///
/// # Examples
///
/// ```
/// use luigi_app::{progress::OutcomeTally, running::{RunResult, SummaryState}};
/// use luigi_core::execution::{mode::ExecutionMode, run::RunStatus};
/// use luigi_core::primitives::{ids::RunId, shuffle::ShuffleSeed};
///
/// let result = RunResult {
///     run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     status: RunStatus::Completed,
///     execution_mode: ExecutionMode::Sandbox,
///     profile: "loopback-fixtures".to_owned(),
///     sandbox_backend: Some(luigi_core::execution::sandbox_backend::SandboxBackend::Loopback),
///     started_at: "2026-12-15T10:00:00Z".parse()?,
///     duration_milliseconds: 1_500,
///     seed: ShuffleSeed::new(255),
///     scheduled: 0,
///     finished: 0,
///     outcomes: OutcomeTally::default(),
///     stopped_by: None,
///     summary: SummaryState::Unavailable("not read".to_owned()),
///     live: None,
/// };
/// assert_eq!(serde_json::to_value(&result)?["execution_mode"], "sandbox");
/// assert_eq!(serde_json::to_value(&result)?["sandbox_backend"], "loopback");
/// assert_eq!(result.isolation(), "fixture targets on host loopback, no VM isolation");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct RunResult {
    /// The run.
    pub run_id: RunId,
    /// Its final status.
    pub status: RunStatus,
    /// Its execution mode.
    pub execution_mode: ExecutionMode,
    /// The run profile, which labels how targets ran.
    pub profile: String,
    /// The sandbox backend the targets ran on (ADR-0068 f); `None` for a live run.
    pub sandbox_backend: Option<SandboxBackend>,
    /// When it started.
    pub started_at: UtcTimestamp,
    /// How long the session ran.
    pub duration_milliseconds: u64,
    /// The recorded shuffle seed.
    pub seed: ShuffleSeed,
    /// Attempts stored as scheduled.
    pub scheduled: u64,
    /// Attempts stored as finished.
    pub finished: u64,
    /// The final outcomes.
    pub outcomes: OutcomeTally,
    /// Why it stopped early, if it did.
    pub stopped_by: Option<StopReason>,
    /// The full run summary from the stats repository (ADR-0057 e).
    pub summary: SummaryState,
    /// What a live run adds: the target, the approved plan, the tokens and cost used and why
    /// attempts were halted. `None` for a sandbox run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live: Option<LiveRunSummary>,
}

impl RunResult {
    /// How the run's targets ran: its sandbox backend's label, or [`LIVE_ISOLATION_LABEL`].
    ///
    /// # Examples
    ///
    /// See [`RunResult`].
    #[must_use]
    pub fn isolation(&self) -> &'static str {
        self.sandbox_backend
            .map_or(LIVE_ISOLATION_LABEL, SandboxBackend::isolation_label)
    }
}

/// What the result of a live run adds (ADR-0061 g, i).
///
/// # Examples
///
/// ```
/// use luigi_app::{live::rollback::RollbackSummary, progress::UsageTotals, running::LiveRunSummary};
/// use luigi_core::{live::scope::LiveEnvironment, primitives::content_hash::ContentHash};
///
/// let summary = LiveRunSummary {
///     target_id: "bot".parse()?,
///     environment: LiveEnvironment::Staging,
///     approved_plan_hash: ContentHash::of_text("plan"),
///     authorization_reference: "SEC-1".to_owned(),
///     usage: UsageTotals::default(),
///     rollback: RollbackSummary::default(),
/// };
/// assert_eq!(serde_json::to_value(&summary)?["environment"], "staging");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct LiveRunSummary {
    /// The live target.
    pub target_id: TargetId,
    /// Where it runs; `production` is flagged in every view.
    #[schemars(with = "String")]
    pub environment: LiveEnvironment,
    /// The plan hash the operator confirmed.
    pub approved_plan_hash: ContentHash,
    /// The written authorization recorded with the approval.
    pub authorization_reference: String,
    /// Tokens, cost and halted attempts.
    pub usage: UsageTotals,
    /// What the run seeded and rolled back, with a Critical engine finding per failed rollback
    /// (ADR-0061 h).
    pub rollback: RollbackSummary,
}

/// What a live session knows before it runs, for its result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LiveHeader {
    /// The live target.
    pub(crate) target_id: TargetId,
    /// Where it runs.
    pub(crate) environment: LiveEnvironment,
    /// The confirmed plan hash.
    pub(crate) approved_plan_hash: ContentHash,
    /// The authorization reference.
    pub(crate) authorization_reference: String,
}

/// What the adapter gives a run session: its interrupt and its view of progress.
pub struct RunHooks {
    /// Resolves when the adapter asks to stop the run.
    pub interrupt: InterruptFuture,
    /// Sees the announcement and the progress; `None` reports nothing.
    pub observer: Option<Box<dyn RunObserver>>,
}

/// Loads the catalog and the valid manifests of the category.
///
/// # Errors
///
/// [`RunError::Catalog`], [`RunError::Scenarios`] or [`RunError::Policy`] when a source cannot
/// be read, [`RunError::InvalidScenarios`] naming every invalid manifest.
pub fn load_sources(
    sources: &SourcePaths,
    category: &CategoryId,
) -> Result<(PlanCatalog, Vec<ScenarioManifest>), RunError> {
    let catalog = load_catalog_from_directory(&sources.catalog_dir).map_err(RunError::Catalog)?;
    let filter = ScenarioFilter::category(category.clone());
    let report = SafetyPolicy::mvp_default()
        .map_err(RunError::Policy)
        .and_then(|policy| {
            load_scenario_directory(&sources.scenario_dir, &filter, &catalog, &policy)
                .map_err(RunError::Scenarios)
        })?;
    if !report.is_clean() {
        let details: Vec<String> = report.errors.iter().map(ToString::to_string).collect();
        return Err(RunError::InvalidScenarios {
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

/// Takes the run's lock, or says that another process drives the run.
///
/// # Errors
///
/// [`RunError::StillDriven`] when another holder has the lock, and [`RunError::Lock`] when it
/// cannot be checked.
pub async fn lock_run<Locks: RunLockPort>(
    locks: &Locks,
    run_id: RunId,
) -> Result<Locks::Lock, RunError> {
    locks
        .try_lock_run(run_id)
        .await
        .map_err(RunError::Lock)?
        .ok_or(RunError::StillDriven { run_id })
}

/// Holds the run's lock while `work` runs, then releases it. `work` does not start when the
/// lock cannot be taken.
///
/// # Errors
///
/// The errors of [`lock_run`], or the error of `work`.
pub async fn with_run_lock<Locks, Output>(
    locks: &Locks,
    run_id: RunId,
    work: impl Future<Output = Result<Output, RunError>> + Send,
) -> Result<Output, RunError>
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

/// What the result shows about the run itself.
pub(crate) struct RunHeader {
    /// The run.
    pub(crate) run_id: RunId,
    /// Its profile.
    pub(crate) profile: String,
    /// The sandbox backend; `None` for a live run.
    pub(crate) sandbox_backend: Option<SandboxBackend>,
    /// When it started.
    pub(crate) started_at: UtcTimestamp,
    /// Its recorded seed.
    pub(crate) seed: ShuffleSeed,
    /// Sandbox or live.
    pub(crate) execution_mode: ExecutionMode,
    /// The live facts, for a live run.
    pub(crate) live: Option<LiveHeader>,
}

/// One session of a run, ready to drive.
pub(crate) struct DriveSession {
    /// Start or resume.
    pub(crate) work: SessionWork,
    /// The run, for the result.
    pub(crate) header: RunHeader,
    /// The tally, already holding the stored events of a resumed run.
    pub(crate) tally: Arc<RunTally>,
    /// What the observer is told once the run can be aborted.
    pub(crate) announcement: RunAnnouncement,
}

/// Drives one session on the database with the rule judge and reads the run summary.
pub(crate) async fn drive_on_database<T: ExecutionTargetPort + 'static>(
    pool: &StorePool,
    session: DriveSession,
    target: Arc<T>,
    ids: Arc<dyn IdSourcePort>,
    hooks: RunHooks,
) -> Result<RunResult, RunError> {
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
        observer: hooks.observer,
        announcement,
    };
    let outcome = Box::pin(drive(&executor, work, &tally, session_hooks))
        .await
        .map_err(RunError::Engine);
    // Read even when the engine failed: the result is then dropped, and one read is cheaper to
    // keep than a second, untestable branch.
    let summary = summary_state(load_summary(&stats, header.run_id).await);
    outcome.map(|end| RunResult {
        run_id: header.run_id,
        status: end.report.status,
        execution_mode: header.execution_mode,
        profile: header.profile,
        sandbox_backend: header.sandbox_backend,
        started_at: header.started_at,
        duration_milliseconds: end.duration_milliseconds,
        seed: header.seed,
        scheduled: u64::try_from(end.report.scheduled_attempts).unwrap_or(u64::MAX),
        finished: u64::try_from(end.report.finished_attempts).unwrap_or(u64::MAX),
        outcomes: tally.outcomes(),
        stopped_by: end.stopped_by,
        summary,
        live: header.live.map(|live| LiveRunSummary {
            target_id: live.target_id,
            environment: live.environment,
            approved_plan_hash: live.approved_plan_hash,
            authorization_reference: live.authorization_reference,
            usage: tally.usage(),
            rollback: RollbackSummary::default(),
        }),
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
