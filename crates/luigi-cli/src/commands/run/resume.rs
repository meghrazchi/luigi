//! `luigi run resume <run-id>`: continues an interrupted sandbox run (ADR-0059, ADR-0034).
//!
//! Required role: `runner`, as for `luigi run` (ADR-0059 a). The steps:
//!
//! 1. Start the fixtures, connect with `LUIGI_DATABASE_URL` and check the schema, as
//!    `luigi run` does.
//! 2. Take the run's lock (ADR-0059 d). When another process holds it, the run is still being
//!    driven, and the resume is refused.
//! 3. Read the run's events and check it: it must exist, be a sandbox run (b), and not have
//!    ended `Completed` or `Aborted`.
//! 4. Rebuild its resources from its `ScenarioRecorded` facts and today's manifests and catalog
//!    of its category, with a fresh canary per scenario (c, e). A missing or changed scenario
//!    refuses the resume and is named.
//! 5. Only now write: a run a crash left `Running` is reconciled first (its unfinished attempts
//!    become `Interrupted`), then the engine resumes it. Attempts that did not finish run again
//!    as new attempts; finished attempts are never re-run.
//! 6. Drive with the same progress, Ctrl-C and `luigi abort` handling as `luigi run`, release
//!    the lock, stop the fixtures and print the same result.
//!
//! Every refusal of steps 2 to 4 happens before anything is written to the event log or the
//! audit log (f). The execution mode stays `sandbox`; live runs are refused.

use std::{future::Future, io::Write, sync::Arc};

use luigi_ai_targets::loopback_target::LoopbackFixtureTarget;
use luigi_core::{
    execution::{
        events::{
            envelope::RunEventEnvelope, payload::RunEventPayload, scenario_facts::ScenarioFacts,
        },
        run::{Run, RunStatus},
    },
    ports::{audit_log::AuditLogPort, run_repository::RunRepositoryPort},
    primitives::{
        ids::{CategoryId, IdSourcePort, RunId},
        time::UtcTimestamp,
    },
    results::audit_chain::AuditActor,
};
use luigi_engine::{
    backoff::StorageBackoff, clock::TokioClock, executor::ResumeRequest, plan::RunResources,
    recovery::reconcile_run, writer::EventStamps,
};
use luigi_sandbox::host::instance_ids::SystemIdSource;
use luigi_store::{
    audit::PgAuditLog, config::StoreConfig, repository::PgRunRepository, run_lock::PgRunLocks,
};

use super::{
    DriveSession, Hooks, RunCommandError, RunHeader, TargetStarter, cli_actor, drive_on_database,
    load_sources, ready_pool, report_outcome, session::SessionWork, start_loopback_target,
    stop_target, with_run_lock,
};
use crate::{
    arguments::ResumeArguments,
    commands::{CliContext, ExitStatusCode, database::store_config},
    output::{
        OutputError,
        run_report::{ISOLATION_LABEL, RunResult},
    },
    planning::resume::{RebuildError, rebuild_run_resources},
    progress::RunTally,
};

/// Rebuilds a run's resources from its category and recorded scenario facts.
pub(crate) type Rebuild<'rebuild> =
    dyn Fn(&CategoryId, &[ScenarioFacts]) -> Result<RunResources, RunCommandError> + 'rebuild;

/// What the event log says about a run, for the resume checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedRun {
    /// The run record from `RunStarted`.
    pub run: Run,
    /// The status of the last `RunFinished`, or `Running` without one.
    pub status: RunStatus,
    /// The first `ScenarioRecorded` facts of each scenario, in log order.
    pub scenarios: Vec<ScenarioFacts>,
}

impl RecordedRun {
    /// Folds a run's events, or `None` when they have no `RunStarted`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_cli::commands::run::resume::RecordedRun;
    ///
    /// assert_eq!(RecordedRun::from_events(&[]), None);
    /// ```
    #[must_use]
    pub fn from_events(events: &[RunEventEnvelope]) -> Option<Self> {
        let mut run = None;
        let mut status = RunStatus::Running;
        let mut scenarios: Vec<ScenarioFacts> = Vec::new();
        for event in events {
            match event.payload() {
                RunEventPayload::RunStarted { run: started } => {
                    run.get_or_insert_with(|| started.clone());
                }
                RunEventPayload::RunFinished { status: finished } => status = *finished,
                RunEventPayload::ScenarioRecorded { scenario }
                    if scenarios
                        .iter()
                        .all(|known| known.scenario_id != scenario.scenario_id) =>
                {
                    scenarios.push(scenario.clone());
                }
                _ => {}
            }
        }
        run.map(|run| Self {
            run,
            status,
            scenarios,
        })
    }

    /// Checks that the run may be resumed and rebuilds its resources (ADR-0059 b, c).
    ///
    /// `rebuild` loads today's manifests of the run's category, the first recorded scenario's,
    /// and rebuilds the resources from the recorded facts.
    ///
    /// # Errors
    ///
    /// [`RunCommandError::LiveRun`], [`RunCommandError::RunFinished`],
    /// [`RunCommandError::Rebuild`], and the errors of loading the sources.
    pub(crate) fn check_resumable(
        &self,
        rebuild: &Rebuild<'_>,
    ) -> Result<RunResources, RunCommandError> {
        let run_id = self.run.run_id();
        if self.run.execution_mode().is_live() {
            return Err(RunCommandError::LiveRun { run_id });
        }
        if matches!(self.status, RunStatus::Completed | RunStatus::Aborted) {
            return Err(RunCommandError::RunFinished {
                run_id,
                status: self.status,
            });
        }
        let Some(category) = self.scenarios.first().map(|facts| facts.category.clone()) else {
            return Err(RunCommandError::Rebuild {
                run_id,
                source: Box::new(RebuildError::NothingRecorded),
            });
        };
        rebuild(&category, &self.scenarios)
    }
}

/// The line written once the resumed run can be aborted.
fn announcement(run_id: RunId, tally: &RunTally) -> String {
    let counts = tally.resume_counts();
    format!(
        "Run {run_id} resumed: {} finished attempts kept, {} attempts run again, \
         {ISOLATION_LABEL}.\nStop it with Ctrl-C, or with `luigi abort {run_id}` from another \
         terminal.",
        counts.kept, counts.requeued
    )
}

/// Runs `luigi run resume`.
///
/// Required role: `runner` (ADR-0027, ADR-0059 a). The result goes to `out`; progress (table
/// format only) and errors go to `err`. Exit code `0` when the run completed, `1` when it was
/// aborted, interrupted again or refused (unknown, finished, changed scenarios, still driven),
/// `2` for a live run.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
///
/// # Examples
///
/// ```
/// use clap::Parser;
/// use luigi_cli::arguments::{CliArguments, Command, RunAction};
/// use luigi_cli::commands::{CliContext, ctrl_c, run::resume::run_resume};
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
/// let parsed = CliArguments::try_parse_from(["luigi", "run", "resume", "01J0000000000000000000000R"])?;
/// let Command::Run(command) = parsed.command else {
///     return Ok(());
/// };
/// let Some(RunAction::Resume(arguments)) = command.action else {
///     return Ok(());
/// };
/// let (mut out, mut err) = (Vec::new(), Vec::new());
/// assert_eq!(run_resume(&arguments, &context, &mut out, &mut err)?, 1);
/// assert!(String::from_utf8(err)?.contains("LUIGI_DATABASE_URL"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_resume(
    arguments: &ResumeArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let outcome = resume_and_run(arguments, context, &start_loopback_target);
    report_outcome(outcome, &arguments.display, false, out, err)
}

/// Starts the fixtures, resumes the run on the database and stops the fixtures.
fn resume_and_run(
    arguments: &ResumeArguments,
    context: &CliContext<'_>,
    start_target: &TargetStarter,
) -> Result<RunResult, RunCommandError> {
    let config = store_config(context.environment).map_err(RunCommandError::Store)?;
    let actor = cli_actor(context.environment);
    let ids: Arc<dyn IdSourcePort> = Arc::new(SystemIdSource);
    context.runtime.block_on(async {
        let target = Arc::new(start_target(Arc::clone(&ids)).await?);
        let hooks = Hooks::new(context, &arguments.display);
        let resumed = ResumeOnDatabase {
            arguments,
            actor,
            target: Arc::clone(&target),
            ids,
            hooks,
        };
        let result = Box::pin(resumed.run(&config)).await;
        stop_target(target).await;
        result
    })
}

/// One resume, ready to run on the database.
struct ResumeOnDatabase<'arguments> {
    arguments: &'arguments ResumeArguments,
    actor: AuditActor,
    target: Arc<LoopbackFixtureTarget>,
    ids: Arc<dyn IdSourcePort>,
    hooks: Hooks,
}

impl ResumeOnDatabase<'_> {
    /// Connects, then checks, reconciles and drives the run while holding its lock.
    async fn run(self, config: &StoreConfig) -> Result<RunResult, RunCommandError> {
        let pool = ready_pool(config).await?;
        let repository = PgRunRepository::new(pool.clone());
        let stores = ResumeStores {
            repository: &repository,
            audit_log: &PgAuditLog::new(pool.clone()),
            backoff: StorageBackoff::DEFAULT,
        };
        let partitions = async {
            repository
                .prepare_partitions(UtcTimestamp::from_jiff(jiff::Timestamp::now()))
                .await
                .map(drop)
                .map_err(RunCommandError::Store)
        };
        let session = async {
            let session = prepare_resume(
                &stores,
                partitions,
                self.arguments,
                self.actor,
                Arc::clone(&self.ids),
            )
            .await?;
            drive_on_database(&pool, session, self.target, self.ids, self.hooks).await
        };
        with_run_lock(
            &PgRunLocks::new(pool.clone()),
            self.arguments.run_id,
            Box::pin(session),
        )
        .await
    }
}

/// Where a resume reads and writes the run.
pub(crate) struct ResumeStores<'stores, Repository, Audit> {
    /// The run's event log.
    pub(crate) repository: &'stores Repository,
    /// The audit log, for the reconciliation of a crashed run.
    pub(crate) audit_log: &'stores Audit,
    /// How storage calls are retried.
    pub(crate) backoff: StorageBackoff,
}

/// Checks the run, then prepares the partitions, reconciles a crashed run and builds the resume
/// session. Call it while holding the run's lock.
///
/// # Errors
///
/// A [`RunCommandError`] refusal, before `partitions` runs and before anything is written, or
/// the error of a later step.
pub(crate) async fn prepare_resume<Repository, Audit>(
    stores: &ResumeStores<'_, Repository, Audit>,
    partitions: impl Future<Output = Result<(), RunCommandError>> + Send,
    arguments: &ResumeArguments,
    actor: AuditActor,
    ids: Arc<dyn IdSourcePort>,
) -> Result<DriveSession, RunCommandError>
where
    Repository: RunRepositoryPort,
    Audit: AuditLogPort,
{
    let run_id = arguments.run_id;
    let events = load_events(stores.repository, run_id).await?;
    let recorded =
        RecordedRun::from_events(&events).ok_or(RunCommandError::UnknownRun { run_id })?;
    let resources = recorded.check_resumable(&|category, scenarios| {
        let (catalog, manifests) = load_sources(&arguments.sources, category)?;
        rebuild_run_resources(
            scenarios,
            &manifests,
            &catalog,
            arguments.parallel,
            ids.as_ref(),
        )
        .map_err(|source| RunCommandError::Rebuild {
            run_id,
            source: Box::new(source),
        })
    })?;
    // Every check passed: from here on the run's log and the audit log are written.
    partitions.await?;
    let is_running = recorded.status == RunStatus::Running;
    let events = reconciled_events(stores, ids, run_id, is_running).await?;
    let tally = Arc::new(RunTally::default());
    tally.record(&events);
    Ok(DriveSession {
        announcement: announcement(run_id, &tally),
        work: SessionWork::Resume(Box::new(ResumeRequest {
            run_id,
            resources,
            actor,
        })),
        header: RunHeader {
            run_id,
            profile: recorded.run.profile().to_owned(),
            started_at: recorded.run.started_at(),
            seed: recorded.run.shuffle_seed(),
        },
        tally,
    })
}

/// Reconciles the run when a crash left it `Running`, then loads its events.
async fn reconciled_events<Repository, Audit>(
    stores: &ResumeStores<'_, Repository, Audit>,
    ids: Arc<dyn IdSourcePort>,
    run_id: RunId,
    is_running: bool,
) -> Result<Vec<RunEventEnvelope>, RunCommandError>
where
    Repository: RunRepositoryPort,
    Audit: AuditLogPort,
{
    if is_running {
        let stamps = EventStamps {
            id_source: ids,
            clock: Arc::new(TokioClock::from_system_time()),
        };
        reconcile_run(
            stores.repository,
            stores.audit_log,
            &stamps,
            stores.backoff,
            run_id,
        )
        .await
        .map_err(RunCommandError::Engine)?;
    }
    load_events(stores.repository, run_id).await
}

/// Loads every event of the run.
async fn load_events<Repository: RunRepositoryPort>(
    repository: &Repository,
    run_id: RunId,
) -> Result<Vec<RunEventEnvelope>, RunCommandError> {
    repository
        .load_run_events(run_id)
        .await
        .map_err(RunCommandError::Repository)
}

#[cfg(test)]
mod tests;
