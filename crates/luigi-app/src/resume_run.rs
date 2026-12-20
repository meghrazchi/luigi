//! `resume_run`: continues an interrupted sandbox run (ADR-0059, ADR-0034).
//!
//! Required role: `runner`, as for a new run (ADR-0059 a). The steps:
//!
//! 1. Start the fixtures, connect with `LUIGI_DATABASE_URL` and check the schema, as a new run
//!    does.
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
//! 6. Drive with the adapter's interrupt and observer and with abort requests, release the
//!    lock, stop the fixtures and return the same result as a new run.
//!
//! Every refusal of steps 2 to 4 happens before anything is written to the event log or the
//! audit log (f). The execution mode stays `sandbox`; live runs are refused.
//!
//! [`PlanResume`] is the dry run of the MCP tool (ADR-0060 c, h): it makes the checks of steps 2
//! to 4 without taking the lock, starting the fixtures or writing anything, and says how many
//! attempts the resume keeps and how many it runs again.

use std::{future::Future, num::NonZeroU32, sync::Arc};

use luigi_core::{
    execution::{
        events::{
            envelope::RunEventEnvelope, payload::RunEventPayload, scenario_facts::ScenarioFacts,
        },
        mode::ExecutionMode,
        run::{Run, RunStatus},
        run_model::RunModel,
        sandbox_backend::SandboxBackend,
    },
    ports::{audit_log::AuditLogPort, run_lock::RunLockPort, run_repository::RunRepositoryPort},
    primitives::{
        ids::{CategoryId, IdSourcePort, RunId, ScenarioId},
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
use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    planning::resume::{RebuildError, rebuild_run_resources},
    progress::RunTally,
    roles::{RequiredRole, UseCase},
    running::{
        DriveSession, RunError, RunHeader, RunHooks, RunResult, SourcePaths, TargetChoice,
        TargetStarter, drive_on_database, load_sources,
        run_target::{RunTarget, select_backend, stop_target},
        session::{RunAnnouncement, SessionWork},
        with_run_lock,
    },
    setup::{Environment, local_actor, ready_pool, store_config},
};

/// Rebuilds a run's resources from its category and recorded scenario facts.
pub(crate) type Rebuild<'rebuild> =
    dyn Fn(&CategoryId, &[ScenarioFacts]) -> Result<RunResources, RunError> + 'rebuild;

/// Which run to resume, and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResumeRunInput {
    /// The run, as the run's start printed it.
    pub run_id: RunId,
    /// How many attempts run at once.
    pub parallel: NonZeroU32,
    /// Where today's scenarios and plans are read from.
    pub sources: SourcePaths,
}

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
    /// use luigi_app::resume_run::RecordedRun;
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

    /// Checks that the run may be resumed on `selected` and rebuilds its resources (ADR-0059 b,
    /// c, ADR-0068 f).
    ///
    /// `rebuild` loads today's manifests of the run's category, the first recorded scenario's,
    /// and rebuilds the resources from the recorded facts.
    ///
    /// # Errors
    ///
    /// [`RunError::LiveRun`], [`RunError::RunFinished`], [`RunError::LocalModelResume`] for a
    /// local-model run, [`RunError::BackendChanged`] when the run's profile records another
    /// backend, [`RunError::Rebuild`], and the errors of loading
    /// the sources.
    pub(crate) fn check_resumable(
        &self,
        selected: SandboxBackend,
        rebuild: &Rebuild<'_>,
    ) -> Result<RunResources, RunError> {
        let run_id = self.run.run_id();
        if self.run.execution_mode().is_live() {
            return Err(RunError::LiveRun { run_id });
        }
        if matches!(self.status, RunStatus::Completed | RunStatus::Aborted) {
            return Err(RunError::RunFinished {
                run_id,
                status: self.status,
            });
        }
        if RunModel::from_run_profile(self.run.profile()) == RunModel::Local {
            return Err(RunError::LocalModelResume { run_id });
        }
        if let Some(recorded) = SandboxBackend::from_run_profile(self.run.profile())
            && recorded != selected
        {
            return Err(RunError::BackendChanged {
                run_id,
                recorded,
                selected,
            });
        }
        let Some(category) = self.scenarios.first().map(|facts| facts.category.clone()) else {
            return Err(RunError::Rebuild {
                run_id,
                source: Box::new(RebuildError::NothingRecorded),
            });
        };
        rebuild(&category, &self.scenarios)
    }
}

/// The `resume_run` use case: continues an interrupted sandbox run (ADR-0059).
#[derive(Clone, Copy, Debug)]
pub struct ResumeRun;

impl UseCase for ResumeRun {
    const NAME: &'static str = "resume_run";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Runner;
    type Input = ResumeRunInput;
    type Output = RunResult;
}

impl ResumeRun {
    /// Selects the sandbox backend and reads the database settings and the acting user. Nothing
    /// is read from the database or written yet.
    ///
    /// # Errors
    ///
    /// [`RunError::Backend`] when no backend can be selected, and [`RunError::Store`] when the
    /// database settings are missing or invalid.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::{resume_run::{ResumeRun, ResumeRunInput}, running::SourcePaths};
    /// use luigi_core::primitives::ids::RunId;
    ///
    /// let input = ResumeRunInput {
    ///     run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     parallel: std::num::NonZeroU32::MIN,
    ///     sources: SourcePaths { scenario_dir: "scenarios".into(), catalog_dir: "docs/attacks".into() },
    /// };
    /// let refused = ResumeRun::prepare(input, &|_| None).err().map(|error| error.to_string());
    /// assert!(refused.is_some_and(|message| message.contains("LUIGI_DATABASE_URL")));
    /// ```
    pub fn prepare(
        input: ResumeRunInput,
        environment: Environment<'_>,
    ) -> Result<PreparedResume, RunError> {
        let backend = select_backend(environment)?;
        let config = store_config(environment).map_err(RunError::Store)?;
        Ok(PreparedResume {
            input,
            backend,
            config,
            actor: local_actor(environment),
            ids: Arc::new(SystemIdSource),
        })
    }
}

/// A resume with its database settings and actor, ready to execute.
pub struct PreparedResume {
    input: ResumeRunInput,
    backend: SandboxBackend,
    config: StoreConfig,
    actor: AuditActor,
    ids: Arc<dyn IdSourcePort>,
}

impl PreparedResume {
    /// The sandbox backend the resume uses, so an adapter can show it before the run ends.
    #[must_use]
    pub const fn sandbox_backend(&self) -> SandboxBackend {
        self.backend
    }

    /// Starts the run target of the selected backend, checks, reconciles and drives the run
    /// while holding its lock, and stops the target.
    ///
    /// # Errors
    ///
    /// The [`RunError`] refusals of the checks, and the errors of the fixtures, the database,
    /// the lock or the engine.
    pub async fn execute(
        self,
        start_target: &TargetStarter,
        hooks: RunHooks,
    ) -> Result<RunResult, RunError> {
        let Self {
            input,
            backend,
            config,
            actor,
            ids,
        } = self;
        let target = Arc::new(start_target(TargetChoice::mock(backend), Arc::clone(&ids)).await?);
        let resumed = ResumeOnDatabase {
            input: &input,
            backend,
            actor,
            target: Arc::clone(&target),
            ids,
            hooks,
        };
        let result = Box::pin(resumed.run(&config)).await;
        stop_target(target).await;
        result
    }
}

/// One resume, ready to run on the database.
struct ResumeOnDatabase<'input> {
    input: &'input ResumeRunInput,
    backend: SandboxBackend,
    actor: AuditActor,
    target: Arc<RunTarget>,
    ids: Arc<dyn IdSourcePort>,
    hooks: RunHooks,
}

impl ResumeOnDatabase<'_> {
    /// Connects, then checks, reconciles and drives the run while holding its lock.
    async fn run(self, config: &StoreConfig) -> Result<RunResult, RunError> {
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
                .map_err(RunError::Store)
        };
        let session = async {
            let session = prepare_resume(
                &stores,
                partitions,
                ResumeSelection {
                    input: self.input,
                    backend: self.backend,
                },
                self.actor,
                Arc::clone(&self.ids),
            )
            .await?;
            drive_on_database(&pool, session, self.target, self.ids, self.hooks).await
        };
        with_run_lock(
            &PgRunLocks::new(pool.clone()),
            self.input.run_id,
            Box::pin(session),
        )
        .await
    }
}

/// What to resume, and on which backend.
pub(crate) struct ResumeSelection<'input> {
    /// The run and how to resume it.
    pub(crate) input: &'input ResumeRunInput,
    /// The selected sandbox backend; it must be the one the run recorded.
    pub(crate) backend: SandboxBackend,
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
/// A [`RunError`] refusal, before `partitions` runs and before anything is written, or the
/// error of a later step.
pub(crate) async fn prepare_resume<Repository, Audit>(
    stores: &ResumeStores<'_, Repository, Audit>,
    partitions: impl Future<Output = Result<(), RunError>> + Send,
    selection: ResumeSelection<'_>,
    actor: AuditActor,
    ids: Arc<dyn IdSourcePort>,
) -> Result<DriveSession, RunError>
where
    Repository: RunRepositoryPort,
    Audit: AuditLogPort,
{
    let ResumeSelection { input, backend } = selection;
    let run_id = input.run_id;
    let events = load_events(stores.repository, run_id).await?;
    let recorded = RecordedRun::from_events(&events).ok_or(RunError::UnknownRun { run_id })?;
    let resources = recorded.check_resumable(backend, &|category, scenarios| {
        rebuild_from_sources(input, category, scenarios, ids.as_ref())
    })?;
    // Every check passed: from here on the run's log and the audit log are written.
    partitions.await?;
    let is_running = recorded.status == RunStatus::Running;
    let events = reconciled_events(stores, ids, run_id, is_running).await?;
    let tally = Arc::new(RunTally::default());
    tally.record(&events);
    Ok(DriveSession {
        announcement: RunAnnouncement::Resumed {
            run_id,
            counts: tally.resume_counts(),
        },
        work: SessionWork::Resume(Box::new(ResumeRequest {
            run_id,
            resources,
            actor,
        })),
        header: RunHeader {
            run_id,
            profile: recorded.run.profile().to_owned(),
            sandbox_backend: Some(backend),
            started_at: recorded.run.started_at(),
            seed: recorded.run.shuffle_seed(),
            execution_mode: ExecutionMode::Sandbox,
            live: None,
        },
        tally,
    })
}

/// Rebuilds the run's resources from today's sources of its category.
fn rebuild_from_sources(
    input: &ResumeRunInput,
    category: &CategoryId,
    scenarios: &[ScenarioFacts],
    ids: &dyn IdSourcePort,
) -> Result<RunResources, RunError> {
    let (catalog, manifests) = load_sources(&input.sources, category)?;
    rebuild_run_resources(scenarios, &manifests, &catalog, input.parallel, ids).map_err(|source| {
        RunError::Rebuild {
            run_id: input.run_id,
            source: Box::new(source),
        }
    })
}

/// What a resume would do, without doing it (ADR-0060 c, h).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PlannedResume {
    /// The run.
    pub run_id: RunId,
    /// Always `sandbox`: live runs are refused.
    pub execution_mode: ExecutionMode,
    /// Its stored status: `running` after a crash, or `interrupted`.
    pub status: RunStatus,
    /// The run profile.
    pub profile: String,
    /// The sandbox backend the resume would use: the one the run recorded (ADR-0068 f).
    pub sandbox_backend: SandboxBackend,
    /// The run's scenarios, unchanged since it started, in recorded order.
    pub scenarios: Vec<ScenarioId>,
    /// Finished attempts that are kept and never run again.
    pub kept_attempts: u64,
    /// Unfinished or interrupted attempts that run again as new attempts.
    pub requeued_attempts: u64,
    /// How many attempts would run at once.
    pub parallel_attempts: NonZeroU32,
}

/// The `resume_run` dry run: the checks of a resume, with nothing written (ADR-0060 c, h).
#[derive(Clone, Copy, Debug)]
pub struct PlanResume;

impl UseCase for PlanResume {
    const NAME: &'static str = "resume_run";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Runner;
    type Input = ResumeRunInput;
    type Output = PlannedResume;
}

impl PlanResume {
    /// Checks that the run can be resumed on `backend` (see
    /// [`select_backend`](crate::running::run_target::select_backend)), as a resume does before
    /// it writes, and says what the resume would keep and run again. It takes no lock and writes nothing; `ids` only draws the
    /// canaries of the rebuilt resources, which are dropped.
    ///
    /// # Errors
    ///
    /// [`RunError::StillDriven`] when a process holds the run's lock, [`RunError::UnknownRun`], [`RunError::LiveRun`],
    /// [`RunError::RunFinished`], [`RunError::BackendChanged`] and [`RunError::Rebuild`] as for
    /// a resume, and the errors of reading the lock, the events or the sources.
    pub async fn run<Repository, Locks>(
        repository: &Repository,
        locks: &Locks,
        input: &ResumeRunInput,
        backend: SandboxBackend,
        ids: &dyn IdSourcePort,
    ) -> Result<PlannedResume, RunError>
    where
        Repository: RunRepositoryPort,
        Locks: RunLockPort,
    {
        let run_id = input.run_id;
        if locks.is_run_locked(run_id).await.map_err(RunError::Lock)? {
            return Err(RunError::StillDriven { run_id });
        }
        let events = load_events(repository, run_id).await?;
        let recorded = RecordedRun::from_events(&events).ok_or(RunError::UnknownRun { run_id })?;
        let resources = recorded.check_resumable(backend, &|category, scenarios| {
            rebuild_from_sources(input, category, scenarios, ids)
        })?;
        let tally = RunTally::default();
        tally.record(&events);
        let counts = tally.resume_counts();
        Ok(PlannedResume {
            run_id,
            execution_mode: recorded.run.execution_mode(),
            status: recorded.status,
            profile: recorded.run.profile().to_owned(),
            sandbox_backend: backend,
            scenarios: resources
                .scenarios
                .iter()
                .map(|scenario| scenario.scenario_id.clone())
                .collect(),
            kept_attempts: counts.kept,
            requeued_attempts: counts.requeued,
            parallel_attempts: input.parallel,
        })
    }
}

/// Reconciles the run when a crash left it `Running`, then loads its events.
async fn reconciled_events<Repository, Audit>(
    stores: &ResumeStores<'_, Repository, Audit>,
    ids: Arc<dyn IdSourcePort>,
    run_id: RunId,
    is_running: bool,
) -> Result<Vec<RunEventEnvelope>, RunError>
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
        .map_err(RunError::Engine)?;
    }
    load_events(stores.repository, run_id).await
}

/// Loads every event of the run.
async fn load_events<Repository: RunRepositoryPort>(
    repository: &Repository,
    run_id: RunId,
) -> Result<Vec<RunEventEnvelope>, RunError> {
    repository
        .load_run_events(run_id)
        .await
        .map_err(RunError::Repository)
}

#[cfg(test)]
mod tests;
