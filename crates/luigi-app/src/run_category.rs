//! `run_scenarios`: plan a sandbox run of a category, and run it (ADR-0057 f, g, ADR-0060 c).
//!
//! Required role: `runner`, the ADR-0027 role that runs sandbox scenarios. Two use cases share
//! the planning:
//!
//! - [`PlanRun`] is the dry run: it loads the catalog and the manifests of the category and
//!   builds the plan, then returns the scenarios, the attempt count, the parallelism and the plan
//!   hash. It writes nothing and needs no database.
//! - [`RunCategory`] plans the same way on the selected sandbox backend (ADR-0068 f), then
//!   starts its run target, connects with
//!   `LUIGI_DATABASE_URL`, checks the schema, prepares this month's partitions and executes with
//!   the rule judge, holding the run's lock (ADR-0059 d). The adapter's interrupt and abort
//!   requests stop it.
//!
//! The execution mode is always `sandbox`; live runs go through [`crate::live::run`] (ADR-0004,
//! ADR-0060 c, ADR-0062 m).

use std::{collections::BTreeMap, num::NonZeroU32, sync::Arc};

use luigi_core::{
    execution::{
        events::scenario_facts::ScenarioFacts, mode::ExecutionMode, run::RunTrigger,
        run_model::RunModel, sandbox_backend::SandboxBackend,
    },
    live::plan_facts::LivePlanFacts,
    primitives::{
        content_hash::ContentHash,
        ids::{CategoryId, IdSourcePort, PlanId, RunId, ScenarioId},
        shuffle::{ShuffleSeed, SplitMix64Sequence},
        time::UtcTimestamp,
    },
};
use luigi_engine::plan::RunPlan;
use luigi_sandbox::host::instance_ids::SystemIdSource;
use luigi_store::{config::StoreConfig, repository::PgRunRepository, run_lock::PgRunLocks};
use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    planning::{PlanSelection, RunIdentity, build_run_plan},
    progress::RunTally,
    roles::{RequiredRole, UseCase},
    running::{
        DriveSession, RunError, RunHeader, RunHooks, RunResult, SourcePaths, TargetStarter,
        drive_on_database, load_sources,
        run_target::{RunTarget, TargetChoice, select_backend, stop_target},
        session::{RunAnnouncement, SessionWork},
        with_run_lock,
    },
    setup::{Environment, local_actor, ready_pool, store_config},
};

/// What to run: the scenarios of a category, how often and how parallel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunCategoryInput {
    /// Which scenarios, how often and how parallel.
    pub selection: PlanSelection,
    /// The seed to repeat, or `None` for a new one.
    pub seed: Option<ShuffleSeed>,
    /// Where scenarios and plans are read from.
    pub sources: SourcePaths,
    /// A standard run or a demo; with the backend and the model, it gives the run's profile.
    pub purpose: RunPurpose,
    /// The model behind the fixtures: `mock` (the default) or `local`, which needs Firecracker
    /// (ADR-0069 e).
    pub model: RunModel,
    /// What starts the run: the CLI or an MCP tool call.
    pub trigger: RunTrigger,
}

/// Why a sandbox run is started: it picks the run's profile, so demo runs are never compared
/// with other runs.
///
/// # Examples
///
/// ```
/// use luigi_app::{planning::{DEMO_PROFILE, LOOPBACK_PROFILE}, run_category::RunPurpose};
/// use luigi_core::execution::sandbox_backend::SandboxBackend;
///
/// assert_eq!(RunPurpose::Standard.profile(SandboxBackend::Loopback), LOOPBACK_PROFILE);
/// assert_eq!(RunPurpose::Demo.profile(SandboxBackend::Loopback), DEMO_PROFILE);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RunPurpose {
    /// `luigi run`, `run_scenarios` and `POST /runs`.
    #[default]
    Standard,
    /// `luigi demo`.
    Demo,
}

impl RunPurpose {
    /// The profile that records this purpose and `backend` in the run (ADR-0068 f).
    ///
    /// # Examples
    ///
    /// See [`RunPurpose`].
    #[must_use]
    pub const fn profile(self, backend: SandboxBackend) -> &'static str {
        match self {
            Self::Standard => backend.run_profile(),
            Self::Demo => backend.demo_profile(),
        }
    }

    /// The profile that records this purpose, `backend` and `model` in the run (ADR-0069 e).
    /// The local model has its own profile, whatever the purpose.
    ///
    /// # Errors
    ///
    /// [`RunError::LocalModelNeedsFirecracker`] for the local model on another backend.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::run_category::RunPurpose;
    /// use luigi_core::execution::{
    ///     run_model::{LOCAL_MODEL_RUN_PROFILE, RunModel},
    ///     sandbox_backend::SandboxBackend,
    /// };
    ///
    /// let firecracker = SandboxBackend::Firecracker;
    /// assert_eq!(
    ///     RunPurpose::Standard.model_profile(firecracker, RunModel::Local)?,
    ///     LOCAL_MODEL_RUN_PROFILE
    /// );
    /// assert!(RunPurpose::Standard.model_profile(SandboxBackend::Loopback, RunModel::Local).is_err());
    /// # Ok::<(), luigi_app::running::RunError>(())
    /// ```
    pub const fn model_profile(
        self,
        backend: SandboxBackend,
        model: RunModel,
    ) -> Result<&'static str, RunError> {
        match model {
            RunModel::Mock => Ok(self.profile(backend)),
            RunModel::Local => match model.run_profile(backend) {
                Some(profile) => Ok(profile),
                None => Err(RunError::LocalModelNeedsFirecracker { selected: backend }),
            },
        }
    }
}

/// One planned scenario.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PlannedScenario {
    /// The scenario.
    pub scenario_id: ScenarioId,
    /// The plan it verifies.
    pub plan_id: PlanId,
    /// Its attempts in the plan.
    pub attempts: u64,
}

/// What a run would do, without doing it (ADR-0060 c).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PlannedRun {
    /// The category.
    pub category: CategoryId,
    /// Always `sandbox`.
    pub execution_mode: ExecutionMode,
    /// The run profile.
    pub profile: String,
    /// The sandbox backend the run would use (ADR-0068 f).
    pub sandbox_backend: SandboxBackend,
    /// The model behind the fixtures (ADR-0069 e).
    pub model: RunModel,
    /// The selected scenarios, in plan order.
    pub scenarios: Vec<PlannedScenario>,
    /// Every attempt the run schedules.
    pub attempt_count: u64,
    /// How many attempts run at once; a local-model run is capped at the model's slots.
    pub parallel_attempts: NonZeroU32,
    /// The hash of what the run does: see [`plan_hash`].
    pub plan_hash: ContentHash,
}

/// What [`plan_hash`] covers.
#[derive(Serialize)]
struct HashedPlan<'plan> {
    execution_mode: ExecutionMode,
    profile: &'plan str,
    category: &'plan CategoryId,
    attempt_count: u64,
    parallel_attempts: NonZeroU32,
    trials: Option<NonZeroU32>,
    scenarios: Vec<&'plan ScenarioFacts>,
    /// The hash of the live facts (ADR-0061 i). Left out for sandbox runs, so their hash stays
    /// as it was.
    #[serde(skip_serializing_if = "Option::is_none")]
    live: Option<ContentHash>,
}

/// The hash of what a planned run does.
///
/// It covers the mode, profile, category, attempt count, parallelism, trials, and the recorded
/// facts of every scenario (plan content hash, controls,
/// probes and defense settings). The run ID, the seed, the start time and the canaries are left
/// out, so planning the same selection on the same sources gives the same hash.
///
/// # Examples
///
/// See [`PlanRun::run`].
#[must_use]
pub fn plan_hash(plan: &RunPlan, selection: &PlanSelection) -> ContentHash {
    hash_plan(plan, selection, None)
}

/// The hash of what a planned live run does (ADR-0061 i).
///
/// It covers everything [`plan_hash`] covers, plus the [`LivePlanFacts`]: the SHA-256 of the
/// scope file and of the target configuration, the target, environment, model provider, budget,
/// limits, prices, trials and estimate. Any change to them changes the hash, so an old
/// confirmation is refused.
///
/// # Examples
///
/// See [`plan_hash`]; the tests show that the live facts change the hash.
#[must_use]
pub fn live_plan_hash(
    plan: &RunPlan,
    selection: &PlanSelection,
    live: &LivePlanFacts,
) -> ContentHash {
    hash_plan(plan, selection, Some(live.content_hash()))
}

/// Hashes the plan, with the live facts' hash when there is one.
fn hash_plan(plan: &RunPlan, selection: &PlanSelection, live: Option<ContentHash>) -> ContentHash {
    let hashed = HashedPlan {
        execution_mode: plan.start.execution_mode,
        profile: &plan.start.profile,
        category: &selection.category,
        attempt_count: plan.start.scheduled_attempt_count,
        parallel_attempts: plan.resources.global_limits.max_concurrency(),
        trials: selection.trials,
        scenarios: plan
            .resources
            .scenarios
            .iter()
            .map(|scenario| &scenario.facts)
            .collect(),
        live,
    };
    // Serializing these plain types cannot fail.
    ContentHash::of_text(&serde_json::to_string(&hashed).unwrap_or_default())
}

/// The plan of a run, as the dry run shows it.
fn planned_run(plan: &RunPlan, selection: &PlanSelection, backend: SandboxBackend) -> PlannedRun {
    let mut attempts: BTreeMap<&ScenarioId, u64> = BTreeMap::new();
    for cell in plan.matrix.cells() {
        let count = attempts.entry(&cell.scenario_id).or_default();
        *count = count.saturating_add(1);
    }
    PlannedRun {
        category: selection.category.clone(),
        execution_mode: plan.start.execution_mode,
        profile: plan.start.profile.clone(),
        sandbox_backend: backend,
        model: RunModel::from_run_profile(&plan.start.profile),
        scenarios: plan
            .resources
            .scenarios
            .iter()
            .map(|scenario| PlannedScenario {
                scenario_id: scenario.scenario_id.clone(),
                plan_id: scenario.plan_id.clone(),
                attempts: attempts
                    .get(&scenario.scenario_id)
                    .copied()
                    .unwrap_or_default(),
            })
            .collect(),
        attempt_count: plan.start.scheduled_attempt_count,
        parallel_attempts: plan.resources.global_limits.max_concurrency(),
        plan_hash: plan_hash(plan, selection),
    }
}

/// A fresh shuffle seed, mixed from a new ULID.
pub(crate) fn fresh_seed(ids: &dyn IdSourcePort) -> ShuffleSeed {
    let bits = ids.next_ulid().0;
    let high = u64::try_from(bits >> 64_u32).unwrap_or_default();
    let low = u64::try_from(bits & u128::from(u64::MAX)).unwrap_or_default();
    ShuffleSeed::new(SplitMix64Sequence::new(ShuffleSeed::new(high ^ low)).next_u64())
}

/// Loads the sources and builds the plan of a new run.
fn build_plan(
    input: &RunCategoryInput,
    identity_of: impl FnOnce(&dyn IdSourcePort) -> RunIdentity,
    ids: &dyn IdSourcePort,
) -> Result<RunPlan, RunError> {
    let (catalog, manifests) = load_sources(&input.sources, &input.selection.category)?;
    build_run_plan(
        &manifests,
        &catalog,
        &input.selection,
        identity_of(ids),
        ids,
    )
    .map_err(RunError::Plan)
}

/// The identity of a new run started now with `profile`.
fn new_identity(
    input: &RunCategoryInput,
    profile: &'static str,
    environment: Environment<'_>,
    ids: &dyn IdSourcePort,
) -> RunIdentity {
    RunIdentity {
        run_id: RunId::generate(ids),
        seed: input.seed.unwrap_or_else(|| fresh_seed(ids)),
        started_at: UtcTimestamp::from_jiff(jiff::Timestamp::now()),
        profile,
        trigger: input.trigger,
        actor: local_actor(environment),
    }
}

/// The backend of a new run and the profile that records it with the model: the local model
/// is refused before anything is read unless the backend is Firecracker.
fn select_profile(
    input: &RunCategoryInput,
    environment: Environment<'_>,
) -> Result<(SandboxBackend, &'static str), RunError> {
    let backend = select_backend(environment)?;
    input
        .purpose
        .model_profile(backend, input.model)
        .map(|profile| (backend, profile))
}

/// The `run_scenarios` dry run: the plan, with nothing written (ADR-0060 c).
#[derive(Clone, Copy, Debug)]
pub struct PlanRun;

impl UseCase for PlanRun {
    const NAME: &'static str = "run_scenarios";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Runner;
    type Input = RunCategoryInput;
    type Output = PlannedRun;
}

impl PlanRun {
    /// Selects the sandbox backend, plans the run with `ids` for the run ID, the seed and the
    /// canaries, and returns the plan. Nothing is written.
    ///
    /// # Errors
    ///
    /// The [`RunError`] of selecting the backend, reading the sources or building the plan.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use luigi_app::{
    ///     planning::{LOOPBACK_PROFILE, PlanSelection},
    ///     run_category::{PlanRun, RunCategoryInput, RunPurpose},
    ///     running::SourcePaths,
    /// };
    /// use luigi_core::primitives::ids::CategoryId;
    /// use luigi_sandbox::host::instance_ids::SystemIdSource;
    ///
    /// let input = RunCategoryInput {
    ///     selection: PlanSelection::category(CategoryId::new("21-ai-ml-llm")?),
    ///     seed: None,
    ///     sources: SourcePaths { scenario_dir: "scenarios".into(), catalog_dir: "docs/attacks".into() },
    ///     purpose: RunPurpose::Standard,
    ///     model: luigi_core::execution::run_model::RunModel::Mock,
    ///     trigger: luigi_core::execution::run::RunTrigger::Mcp,
    /// };
    /// let planned = PlanRun::run(&input, &|_| None, &SystemIdSource)?;
    /// assert_eq!(planned.execution_mode.as_str(), "sandbox");
    /// assert_eq!(planned.profile, LOOPBACK_PROFILE);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn run(
        input: &RunCategoryInput,
        environment: Environment<'_>,
        ids: &dyn IdSourcePort,
    ) -> Result<PlannedRun, RunError> {
        let (backend, profile) = select_profile(input, environment)?;
        build_plan(
            input,
            |ids| new_identity(input, profile, environment, ids),
            ids,
        )
        .map(|plan| planned_run(&plan, &input.selection, backend))
    }
}

/// The `run_scenarios` run: a sandbox run of the category (ADR-0060 c).
#[derive(Clone, Copy, Debug)]
pub struct RunCategory;

impl UseCase for RunCategory {
    const NAME: &'static str = "run_scenarios";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Runner;
    type Input = RunCategoryInput;
    type Output = RunResult;
}

/// A planned run with its database settings, ready to execute.
pub struct PreparedRun {
    plan: RunPlan,
    choice: TargetChoice,
    config: StoreConfig,
    ids: Arc<dyn IdSourcePort>,
}

impl RunCategory {
    /// Selects the sandbox backend, plans the run and reads the database settings. Nothing is
    /// written yet, and nothing runs when the backend, the plan or the settings fail.
    ///
    /// # Errors
    ///
    /// The [`RunError`] of selecting the backend, reading the sources, building the plan or
    /// reading the database settings.
    pub fn prepare(
        input: &RunCategoryInput,
        environment: Environment<'_>,
    ) -> Result<PreparedRun, RunError> {
        let ids: Arc<dyn IdSourcePort> = Arc::new(SystemIdSource);
        let (backend, profile) = select_profile(input, environment)?;
        let plan = build_plan(
            input,
            |ids| new_identity(input, profile, environment, ids),
            ids.as_ref(),
        )?;
        let config = store_config(environment).map_err(RunError::Store)?;
        Ok(PreparedRun {
            plan,
            choice: TargetChoice {
                backend,
                model: input.model,
            },
            config,
            ids,
        })
    }
}

impl PreparedRun {
    /// The run this will start, so an adapter can name it before it ends.
    #[must_use]
    pub const fn run_id(&self) -> RunId {
        self.plan.start.run_id
    }

    /// The sandbox backend the run uses, so an adapter can show it before the run ends.
    #[must_use]
    pub const fn sandbox_backend(&self) -> SandboxBackend {
        self.choice.backend
    }

    /// Starts the run target of the selected backend and model, runs on the database holding
    /// the run's lock, and stops the target.
    ///
    /// # Errors
    ///
    /// The [`RunError`] of the fixtures, the database, the lock or the engine.
    pub async fn execute(
        self,
        start_target: &TargetStarter,
        hooks: RunHooks,
    ) -> Result<RunResult, RunError> {
        let Self {
            plan,
            choice,
            config,
            ids,
        } = self;
        let target = Arc::new(start_target(choice, Arc::clone(&ids)).await?);
        let result = run_on_database(&config, plan, Arc::clone(&target), ids, hooks).await;
        stop_target(target).await;
        result
    }
}

/// Executes the plan against the database, holding the run's lock, and returns the result.
async fn run_on_database(
    config: &StoreConfig,
    plan: RunPlan,
    target: Arc<RunTarget>,
    ids: Arc<dyn IdSourcePort>,
    hooks: RunHooks,
) -> Result<RunResult, RunError> {
    let pool = ready_pool(config).await?;
    PgRunRepository::new(pool.clone())
        .prepare_partitions(plan.start.started_at)
        .await
        .map_err(RunError::Store)?;
    let start = plan.start.clone();
    let session = DriveSession {
        header: RunHeader {
            run_id: start.run_id,
            sandbox_backend: SandboxBackend::from_run_profile(&start.profile),
            profile: start.profile,
            started_at: start.started_at,
            seed: start.shuffle_seed,
            execution_mode: ExecutionMode::Sandbox,
            live: None,
        },
        announcement: RunAnnouncement::Started {
            run_id: start.run_id,
            scheduled_attempts: start.scheduled_attempt_count,
        },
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

#[cfg(test)]
mod tests;
