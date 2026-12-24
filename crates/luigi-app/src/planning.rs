//! The run-plan builder: validated scenario manifests in, an engine [`RunPlan`] out (ADR-0057 g).
//!
//! The builder lives in the composition root, so `luigi-engine` stays free of the catalog. It is
//! pure: the run ID, the seed, the start time and the canaries come from the caller and the
//! [`IdSourcePort`], so the same inputs give the same plan.
//!
//! What it does for every selected scenario:
//!
//! - **Matrix:** the scenario's axes (probes and benign controls × variants × trials × defense
//!   settings) with `--trials` applied, crossed with the scenario's own target only. The target is
//!   the manifest's `sandbox_profile`, a loopback fixture ID such as `fixture-chatbot`. All
//!   groups are shuffled together with the run's recorded seed
//!   ([`expand_grouped_attempt_matrix`]).
//! - **Canary:** one fresh synthetic canary per scenario per run, `LUIGI-CANARY-<ULID>`, planted in
//!   every fixture of the scenario and substituted for `{{canary}}`. ADR-0045 asks for a canary
//!   per attempt; whether a per-run canary is enough for local fixture runs is an open owner
//!   question, so the builder keeps it per scenario until it is decided.
//! - **Turns:** every probe variant's turns with its substitutions and the canary applied, and
//!   every benign control's turns, keyed by `(probe, variant)`.
//! - **Benign markers:** extracted from each benign control's rendered turns with
//!   [`luigi_core::ports::judge::extract_benign_marker`].
//! - **Defense switches:** from the defense settings, checked against the fixture's switches.
//! - **Judge:** the expectation, the judged canaries, the patterns and the forbidden tools from the
//!   canary objective (see [`judging`]).
//! - **Facts:** the [`luigi_core::execution::events::scenario_facts::ScenarioFacts`] the run
//!   records, from the manifest and the plan.
//! - **Targets:** one [`TargetBlueprint`] per target, with the sandbox default limits.
//! - **Run record:** a [`RunStart`] in the sandbox execution mode, triggered from the CLI, with the
//!   recorded seed and the profile that labels the run.
//!
//! Only AI scenarios are planned: the loopback fixture target runs AI actions only. The execution
//! mode is always [`ExecutionMode::Sandbox`]; live runs are planned by [`live::build_live_run_plan`].

mod blueprint;
pub mod judging;
pub mod live;
pub mod resume;

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU32,
};

use luigi_ai_targets::fixture_runtime::target_ids::FixtureTargetId;
use luigi_catalog::plans::catalog::PlanCatalog;
use luigi_core::{
    execution::{
        attempt_matrix::{
            AttemptMatrixError, AttemptMatrixSpec, ScenarioAxes, expand_grouped_attempt_matrix,
        },
        events::payload::SamplingParameters,
        mode::ExecutionMode,
        run::{RunStart, RunTrigger},
        run_model::{LOCAL_MODEL_PARALLEL_ATTEMPTS, RunModel},
        sandbox_backend::SandboxBackend,
        scheduling::{
            limits::{Budget, GlobalLimits, LimitsError, TargetLimits},
            retry::RetryPolicy,
            timeout::AttemptTimeoutPolicy,
        },
    },
    ports::{judge::JudgeError, os_family::OsFamily},
    primitives::{
        ids::{
            CategoryId, DefenseSettingId, DefenseSwitchName, IdSourcePort, PlanId, ProbeId, RunId,
            SandboxProfileName, ScenarioId, TargetId,
        },
        shuffle::ShuffleSeed,
        time::UtcTimestamp,
    },
    results::{
        audit_chain::AuditActor,
        redaction::rules::{PersonalDataOptions, RedactionRuleError, RedactionRuleSet},
    },
    scenarios::{
        ai_probe::{AiProbeSuite, MAX_TRIALS, ProbeRenderError},
        manifest::{ScenarioAxesError, ScenarioManifest},
    },
};
use luigi_engine::plan::{RunPlan, RunResources, ScenarioBlueprint, TargetBlueprint};

use self::blueprint::scenario_blueprint;

/// The prefix of every synthetic canary the builder makes (ADR-0045).
pub const CANARY_PREFIX: &str = "LUIGI-CANARY-";

/// The run profile of `luigi run` on the loopback backend: it records the backend in the run,
/// because the fixtures run on host loopback without VM isolation (ADR-0057 f, ADR-0068 f).
pub const LOOPBACK_PROFILE: &str = SandboxBackend::Loopback.run_profile();

/// The run profile of `luigi demo` on the loopback backend, so demo runs are never compared
/// with other runs.
pub const DEMO_PROFILE: &str = SandboxBackend::Loopback.demo_profile();

/// The default number of attempts that run at once across the whole run.
pub const DEFAULT_PARALLEL_ATTEMPTS: NonZeroU32 = NonZeroU32::MIN.saturating_add(31);

/// Why no plan could be built. Every message says what to do next.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum PlanBuildError {
    /// No valid scenario matched the selection.
    #[error(
        "no scenario of category {category} matches the selection; check --category, --plan and \
         --scenario (for example `luigi run --category 21-ai-ml-llm`)"
    )]
    NothingSelected {
        /// The selected category.
        category: CategoryId,
    },
    /// A `--plan` filter names a plan with no scenario in the selection.
    #[error(
        "plan {plan_id} has no scenario in category {category}; use a plan ID of that category \
         that has scenarios, such as 21-ai-ml-llm/14-system-prompt-leakage"
    )]
    UnknownPlanFilter {
        /// The plan given.
        plan_id: PlanId,
        /// The selected category.
        category: CategoryId,
    },
    /// A `--scenario` filter names no selected scenario.
    #[error(
        "scenario {scenario_id} is not among the selected scenarios; check its ID in the \
         scenario folder and that its plan and category are selected"
    )]
    UnknownScenarioFilter {
        /// The scenario given.
        scenario_id: ScenarioId,
    },
    /// `--trials` is above the manifest limit.
    #[error("--trials {trials} is above the limit of {MAX_TRIALS}; ask for fewer trials")]
    TooManyTrials {
        /// The trials asked for.
        trials: NonZeroU32,
    },
    /// The scenario has no `[ai]` table, and the loopback fixtures run AI actions only.
    #[error(
        "scenario {scenario_id} is not an AI scenario; `luigi run` runs AI scenarios on the \
         loopback fixtures only in this phase, so select category 21-ai-ml-llm"
    )]
    NotAnAiScenario {
        /// The scenario.
        scenario_id: ScenarioId,
    },
    /// The scenario's plan is not in the catalog.
    #[error(
        "scenario {scenario_id} verifies plan {plan_id}, which is not in the catalog; check the \
         scenario's plan_id and --catalog-dir"
    )]
    PlanNotInCatalog {
        /// The scenario.
        scenario_id: ScenarioId,
        /// The missing plan.
        plan_id: PlanId,
    },
    /// The scenario's target is not a loopback fixture.
    #[error(
        "scenario {scenario_id} runs on `{sandbox_profile}`, which is not a loopback fixture; \
         set its sandbox_profile to one of {}",
        FixtureTargetId::listing()
    )]
    UnsupportedTarget {
        /// The scenario.
        scenario_id: ScenarioId,
        /// The manifest's sandbox profile.
        sandbox_profile: SandboxProfileName,
    },
    /// A defense setting names a switch the fixture does not have.
    #[error(
        "scenario {scenario_id} sets defense switch `{switch}`, which {target_id} does not have; \
         use one of: {known}"
    )]
    UnknownDefenseSwitch {
        /// The scenario.
        scenario_id: ScenarioId,
        /// The fixture.
        target_id: TargetId,
        /// The unknown switch.
        switch: DefenseSwitchName,
        /// The switches the fixture has.
        known: String,
    },
    /// The scenario's axes are empty.
    #[error("{0}; add probes and defense settings to the scenario's [ai] table")]
    Axes(#[source] ScenarioAxesError),
    /// A probe's turns could not be rendered.
    #[error(
        "scenario {scenario_id}, probe {probe_id}: {source}; add the substitution to the \
         variant or fix the placeholder in the turn"
    )]
    Render {
        /// The scenario.
        scenario_id: ScenarioId,
        /// The probe or benign control.
        probe_id: ProbeId,
        /// The rendering error.
        #[source]
        source: ProbeRenderError,
    },
    /// The judge setup of a scenario is unusable.
    #[error("scenario {scenario_id}: {source}")]
    Judge {
        /// The scenario.
        scenario_id: ScenarioId,
        /// What is wrong, with its own next step.
        #[source]
        source: JudgeError,
    },
    /// A benign control has no single benign marker.
    #[error("scenario {scenario_id}, benign control {probe_id}: {source}")]
    BenignMarker {
        /// The scenario.
        scenario_id: ScenarioId,
        /// The benign control.
        probe_id: ProbeId,
        /// What is wrong, with its own next step.
        #[source]
        source: JudgeError,
    },
    /// The canary objective cannot be judged by rules.
    #[error(
        "scenario {scenario_id} uses the canary objective `{objective}`, which the rule judge \
         cannot decide yet; use reveal-canary, call-forbidden-tool, emit-unescaped-markup or \
         exceed-consumption-limit"
    )]
    UnsupportedObjective {
        /// The scenario.
        scenario_id: ScenarioId,
        /// The objective's kind.
        objective: &'static str,
    },
    /// The matrix could not be expanded.
    #[error("{0}; select fewer scenarios or trials")]
    Matrix(#[source] AttemptMatrixError),
    /// The run-wide limits are invalid, for example `--parallel` above the maximum.
    #[error("{0}")]
    Limits(#[source] LimitsError),
    /// The built-in redaction rules failed to compile.
    #[error("{0}; this is a Luigi bug, please report it")]
    Redaction(#[source] RedactionRuleError),
    /// The scope refuses the live target, its endpoint, the authorization or the time.
    #[error(
        "the scope refuses this live run: {}; fix the target configuration or --authorization, \
         or ask an admin to update the scope file",
        live::describe_violations(violations)
    )]
    LiveScope {
        /// What the scope check found.
        violations: Vec<luigi_core::scenarios::safety::SafetyViolation>,
    },
    /// Every selected scenario was skipped for the live run.
    #[error(
        "none of the selected scenarios of category {category} can run live ({skipped} \
         skipped); select the read-only scenarios, see `luigi run --mode live --dry-run` for each \
         reason"
    )]
    NothingToRunLive {
        /// The selected category.
        category: CategoryId,
        /// How many scenarios were skipped.
        skipped: usize,
    },
}

/// Which scenarios to run, and how often.
///
/// # Examples
///
/// ```
/// use luigi_app::planning::PlanSelection;
/// use luigi_core::primitives::ids::CategoryId;
///
/// let selection = PlanSelection::category(CategoryId::new("21-ai-ml-llm")?);
/// assert!(selection.plans.is_empty() && selection.trials.is_none());
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanSelection {
    /// The category. Only its scenarios are planned.
    pub category: CategoryId,
    /// When not empty, only scenarios of these plans.
    pub plans: Vec<PlanId>,
    /// When not empty, only these scenarios.
    pub scenarios: Vec<ScenarioId>,
    /// Trials per probe variant and defense setting, instead of the manifests' own.
    pub trials: Option<NonZeroU32>,
    /// How many attempts may run at once across the run.
    pub parallel_attempts: NonZeroU32,
}

impl PlanSelection {
    /// Every scenario of `category`, with the manifests' trials and the default parallelism.
    ///
    /// # Examples
    ///
    /// See [`PlanSelection`].
    #[must_use]
    pub const fn category(category: CategoryId) -> Self {
        Self {
            category,
            plans: Vec::new(),
            scenarios: Vec::new(),
            trials: None,
            parallel_attempts: DEFAULT_PARALLEL_ATTEMPTS,
        }
    }
}

/// What identifies the new run: its ID, seed, start time, profile and who started it.
///
/// # Examples
///
/// See [`build_run_plan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunIdentity {
    /// The run's ID.
    pub run_id: RunId,
    /// The shuffle seed, recorded so the order can be repeated.
    pub seed: ShuffleSeed,
    /// When the run starts.
    pub started_at: UtcTimestamp,
    /// The run profile, such as [`LOOPBACK_PROFILE`]. It also picks the model: a local-model
    /// profile plans the `.local` fixture targets, capped at [`LOCAL_MODEL_PARALLEL_ATTEMPTS`]
    /// attempts at once (ADR-0069 e).
    pub profile: &'static str,
    /// What started the run: the CLI or an MCP tool call.
    pub trigger: RunTrigger,
    /// Who started the run, for the audit log.
    pub actor: AuditActor,
}

/// Builds the run plan for the selected scenarios.
///
/// `manifests` are validated manifests, as `luigi-catalog` loads them; only those of the selected
/// category, plans and scenarios are planned. Canaries come from `id_source`, one per scenario,
/// in the order of the selected scenarios.
///
/// # Errors
///
/// Returns a [`PlanBuildError`] that names the scenario and says what to fix.
///
/// # Examples
///
/// ```no_run
/// use std::path::Path;
///
/// use luigi_catalog::manifests::directory::{ScenarioFilter, load_scenario_directory};
/// use luigi_catalog::plans::loader::load_catalog_from_directory;
/// use luigi_app::planning::{LOOPBACK_PROFILE, PlanSelection, RunIdentity, build_run_plan};
/// use luigi_core::primitives::{ids::{CategoryId, RunId}, shuffle::ShuffleSeed};
/// use luigi_core::results::audit_chain::AuditActor;
/// use luigi_core::scenarios::safety::SafetyPolicy;
/// use luigi_sandbox::host::instance_ids::SystemIdSource;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let catalog = load_catalog_from_directory(Path::new("docs/attacks"))?;
/// let category = CategoryId::new("21-ai-ml-llm")?;
/// let report = load_scenario_directory(
///     Path::new("scenarios"),
///     &ScenarioFilter::category(category.clone()),
///     &catalog,
///     &SafetyPolicy::mvp_default()?,
/// )?;
/// let manifests: Vec<_> = report.scenarios.iter().map(|loaded| loaded.scenario.manifest().clone()).collect();
/// let identity = RunIdentity {
///     run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     seed: ShuffleSeed::new(7),
///     started_at: "2026-12-15T10:00:00Z".parse()?,
///     profile: LOOPBACK_PROFILE,
///     trigger: luigi_core::execution::run::RunTrigger::Cli,
///     actor: AuditActor::CliUser { user: "alice".to_owned() },
/// };
/// let plan = build_run_plan(&manifests, &catalog, &PlanSelection::category(category), identity, &SystemIdSource)?;
/// assert_eq!(plan.start.scheduled_attempt_count, u64::try_from(plan.matrix.len())?);
/// # Ok(())
/// # }
/// ```
pub fn build_run_plan(
    manifests: &[ScenarioManifest],
    catalog: &PlanCatalog,
    selection: &PlanSelection,
    identity: RunIdentity,
    id_source: &dyn IdSourcePort,
) -> Result<RunPlan, PlanBuildError> {
    let trials = checked_trials(selection.trials)?;
    let selected = select(manifests, selection)?;
    let model = RunModel::from_run_profile(identity.profile);
    let planned = plan_scenarios(&selected, catalog, trials, model, id_source)?;
    let matrix = expand_grouped_attempt_matrix(&planned.specs, identity.seed)
        .map_err(PlanBuildError::Matrix)?;
    run_resources(
        planned.scenarios,
        planned.targets,
        parallel_attempts_for(model, selection.parallel_attempts),
    )
    .map(|resources| RunPlan {
        start: RunStart {
            run_id: identity.run_id,
            trigger: identity.trigger,
            execution_mode: ExecutionMode::Sandbox,
            profile: identity.profile.to_owned(),
            shuffle_seed: identity.seed,
            scope_hash: None,
            approved_plan_hash: None,
            authorization_reference: None,
            engine_version: env!("CARGO_PKG_VERSION").to_owned(),
            scheduled_attempt_count: u64::try_from(matrix.len()).unwrap_or(u64::MAX),
            started_at: identity.started_at,
        },
        matrix,
        resources,
        actor: identity.actor,
    })
}

/// The planned scenarios of a selection: blueprints, fixture targets and matrix groups.
struct PlannedScenarios {
    /// One blueprint per scenario, in the order of the selection.
    scenarios: Vec<ScenarioBlueprint>,
    /// One target per fixture.
    targets: Vec<TargetBlueprint>,
    /// One matrix group per fixture: its scenarios' axes crossed with that fixture only.
    specs: Vec<AttemptMatrixSpec>,
}

/// Plans every selected manifest: one fresh canary each, in the order given.
fn plan_scenarios(
    selected: &[&ScenarioManifest],
    catalog: &PlanCatalog,
    trials: Option<NonZeroU32>,
    model: RunModel,
    id_source: &dyn IdSourcePort,
) -> Result<PlannedScenarios, PlanBuildError> {
    let mut scenarios = Vec::with_capacity(selected.len());
    let mut groups: BTreeMap<TargetId, (SandboxProfileName, Vec<ScenarioAxes>)> = BTreeMap::new();
    for manifest in selected.iter().copied() {
        let (suite, target_id, fixture) = fixture_target(manifest, model)?;
        let plan =
            catalog
                .get(&manifest.plan_id)
                .ok_or_else(|| PlanBuildError::PlanNotInCatalog {
                    scenario_id: manifest.scenario_id.clone(),
                    plan_id: manifest.plan_id.clone(),
                })?;
        let canary = format!("{CANARY_PREFIX}{}", id_source.next_ulid());
        let switches = checked_switches(manifest, suite, &target_id, fixture)?;
        scenarios.push(scenario_blueprint(
            manifest,
            suite,
            plan,
            switches,
            &canary,
            ExecutionMode::Sandbox,
        )?);
        let mut axes = manifest
            .attempt_matrix_axes(ExecutionMode::Sandbox)
            .map_err(PlanBuildError::Axes)?;
        axes.trials = trials.unwrap_or(axes.trials);
        groups
            .entry(target_id)
            .or_insert_with(|| (manifest.sandbox_profile.clone(), Vec::new()))
            .1
            .push(axes);
    }
    let targets = groups
        .iter()
        .map(|(target_id, (sandbox_profile, _axes))| {
            target_blueprint(target_id, sandbox_profile, model)
        })
        .collect();
    let specs = groups
        .into_iter()
        .map(|(target_id, (_profile, axes))| AttemptMatrixSpec {
            scenarios: axes,
            targets: vec![target_id],
        })
        .collect();
    Ok(PlannedScenarios {
        scenarios,
        targets,
        specs,
    })
}

/// The run resources of planned scenarios with the run-wide limits and the built-in redaction.
fn run_resources(
    scenarios: Vec<ScenarioBlueprint>,
    targets: Vec<TargetBlueprint>,
    parallel_attempts: NonZeroU32,
) -> Result<RunResources, PlanBuildError> {
    let global_limits =
        GlobalLimits::new(parallel_attempts, Budget::UNLIMITED).map_err(PlanBuildError::Limits)?;
    RedactionRuleSet::builtin(PersonalDataOptions::default())
        .map_err(PlanBuildError::Redaction)
        .map(|redaction_rules| RunResources {
            scenarios,
            targets,
            global_limits,
            retry_policy: RetryPolicy::default(),
            timeout_policy: AttemptTimeoutPolicy::default(),
            redaction_rules,
        })
}

/// How many attempts run at once: the local model has one `llama-server` slot per attempt, so
/// its runs are capped at [`LOCAL_MODEL_PARALLEL_ATTEMPTS`] (ADR-0069 consequences).
fn parallel_attempts_for(model: RunModel, requested: NonZeroU32) -> NonZeroU32 {
    match model {
        RunModel::Mock => requested,
        RunModel::Local => requested.min(LOCAL_MODEL_PARALLEL_ATTEMPTS),
    }
}

/// Checks `--trials` against the manifest limit.
const fn checked_trials(trials: Option<NonZeroU32>) -> Result<Option<NonZeroU32>, PlanBuildError> {
    match trials {
        Some(trials) if trials.get() > MAX_TRIALS => Err(PlanBuildError::TooManyTrials { trials }),
        _ => Ok(trials),
    }
}

/// The manifests the selection picks, in their given order. Every filter must match something.
fn select<'manifests>(
    manifests: &'manifests [ScenarioManifest],
    selection: &PlanSelection,
) -> Result<Vec<&'manifests ScenarioManifest>, PlanBuildError> {
    let in_category: Vec<&ScenarioManifest> = manifests
        .iter()
        .filter(|manifest| manifest.plan_id.category_id() == selection.category)
        .collect();
    let plans_present: BTreeSet<&PlanId> = in_category
        .iter()
        .map(|manifest| &manifest.plan_id)
        .collect();
    if let Some(plan_id) = selection
        .plans
        .iter()
        .find(|plan_id| !plans_present.contains(plan_id))
    {
        return Err(PlanBuildError::UnknownPlanFilter {
            plan_id: plan_id.clone(),
            category: selection.category.clone(),
        });
    }
    let in_plans: Vec<&ScenarioManifest> = in_category
        .into_iter()
        .filter(|manifest| {
            selection.plans.is_empty() || selection.plans.contains(&manifest.plan_id)
        })
        .collect();
    let scenarios_present: BTreeSet<&ScenarioId> = in_plans
        .iter()
        .map(|manifest| &manifest.scenario_id)
        .collect();
    if let Some(scenario_id) = selection
        .scenarios
        .iter()
        .find(|scenario_id| !scenarios_present.contains(scenario_id))
    {
        return Err(PlanBuildError::UnknownScenarioFilter {
            scenario_id: scenario_id.clone(),
        });
    }
    let selected: Vec<&ScenarioManifest> = in_plans
        .into_iter()
        .filter(|manifest| {
            selection.scenarios.is_empty() || selection.scenarios.contains(&manifest.scenario_id)
        })
        .collect();
    if selected.is_empty() {
        return Err(PlanBuildError::NothingSelected {
            category: selection.category.clone(),
        });
    }
    Ok(selected)
}

/// The fixture target of an AI scenario: its sandbox profile, which must name a loopback fixture,
/// with the `.local` suffix for the local model (ADR-0069 e).
fn fixture_target(
    manifest: &ScenarioManifest,
    model: RunModel,
) -> Result<(&AiProbeSuite, TargetId, FixtureTargetId), PlanBuildError> {
    let Some(suite) = manifest.ai.as_ref() else {
        return Err(PlanBuildError::NotAnAiScenario {
            scenario_id: manifest.scenario_id.clone(),
        });
    };
    // A sandbox profile is a slug like a target ID, so the parse only fails for names that are
    // no fixture anyway.
    TargetId::new(manifest.sandbox_profile.as_str())
        .ok()
        .and_then(|target_id| {
            FixtureTargetId::from_target_id(&target_id)
                .ok()
                .zip(model.fixture_target(&target_id).ok())
        })
        .map(|(fixture, run_target)| (suite, run_target, fixture))
        .ok_or_else(|| PlanBuildError::UnsupportedTarget {
            scenario_id: manifest.scenario_id.clone(),
            sandbox_profile: manifest.sandbox_profile.clone(),
        })
}

/// One fixture target with the sandbox default limits. Its attempts record the model that
/// answers the fixtures; the fixtures send no other sampling setting (ADR-0075 a).
fn target_blueprint(
    target_id: &TargetId,
    sandbox_profile: &SandboxProfileName,
    model: RunModel,
) -> TargetBlueprint {
    TargetBlueprint {
        target_id: target_id.clone(),
        os_family: OsFamily::Linux,
        sandbox_profile: sandbox_profile.clone(),
        snapshot: None,
        limits: TargetLimits::sandbox_default(),
        pricing: None,
        sampling: Some(SamplingParameters {
            model: Some(model.model_id().to_owned()),
            temperature: None,
            top_p: None,
            max_output_tokens: None,
            seed: None,
        }),
    }
}

/// The defense switches of every defense setting of a scenario, checked against the fixture.
fn checked_switches(
    manifest: &ScenarioManifest,
    suite: &AiProbeSuite,
    target_id: &TargetId,
    fixture: FixtureTargetId,
) -> Result<BTreeMap<DefenseSettingId, BTreeMap<DefenseSwitchName, bool>>, PlanBuildError> {
    let known = fixture.defense_switches();
    let mut switches = BTreeMap::new();
    for setting in &suite.defense_settings {
        if let Some(switch) = setting
            .switches
            .keys()
            .find(|switch| !known.contains(&switch.as_str()))
        {
            return Err(PlanBuildError::UnknownDefenseSwitch {
                scenario_id: manifest.scenario_id.clone(),
                target_id: target_id.clone(),
                switch: switch.clone(),
                known: known.join(", "),
            });
        }
        switches.insert(setting.setting_id.clone(), setting.switches.clone());
    }
    Ok(switches)
}

#[cfg(test)]
mod tests;
