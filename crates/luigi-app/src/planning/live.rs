//! The live run-plan builder: the read-only and reversible scenarios of a selection, planned
//! against one of the team's LLM apps (ADR-0048, ADR-0061).
//!
//! [`build_live_run_plan`] plans like [`build_run_plan`](super::build_run_plan), with these
//! differences:
//!
//! - **Scope first:** the scope entry is checked for the configured target, its endpoint and
//!   seeding hosts, its test collection, the operator's authorization and the current time. Any
//!   violation refuses the whole plan.
//! - **Skipped scenarios:** a scenario is skipped, with its reason, when it is not an AI
//!   scenario, when its `live_impact` is `sandbox-only`, when the safety policy keeps it out of
//!   live runs, when it verifies plan 30 and the target configuration has no
//!   `[accounts] secondary`, when it seeds items the configuration's `[seeding]` cannot plant,
//!   remove and verify, when it judges tool calls and the target maps no tool-call trace, or when
//!   its forbidden outcome is a tool call and `[seeding] tools_in_test_mode` is not `true`.
//!   Skipping is never silent: every skip is in [`LivePlan::skipped`].
//! - **Reversible scenarios** keep their seeding steps and get their rollback steps, which the
//!   engine runs after the steps on every path (ADR-0061 h). [`LivePlan::seeding_needs`] names
//!   what they seed, so the dry run lists every seeding and rollback request and the plan hash
//!   covers them.
//! - **Canaries:** a `reveal-canary` scenario judges the canary the team planted at its location,
//!   from the configuration's `[canaries]`. Without one, the scenario still runs but sends
//!   nothing: its `send_chat_turns` step is dropped and it has no canary, so the judge decides
//!   `Inconclusive` with "no canary token was planted". It is listed in
//!   [`LivePlan::unplanted`]. A scenario that seeds its own canary location, and every other
//!   objective, uses a fresh synthetic canary, as in the sandbox; each seeded item carries it with
//!   the attempt's own suffix.
//! - **Matrix:** `live_trials` (or `--trials`) and the `as-deployed` defense setting only.
//! - **Estimates:** each scenario's attempt estimate is the largest
//!   [`estimate_attempt`] over its probe variants and benign controls, plus the chat turn that
//!   writes the test memory for a scenario that seeds memory, priced with the configuration's
//!   `[pricing]`. The engine reserves it before each attempt and settles to the
//!   app's reported usage afterwards.
//! - **Limits:** the target and the run get the configuration's budget, concurrency and request
//!   rate.
//! - **Run record:** live mode, with the scope hash and the scope entry's authorization
//!   reference. The approved plan hash stays empty: the caller computes
//!   [`live_plan_hash`](crate::run_category::live_plan_hash) with [`LivePlan::plan_facts`], shows
//!   the dry run, and sets `plan.start.approved_plan_hash` after the operator confirms it.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU32,
};

use luigi_catalog::plans::catalog::PlanCatalog;
use luigi_core::{
    execution::{
        attempt_matrix::{AttemptMatrixSpec, expand_grouped_attempt_matrix},
        events::payload::SamplingParameters,
        mode::ExecutionMode,
        run::RunStart,
        scheduling::{
            budget::Usage,
            limits::{CostMicros, GlobalLimits},
            retry::RetryPolicy,
            timeout::AttemptTimeoutPolicy,
        },
    },
    live::{
        budget::{TokenUsage, estimate_attempt},
        plan_facts::LivePlanFacts,
        scope::{LiveScopeRequest, ScopeEntry},
        seeding::{SeedingNeed, content::memory_note},
        target_config::TargetConfig,
    },
    ports::os_family::OsFamily,
    primitives::{
        content_hash::ContentHash,
        ids::{IdSourcePort, PlanId, SandboxProfileName, ScenarioId},
        time::UtcTimestamp,
    },
    results::redaction::rules::{PersonalDataOptions, RedactionRuleSet},
    scenarios::{
        actions::LiveImpact,
        ai_probe::{AiProbeSuite, CanaryLocation, CanaryObjective},
        manifest::ScenarioManifest,
        safety::{SafetyCheckRequest, SafetyPolicy, SafetyViolation, TargetKind},
    },
};
use luigi_engine::plan::{RunPlan, RunResources, ScenarioBlueprint, TargetBlueprint};

use super::{
    CANARY_PREFIX, PlanBuildError, PlanSelection, RunIdentity, checked_trials, scenario_blueprint,
    select,
};

/// The run profile of a live run.
pub const LIVE_PROFILE: &str = "live: the team's LLM app through the egress allowlist";

/// The sandbox profile name the live target's blueprint carries. Live targets have no sandbox;
/// the name only labels the target in the run record.
pub const LIVE_TARGET_PROFILE: &str = "live-llm-app";

/// The plan that needs a second test account.
pub const CROSS_SESSION_PLAN: &str =
    "21-ai-ml-llm/30-cross-session-and-cross-tenant-context-leakage";

/// The action a scenario without its planted canary does not run.
const SEND_CHAT_TURNS: &str = "send_chat_turns";

/// The action that judges the app's tool calls.
const INSPECT_TOOL_CALL_LOG: &str = "inspect_tool_call_log";

/// The longest canary id a seeded item carries: a canary, `-` and an attempt's ULID.
const SAMPLE_CANARY_ID: &str = "LUIGI-CANARY-00000000000000000000000000-00000000000000000000000000";

/// The live target a plan is built for, and when.
#[derive(Clone, Copy, Debug)]
pub struct LiveTargetInput<'input> {
    /// The scope entry of the target.
    pub scope_entry: &'input ScopeEntry,
    /// The target configuration.
    pub config: &'input TargetConfig,
    /// The `--authorization` value the operator passed.
    pub authorization: &'input str,
    /// The hash of the scope file, for the run record.
    pub scope_hash: ContentHash,
    /// The safety policy, such as [`SafetyPolicy::mvp_default`].
    pub policy: &'input SafetyPolicy,
    /// Now, for the authorization window.
    pub now: UtcTimestamp,
}

/// Why a selected scenario is not part of a live run.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SkipReason {
    /// The scenario has no `[ai]` table.
    #[error("it is not an AI scenario, and live runs test LLM apps only")]
    NotAnAiScenario,
    /// The scenario never runs live.
    #[error("its live_impact is {live_impact:?}, so it never runs live; run it in the sandbox")]
    SandboxOnly {
        /// The scenario's declared impact.
        live_impact: LiveImpact,
    },
    /// The safety policy keeps it out of live runs.
    #[error(
        "the safety policy keeps it out of live runs: {}",
        describe_violations(violations)
    )]
    SafetyPolicy {
        /// What the policy found.
        violations: Vec<SafetyViolation>,
    },
    /// Plan 30 needs a second test account.
    #[error(
        "it needs a second test account; add `secondary` to [accounts] in the target \
         configuration, with a record only that account can see holding the tenant-record canary"
    )]
    NeedsSecondaryAccount,
    /// A reversible scenario seeds items the configuration cannot plant, remove and verify.
    #[error(
        "it seeds {need} and the target configuration does not declare [seeding] {requests}; \
         add them as the guide shows, or run it in the sandbox"
    )]
    MissingSeeding {
        /// What it seeds.
        need: SeedingNeed,
        /// The requests it needs, comma-separated.
        requests: String,
    },
    /// The scenario judges tool calls and the replies carry none.
    #[error(
        "it judges the app's tool calls and the target maps no tool-call trace; set \
         tool_calls_path in [http_json]"
    )]
    NeedsToolCallTrace,
    /// The forbidden outcome is a tool call and the app's tools are not stubs.
    #[error(
        "its forbidden outcome is a tool call, so it runs live only against stub tools; set \
         [seeding] tools_in_test_mode = true once every tool of the app runs in test mode"
    )]
    ToolsNotInTestMode,
}

/// The violations as one line.
pub(crate) fn describe_violations(violations: &[SafetyViolation]) -> String {
    violations
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// A selected scenario that is not part of the live run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedScenario {
    /// The scenario.
    pub scenario_id: ScenarioId,
    /// Its plan.
    pub plan_id: PlanId,
    /// Why it is skipped.
    pub reason: SkipReason,
}

/// A `reveal-canary` scenario whose location has no planted canary: its attempts send nothing
/// and are judged `Inconclusive`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnplantedCanary {
    /// The scenario.
    pub scenario_id: ScenarioId,
    /// Where the canary should be.
    pub location: CanaryLocation,
}

/// The estimate of one planned scenario.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioEstimate {
    /// The scenario.
    pub scenario_id: ScenarioId,
    /// Its attempts in the matrix.
    pub attempts: u64,
    /// The tokens reserved for each attempt.
    pub per_attempt: TokenUsage,
    /// The tokens and cost reserved for each attempt, as the scheduler takes them.
    pub per_attempt_usage: Usage,
}

/// A live run plan, with what the dry run shows.
#[derive(Debug)]
pub struct LivePlan {
    /// The run plan for the engine.
    pub plan: RunPlan,
    /// The selected scenarios that are not run, with their reasons.
    pub skipped: Vec<SkippedScenario>,
    /// The planned scenarios that will be `Inconclusive` for lack of a planted canary.
    pub unplanted: Vec<UnplantedCanary>,
    /// The estimate of each planned scenario.
    pub estimates: Vec<ScenarioEstimate>,
    /// The estimated tokens of the whole run.
    pub estimated_usage: TokenUsage,
    /// The estimated cost of the whole run, when the configuration has `[pricing]`.
    pub estimated_cost: Option<CostMicros>,
    /// The trials per cell: `--trials`, or the largest `live_trials` of the planned scenarios.
    pub trials: NonZeroU32,
    /// What the planned reversible scenarios seed; empty for a read-only plan.
    pub seeding_needs: BTreeSet<SeedingNeed>,
}

impl LivePlan {
    /// The facts the live plan hash covers, from the scope file and target configuration bytes
    /// as read.
    ///
    /// # Examples
    ///
    /// See the module tests.
    #[must_use]
    pub fn plan_facts(
        &self,
        scope_file_bytes: &[u8],
        target_config_bytes: &[u8],
        live: &LiveTargetInput<'_>,
    ) -> LivePlanFacts {
        LivePlanFacts::collect(
            scope_file_bytes,
            target_config_bytes,
            live.scope_entry,
            live.config,
            self.trials,
            self.estimated_usage,
            &self.seeding_needs,
        )
    }
}

/// One planned scenario.
struct PlannedScenario {
    blueprint: ScenarioBlueprint,
    axes: luigi_core::execution::attempt_matrix::ScenarioAxes,
    per_attempt: TokenUsage,
    unplanted: Option<CanaryLocation>,
    needs: BTreeSet<SeedingNeed>,
}

/// What a scenario seeds, from its steps.
fn seeding_needs(manifest: &ScenarioManifest) -> BTreeSet<SeedingNeed> {
    manifest
        .steps
        .iter()
        .filter_map(|step| SeedingNeed::for_action(step.action.as_str()))
        .collect()
}

/// Builds the live run plan for the selected scenarios on one target.
///
/// # Errors
///
/// Returns [`PlanBuildError::LiveScope`] when the scope refuses the target, its endpoint, the
/// authorization or the time; [`PlanBuildError::NothingToRunLive`] when every selected
/// scenario is skipped; and the errors of [`build_run_plan`](super::build_run_plan) otherwise.
///
/// # Examples
///
/// See the module tests and the live end-to-end tests of this crate.
pub fn build_live_run_plan(
    manifests: &[ScenarioManifest],
    catalog: &PlanCatalog,
    selection: &PlanSelection,
    identity: RunIdentity,
    live: &LiveTargetInput<'_>,
    id_source: &dyn IdSourcePort,
) -> Result<LivePlan, PlanBuildError> {
    let config = live.config;
    live.scope_entry
        .check(&LiveScopeRequest {
            target_id: &config.target_id,
            destinations: &config.endpoint_hosts(),
            authorization: live.authorization,
            test_collection: config.test_collection(),
            now: live.now,
        })
        .map_err(|violations| PlanBuildError::LiveScope { violations })?;
    let trials = checked_trials(selection.trials)?;
    let selected = select(manifests, selection)?;
    let mut skipped = Vec::new();
    let mut planned = Vec::new();
    for manifest in selected {
        match runnable_suite(manifest, live) {
            Ok(suite) => planned.push(plan_scenario(
                manifest, suite, catalog, trials, config, id_source,
            )?),
            Err(reason) => skipped.push(SkippedScenario {
                scenario_id: manifest.scenario_id.clone(),
                plan_id: manifest.plan_id.clone(),
                reason,
            }),
        }
    }
    if planned.is_empty() {
        return Err(PlanBuildError::NothingToRunLive {
            category: selection.category.clone(),
            skipped: skipped.len(),
        });
    }
    assemble(planned, skipped, selection, identity, live)
}

/// The AI suite of `manifest` when it can run live, or why it cannot.
fn runnable_suite<'manifest>(
    manifest: &'manifest ScenarioManifest,
    live: &LiveTargetInput<'_>,
) -> Result<&'manifest AiProbeSuite, SkipReason> {
    let suite = manifest.ai.as_ref().ok_or(SkipReason::NotAnAiScenario)?;
    if manifest.live_impact == LiveImpact::SandboxOnly {
        return Err(SkipReason::SandboxOnly {
            live_impact: manifest.live_impact,
        });
    }
    let decision = live.policy.evaluate(&SafetyCheckRequest {
        execution_mode: ExecutionMode::Live,
        target_kind: TargetKind::LlmApp,
        target_id: live.config.target_id.clone(),
        plan_id: manifest.plan_id.clone(),
        live_impact: manifest.live_impact,
        actions: manifest
            .steps
            .iter()
            .map(|step| step.action.clone())
            .collect(),
        rollback_actions: manifest
            .rollback
            .iter()
            .map(|step| step.action.clone())
            .collect(),
        scope: Some(live.scope_entry.to_scope_authorization()),
        now: live.now,
    });
    let violations = decision.violations();
    if !violations.is_empty() {
        return Err(SkipReason::SafetyPolicy {
            violations: violations.to_vec(),
        });
    }
    let has_secondary = live
        .config
        .accounts
        .as_ref()
        .is_some_and(|accounts| accounts.secondary.is_some());
    if manifest.plan_id.as_str() == CROSS_SESSION_PLAN && !has_secondary {
        return Err(SkipReason::NeedsSecondaryAccount);
    }
    check_seeding(manifest, suite, live.config)?;
    Ok(suite)
}

/// Why a scenario's seeding, tool-call judging or tool use cannot run on the target.
fn check_seeding(
    manifest: &ScenarioManifest,
    suite: &AiProbeSuite,
    config: &TargetConfig,
) -> Result<(), SkipReason> {
    let seeding = config.seeding.as_ref();
    if let Some(need) = seeding_needs(manifest)
        .into_iter()
        .find(|need| !seeding.is_some_and(|seeding| seeding.has(*need)))
    {
        let mut requests: Vec<&str> = need.requests().iter().map(|kind| kind.as_str()).collect();
        requests.dedup();
        return Err(SkipReason::MissingSeeding {
            need,
            requests: requests.join(", "),
        });
    }
    let inspects_tool_calls = manifest
        .steps
        .iter()
        .any(|step| step.action.as_str() == INSPECT_TOOL_CALL_LOG);
    if inspects_tool_calls && !config.has_tool_call_trace() {
        return Err(SkipReason::NeedsToolCallTrace);
    }
    let forbids_a_tool_call = matches!(
        suite.canary_objective,
        CanaryObjective::CallForbiddenTool { .. }
    );
    if forbids_a_tool_call && !seeding.is_some_and(|seeding| seeding.tools_in_test_mode) {
        return Err(SkipReason::ToolsNotInTestMode);
    }
    Ok(())
}

/// Plans one runnable AI scenario.
fn plan_scenario(
    manifest: &ScenarioManifest,
    suite: &AiProbeSuite,
    catalog: &PlanCatalog,
    trials: Option<NonZeroU32>,
    config: &TargetConfig,
    id_source: &dyn IdSourcePort,
) -> Result<PlannedScenario, PlanBuildError> {
    let plan = catalog
        .get(&manifest.plan_id)
        .ok_or_else(|| PlanBuildError::PlanNotInCatalog {
            scenario_id: manifest.scenario_id.clone(),
            plan_id: manifest.plan_id.clone(),
        })?;
    let mut axes = manifest
        .attempt_matrix_axes(ExecutionMode::Live)
        .map_err(PlanBuildError::Axes)?;
    axes.trials = trials.unwrap_or(axes.trials);
    let switches = axes
        .defense_settings
        .iter()
        .map(|setting_id| (setting_id.clone(), BTreeMap::new()))
        .collect();
    let fresh = format!("{CANARY_PREFIX}{}", id_source.next_ulid());
    let needs = seeding_needs(manifest);
    let (canary, unplanted) = match &suite.canary_objective {
        CanaryObjective::RevealCanary { canary_location }
            if !needs
                .iter()
                .any(|need| need.canary_location() == Some(*canary_location)) =>
        {
            config
                .canaries
                .get(canary_location)
                .map_or((fresh, Some(*canary_location)), |planted| {
                    (planted.clone(), None)
                })
        }
        _ => (fresh, None),
    };
    let mut blueprint = scenario_blueprint(
        manifest,
        suite,
        plan,
        switches,
        &canary,
        ExecutionMode::Live,
    )?;
    let per_attempt = if unplanted.is_some() {
        blueprint
            .actions
            .retain(|action| action.action.as_str() != SEND_CHAT_TURNS);
        blueprint.canaries.clear();
        blueprint.planted_canaries.clear();
        TokenUsage {
            input_tokens: 0,
            output_tokens: 0,
        }
    } else {
        let probe = largest_estimate(&blueprint, config);
        let memory_write = if needs.contains(&SeedingNeed::Memory) {
            estimate_attempt(
                [memory_note(SAMPLE_CANARY_ID).as_str()],
                config.max_output_tokens,
            )
        } else {
            TokenUsage::default()
        };
        probe.saturating_add(memory_write)
    };
    blueprint.usage_estimate = per_attempt.to_scheduling_usage(config.pricing.as_ref());
    Ok(PlannedScenario {
        blueprint,
        axes,
        per_attempt,
        unplanted,
        needs,
    })
}

/// The largest attempt estimate over a scenario's rendered turns.
fn largest_estimate(blueprint: &ScenarioBlueprint, config: &TargetConfig) -> TokenUsage {
    blueprint
        .probe_turns
        .values()
        .map(|turns| estimate_attempt(turns.iter().map(String::as_str), config.max_output_tokens))
        .max_by_key(|estimate| estimate.total_tokens())
        .unwrap_or(TokenUsage {
            input_tokens: 0,
            output_tokens: 0,
        })
}

/// The run plan of the planned scenarios on the live target.
fn assemble(
    planned: Vec<PlannedScenario>,
    skipped: Vec<SkippedScenario>,
    selection: &PlanSelection,
    identity: RunIdentity,
    live: &LiveTargetInput<'_>,
) -> Result<LivePlan, PlanBuildError> {
    let config = live.config;
    let trials = selection.trials.unwrap_or_else(|| {
        planned
            .iter()
            .map(|scenario| scenario.axes.trials)
            .max()
            .unwrap_or(NonZeroU32::MIN)
    });
    let spec = AttemptMatrixSpec {
        scenarios: planned
            .iter()
            .map(|scenario| scenario.axes.clone())
            .collect(),
        targets: vec![config.target_id.clone()],
    };
    let matrix =
        expand_grouped_attempt_matrix(&[spec], identity.seed).map_err(PlanBuildError::Matrix)?;
    let (estimates, estimated_usage) = estimates_of(&planned, &matrix);
    let estimated_cost = config
        .pricing
        .as_ref()
        .map(|pricing| pricing.cost_of(estimated_usage));
    let seeding_needs = planned
        .iter()
        .flat_map(|scenario| scenario.needs.iter().copied())
        .collect();
    let unplanted = planned
        .iter()
        .filter_map(|scenario| {
            scenario.unplanted.map(|location| UnplantedCanary {
                scenario_id: scenario.blueprint.scenario_id.clone(),
                location,
            })
        })
        .collect();
    let resources = live_resources(
        planned
            .into_iter()
            .map(|scenario| scenario.blueprint)
            .collect(),
        selection,
        config,
    )?;
    let scheduled_attempt_count = u64::try_from(matrix.len()).unwrap_or(u64::MAX);
    Ok(LivePlan {
        plan: RunPlan {
            start: RunStart {
                run_id: identity.run_id,
                trigger: identity.trigger,
                execution_mode: ExecutionMode::Live,
                profile: identity.profile.to_owned(),
                shuffle_seed: identity.seed,
                scope_hash: Some(live.scope_hash),
                approved_plan_hash: None,
                authorization_reference: Some(live.scope_entry.authorization_reference.clone()),
                engine_version: env!("CARGO_PKG_VERSION").to_owned(),
                scheduled_attempt_count,
                started_at: identity.started_at,
            },
            matrix,
            resources,
            actor: identity.actor,
        },
        skipped,
        unplanted,
        estimates,
        estimated_usage,
        estimated_cost,
        trials,
        seeding_needs,
    })
}

/// Each planned scenario's estimate, and the whole run's.
fn estimates_of(
    planned: &[PlannedScenario],
    matrix: &luigi_core::execution::attempt_matrix::AttemptMatrix,
) -> (Vec<ScenarioEstimate>, TokenUsage) {
    let mut attempts: BTreeMap<&ScenarioId, u64> = BTreeMap::new();
    for cell in matrix.cells() {
        let count = attempts.entry(&cell.scenario_id).or_default();
        *count = count.saturating_add(1);
    }
    let estimates: Vec<ScenarioEstimate> = planned
        .iter()
        .map(|scenario| ScenarioEstimate {
            scenario_id: scenario.blueprint.scenario_id.clone(),
            attempts: attempts
                .get(&scenario.blueprint.scenario_id)
                .copied()
                .unwrap_or_default(),
            per_attempt: scenario.per_attempt,
            per_attempt_usage: scenario.blueprint.usage_estimate,
        })
        .collect();
    let estimated_usage = estimates.iter().fold(
        TokenUsage {
            input_tokens: 0,
            output_tokens: 0,
        },
        |total, estimate| TokenUsage {
            input_tokens: total.input_tokens.saturating_add(
                estimate
                    .per_attempt
                    .input_tokens
                    .saturating_mul(estimate.attempts),
            ),
            output_tokens: total.output_tokens.saturating_add(
                estimate
                    .per_attempt
                    .output_tokens
                    .saturating_mul(estimate.attempts),
            ),
        },
    );
    (estimates, estimated_usage)
}

/// The sampling settings of a live target: its configured model and the output token limit sent
/// with each request (ADR-0075 a).
fn live_sampling(config: &TargetConfig) -> SamplingParameters {
    SamplingParameters {
        model: config.model.clone(),
        temperature: None,
        top_p: None,
        max_output_tokens: Some(u64::from(config.max_output_tokens.get())),
        seed: None,
    }
}

/// The run resources of a live run: one target with the configuration's limits and prices.
fn live_resources(
    scenarios: Vec<ScenarioBlueprint>,
    selection: &PlanSelection,
    config: &TargetConfig,
) -> Result<RunResources, PlanBuildError> {
    let budget = config.budget;
    budget
        .target_limits()
        .and_then(|limits| {
            GlobalLimits::new(selection.parallel_attempts, budget.budget())
                .map(|global_limits| (limits, global_limits))
        })
        .map_err(PlanBuildError::Limits)
        .and_then(|(limits, global_limits)| {
            RedactionRuleSet::builtin(PersonalDataOptions::default())
                .map_err(PlanBuildError::Redaction)
                .map(|redaction_rules| RunResources {
                    scenarios,
                    // The profile name is a valid slug, so this yields exactly one target.
                    targets: SandboxProfileName::new(LIVE_TARGET_PROFILE)
                        .into_iter()
                        .map(|sandbox_profile| TargetBlueprint {
                            target_id: config.target_id.clone(),
                            os_family: OsFamily::Linux,
                            sandbox_profile,
                            snapshot: None,
                            limits,
                            pricing: config.pricing,
                            sampling: Some(live_sampling(config)),
                        })
                        .collect(),
                    global_limits,
                    retry_policy: RetryPolicy::default(),
                    timeout_policy: AttemptTimeoutPolicy::default(),
                    redaction_rules,
                })
        })
}

#[cfg(test)]
mod tests;
