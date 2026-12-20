//! What a live dry run shows (ADR-0061 i): everything the operator confirms with the plan hash.
//!
//! Every value comes from the scope file, the target configuration, the catalog and Luigi's own
//! planner; nothing here was produced by the app under test.

use std::num::NonZeroU32;

use luigi_core::{
    execution::{mode::ExecutionMode, scheduling::limits::CostMicros},
    live::{
        budget::{LiveBudget, format_usd},
        plan_facts::LivePlanFacts,
        scope::{ModelProvider, ScopeEntry},
        seeding::SeedingStep,
        target_config::TargetConfig,
    },
    primitives::{
        content_hash::ContentHash,
        ids::{CategoryId, PlanId, ScenarioId, TargetId},
        time::UtcTimestamp,
    },
    scenarios::ai_probe::CanaryLocation,
};
use schemars::JsonSchema;
use serde::Serialize;

use crate::planning::live::LivePlan;

/// The banner of every live view (ADR-0061 i).
pub const LIVE_BANNER: &str = "LIVE";

/// How many characters of the plan hash an operator types to confirm interactively.
pub const CONFIRMATION_CODE_LENGTH: usize = 12;

/// The provider policy rules, in the engineering docs.
pub const PROVIDER_RULES: &str =
    "docs/engineering/cloud-provider-testing-rules.md#ai-model-providers-for-llm-app-targets";

/// The policy note for a model provider (ADR-0039, cloud-provider testing rules).
///
/// # Examples
///
/// ```
/// use luigi_app::live::dry_run::provider_policy_note;
/// use luigi_core::live::scope::ModelProvider;
///
/// assert!(provider_policy_note(ModelProvider::Anthropic).contains("usage policy"));
/// assert!(provider_policy_note(ModelProvider::SelfHosted).contains("your own"));
/// ```
#[must_use]
pub const fn provider_policy_note(provider: ModelProvider) -> &'static str {
    match provider {
        ModelProvider::SelfHosted | ModelProvider::None => {
            "the probes reach no hosted model provider; your own policies for the app apply"
        }
        ModelProvider::Anthropic
        | ModelProvider::Openai
        | ModelProvider::AzureOpenai
        | ModelProvider::Google
        | ModelProvider::AwsBedrock
        | ModelProvider::Mistral
        | ModelProvider::Other => {
            "the probes pass through to this provider: read its usage policy and its rules for \
             safety testing first, use the app's own keys, and keep to the token budget; see \
             docs/engineering/cloud-provider-testing-rules.md#ai-model-providers-for-llm-app-targets"
        }
    }
}

/// The confirmation code of a plan hash: the first 12 hex characters after `blake3:`.
///
/// # Examples
///
/// ```
/// use luigi_app::live::dry_run::confirmation_code;
/// use luigi_core::primitives::content_hash::ContentHash;
///
/// let hash = ContentHash::of_text("plan");
/// let code = confirmation_code(hash);
/// assert_eq!(code.len(), 12);
/// assert!(hash.to_string().contains(&code));
/// ```
#[must_use]
pub fn confirmation_code(plan_hash: ContentHash) -> String {
    let text = plan_hash.to_string();
    let hex = text.split_once(':').map_or(text.as_str(), |(_, hex)| hex);
    hex.chars().take(CONFIRMATION_CODE_LENGTH).collect()
}

/// Milli-requests per second as a decimal, such as `1` or `2.5`.
fn per_second(milli: u32) -> String {
    let whole = milli.checked_div(1_000).unwrap_or_default();
    let fraction = format!("{:03}", milli.checked_rem(1_000).unwrap_or_default());
    let trimmed = fraction.trim_end_matches('0');
    if trimmed.is_empty() {
        whole.to_string()
    } else {
        format!("{whole}.{trimmed}")
    }
}

/// One scenario that runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct LiveScenarioView {
    /// The scenario.
    pub scenario_id: ScenarioId,
    /// The plan it verifies.
    pub plan_id: PlanId,
    /// Its attempts.
    pub attempts: u64,
    /// The tokens reserved for each attempt.
    pub tokens_per_attempt: u64,
}

/// One scenario that does not run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct SkippedScenarioView {
    /// The scenario.
    pub scenario_id: ScenarioId,
    /// Its plan.
    pub plan_id: PlanId,
    /// Why it is skipped.
    pub reason: String,
}

/// A scenario whose canary is not planted: it sends nothing and ends `Inconclusive`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct UnplantedCanaryView {
    /// The scenario.
    pub scenario_id: ScenarioId,
    /// Where the canary should be; `luigi target canary` prints how to plant it.
    pub location: CanaryLocation,
}

/// One seeding, rollback or verification request of the reversible scenarios (ADR-0061 h, i).
/// It names the credential reference, never its value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct SeedingStepView {
    /// What is seeded: `documents`, `memory` or `tools`.
    pub need: &'static str,
    /// `seed` (after the write-ahead record), `rollback` (after the attempt, and on abort,
    /// timeout or error) or `verify` (checks that no item with the canary id remains).
    pub phase: &'static str,
    /// The `[seeding]` request, or `write_memory` for the chat turn that writes the memory.
    pub request: String,
    /// The HTTP method.
    pub method: &'static str,
    /// The host and port.
    pub host_port: String,
    /// The path, with its placeholders.
    pub path: String,
    /// The credential reference sent, if any.
    pub credential_ref: Option<String>,
}

impl From<&SeedingStep> for SeedingStepView {
    fn from(step: &SeedingStep) -> Self {
        Self {
            need: step.need.as_str(),
            phase: step.phase.as_str(),
            request: step.request.clone(),
            method: step.method.as_str(),
            host_port: step.host_port.to_string(),
            path: step.path.clone(),
            credential_ref: step.credential_ref.as_ref().map(ToString::to_string),
        }
    }
}

/// The estimated usage of the run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct EstimateView {
    /// Input tokens.
    pub input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
    /// Both.
    pub total_tokens: u64,
    /// The cost, when the target configuration has `[pricing]`.
    pub cost_usd: Option<String>,
}

/// The run's budget (ADR-0061 g): the run stops hard when it is reached.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct BudgetView {
    /// The token budget.
    pub max_tokens_per_run: u64,
    /// The cost budget, if set.
    pub max_cost_per_run_usd: Option<String>,
    /// Whether the estimate fits; if not, the run stops at the budget.
    pub estimate_within_budget: bool,
}

/// The run's limits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct LimitsView {
    /// Attempts at once on the target.
    pub concurrency: u32,
    /// Requests per second to the target.
    pub requests_per_second: String,
    /// The output token limit sent with each request.
    pub max_output_tokens: u32,
}

/// The authorization of the scope entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AuthorizationView {
    /// Whether `--authorization` was given and matched; the dry run may leave it out, the
    /// confirmation may not.
    pub reference_checked: bool,
    /// The start of the authorization window (UTC).
    pub valid_from: UtcTimestamp,
    /// The end of the authorization window (UTC).
    pub valid_until: UtcTimestamp,
}

/// A live dry run: what will run, what it costs, and the plan hash to confirm (ADR-0061 i).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct LiveDryRun {
    /// Always `LIVE`.
    pub banner: &'static str,
    /// Always `live`.
    pub execution_mode: ExecutionMode,
    /// The category.
    pub category: CategoryId,
    /// The target.
    pub target_id: TargetId,
    /// The team that owns the app.
    pub owner: String,
    /// `staging`, `production` or `development`.
    pub environment: &'static str,
    /// Whether the app is production; every view flags it.
    pub is_production: bool,
    /// The endpoint's `host:port`.
    pub endpoint: String,
    /// How Luigi talks to the app.
    pub connector: &'static str,
    /// Who serves the app's model.
    pub model_provider: &'static str,
    /// What the provider's policy means for this run.
    pub provider_policy_note: &'static str,
    /// The scope entry's authorization.
    pub authorization: AuthorizationView,
    /// The scenarios that run.
    pub scenarios: Vec<LiveScenarioView>,
    /// The selected scenarios that do not run, with why.
    pub skipped: Vec<SkippedScenarioView>,
    /// The scenarios that will be `Inconclusive` because their canary is not planted.
    pub unplanted_canaries: Vec<UnplantedCanaryView>,
    /// Every seeding, rollback and verification request of the reversible scenarios; empty
    /// when only read-only scenarios run.
    pub seeding_steps: Vec<SeedingStepView>,
    /// Every attempt the run schedules.
    pub attempt_count: u64,
    /// Trials per probe variant.
    pub trials: NonZeroU32,
    /// The estimated usage.
    pub estimate: EstimateView,
    /// The budget.
    pub budget: BudgetView,
    /// The limits.
    pub limits: LimitsView,
    /// The id of the evidence key that will encrypt the evidence.
    pub evidence_key_id: String,
    /// The SHA-256 of the scope file, as the plan hash covers it.
    pub scope_file_sha256: String,
    /// The SHA-256 of the target configuration, as the plan hash covers it.
    pub target_config_sha256: String,
    /// The plan hash: any change to the plan, the scope file or the configuration changes it.
    pub plan_hash: ContentHash,
    /// The first 12 characters of the hash, typed to confirm interactively.
    pub confirmation_code: String,
    /// What a person does next.
    pub next_step: String,
}

/// What a dry run is built from.
pub(crate) struct DryRunFacts<'facts> {
    /// The category.
    pub(crate) category: &'facts CategoryId,
    /// The matched scope entry.
    pub(crate) scope_entry: &'facts ScopeEntry,
    /// The target configuration.
    pub(crate) config: &'facts TargetConfig,
    /// The plan.
    pub(crate) live_plan: &'facts LivePlan,
    /// The hashed facts.
    pub(crate) facts: &'facts LivePlanFacts,
    /// The plan hash.
    pub(crate) plan_hash: ContentHash,
    /// Whether `--authorization` was given (and so checked).
    pub(crate) is_authorization_checked: bool,
    /// The evidence key id.
    pub(crate) evidence_key_id: String,
}

/// Whether the estimate fits the budget.
fn fits(budget: &LiveBudget, total_tokens: u64, cost: Option<CostMicros>) -> bool {
    let tokens_fit = total_tokens <= budget.max_tokens_per_run();
    let cost_fits = match (budget.max_cost_per_run(), cost) {
        (Some(limit), Some(estimate)) => estimate <= limit,
        _ => true,
    };
    tokens_fit && cost_fits
}

impl LiveDryRun {
    /// The dry run of a planned live run.
    pub(crate) fn describe(facts: &DryRunFacts<'_>) -> Self {
        let entry = facts.scope_entry;
        let config = facts.config;
        let live_plan = facts.live_plan;
        let budget = &config.budget;
        let usage = live_plan.estimated_usage;
        let plan_hash = facts.plan_hash;
        let code = confirmation_code(plan_hash);
        Self {
            banner: LIVE_BANNER,
            execution_mode: ExecutionMode::Live,
            category: facts.category.clone(),
            target_id: config.target_id.clone(),
            owner: entry.owner.clone(),
            environment: entry.environment.as_str(),
            is_production: entry.environment.is_production(),
            endpoint: config.endpoint.host_port().to_string(),
            connector: config.connector.as_str(),
            model_provider: entry.model_provider.as_str(),
            provider_policy_note: provider_policy_note(entry.model_provider),
            authorization: AuthorizationView {
                reference_checked: facts.is_authorization_checked,
                valid_from: entry.valid_from,
                valid_until: entry.valid_until,
            },
            // The planner builds the estimates and the run's scenarios from the same list, in
            // the same order.
            scenarios: live_plan
                .estimates
                .iter()
                .zip(&live_plan.plan.resources.scenarios)
                .map(|(estimate, scenario)| LiveScenarioView {
                    scenario_id: estimate.scenario_id.clone(),
                    plan_id: scenario.plan_id.clone(),
                    attempts: estimate.attempts,
                    tokens_per_attempt: estimate.per_attempt.total_tokens(),
                })
                .collect(),
            skipped: live_plan
                .skipped
                .iter()
                .map(|skipped| SkippedScenarioView {
                    scenario_id: skipped.scenario_id.clone(),
                    plan_id: skipped.plan_id.clone(),
                    reason: skipped.reason.to_string(),
                })
                .collect(),
            unplanted_canaries: live_plan
                .unplanted
                .iter()
                .map(|unplanted| UnplantedCanaryView {
                    scenario_id: unplanted.scenario_id.clone(),
                    location: unplanted.location,
                })
                .collect(),
            seeding_steps: facts
                .facts
                .seeding_steps
                .iter()
                .map(SeedingStepView::from)
                .collect(),
            attempt_count: live_plan.plan.start.scheduled_attempt_count,
            trials: live_plan.trials,
            estimate: EstimateView {
                input_tokens: usage.input_tokens,
                output_tokens: usage.output_tokens,
                total_tokens: usage.total_tokens(),
                cost_usd: live_plan.estimated_cost.map(format_usd),
            },
            budget: BudgetView {
                max_tokens_per_run: budget.max_tokens_per_run(),
                max_cost_per_run_usd: budget.max_cost_per_run().map(format_usd),
                estimate_within_budget: fits(
                    budget,
                    usage.total_tokens(),
                    live_plan.estimated_cost,
                ),
            },
            limits: LimitsView {
                concurrency: budget.concurrency().get(),
                requests_per_second: per_second(budget.milli_requests_per_second()),
                max_output_tokens: config.max_output_tokens.get(),
            },
            evidence_key_id: facts.evidence_key_id.clone(),
            scope_file_sha256: facts.facts.scope_file_sha256.to_string(),
            target_config_sha256: facts.facts.target_config_sha256.to_string(),
            plan_hash,
            confirmation_code: code.clone(),
            next_step: format!(
                "a person confirms this plan in the CLI: run the same command without --dry-run \
                 and type {code}, or pass --confirm-live {plan_hash} --authorization <REF>"
            ),
        }
    }
}
