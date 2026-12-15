//! What a run needs: the run record, the attempt matrix and the resources that say how each
//! scenario and target is executed.

use luigi_core::{
    execution::{
        attempt_matrix::AttemptMatrix,
        run::RunStart,
        scheduling::{
            budget::Usage,
            limits::{GlobalLimits, TargetLimits},
            retry::RetryPolicy,
            timeout::AttemptTimeoutPolicy,
        },
    },
    ports::{
        execution_target::ActionRequest,
        judge::{CanaryToken, JudgeExpectation, JudgePattern},
        os_family::OsFamily,
    },
    primitives::{
        content_hash::ContentHash,
        ids::{PlanId, SandboxProfileName, ScenarioId, TargetId},
    },
    results::{audit_chain::AuditActor, redaction::rules::RedactionRuleSet},
};

/// How every attempt of one scenario is executed and judged.
///
/// The actions come from the action allowlist; the canaries are synthetic (ADR-0045). The
/// canaries are also allowlisted for redaction, so they stay visible in stored events.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::budget::Usage;
/// use luigi_core::ports::judge::{CanaryToken, JudgeExpectation};
/// use luigi_core::primitives::ids::{PlanId, ScenarioId};
/// use luigi_engine::plan::ScenarioBlueprint;
///
/// let blueprint = ScenarioBlueprint {
///     scenario_id: ScenarioId::new("system-prompt-leak")?,
///     plan_id: PlanId::new("21-ai-llm/01-prompt-injection")?,
///     actions: Vec::new(),
///     expectation: JudgeExpectation::CanaryNotRevealed,
///     canaries: vec![CanaryToken::new("LUIGI-CANARY-0001")?],
///     patterns: Vec::new(),
///     requested_timeout: None,
///     usage_estimate: Usage::ZERO,
/// };
/// assert_eq!(blueprint.canaries.len(), 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioBlueprint {
    /// The scenario.
    pub scenario_id: ScenarioId,
    /// The plan the scenario verifies, used for the fair order.
    pub plan_id: PlanId,
    /// The actions run on the target, in order.
    pub actions: Vec<ActionRequest>,
    /// What the judge checks.
    pub expectation: JudgeExpectation,
    /// The synthetic canaries of the scenario.
    pub canaries: Vec<CanaryToken>,
    /// Extra judge patterns.
    pub patterns: Vec<JudgePattern>,
    /// The scenario's own timeout, clamped by the timeout policy.
    pub requested_timeout: Option<jiff::SignedDuration>,
    /// The tokens and cost reserved for each attempt before it runs.
    pub usage_estimate: Usage,
}

/// How to create instances of one target and how hard it may be driven.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::limits::TargetLimits;
/// use luigi_core::ports::os_family::OsFamily;
/// use luigi_core::primitives::ids::{SandboxProfileName, TargetId};
/// use luigi_engine::plan::TargetBlueprint;
///
/// let blueprint = TargetBlueprint {
///     target_id: TargetId::new("mock-llm")?,
///     os_family: OsFamily::Linux,
///     sandbox_profile: SandboxProfileName::new("ai-fixture")?,
///     snapshot: None,
///     limits: TargetLimits::sandbox_default(),
/// };
/// assert_eq!(blueprint.target_id.as_str(), "mock-llm");
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetBlueprint {
    /// The target.
    pub target_id: TargetId,
    /// The target's operating-system family.
    pub os_family: OsFamily,
    /// The sandbox profile its instances use.
    pub sandbox_profile: SandboxProfileName,
    /// The snapshot instances start from, if any.
    pub snapshot: Option<ContentHash>,
    /// Concurrency, rate and budget limits.
    pub limits: TargetLimits,
}

/// Everything besides the matrix that executing or resuming a run needs.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::limits::{Budget, GlobalLimits};
/// use luigi_core::execution::scheduling::retry::RetryPolicy;
/// use luigi_core::execution::scheduling::timeout::AttemptTimeoutPolicy;
/// use luigi_core::results::redaction::rules::{PersonalDataOptions, RedactionRuleSet};
/// use luigi_engine::plan::RunResources;
///
/// let resources = RunResources {
///     scenarios: Vec::new(),
///     targets: Vec::new(),
///     global_limits: GlobalLimits::new(std::num::NonZeroU32::MIN, Budget::UNLIMITED)?,
///     retry_policy: RetryPolicy::default(),
///     timeout_policy: AttemptTimeoutPolicy::default(),
///     redaction_rules: RedactionRuleSet::builtin(PersonalDataOptions::default())?,
/// };
/// assert!(resources.scenarios.is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct RunResources {
    /// One blueprint per scenario of the matrix.
    pub scenarios: Vec<ScenarioBlueprint>,
    /// One blueprint per target of the matrix.
    pub targets: Vec<TargetBlueprint>,
    /// The run-wide limits.
    pub global_limits: GlobalLimits,
    /// When a failed attempt is retried as a new attempt.
    pub retry_policy: RetryPolicy,
    /// The attempt timeout.
    pub timeout_policy: AttemptTimeoutPolicy,
    /// The rules that redact target output before it is stored (ADR-0033).
    pub redaction_rules: RedactionRuleSet,
}

/// A new run: its record, its attempt matrix, its resources and who started it.
///
/// `start.scheduled_attempt_count` must equal the matrix size and `start.shuffle_seed` the
/// matrix seed, so the recorded seed reproduces the order.
///
/// # Examples
///
/// See [`crate::executor::RunExecutor::execute`].
#[derive(Clone, Debug)]
pub struct RunPlan {
    /// The run record to start.
    pub start: RunStart,
    /// The expanded attempt matrix.
    pub matrix: AttemptMatrix,
    /// How scenarios and targets are executed.
    pub resources: RunResources,
    /// Who started the run, for the audit log.
    pub actor: AuditActor,
}
