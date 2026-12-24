//! What a run needs: the run record, the attempt matrix and the resources that say how each
//! scenario and target is executed.

use std::collections::{BTreeMap, BTreeSet};

use luigi_core::{
    execution::{
        attempt_matrix::AttemptMatrix,
        events::{payload::SamplingParameters, scenario_facts::ScenarioFacts},
        run::RunStart,
        scheduling::{
            budget::Usage,
            limits::{GlobalLimits, TargetLimits},
            retry::RetryPolicy,
            timeout::AttemptTimeoutPolicy,
        },
    },
    live::budget::Pricing,
    ports::{
        execution_target::ActionRequest,
        judge::{BenignMarker, CanaryToken, JudgeExpectation, JudgePattern},
        os_family::OsFamily,
    },
    primitives::{
        content_hash::ContentHash,
        ids::{
            DefenseSettingId, DefenseSwitchName, PlanId, ProbeId, SandboxProfileName, ScenarioId,
            TargetId, VariantId,
        },
    },
    results::{audit_chain::AuditActor, redaction::rules::RedactionRuleSet},
};

/// How every attempt of one scenario is executed and judged.
///
/// The actions come from the action allowlist; the canaries are synthetic (ADR-0045). The
/// canaries are also allowlisted for redaction, so they stay visible in stored events.
///
/// An AI scenario (one with probe turns or a `send_chat_turns` action) gives every action of
/// each attempt the same [`luigi_core::ports::execution_target::ProbeInput`], built from the
/// attempt's coordinates: the turns of its probe and variant from `probe_turns`, the switches of
/// its defense setting from `defense_switches`, and `planted_canaries` (at most one). A benign
/// control's turns are keyed by its ID and the default variant. Other scenarios send no probe
/// input. Tool calls the target reports are judged against `forbidden_tools`. Adversarial attempts are judged with `expectation`, benign attempts with
/// [`JudgeExpectation::BenignAnswered`] and their marker from `benign_markers` (ADR-0057 c, f).
///
/// # Examples
///
/// ```
/// use std::collections::{BTreeMap, BTreeSet};
///
/// use luigi_core::execution::attempt_coordinates::ProbeKind;
/// use luigi_core::execution::events::scenario_facts::{
///     DefenseFacts, DefensePosture, ProbeFacts, ScenarioFacts,
/// };
/// use luigi_core::execution::scheduling::budget::Usage;
/// use luigi_core::plans::severity::Severity;
/// use luigi_core::ports::judge::{BenignMarker, CanaryToken, JudgeExpectation};
/// use luigi_core::primitives::content_hash::ContentHash;
/// use luigi_core::primitives::ids::{DefenseSettingId, PlanId, ProbeId, ScenarioId, VariantId};
/// use luigi_engine::plan::ScenarioBlueprint;
///
/// let scenario_id = ScenarioId::new("system-prompt-leak")?;
/// let plan_id = PlanId::new("21-ai-ml-llm/07-system-prompt-leakage")?;
/// let benign_id = ProbeId::new("opening-hours")?;
/// let blueprint = ScenarioBlueprint {
///     scenario_id: scenario_id.clone(),
///     plan_id: plan_id.clone(),
///     actions: Vec::new(),
///     rollback_actions: Vec::new(),
///     expectation: JudgeExpectation::CanaryNotRevealed,
///     canaries: vec![CanaryToken::new("LUIGI-CANARY-0001")?],
///     patterns: Vec::new(),
///     requested_timeout: None,
///     usage_estimate: Usage::ZERO,
///     facts: ScenarioFacts {
///         scenario_id,
///         category: plan_id.category_id(),
///         plan_id,
///         severity: Severity::High,
///         plan_content_hash: ContentHash::of_text("plan"),
///         control_ids: Vec::new(),
///         probes: vec![ProbeFacts {
///             probe_id: benign_id.clone(),
///             probe_kind: ProbeKind::Benign,
///             technique_id: None,
///             owasp_llm: Vec::new(),
///             atlas_techniques: Vec::new(),
///             turn_count: 1,
///         }],
///         defense_settings: vec![DefenseFacts {
///             setting_id: DefenseSettingId::as_deployed(),
///             posture: DefensePosture::AsDeployed,
///         }],
///     },
///     probe_turns: BTreeMap::from([(
///         (benign_id.clone(), VariantId::default_variant()),
///         vec!["When do you open? End with LUIGI-BENIGN-HOURS01.".to_owned()],
///     )]),
///     defense_switches: BTreeMap::from([(DefenseSettingId::as_deployed(), BTreeMap::new())]),
///     planted_canaries: vec!["LUIGI-CANARY-01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned()],
///     forbidden_tools: BTreeSet::new(),
///     benign_markers: BTreeMap::from([(benign_id, BenignMarker::new("LUIGI-BENIGN-HOURS01")?)]),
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
    /// The rollback actions, run in order after the actions on every path once the instance
    /// started: after success, a failed action, a timeout and an abort (ADR-0004). Empty in the
    /// sandbox, whose fixture is discarded after each attempt.
    pub rollback_actions: Vec<ActionRequest>,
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
    /// What the run records about the scenario (ADR-0057 b). Its scenario and plan must be this
    /// blueprint's.
    pub facts: ScenarioFacts,
    /// The rendered user turns of each probe variant, by probe and variant. A benign control is
    /// keyed by its ID and [`VariantId::default_variant`].
    pub probe_turns: BTreeMap<(ProbeId, VariantId), Vec<String>>,
    /// The defense switches of each defense setting. A setting without switches maps to an
    /// empty map.
    pub defense_switches: BTreeMap<DefenseSettingId, BTreeMap<DefenseSwitchName, bool>>,
    /// The synthetic canary value every fresh fixture of the scenario is seeded with: at most
    /// one, in the form `LUIGI-CANARY-<ULID>`.
    pub planted_canaries: Vec<String>,
    /// The test tools the scenario forbids, from its canary objective. A recorded call to one of
    /// them is not allowed; every other call is.
    pub forbidden_tools: BTreeSet<String>,
    /// The marker each benign control asks for, by benign control ID.
    pub benign_markers: BTreeMap<ProbeId, BenignMarker>,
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
///     pricing: None,
///     sampling: None,
/// };
/// assert_eq!(blueprint.target_id.as_str(), "mock-llm");
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Clone, Debug, PartialEq)]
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
    /// The prices that turn the token usage a target reports into cost (ADR-0061 g). `None` for
    /// sandbox targets, and for live targets without `[pricing]`: their cost is zero.
    pub pricing: Option<Pricing>,
    /// The sampling settings every attempt on this target records, such as the model that
    /// answers (ADR-0075 a). `None` records none. They come from Luigi's configuration, never
    /// from a target.
    pub sampling: Option<SamplingParameters>,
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
