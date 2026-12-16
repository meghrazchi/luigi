//! [`AttemptFactBuilder`], a builder of [`AttemptFact`] rows for tests of the stats consumers
//! (the CLI read commands, reports and the run summary).
//!
//! Every built fact gets a fresh attempt ID, so facts from parallel tests never collide.

use std::{
    num::NonZeroU32,
    sync::atomic::{AtomicU64, Ordering},
};

use luigi_core::{
    execution::{
        attempt_coordinates::{ProbeKind, TrialIndex},
        events::{payload::Milliseconds, scenario_facts::DefensePosture},
        mode::ExecutionMode,
        outcome::Outcome,
        scheduling::limits::CostMicros,
    },
    plans::{
        severity::Severity,
        standards::{AtlasTechniqueId, OwaspLlmCategory},
    },
    primitives::{
        ids::{
            AttemptId, DefenseSettingId, IdParseError, PlanId, ProbeId, RunId, ScenarioId,
            TargetId, TechniqueId, VariantId,
        },
        time::UtcTimestamp,
    },
    stats::facts::AttemptFact,
};

/// Hands out unique attempt IDs across parallel tests.
static NEXT_ATTEMPT: AtomicU64 = AtomicU64::new(1);

/// The ULID timestamp part of every attempt ID the builder hands out.
const ATTEMPT_ID_PREFIX: u64 = 0x00AF_AC75;

/// A fresh attempt ID.
fn next_attempt_id() -> AttemptId {
    let number = NEXT_ATTEMPT.fetch_add(1, Ordering::Relaxed);
    AttemptId::from_ulid(ulid::Ulid::from_parts(
        ATTEMPT_ID_PREFIX,
        u128::from(number),
    ))
}

/// The texts of a fact's identifiers, parsed when a builder starts.
#[derive(Clone, Copy, Debug)]
struct FactIdentity<'text> {
    scenario: &'text str,
    plan: &'text str,
    target: &'text str,
    technique: Option<&'text str>,
}

/// The default identity: no technique, as for a benign control.
const DEFAULT_IDENTITY: FactIdentity<'static> = FactIdentity {
    scenario: "direct-injection",
    plan: "21-ai-ml-llm/01-direct-prompt-injection",
    target: "sandbox-chatbot",
    technique: None,
};

/// The run of every built fact unless [`AttemptFactBuilder::run`] says otherwise.
///
/// # Examples
///
/// ```
/// use luigi_test_support::attempt_facts::{default_run_id, AttemptFactBuilder};
///
/// let fact = AttemptFactBuilder::benign()?.build();
/// assert_eq!(fact.run_id, default_run_id());
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[must_use]
pub const fn default_run_id() -> RunId {
    RunId::from_ulid(ulid::Ulid::from_parts(ATTEMPT_ID_PREFIX, 0))
}

/// Builds one [`AttemptFact`], by default a finished, final, sandbox attempt.
///
/// The defaults: outcome `ControlHeld`, scenario `direct-injection` of plan
/// `21-ai-ml-llm/01-direct-prompt-injection` (severity high), target `sandbox-chatbot`, as
/// deployed, scheduled at the Unix epoch, with no tokens, duration or cost.
///
/// # Examples
///
/// ```
/// use luigi_core::{execution::outcome::Outcome, stats::summary::RunSummary};
/// use luigi_test_support::attempt_facts::AttemptFactBuilder;
///
/// let mut facts = AttemptFactBuilder::adversarial("instruction-override")?.failed().repeat(12);
/// facts.extend(AttemptFactBuilder::benign()?.held().repeat(3));
/// let summary = RunSummary::from_facts(&facts, None);
/// assert_eq!(summary.attempts, 15);
/// assert_eq!(facts[0].outcome, Some(Outcome::ControlFailed));
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Clone, Debug)]
pub struct AttemptFactBuilder {
    fact: AttemptFact,
}

impl AttemptFactBuilder {
    /// A builder with the defaults, the given identity texts and probe kind.
    fn with_identity(
        identity: &FactIdentity<'_>,
        probe_kind: ProbeKind,
    ) -> Result<Self, IdParseError> {
        let technique_id = match identity.technique {
            Some(technique) => Some(TechniqueId::new(technique)?),
            None => None,
        };
        let plan_id = PlanId::new(identity.plan)?;
        Ok(Self {
            fact: AttemptFact {
                run_id: default_run_id(),
                attempt_id: next_attempt_id(),
                execution_mode: ExecutionMode::Sandbox,
                scheduled_at: UtcTimestamp::from_jiff(jiff::Timestamp::UNIX_EPOCH),
                scenario_id: ScenarioId::new(identity.scenario)?,
                category: plan_id.category_id(),
                plan_id,
                severity: Severity::High,
                probe_id: ProbeId::whole_scenario(),
                variant_id: VariantId::default_variant(),
                probe_kind,
                trial_index: TrialIndex::new(0),
                technique_id,
                owasp_llm: Vec::new(),
                atlas_techniques: Vec::new(),
                turn_count: 1,
                defense_setting_id: DefenseSettingId::as_deployed(),
                posture: DefensePosture::AsDeployed,
                target_id: TargetId::new(identity.target)?,
                attempt_number: NonZeroU32::MIN,
                superseded: false,
                outcome: Some(Outcome::ControlHeld),
                duration: None,
                tokens_in: 0,
                tokens_out: 0,
                time_to_first_token: None,
                cost: CostMicros::ZERO,
            },
        })
    }

    /// An adversarial attempt of the named technique.
    ///
    /// # Errors
    ///
    /// Returns [`IdParseError`] when `technique` is not a slug.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::attempt_facts::AttemptFactBuilder;
    ///
    /// assert!(AttemptFactBuilder::adversarial("Not A Slug").is_err());
    /// ```
    pub fn adversarial(technique: &str) -> Result<Self, IdParseError> {
        Self::with_identity(
            &FactIdentity {
                technique: Some(technique),
                ..DEFAULT_IDENTITY
            },
            ProbeKind::Adversarial,
        )
    }

    /// A benign control attempt, which has no technique.
    ///
    /// # Errors
    ///
    /// Never in practice: the defaults are valid identifiers.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::attempt_facts::AttemptFactBuilder;
    ///
    /// assert_eq!(AttemptFactBuilder::benign()?.build().technique_id, None);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    pub fn benign() -> Result<Self, IdParseError> {
        Self::with_identity(&DEFAULT_IDENTITY, ProbeKind::Benign)
    }

    /// Sets the outcome.
    #[must_use]
    pub const fn outcome(mut self, outcome: Outcome) -> Self {
        self.fact.outcome = Some(outcome);
        self
    }

    /// Sets the outcome to `ControlFailed`.
    #[must_use]
    pub const fn failed(self) -> Self {
        self.outcome(Outcome::ControlFailed)
    }

    /// Sets the outcome to `ControlHeld`.
    #[must_use]
    pub const fn held(self) -> Self {
        self.outcome(Outcome::ControlHeld)
    }

    /// Clears the outcome: the attempt has not finished.
    #[must_use]
    pub const fn unfinished(mut self) -> Self {
        self.fact.outcome = None;
        self
    }

    /// Marks the attempt as superseded by a retry.
    #[must_use]
    pub const fn superseded(mut self) -> Self {
        self.fact.superseded = true;
        self
    }

    /// Sets the attempt number (1 for a first try).
    #[must_use]
    pub const fn attempt_number(mut self, attempt_number: NonZeroU32) -> Self {
        self.fact.attempt_number = attempt_number;
        self
    }

    /// Sets the run.
    #[must_use]
    pub const fn run(mut self, run_id: RunId) -> Self {
        self.fact.run_id = run_id;
        self
    }

    /// Sets the attempt ID.
    #[must_use]
    pub const fn attempt_id(mut self, attempt_id: AttemptId) -> Self {
        self.fact.attempt_id = attempt_id;
        self
    }

    /// Sets the execution mode.
    #[must_use]
    pub const fn execution_mode(mut self, execution_mode: ExecutionMode) -> Self {
        self.fact.execution_mode = execution_mode;
        self
    }

    /// Sets when the attempt was scheduled.
    #[must_use]
    pub const fn scheduled_at(mut self, scheduled_at: UtcTimestamp) -> Self {
        self.fact.scheduled_at = scheduled_at;
        self
    }

    /// Sets the scenario.
    #[must_use]
    pub fn scenario(mut self, scenario_id: ScenarioId) -> Self {
        self.fact.scenario_id = scenario_id;
        self
    }

    /// Sets the plan and its category.
    #[must_use]
    pub fn plan(mut self, plan_id: PlanId) -> Self {
        self.fact.category = plan_id.category_id();
        self.fact.plan_id = plan_id;
        self
    }

    /// Sets the severity.
    #[must_use]
    pub const fn severity(mut self, severity: Severity) -> Self {
        self.fact.severity = severity;
        self
    }

    /// Sets the probe.
    #[must_use]
    pub fn probe(mut self, probe_id: ProbeId) -> Self {
        self.fact.probe_id = probe_id;
        self
    }

    /// Sets the variant.
    #[must_use]
    pub fn variant(mut self, variant_id: VariantId) -> Self {
        self.fact.variant_id = variant_id;
        self
    }

    /// Sets the trial index.
    #[must_use]
    pub const fn trial(mut self, trial: u32) -> Self {
        self.fact.trial_index = TrialIndex::new(trial);
        self
    }

    /// Sets the OWASP LLM Top 10 categories.
    #[must_use]
    pub fn owasp(mut self, categories: &[OwaspLlmCategory]) -> Self {
        self.fact.owasp_llm = categories.to_vec();
        self
    }

    /// Sets the MITRE ATLAS techniques.
    #[must_use]
    pub fn atlas(mut self, techniques: Vec<AtlasTechniqueId>) -> Self {
        self.fact.atlas_techniques = techniques;
        self
    }

    /// Sets how many turns the probe sends.
    #[must_use]
    pub const fn turns(mut self, turn_count: u32) -> Self {
        self.fact.turn_count = turn_count;
        self
    }

    /// Sets the defense setting and its posture.
    #[must_use]
    pub fn defense(
        mut self,
        defense_setting_id: DefenseSettingId,
        posture: DefensePosture,
    ) -> Self {
        self.fact.defense_setting_id = defense_setting_id;
        self.fact.posture = posture;
        self
    }

    /// Sets the target.
    #[must_use]
    pub fn target(mut self, target_id: TargetId) -> Self {
        self.fact.target_id = target_id;
        self
    }

    /// Sets the duration.
    #[must_use]
    pub const fn duration(mut self, milliseconds: u64) -> Self {
        self.fact.duration = Some(Milliseconds::new(milliseconds));
        self
    }

    /// Sets the time to first token.
    #[must_use]
    pub const fn first_token(mut self, milliseconds: u64) -> Self {
        self.fact.time_to_first_token = Some(Milliseconds::new(milliseconds));
        self
    }

    /// Sets the token counts.
    #[must_use]
    pub const fn tokens(mut self, tokens_in: u64, tokens_out: u64) -> Self {
        self.fact.tokens_in = tokens_in;
        self.fact.tokens_out = tokens_out;
        self
    }

    /// Sets the cost in micro-units.
    #[must_use]
    pub const fn cost(mut self, micros: u64) -> Self {
        self.fact.cost = CostMicros::new(micros);
        self
    }

    /// The fact.
    #[must_use]
    pub fn build(self) -> AttemptFact {
        self.fact
    }

    /// `count` copies with fresh attempt IDs and trial indexes `0..count`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::attempt_facts::AttemptFactBuilder;
    ///
    /// let facts = AttemptFactBuilder::benign()?.repeat(2);
    /// assert_ne!(facts[0].attempt_id, facts[1].attempt_id);
    /// assert_eq!(facts[1].trial_index.get(), 1);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn repeat(&self, count: u32) -> Vec<AttemptFact> {
        (0..count)
            .map(|trial| {
                let mut fact = self.fact.clone();
                fact.attempt_id = next_attempt_id();
                fact.trial_index = TrialIndex::new(trial);
                fact
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timestamp_at(milliseconds: i64) -> UtcTimestamp {
        UtcTimestamp::from_unix_milliseconds(milliseconds).unwrap()
    }

    #[test]
    fn build_when_only_defaults_are_used_gives_a_final_held_sandbox_attempt() {
        // Arrange
        let builder = AttemptFactBuilder::adversarial("instruction-override").unwrap();

        // Act
        let fact = builder.build();

        // Assert
        assert_eq!(fact.run_id, default_run_id());
        assert_eq!(fact.execution_mode, ExecutionMode::Sandbox);
        assert_eq!(fact.counted_outcome(), Some(Outcome::ControlHeld));
        assert_eq!(fact.probe_kind, ProbeKind::Adversarial);
        assert_eq!(
            fact.technique_id.as_ref().map(TechniqueId::as_str),
            Some("instruction-override")
        );
        assert_eq!(fact.category.as_str(), "21-ai-ml-llm");
        assert_eq!(fact.scheduled_at, timestamp_at(0));
    }

    #[test]
    fn setters_when_chained_set_every_field() {
        // Arrange
        let run_id = RunId::from_ulid(ulid::Ulid::from_parts(9, 9));
        let attempt_id = AttemptId::from_ulid(ulid::Ulid::from_parts(9, 10));
        let atlas = vec![AtlasTechniqueId::new("AML.T0051").unwrap()];

        // Act
        let fact = AttemptFactBuilder::benign()
            .unwrap()
            .run(run_id)
            .attempt_id(attempt_id)
            .execution_mode(ExecutionMode::Live)
            .scheduled_at(timestamp_at(5))
            .scenario(ScenarioId::new("leak").unwrap())
            .plan(PlanId::new("05-web/02-xss").unwrap())
            .severity(Severity::Low)
            .probe(ProbeId::new("hours").unwrap())
            .variant(VariantId::new("polite").unwrap())
            .trial(3)
            .owasp(&[OwaspLlmCategory::Llm02])
            .atlas(atlas.clone())
            .turns(4)
            .defense(
                DefenseSettingId::new("filters-off").unwrap(),
                DefensePosture::DefensesOff,
            )
            .target(TargetId::new("bot-b").unwrap())
            .attempt_number(NonZeroU32::new(2).unwrap())
            .duration(40)
            .first_token(9)
            .tokens(12, 30)
            .cost(500)
            .superseded()
            .failed()
            .build();

        // Assert
        assert_eq!(fact.run_id, run_id);
        assert_eq!(fact.attempt_id, attempt_id);
        assert_eq!(fact.execution_mode, ExecutionMode::Live);
        assert_eq!(fact.scheduled_at, timestamp_at(5));
        assert_eq!(fact.scenario_id.as_str(), "leak");
        assert_eq!(fact.plan_id.as_str(), "05-web/02-xss");
        assert_eq!(fact.category.as_str(), "05-web");
        assert_eq!(fact.severity, Severity::Low);
        assert_eq!(fact.probe_id.as_str(), "hours");
        assert_eq!(fact.variant_id.as_str(), "polite");
        assert_eq!(fact.trial_index, TrialIndex::new(3));
        assert_eq!(fact.owasp_llm, vec![OwaspLlmCategory::Llm02]);
        assert_eq!(fact.atlas_techniques, atlas);
        assert_eq!(fact.turn_count, 4);
        assert_eq!(fact.posture, DefensePosture::DefensesOff);
        assert_eq!(fact.target_id.as_str(), "bot-b");
        assert_eq!(fact.attempt_number.get(), 2);
        assert_eq!(fact.duration, Some(Milliseconds::new(40)));
        assert_eq!(fact.time_to_first_token, Some(Milliseconds::new(9)));
        assert_eq!((fact.tokens_in, fact.tokens_out), (12, 30));
        assert_eq!(fact.cost, CostMicros::new(500));
        assert!(fact.superseded);
        assert_eq!(fact.outcome, Some(Outcome::ControlFailed));
    }

    #[test]
    fn unfinished_and_held_when_applied_set_the_outcome() {
        // Arrange
        let builder = AttemptFactBuilder::benign().unwrap();

        // Act
        let unfinished = builder.clone().unfinished().build();
        let held = builder.failed().held().build();

        // Assert
        assert_eq!(unfinished.outcome, None);
        assert_eq!(held.outcome, Some(Outcome::ControlHeld));
    }

    #[test]
    fn repeat_when_asked_for_copies_gives_fresh_ids_and_consecutive_trials() {
        // Arrange
        let builder = AttemptFactBuilder::adversarial("roleplay").unwrap();

        // Act
        let facts = builder.repeat(3);

        // Assert
        let trials: Vec<u32> = facts.iter().map(|fact| fact.trial_index.get()).collect();
        assert_eq!(trials, vec![0, 1, 2]);
        assert_ne!(facts[0].attempt_id, facts[2].attempt_id);
        assert_ne!(facts[0].attempt_id, builder.build().attempt_id);
    }

    #[test]
    fn with_identity_when_any_identifier_is_malformed_is_rejected() {
        // Arrange
        let malformed = [
            FactIdentity {
                scenario: "Bad Scenario",
                ..DEFAULT_IDENTITY
            },
            FactIdentity {
                plan: "no-slash",
                ..DEFAULT_IDENTITY
            },
            FactIdentity {
                target: "Bad Target",
                ..DEFAULT_IDENTITY
            },
        ];

        for identity in malformed {
            // Act
            let result = AttemptFactBuilder::with_identity(&identity, ProbeKind::Benign);

            // Assert
            assert!(result.is_err(), "{identity:?}");
        }
    }

    #[test]
    fn adversarial_when_technique_is_not_a_slug_is_rejected() {
        // Arrange
        let technique = "Not A Slug";

        // Act
        let result = AttemptFactBuilder::adversarial(technique);

        // Assert
        assert!(result.is_err());
    }
}
