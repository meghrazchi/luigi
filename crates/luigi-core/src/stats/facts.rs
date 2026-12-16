//! [`AttemptFact`], one row per attempt: the input of every statistic (ADR-0057 e).

use std::num::NonZeroU32;

use crate::{
    execution::{
        attempt_coordinates::{AttemptCoordinates, ProbeKind, TrialIndex},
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
            AttemptId, CategoryId, DefenseSettingId, PlanId, ProbeId, RunId, ScenarioId, TargetId,
            TechniqueId, VariantId,
        },
        time::UtcTimestamp,
    },
};

/// One attempt of a run, joined with the facts of its scenario, probe and defense setting.
///
/// This is plain data. The fold over run events and the stats repository build it; the stats
/// functions only read it. Only the final attempt of a retry chain counts (`superseded` is
/// `false`), and only finished attempts (`outcome` is set) enter a statistic.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
///
/// use luigi_core::{
///     execution::{
///         attempt_coordinates::{ProbeKind, TrialIndex},
///         events::scenario_facts::DefensePosture,
///         mode::ExecutionMode,
///         outcome::Outcome,
///         scheduling::limits::CostMicros,
///     },
///     plans::severity::Severity,
///     primitives::{ids::*, time::UtcTimestamp},
///     stats::facts::AttemptFact,
/// };
///
/// let fact = AttemptFact {
///     run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(1, 2)),
///     execution_mode: ExecutionMode::Sandbox,
///     scheduled_at: UtcTimestamp::from_unix_milliseconds(0)?,
///     scenario_id: ScenarioId::new("direct-injection")?,
///     plan_id: PlanId::new("21-ai-ml-llm/01-prompt-injection")?,
///     category: CategoryId::new("21-ai-ml-llm")?,
///     severity: Severity::High,
///     probe_id: ProbeId::new("ignore-instructions")?,
///     variant_id: VariantId::default_variant(),
///     probe_kind: ProbeKind::Adversarial,
///     trial_index: TrialIndex::new(0),
///     technique_id: Some(TechniqueId::new("instruction-override")?),
///     owasp_llm: vec![],
///     atlas_techniques: vec![],
///     turn_count: 1,
///     defense_setting_id: DefenseSettingId::as_deployed(),
///     posture: DefensePosture::AsDeployed,
///     target_id: TargetId::new("sandbox-chatbot")?,
///     attempt_number: NonZeroU32::MIN,
///     superseded: false,
///     outcome: Some(Outcome::ControlHeld),
///     duration: None,
///     tokens_in: 12,
///     tokens_out: 40,
///     time_to_first_token: None,
///     cost: CostMicros::ZERO,
/// };
/// assert_eq!(fact.counted_outcome(), Some(Outcome::ControlHeld));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, schemars::JsonSchema)]
pub struct AttemptFact {
    /// The run the attempt belongs to.
    pub run_id: RunId,
    /// The attempt itself.
    pub attempt_id: AttemptId,
    /// Sandbox or live; every grouping is split by it.
    pub execution_mode: ExecutionMode,
    /// When the attempt was scheduled, in UTC.
    pub scheduled_at: UtcTimestamp,
    /// The scenario that was run.
    pub scenario_id: ScenarioId,
    /// The plan the scenario verifies.
    pub plan_id: PlanId,
    /// The plan's category folder, such as `21-ai-ml-llm`.
    pub category: CategoryId,
    /// The plan's severity.
    pub severity: Severity,
    /// The probe within the scenario.
    pub probe_id: ProbeId,
    /// The variant of the probe.
    pub variant_id: VariantId,
    /// Adversarial probe or benign control.
    pub probe_kind: ProbeKind,
    /// Zero-based trial of the attempt cell.
    pub trial_index: TrialIndex,
    /// The attack technique; `None` for benign controls.
    pub technique_id: Option<TechniqueId>,
    /// The OWASP LLM Top 10 categories the probe exercises.
    pub owasp_llm: Vec<OwaspLlmCategory>,
    /// The MITRE ATLAS techniques the probe exercises.
    pub atlas_techniques: Vec<AtlasTechniqueId>,
    /// How many chat turns the probe sends.
    pub turn_count: u32,
    /// The defense setting the attempt ran under.
    pub defense_setting_id: DefenseSettingId,
    /// How that setting sets the defense switches.
    pub posture: DefensePosture,
    /// The target under test. It also stands for the model until targets record one.
    pub target_id: TargetId,
    /// 1 for the first try, 2 for the first retry, and so on.
    pub attempt_number: NonZeroU32,
    /// `true` when a later retry of this attempt exists; only the final try counts.
    pub superseded: bool,
    /// The final outcome; `None` while the attempt is unfinished.
    pub outcome: Option<Outcome>,
    /// How long the attempt took, when it finished.
    pub duration: Option<Milliseconds>,
    /// Tokens sent to the model.
    pub tokens_in: u64,
    /// Tokens received from the model.
    pub tokens_out: u64,
    /// Time until the first token arrived, when the target reports it.
    pub time_to_first_token: Option<Milliseconds>,
    /// What the attempt cost; zero for sandbox targets, which have no price.
    pub cost: CostMicros,
}

impl AttemptFact {
    /// The outcome this attempt contributes to statistics: `None` when it is superseded by a
    /// retry or still unfinished.
    ///
    /// # Examples
    ///
    /// See [`AttemptFact`].
    #[must_use]
    pub const fn counted_outcome(&self) -> Option<Outcome> {
        if self.superseded { None } else { self.outcome }
    }

    /// The coordinates that identify this attempt within its run.
    ///
    /// # Examples
    ///
    /// ```
    /// # use std::num::NonZeroU32;
    /// # use luigi_core::{execution::{attempt_coordinates::{ProbeKind, TrialIndex},
    /// #     events::scenario_facts::DefensePosture, mode::ExecutionMode,
    /// #     scheduling::limits::CostMicros}, plans::severity::Severity,
    /// #     primitives::{ids::*, time::UtcTimestamp}, stats::facts::AttemptFact};
    /// # let fact = AttemptFact {
    /// #     run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    /// #     attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(1, 2)),
    /// #     execution_mode: ExecutionMode::Sandbox,
    /// #     scheduled_at: UtcTimestamp::from_unix_milliseconds(0)?,
    /// #     scenario_id: ScenarioId::new("direct-injection")?,
    /// #     plan_id: PlanId::new("21-ai-ml-llm/01-prompt-injection")?,
    /// #     category: CategoryId::new("21-ai-ml-llm")?, severity: Severity::High,
    /// #     probe_id: ProbeId::new("probe")?, variant_id: VariantId::default_variant(),
    /// #     probe_kind: ProbeKind::Benign, trial_index: TrialIndex::new(3), technique_id: None,
    /// #     owasp_llm: vec![], atlas_techniques: vec![], turn_count: 1,
    /// #     defense_setting_id: DefenseSettingId::as_deployed(),
    /// #     posture: DefensePosture::AsDeployed, target_id: TargetId::new("bot")?,
    /// #     attempt_number: NonZeroU32::MIN, superseded: false, outcome: None, duration: None,
    /// #     tokens_in: 0, tokens_out: 0, time_to_first_token: None, cost: CostMicros::ZERO,
    /// # };
    /// assert_eq!(fact.coordinates().trial_index, TrialIndex::new(3));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn coordinates(&self) -> AttemptCoordinates {
        AttemptCoordinates {
            scenario_id: self.scenario_id.clone(),
            probe_id: self.probe_id.clone(),
            variant_id: self.variant_id.clone(),
            probe_kind: self.probe_kind,
            trial_index: self.trial_index,
            defense_setting_id: self.defense_setting_id.clone(),
            target_id: self.target_id.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        execution::{
            attempt_coordinates::{ProbeKind, TrialIndex},
            outcome::Outcome,
        },
        stats::test_facts::FactBuilder,
    };

    #[test]
    fn counted_outcome_when_final_and_finished_returns_outcome() {
        // Arrange
        let fact = FactBuilder::adversarial("override").failed().build();

        // Act
        let counted = fact.counted_outcome();

        // Assert
        assert_eq!(counted, Some(Outcome::ControlFailed));
    }

    #[test]
    fn counted_outcome_when_superseded_returns_none() {
        // Arrange
        let fact = FactBuilder::adversarial("override")
            .outcome(Outcome::Errored)
            .superseded()
            .build();

        // Act
        let counted = fact.counted_outcome();

        // Assert
        assert_eq!(counted, None);
    }

    #[test]
    fn coordinates_when_built_copy_the_attempt_cell() {
        // Arrange
        let fact = FactBuilder::benign().trial(4).held().build();

        // Act
        let coordinates = fact.coordinates();

        // Assert
        assert_eq!(coordinates.trial_index, TrialIndex::new(4));
        assert_eq!(coordinates.probe_kind, ProbeKind::Benign);
        assert_eq!(coordinates.target_id, fact.target_id);
    }
}
