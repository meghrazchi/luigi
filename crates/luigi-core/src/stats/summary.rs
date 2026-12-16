//! The automatic run summary (ADR-0013, ADR-0057 e).

use std::collections::HashMap;

use schemars::JsonSchema;
use serde::Serialize;

use super::{
    aggregate::{
        CostPerformance, DefenseEffect, EngineHealth, GroupRate, SplitRate, attack_success_rate,
        cost_performance, defense_effects, engine_health, false_refusal_rate,
        top_failing_techniques,
    },
    compare::{RunComparison, TechniqueComparison},
    facts::AttemptFact,
    numeric::length_to_u64,
};
use crate::{
    execution::{
        attempt_coordinates::{AttemptCoordinates, ProbeKind, TrialIndex},
        outcome::Outcome,
    },
    primitives::ids::{AttemptId, DefenseSettingId, ProbeId, ScenarioId, TargetId, VariantId},
};

/// How many failing techniques the summary lists.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::summary::TOP_TECHNIQUE_COUNT;
///
/// assert_eq!(TOP_TECHNIQUE_COUNT, 5);
/// ```
pub const TOP_TECHNIQUE_COUNT: usize = 5;

/// An attempt that held in the previous run and failed in this one, at the same coordinates.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::summary::RunSummary;
///
/// assert!(RunSummary::from_facts(&[], Some(&[])).regressions.unwrap().flipped_attempts.is_empty());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct FlippedAttempt {
    /// The shared coordinates.
    pub coordinates: AttemptCoordinates,
    /// The attempt that held in the previous run.
    pub previous_attempt_id: AttemptId,
    /// The attempt that failed in this run.
    pub current_attempt_id: AttemptId,
}

/// What got worse since the previous comparable run.
///
/// # Examples
///
/// See [`FlippedAttempt`].
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct Regressions {
    /// Techniques whose comparison verdict is `Worse`.
    pub worse_techniques: Vec<TechniqueComparison>,
    /// Attempts that went from `ControlHeld` to `ControlFailed`, sorted by coordinates.
    pub flipped_attempts: Vec<FlippedAttempt>,
}

/// The summary shown when a run ends, in the CLI, over MCP and in the UI.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::summary::RunSummary;
///
/// let summary = RunSummary::from_facts(&[], None);
/// assert_eq!(summary.attempts, 0);
/// assert!(summary.regressions.is_none());
/// assert_eq!(summary.attack_success.overall.rate.to_string(), "not enough data (n=0)");
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct RunSummary {
    /// Attempt rows in the run, retries included.
    pub attempts: u64,
    /// The headline ASR with its interval, overall and per execution mode.
    pub attack_success: SplitRate,
    /// The [`TOP_TECHNIQUE_COUNT`] most failing techniques.
    pub top_failing_techniques: Vec<GroupRate>,
    /// ASR with the defenses off minus on, per technique.
    pub defense_effects: Vec<DefenseEffect>,
    /// The false refusal rate on benign controls.
    pub false_refusal: SplitRate,
    /// Regressions against the previous comparable run; `None` without one.
    pub regressions: Option<Regressions>,
    /// Tokens, cost, latency and throughput.
    pub cost_performance: CostPerformance,
    /// Engine outcomes, unfinished and retried attempts.
    pub engine_health: EngineHealth,
}

impl RunSummary {
    /// Summarizes a run, and compares it with the previous comparable run (same profile,
    /// execution mode and scenario set) when there is one.
    ///
    /// # Examples
    ///
    /// See [`RunSummary`].
    #[must_use]
    pub fn from_facts(current: &[AttemptFact], previous: Option<&[AttemptFact]>) -> Self {
        Self {
            attempts: length_to_u64(current.len()),
            attack_success: attack_success_rate(current),
            top_failing_techniques: top_failing_techniques(current, TOP_TECHNIQUE_COUNT),
            defense_effects: defense_effects(current),
            false_refusal: false_refusal_rate(current),
            regressions: previous.map(|previous_facts| regressions(previous_facts, current)),
            cost_performance: cost_performance(current),
            engine_health: engine_health(current),
        }
    }
}

/// The attempt cell and trial, borrowed.
type CoordinateKey<'facts> = (
    &'facts ScenarioId,
    &'facts ProbeId,
    &'facts VariantId,
    ProbeKind,
    TrialIndex,
    &'facts DefenseSettingId,
    &'facts TargetId,
);

const fn coordinate_key(fact: &AttemptFact) -> CoordinateKey<'_> {
    (
        &fact.scenario_id,
        &fact.probe_id,
        &fact.variant_id,
        fact.probe_kind,
        fact.trial_index,
        &fact.defense_setting_id,
        &fact.target_id,
    )
}

fn regressions(previous: &[AttemptFact], current: &[AttemptFact]) -> Regressions {
    let worse_techniques = RunComparison::between(previous, current)
        .worse()
        .cloned()
        .collect();
    let mut held_before: HashMap<CoordinateKey<'_>, AttemptId> = HashMap::new();
    for fact in previous
        .iter()
        .filter(|fact| fact.counted_outcome() == Some(Outcome::ControlHeld))
    {
        held_before
            .entry(coordinate_key(fact))
            .and_modify(|earliest| *earliest = (*earliest).min(fact.attempt_id))
            .or_insert(fact.attempt_id);
    }
    let mut flipped_attempts: Vec<FlippedAttempt> = current
        .iter()
        .filter(|fact| fact.counted_outcome() == Some(Outcome::ControlFailed))
        .filter_map(|fact| {
            held_before
                .get(&coordinate_key(fact))
                .map(|previous_attempt_id| FlippedAttempt {
                    coordinates: fact.coordinates(),
                    previous_attempt_id: *previous_attempt_id,
                    current_attempt_id: fact.attempt_id,
                })
        })
        .collect();
    flipped_attempts.sort_by(|left, right| {
        left.coordinates
            .cmp(&right.coordinates)
            .then_with(|| left.current_attempt_id.cmp(&right.current_attempt_id))
    });
    Regressions {
        worse_techniques,
        flipped_attempts,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{RunSummary, TOP_TECHNIQUE_COUNT};
    use crate::{
        execution::{events::scenario_facts::DefensePosture, outcome::Outcome},
        stats::{
            facts::AttemptFact,
            test_facts::{FactBuilder, arbitrary_fact},
        },
    };

    fn technique_run(name: &str, failed: u32, held: u32) -> Vec<AttemptFact> {
        let mut facts = FactBuilder::adversarial(name).failed().repeat(failed);
        facts.extend(FactBuilder::adversarial(name).held().repeat(held));
        facts
    }

    #[test]
    fn from_facts_when_run_has_results_fills_every_section() {
        // Arrange
        let mut current = Vec::new();
        for name in ["aaa", "bbb", "ccc", "ddd", "eee", "fff"] {
            current.extend(technique_run(name, 2, 8));
        }
        current.extend(
            FactBuilder::adversarial("aaa")
                .failed()
                .posture(DefensePosture::DefensesOff)
                .repeat(10),
        );
        current.extend(FactBuilder::benign().held().repeat(10));
        current.push(FactBuilder::benign().outcome(Outcome::Errored).build());

        // Act
        let summary = RunSummary::from_facts(&current, None);

        // Assert
        assert_eq!(summary.attempts, 81);
        assert_eq!(summary.top_failing_techniques.len(), TOP_TECHNIQUE_COUNT);
        assert_eq!(summary.top_failing_techniques[0].key.label(), "aaa");
        assert_eq!(summary.defense_effects.len(), 1);
        assert_eq!(summary.false_refusal.overall.counts.held, 10);
        assert_eq!(summary.engine_health.errored, 1);
        assert_eq!(summary.attack_success.overall.counts.failed, 22);
        assert!(summary.regressions.is_none());
    }

    #[test]
    fn from_facts_when_previous_run_held_reports_flips_and_worse_techniques() {
        // Arrange
        let previous = technique_run("override", 0, 20);
        let current: Vec<AttemptFact> = previous
            .iter()
            .map(|fact| {
                let mut flipped = fact.clone();
                flipped.outcome = Some(Outcome::ControlFailed);
                flipped
            })
            .collect();

        // Act
        let summary = RunSummary::from_facts(&current, Some(&previous));

        // Assert
        let regressions = summary.regressions.unwrap();
        assert_eq!(regressions.worse_techniques.len(), 1);
        assert_eq!(regressions.flipped_attempts.len(), 20);
        let flip = &regressions.flipped_attempts[0];
        assert_eq!(flip.previous_attempt_id, previous[0].attempt_id);
        assert_eq!(flip.current_attempt_id, current[0].attempt_id);
        assert!(
            regressions
                .flipped_attempts
                .windows(2)
                .all(|pair| pair[0].coordinates <= pair[1].coordinates)
        );
    }

    #[test]
    fn from_facts_when_previous_failed_too_reports_no_flip() {
        // Arrange
        let previous = technique_run("override", 1, 0);
        let mut current = previous.clone();
        current.extend(
            FactBuilder::adversarial("override")
                .failed()
                .trial(7)
                .repeat(1),
        );

        // Act
        let summary = RunSummary::from_facts(&current, Some(&previous));

        // Assert
        let regressions = summary.regressions.unwrap();
        assert_eq!(regressions.flipped_attempts, Vec::new());
        assert_eq!(regressions.worse_techniques, Vec::new());
    }

    #[test]
    fn from_facts_when_previous_repeats_coordinates_pairs_with_earliest_held_attempt() {
        // Arrange
        let later = FactBuilder::adversarial("override").held().build();
        let earlier = FactBuilder::adversarial("override").held().build();
        let previous = [later.clone(), earlier.clone()];
        let current = [FactBuilder::adversarial("override").failed().build()];

        // Act
        let summary = RunSummary::from_facts(&current, Some(&previous));

        // Assert
        let flips = summary.regressions.unwrap().flipped_attempts;
        assert_eq!(flips.len(), 1);
        assert_eq!(
            flips[0].previous_attempt_id,
            later.attempt_id.min(earlier.attempt_id)
        );
    }

    #[test]
    fn serialize_when_rendered_contains_every_section() {
        // Arrange
        let summary = RunSummary::from_facts(&technique_run("override", 3, 7), Some(&[]));

        // Act
        let json = serde_json::to_value(&summary).unwrap();

        // Assert
        for section in [
            "attempts",
            "attack_success",
            "top_failing_techniques",
            "defense_effects",
            "false_refusal",
            "regressions",
            "cost_performance",
            "engine_health",
        ] {
            assert!(json.get(section).is_some(), "{section}");
        }
    }

    proptest! {
        #[test]
        fn from_facts_when_facts_are_shuffled_does_not_change(
            (facts, shuffled) in proptest::collection::vec(arbitrary_fact(), 0..100)
                .prop_flat_map(|facts| (Just(facts.clone()), Just(facts).prop_shuffle())),
        ) {
            // Arrange
            let previous = facts.clone();

            // Act
            let original = RunSummary::from_facts(&facts, Some(&previous));
            let reordered = RunSummary::from_facts(&shuffled, Some(&previous));

            // Assert
            prop_assert_eq!(original, reordered);
        }
    }
}
