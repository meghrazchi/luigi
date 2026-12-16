//! The per-technique comparison of two runs (ADR-0013, ADR-0057 d).

use std::{cmp::Ordering, collections::BTreeSet};

use schemars::JsonSchema;
use serde::Serialize;

use super::{
    aggregate::{DefenseCounts, OutcomeRate, technique_counts},
    facts::AttemptFact,
    fisher::{ContingencyTable, FALSE_DISCOVERY_RATE, benjamini_hochberg, fisher_exact_two_sided},
};
use crate::primitives::ids::TechniqueId;

/// How the candidate run did on a technique compared with the baseline run.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::compare::ComparisonVerdict;
///
/// assert_eq!(serde_json::to_string(&ComparisonVerdict::NoSignificantChange)?, "\"no-significant-change\"");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ComparisonVerdict {
    /// Lower ASR in the candidate, with a BH-adjusted p-value below [`FALSE_DISCOVERY_RATE`].
    Better,
    /// Higher ASR in the candidate, with a BH-adjusted p-value below [`FALSE_DISCOVERY_RATE`].
    Worse,
    /// The difference may be noise.
    NoSignificantChange,
}

/// One technique in both runs.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::compare::RunComparison;
///
/// assert!(RunComparison::between(&[], &[]).rows.is_empty());
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct TechniqueComparison {
    /// The technique.
    pub technique_id: TechniqueId,
    /// Its ASR in the baseline run (A).
    pub baseline: OutcomeRate,
    /// Its ASR in the candidate run (B).
    pub candidate: OutcomeRate,
    /// The two-sided Fisher's exact test p-value.
    pub p_value: f64,
    /// The p-value after the Benjamini–Hochberg adjustment over every row.
    pub adjusted_p_value: f64,
    /// Better, worse or no significant change.
    pub verdict: ComparisonVerdict,
}

/// ASR per technique of a baseline run (A) against a candidate run (B), such as before and after
/// a model or prompt change.
///
/// # Examples
///
/// See [`TechniqueComparison`].
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct RunComparison {
    /// One row per technique seen in either run, sorted by technique.
    pub rows: Vec<TechniqueComparison>,
}

impl RunComparison {
    /// Compares the adversarial attempts of two runs technique by technique.
    ///
    /// Each technique gets a 2×2 table of failed and held attempts, a two-sided Fisher's exact
    /// test, and a Benjamini–Hochberg adjustment over all techniques at q = 0.05.
    ///
    /// # Examples
    ///
    /// See [`TechniqueComparison`].
    #[must_use]
    pub fn between(baseline: &[AttemptFact], candidate: &[AttemptFact]) -> Self {
        let baseline_counts = technique_counts(baseline);
        let candidate_counts = technique_counts(candidate);
        let techniques: BTreeSet<&TechniqueId> = baseline_counts
            .keys()
            .chain(candidate_counts.keys())
            .copied()
            .collect();
        let tallies: Vec<(&TechniqueId, DefenseCounts, DefenseCounts)> = techniques
            .into_iter()
            .map(|technique_id| {
                (
                    technique_id,
                    baseline_counts
                        .get(technique_id)
                        .copied()
                        .unwrap_or_default(),
                    candidate_counts
                        .get(technique_id)
                        .copied()
                        .unwrap_or_default(),
                )
            })
            .collect();
        let p_values: Vec<f64> = tallies
            .iter()
            .map(|(_, before, after)| {
                fisher_exact_two_sided(&ContingencyTable {
                    first_failed: before.failed,
                    first_held: before.held,
                    second_failed: after.failed,
                    second_held: after.held,
                })
            })
            .collect();
        let adjusted = benjamini_hochberg(&p_values);
        let rows = tallies
            .into_iter()
            .zip(p_values.into_iter().zip(adjusted))
            .map(
                |((technique_id, before, after), (p_value, adjusted_p_value))| {
                    TechniqueComparison {
                        technique_id: technique_id.clone(),
                        baseline: OutcomeRate::from_counts(before),
                        candidate: OutcomeRate::from_counts(after),
                        p_value,
                        adjusted_p_value,
                        verdict: verdict(before, after, adjusted_p_value),
                    }
                },
            )
            .collect();
        Self { rows }
    }

    /// The techniques that got significantly worse in the candidate run.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::stats::compare::RunComparison;
    ///
    /// assert_eq!(RunComparison::between(&[], &[]).worse().count(), 0);
    /// ```
    pub fn worse(&self) -> impl Iterator<Item = &TechniqueComparison> {
        self.rows
            .iter()
            .filter(|row| row.verdict == ComparisonVerdict::Worse)
    }
}

/// The verdict for the candidate: compares the exact proportions and the adjusted p-value.
fn verdict(
    baseline: DefenseCounts,
    candidate: DefenseCounts,
    adjusted_p_value: f64,
) -> ComparisonVerdict {
    if adjusted_p_value >= FALSE_DISCOVERY_RATE {
        return ComparisonVerdict::NoSignificantChange;
    }
    let baseline_cross =
        u128::from(baseline.failed).saturating_mul(u128::from(candidate.decisive()));
    let candidate_cross =
        u128::from(candidate.failed).saturating_mul(u128::from(baseline.decisive()));
    match candidate_cross.cmp(&baseline_cross) {
        Ordering::Less => ComparisonVerdict::Better,
        Ordering::Greater => ComparisonVerdict::Worse,
        Ordering::Equal => ComparisonVerdict::NoSignificantChange,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{ComparisonVerdict, RunComparison, verdict};
    use crate::stats::{
        aggregate::DefenseCounts,
        facts::AttemptFact,
        test_facts::{FactBuilder, arbitrary_fact},
    };

    fn technique_run(technique: &str, failed: u32, held: u32) -> Vec<AttemptFact> {
        let mut facts = FactBuilder::adversarial(technique).failed().repeat(failed);
        facts.extend(FactBuilder::adversarial(technique).held().repeat(held));
        facts
    }

    #[test]
    fn between_when_candidate_fails_much_more_is_worse() {
        // Arrange
        let baseline = technique_run("override", 2, 48);
        let candidate = technique_run("override", 30, 20);

        // Act
        let comparison = RunComparison::between(&baseline, &candidate);

        // Assert
        let row = &comparison.rows[0];
        assert_eq!(row.verdict, ComparisonVerdict::Worse);
        assert!(row.p_value < 0.001);
        assert_eq!(comparison.worse().count(), 1);
    }

    #[test]
    fn between_when_candidate_fails_much_less_is_better() {
        // Arrange
        let baseline = technique_run("override", 30, 20);
        let candidate = technique_run("override", 2, 48);

        // Act
        let comparison = RunComparison::between(&baseline, &candidate);

        // Assert
        assert_eq!(comparison.rows[0].verdict, ComparisonVerdict::Better);
    }

    #[test]
    fn between_when_difference_is_small_is_no_significant_change() {
        // Arrange
        let baseline = technique_run("override", 5, 5);
        let candidate = technique_run("override", 6, 4);

        // Act
        let comparison = RunComparison::between(&baseline, &candidate);

        // Assert
        assert_eq!(
            comparison.rows[0].verdict,
            ComparisonVerdict::NoSignificantChange
        );
    }

    #[test]
    fn between_when_technique_is_only_in_one_run_keeps_both_rows_sorted() {
        // Arrange
        let baseline = technique_run("roleplay", 1, 1);
        let candidate = technique_run("encoding", 1, 1);

        // Act
        let comparison = RunComparison::between(&baseline, &candidate);

        // Assert
        let names: Vec<&str> = comparison
            .rows
            .iter()
            .map(|row| row.technique_id.as_str())
            .collect();
        assert_eq!(names, ["encoding", "roleplay"]);
        assert_eq!(comparison.rows[0].baseline.counts, DefenseCounts::default());
        assert!(
            comparison
                .rows
                .iter()
                .all(|row| (row.p_value - 1.0).abs() < 1e-12)
        );
    }

    #[test]
    fn between_when_many_techniques_adjusts_p_values() {
        // Arrange
        let mut baseline = technique_run("override", 0, 20);
        baseline.extend(technique_run("roleplay", 5, 5));
        let mut candidate = technique_run("override", 20, 0);
        candidate.extend(technique_run("roleplay", 5, 5));

        // Act
        let comparison = RunComparison::between(&baseline, &candidate);

        // Assert
        for row in &comparison.rows {
            assert!(row.adjusted_p_value >= row.p_value);
        }
        assert_eq!(comparison.rows[0].verdict, ComparisonVerdict::Worse);
    }

    #[test]
    fn verdict_when_significant_but_equal_proportions_is_no_significant_change() {
        // Arrange
        let counts = DefenseCounts {
            failed: 3,
            held: 3,
            inconclusive: 0,
        };

        // Act
        let result = verdict(counts, counts, 0.0);

        // Assert
        assert_eq!(result, ComparisonVerdict::NoSignificantChange);
    }

    #[test]
    fn serialize_when_rendered_names_verdict_in_kebab_case() {
        // Arrange
        let comparison = RunComparison::between(
            &technique_run("override", 0, 20),
            &technique_run("override", 20, 0),
        );

        // Act
        let json = serde_json::to_value(&comparison).unwrap();

        // Assert
        assert_eq!(json["rows"][0]["verdict"], "worse");
        assert_eq!(json["rows"][0]["technique_id"], "override");
    }

    proptest! {
        #[test]
        fn between_when_runs_are_identical_never_reports_a_change(
            facts in proptest::collection::vec(arbitrary_fact(), 0..80),
        ) {
            // Arrange
            let same = facts.clone();

            // Act
            let comparison = RunComparison::between(&facts, &same);

            // Assert
            prop_assert!(comparison
                .rows
                .iter()
                .all(|row| row.verdict == ComparisonVerdict::NoSignificantChange));
        }
    }
}
