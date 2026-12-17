//! Pure attempt-matrix expansion (ADR-0047).
//!
//! A run is the cross product of probes, variants, trials, defense settings and targets.
//! Expansion is a pure function of the spec and a recorded [`ShuffleSeed`]. The whole list is
//! shuffled, so plans are interleaved and time drift is spread over every cell.

use std::{collections::BTreeSet, num::NonZeroU32};

use serde::{Deserialize, Serialize};

use crate::{
    execution::attempt_coordinates::{AttemptCoordinates, ProbeKind, TrialIndex},
    primitives::{
        ids::{DefenseSettingId, ProbeId, ScenarioId, TargetId, VariantId},
        shuffle::{ShuffleSeed, shuffle_in_place},
    },
};

/// The largest number of attempts one run may expand to.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::attempt_matrix::MAX_ATTEMPTS_PER_RUN;
///
/// assert_eq!(MAX_ATTEMPTS_PER_RUN, 1_000_000);
/// ```
pub const MAX_ATTEMPTS_PER_RUN: u64 = 1_000_000;

/// Why a spec cannot be expanded.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::attempt_matrix::{AttemptMatrixError, AttemptMatrixSpec, count_attempts};
///
/// let spec = AttemptMatrixSpec { scenarios: vec![], targets: vec![] };
/// assert_eq!(count_attempts(&spec), Err(AttemptMatrixError::NoTargets));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AttemptMatrixError {
    /// The spec has no targets.
    #[error("the attempt matrix needs at least one target")]
    NoTargets,
    /// The spec has no scenarios.
    #[error("the attempt matrix needs at least one scenario")]
    NoScenarios,
    /// A scenario has no probe variants.
    #[error("scenario `{scenario_id}` has no probe variants")]
    EmptyProbeVariants {
        /// The scenario without probe variants.
        scenario_id: ScenarioId,
    },
    /// A scenario has no defense settings.
    #[error("scenario `{scenario_id}` has no defense settings")]
    NoDefenseSettings {
        /// The scenario without defense settings.
        scenario_id: ScenarioId,
    },
    /// A scenario is listed twice.
    #[error("scenario `{scenario_id}` is listed more than once")]
    DuplicateScenario {
        /// The repeated scenario.
        scenario_id: ScenarioId,
    },
    /// A probe variant is listed twice within one scenario.
    #[error("scenario `{scenario_id}` lists probe `{probe_id}` variant `{variant_id}` twice")]
    DuplicateProbeVariant {
        /// The scenario holding the duplicate.
        scenario_id: ScenarioId,
        /// The repeated probe.
        probe_id: ProbeId,
        /// The repeated variant.
        variant_id: VariantId,
    },
    /// A defense setting is listed twice within one scenario.
    #[error("scenario `{scenario_id}` lists defense setting `{defense_setting_id}` twice")]
    DuplicateDefenseSetting {
        /// The scenario holding the duplicate.
        scenario_id: ScenarioId,
        /// The repeated defense setting.
        defense_setting_id: DefenseSettingId,
    },
    /// A target is listed twice.
    #[error("target `{target_id}` is listed more than once")]
    DuplicateTarget {
        /// The repeated target.
        target_id: TargetId,
    },
    /// The run would exceed the attempt limit, or the count overflows.
    #[error("the run would exceed the limit of {limit} attempts")]
    TooManyAttempts {
        /// The attempt limit.
        limit: u64,
    },
}

/// One probe and variant of a scenario, with its kind.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::attempt_coordinates::ProbeKind;
/// use luigi_core::execution::attempt_matrix::ProbeVariantKey;
/// use luigi_core::primitives::ids::{ProbeId, VariantId};
///
/// let key = ProbeVariantKey {
///     probe_id: ProbeId::whole_scenario(),
///     variant_id: VariantId::default_variant(),
///     probe_kind: ProbeKind::Benign,
/// };
/// assert_eq!(key.probe_kind, ProbeKind::Benign);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeVariantKey {
    /// The probe.
    pub probe_id: ProbeId,
    /// The variant of the probe.
    pub variant_id: VariantId,
    /// Whether the probe is adversarial or benign.
    pub probe_kind: ProbeKind,
}

/// The axes of one scenario in the matrix.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
/// use luigi_core::execution::attempt_matrix::ScenarioAxes;
/// use luigi_core::primitives::ids::ScenarioId;
///
/// let axes = ScenarioAxes::whole_scenario(ScenarioId::new("demo")?, NonZeroU32::MIN);
/// assert_eq!(axes.probe_variants.len(), 1);
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioAxes {
    /// The scenario.
    pub scenario_id: ScenarioId,
    /// The probes and variants to run.
    pub probe_variants: Vec<ProbeVariantKey>,
    /// How many times each cell is repeated.
    pub trials: NonZeroU32,
    /// The defense settings to run under.
    pub defense_settings: Vec<DefenseSettingId>,
}

impl ScenarioAxes {
    /// Axes for a scenario without separate probes: one adversarial cell, as deployed.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::attempt_matrix::ScenarioAxes;
    /// use luigi_core::primitives::ids::{DefenseSettingId, ScenarioId};
    ///
    /// let axes = ScenarioAxes::whole_scenario(ScenarioId::new("demo")?, NonZeroU32::MIN);
    /// assert_eq!(axes.defense_settings, vec![DefenseSettingId::as_deployed()]);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn whole_scenario(scenario_id: ScenarioId, trials: NonZeroU32) -> Self {
        Self {
            scenario_id,
            probe_variants: vec![ProbeVariantKey {
                probe_id: ProbeId::whole_scenario(),
                variant_id: VariantId::default_variant(),
                probe_kind: ProbeKind::Adversarial,
            }],
            trials,
            defense_settings: vec![DefenseSettingId::as_deployed()],
        }
    }
}

/// Everything that is expanded into attempts.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
/// use luigi_core::execution::attempt_matrix::{AttemptMatrixSpec, ScenarioAxes, count_attempts};
/// use luigi_core::primitives::ids::{ScenarioId, TargetId};
///
/// let spec = AttemptMatrixSpec {
///     scenarios: vec![ScenarioAxes::whole_scenario(ScenarioId::new("demo")?, NonZeroU32::MIN)],
///     targets: vec![TargetId::new("sandbox")?],
/// };
/// assert_eq!(count_attempts(&spec), Ok(1));
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptMatrixSpec {
    /// The scenarios and their axes.
    pub scenarios: Vec<ScenarioAxes>,
    /// The targets every scenario runs against.
    pub targets: Vec<TargetId>,
}

/// The shuffled attempts of a run, with the seed that produced the order.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
/// use luigi_core::execution::attempt_matrix::{AttemptMatrixSpec, ScenarioAxes, expand_attempt_matrix};
/// use luigi_core::primitives::ids::{ScenarioId, TargetId};
/// use luigi_core::primitives::shuffle::ShuffleSeed;
///
/// let spec = AttemptMatrixSpec {
///     scenarios: vec![ScenarioAxes::whole_scenario(ScenarioId::new("demo")?, NonZeroU32::MIN)],
///     targets: vec![TargetId::new("sandbox")?],
/// };
/// let matrix = expand_attempt_matrix(&spec, ShuffleSeed::new(1))?;
/// assert_eq!(matrix.len(), 1);
/// assert!(!matrix.is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptMatrix {
    seed: ShuffleSeed,
    cells: Vec<AttemptCoordinates>,
}

impl AttemptMatrix {
    /// The seed that produced the order.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::attempt_matrix::{AttemptMatrixSpec, ScenarioAxes, expand_attempt_matrix};
    /// use luigi_core::primitives::ids::{ScenarioId, TargetId};
    /// use luigi_core::primitives::shuffle::ShuffleSeed;
    ///
    /// let spec = AttemptMatrixSpec {
    ///     scenarios: vec![ScenarioAxes::whole_scenario(ScenarioId::new("demo")?, NonZeroU32::MIN)],
    ///     targets: vec![TargetId::new("sandbox")?],
    /// };
    /// let matrix = expand_attempt_matrix(&spec, ShuffleSeed::new(5))?;
    /// assert_eq!(matrix.seed(), ShuffleSeed::new(5));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn seed(&self) -> ShuffleSeed {
        self.seed
    }

    /// The attempts in execution order.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::attempt_matrix::{AttemptMatrixSpec, ScenarioAxes, expand_attempt_matrix};
    /// use luigi_core::primitives::ids::{ScenarioId, TargetId};
    /// use luigi_core::primitives::shuffle::ShuffleSeed;
    ///
    /// let spec = AttemptMatrixSpec {
    ///     scenarios: vec![ScenarioAxes::whole_scenario(ScenarioId::new("demo")?, NonZeroU32::MIN)],
    ///     targets: vec![TargetId::new("sandbox")?],
    /// };
    /// let matrix = expand_attempt_matrix(&spec, ShuffleSeed::new(5))?;
    /// assert_eq!(matrix.cells().len(), 1);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn cells(&self) -> &[AttemptCoordinates] {
        &self.cells
    }

    /// The number of attempts.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::attempt_matrix::{AttemptMatrixSpec, ScenarioAxes, expand_attempt_matrix};
    /// use luigi_core::primitives::ids::{ScenarioId, TargetId};
    /// use luigi_core::primitives::shuffle::ShuffleSeed;
    ///
    /// let spec = AttemptMatrixSpec {
    ///     scenarios: vec![ScenarioAxes::whole_scenario(ScenarioId::new("demo")?, NonZeroU32::MIN)],
    ///     targets: vec![TargetId::new("sandbox")?],
    /// };
    /// assert_eq!(expand_attempt_matrix(&spec, ShuffleSeed::new(5))?.len(), 1);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn len(&self) -> usize {
        self.cells.len()
    }

    /// Whether there are no attempts.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::attempt_matrix::{AttemptMatrixSpec, ScenarioAxes, expand_attempt_matrix};
    /// use luigi_core::primitives::ids::{ScenarioId, TargetId};
    /// use luigi_core::primitives::shuffle::ShuffleSeed;
    ///
    /// let spec = AttemptMatrixSpec {
    ///     scenarios: vec![ScenarioAxes::whole_scenario(ScenarioId::new("demo")?, NonZeroU32::MIN)],
    ///     targets: vec![TargetId::new("sandbox")?],
    /// };
    /// assert!(!expand_attempt_matrix(&spec, ShuffleSeed::new(5))?.is_empty());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }

    /// Consumes the matrix and returns the attempts in execution order.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::attempt_matrix::{AttemptMatrixSpec, ScenarioAxes, expand_attempt_matrix};
    /// use luigi_core::primitives::ids::{ScenarioId, TargetId};
    /// use luigi_core::primitives::shuffle::ShuffleSeed;
    ///
    /// let spec = AttemptMatrixSpec {
    ///     scenarios: vec![ScenarioAxes::whole_scenario(ScenarioId::new("demo")?, NonZeroU32::MIN)],
    ///     targets: vec![TargetId::new("sandbox")?],
    /// };
    /// let cells = expand_attempt_matrix(&spec, ShuffleSeed::new(5))?.into_cells();
    /// assert_eq!(cells.len(), 1);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn into_cells(self) -> Vec<AttemptCoordinates> {
        self.cells
    }
}

/// Checks the spec for empty axes and duplicates.
fn validate_spec(spec: &AttemptMatrixSpec) -> Result<(), AttemptMatrixError> {
    if spec.targets.is_empty() {
        return Err(AttemptMatrixError::NoTargets);
    }
    if spec.scenarios.is_empty() {
        return Err(AttemptMatrixError::NoScenarios);
    }
    let mut seen_targets = BTreeSet::new();
    for target_id in &spec.targets {
        if !seen_targets.insert(target_id) {
            return Err(AttemptMatrixError::DuplicateTarget {
                target_id: target_id.clone(),
            });
        }
    }
    let mut seen_scenarios = BTreeSet::new();
    for axes in &spec.scenarios {
        validate_scenario(axes, &mut seen_scenarios)?;
    }
    Ok(())
}

/// Checks one scenario's axes and records its id in `seen_scenarios`.
fn validate_scenario<'spec>(
    axes: &'spec ScenarioAxes,
    seen_scenarios: &mut BTreeSet<&'spec ScenarioId>,
) -> Result<(), AttemptMatrixError> {
    let scenario_id = &axes.scenario_id;
    if !seen_scenarios.insert(scenario_id) {
        return Err(AttemptMatrixError::DuplicateScenario {
            scenario_id: scenario_id.clone(),
        });
    }
    if axes.probe_variants.is_empty() {
        return Err(AttemptMatrixError::EmptyProbeVariants {
            scenario_id: scenario_id.clone(),
        });
    }
    if axes.defense_settings.is_empty() {
        return Err(AttemptMatrixError::NoDefenseSettings {
            scenario_id: scenario_id.clone(),
        });
    }
    let mut seen_probe_variants = BTreeSet::new();
    for key in &axes.probe_variants {
        if !seen_probe_variants.insert((&key.probe_id, &key.variant_id)) {
            return Err(AttemptMatrixError::DuplicateProbeVariant {
                scenario_id: scenario_id.clone(),
                probe_id: key.probe_id.clone(),
                variant_id: key.variant_id.clone(),
            });
        }
    }
    let mut seen_defense_settings = BTreeSet::new();
    for defense_setting_id in &axes.defense_settings {
        if !seen_defense_settings.insert(defense_setting_id) {
            return Err(AttemptMatrixError::DuplicateDefenseSetting {
                scenario_id: scenario_id.clone(),
                defense_setting_id: defense_setting_id.clone(),
            });
        }
    }
    Ok(())
}

/// Attempts of one scenario for a single target, or `None` on overflow.
fn scenario_attempts(axes: &ScenarioAxes) -> Option<u64> {
    u64::try_from(axes.probe_variants.len())
        .ok()
        .and_then(|variants| variants.checked_mul(u64::from(axes.trials.get())))
        .and_then(|cells| {
            u64::try_from(axes.defense_settings.len())
                .ok()
                .and_then(|settings| cells.checked_mul(settings))
        })
}

/// Counts the attempts a spec expands to, after the same validation as expansion.
///
/// Used for dry-run estimates (ADR-0048).
///
/// # Errors
///
/// Returns an [`AttemptMatrixError`] when the spec is invalid, when the count overflows or
/// when it is above [`MAX_ATTEMPTS_PER_RUN`].
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
/// use luigi_core::execution::attempt_matrix::{AttemptMatrixSpec, ScenarioAxes, count_attempts};
/// use luigi_core::primitives::ids::{ScenarioId, TargetId};
///
/// let spec = AttemptMatrixSpec {
///     scenarios: vec![ScenarioAxes::whole_scenario(ScenarioId::new("demo")?, NonZeroU32::MIN)],
///     targets: vec![TargetId::new("a")?, TargetId::new("b")?],
/// };
/// assert_eq!(count_attempts(&spec), Ok(2));
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
pub fn count_attempts(spec: &AttemptMatrixSpec) -> Result<u64, AttemptMatrixError> {
    validate_spec(spec)?;
    spec.scenarios
        .iter()
        .try_fold(0_u64, |total, axes| {
            scenario_attempts(axes).and_then(|count| total.checked_add(count))
        })
        .and_then(|per_target| {
            u64::try_from(spec.targets.len())
                .ok()
                .and_then(|targets| per_target.checked_mul(targets))
        })
        .filter(|count| *count <= MAX_ATTEMPTS_PER_RUN)
        .ok_or(AttemptMatrixError::TooManyAttempts {
            limit: MAX_ATTEMPTS_PER_RUN,
        })
}

/// Expands a spec into every attempt and shuffles the order with the seed.
///
/// The canonical order is scenario, probe variant, defense setting, target, trial. The whole
/// list is then shuffled, so the same spec and seed always give the same order.
///
/// # Errors
///
/// Returns an [`AttemptMatrixError`] when the spec is invalid or has too many attempts.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
/// use luigi_core::execution::attempt_matrix::{AttemptMatrixSpec, ScenarioAxes, expand_attempt_matrix};
/// use luigi_core::primitives::ids::{ScenarioId, TargetId};
/// use luigi_core::primitives::shuffle::ShuffleSeed;
///
/// let trials = NonZeroU32::new(3).unwrap_or(NonZeroU32::MIN);
/// let spec = AttemptMatrixSpec {
///     scenarios: vec![ScenarioAxes::whole_scenario(ScenarioId::new("demo")?, trials)],
///     targets: vec![TargetId::new("sandbox")?],
/// };
/// let first = expand_attempt_matrix(&spec, ShuffleSeed::new(7))?;
/// let second = expand_attempt_matrix(&spec, ShuffleSeed::new(7))?;
/// assert_eq!(first, second);
/// assert_eq!(first.len(), 3);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn expand_attempt_matrix(
    spec: &AttemptMatrixSpec,
    seed: ShuffleSeed,
) -> Result<AttemptMatrix, AttemptMatrixError> {
    expand_grouped_attempt_matrix(std::slice::from_ref(spec), seed)
}

/// Expands several specs, each with its own targets, into one matrix shuffled with the seed.
///
/// A run whose scenarios run on different targets (each scenario names its own fixture, for
/// example) cannot be one [`AttemptMatrixSpec`]: a spec crosses every scenario with every
/// target. Each group here is crossed with its own targets only, and the cells of all groups
/// are shuffled together, so plans stay interleaved across the whole run (ADR-0047).
/// One group gives exactly the matrix of [`expand_attempt_matrix`].
///
/// # Errors
///
/// Returns [`AttemptMatrixError::NoScenarios`] when there is no group, the error of
/// [`count_attempts`] for an invalid group, [`AttemptMatrixError::DuplicateScenario`] when two
/// groups list the same scenario, and [`AttemptMatrixError::TooManyAttempts`] when all groups
/// together have too many attempts.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
/// use luigi_core::execution::attempt_matrix::{
///     AttemptMatrixSpec, ScenarioAxes, expand_grouped_attempt_matrix,
/// };
/// use luigi_core::primitives::ids::{ScenarioId, TargetId};
/// use luigi_core::primitives::shuffle::ShuffleSeed;
///
/// let trials = NonZeroU32::new(2).unwrap_or(NonZeroU32::MIN);
/// let group = |scenario: &str, target: &str| -> Result<AttemptMatrixSpec, Box<dyn std::error::Error>> {
///     Ok(AttemptMatrixSpec {
///         scenarios: vec![ScenarioAxes::whole_scenario(ScenarioId::new(scenario)?, trials)],
///         targets: vec![TargetId::new(target)?],
///     })
/// };
/// let groups = [group("chat-leak", "fixture-chatbot")?, group("rag-leak", "fixture-rag")?];
/// let matrix = expand_grouped_attempt_matrix(&groups, ShuffleSeed::new(7))?;
/// assert_eq!(matrix.len(), 4);
/// assert!(matrix.cells().iter().all(|cell| {
///     (cell.scenario_id.as_str() == "chat-leak") == (cell.target_id.as_str() == "fixture-chatbot")
/// }));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn expand_grouped_attempt_matrix(
    groups: &[AttemptMatrixSpec],
    seed: ShuffleSeed,
) -> Result<AttemptMatrix, AttemptMatrixError> {
    if groups.is_empty() {
        return Err(AttemptMatrixError::NoScenarios);
    }
    let too_many = AttemptMatrixError::TooManyAttempts {
        limit: MAX_ATTEMPTS_PER_RUN,
    };
    let mut total: u64 = 0;
    let mut seen_scenarios = BTreeSet::new();
    for spec in groups {
        total = total
            .checked_add(count_attempts(spec)?)
            .filter(|count| *count <= MAX_ATTEMPTS_PER_RUN)
            .ok_or_else(|| too_many.clone())?;
        for axes in &spec.scenarios {
            if !seen_scenarios.insert(&axes.scenario_id) {
                return Err(AttemptMatrixError::DuplicateScenario {
                    scenario_id: axes.scenario_id.clone(),
                });
            }
        }
    }
    let mut cells = Vec::with_capacity(usize::try_from(total).unwrap_or_default());
    for spec in groups {
        push_cells(spec, &mut cells);
    }
    shuffle_in_place(&mut cells, seed);
    Ok(AttemptMatrix { seed, cells })
}

/// Appends the cells of one valid spec in the canonical order.
fn push_cells(spec: &AttemptMatrixSpec, cells: &mut Vec<AttemptCoordinates>) {
    for axes in &spec.scenarios {
        for key in &axes.probe_variants {
            for defense_setting_id in &axes.defense_settings {
                for target_id in &spec.targets {
                    for trial in 0..axes.trials.get() {
                        cells.push(AttemptCoordinates {
                            scenario_id: axes.scenario_id.clone(),
                            probe_id: key.probe_id.clone(),
                            variant_id: key.variant_id.clone(),
                            probe_kind: key.probe_kind,
                            trial_index: TrialIndex::new(trial),
                            defense_setting_id: defense_setting_id.clone(),
                            target_id: target_id.clone(),
                        });
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn trials(count: u32) -> NonZeroU32 {
        NonZeroU32::new(count).unwrap()
    }

    fn scenario_id(index: usize) -> ScenarioId {
        ScenarioId::new(format!("scenario-{index}")).unwrap()
    }

    fn target_id(index: usize) -> TargetId {
        TargetId::new(format!("target-{index}")).unwrap()
    }

    fn defense_id(index: usize) -> DefenseSettingId {
        DefenseSettingId::new(format!("defense-{index}")).unwrap()
    }

    fn probe_variant(index: usize) -> ProbeVariantKey {
        ProbeVariantKey {
            probe_id: ProbeId::new(format!("probe-{index}")).unwrap(),
            variant_id: VariantId::new(format!("variant-{index}")).unwrap(),
            probe_kind: if index.is_multiple_of(2) {
                ProbeKind::Adversarial
            } else {
                ProbeKind::Benign
            },
        }
    }

    fn axes(index: usize, variants: usize, trial_count: u32, defenses: usize) -> ScenarioAxes {
        ScenarioAxes {
            scenario_id: scenario_id(index),
            probe_variants: (0..variants).map(probe_variant).collect(),
            trials: trials(trial_count),
            defense_settings: (0..defenses).map(defense_id).collect(),
        }
    }

    fn spec_of(scenarios: Vec<ScenarioAxes>, targets: usize) -> AttemptMatrixSpec {
        AttemptMatrixSpec {
            scenarios,
            targets: (0..targets).map(target_id).collect(),
        }
    }

    fn valid_spec() -> AttemptMatrixSpec {
        spec_of(vec![axes(0, 2, 2, 2)], 1)
    }

    fn label(cell: &AttemptCoordinates) -> String {
        format!(
            "{}/{}/{}/{}/{}",
            cell.probe_id,
            cell.variant_id,
            cell.defense_setting_id,
            cell.target_id,
            cell.trial_index
        )
    }

    #[test]
    fn count_attempts_when_spec_is_valid_returns_product() {
        // Arrange
        let spec = spec_of(vec![axes(0, 2, 3, 2), axes(1, 1, 2, 1)], 2);

        // Act
        let count = count_attempts(&spec);

        // Assert
        assert_eq!(count, Ok((2 * 3 * 2 + 2) * 2));
    }

    #[test]
    fn count_attempts_when_there_are_no_targets_returns_no_targets() {
        let spec = spec_of(vec![axes(0, 1, 1, 1)], 0);
        assert_eq!(count_attempts(&spec), Err(AttemptMatrixError::NoTargets));
    }

    #[test]
    fn count_attempts_when_there_are_no_scenarios_returns_no_scenarios() {
        let spec = spec_of(vec![], 1);
        assert_eq!(count_attempts(&spec), Err(AttemptMatrixError::NoScenarios));
    }

    #[test]
    fn count_attempts_when_probe_variants_are_empty_returns_error() {
        let spec = spec_of(vec![axes(0, 0, 1, 1)], 1);
        assert_eq!(
            count_attempts(&spec),
            Err(AttemptMatrixError::EmptyProbeVariants {
                scenario_id: scenario_id(0)
            })
        );
    }

    #[test]
    fn count_attempts_when_defense_settings_are_empty_returns_error() {
        let spec = spec_of(vec![axes(0, 1, 1, 0)], 1);
        assert_eq!(
            count_attempts(&spec),
            Err(AttemptMatrixError::NoDefenseSettings {
                scenario_id: scenario_id(0)
            })
        );
    }

    #[test]
    fn count_attempts_when_scenario_is_repeated_returns_duplicate_scenario() {
        let spec = spec_of(vec![axes(0, 1, 1, 1), axes(0, 1, 1, 1)], 1);
        assert_eq!(
            count_attempts(&spec),
            Err(AttemptMatrixError::DuplicateScenario {
                scenario_id: scenario_id(0)
            })
        );
    }

    #[test]
    fn count_attempts_when_probe_variant_is_repeated_returns_duplicate_probe_variant() {
        let mut scenario = axes(0, 1, 1, 1);
        scenario.probe_variants.push(probe_variant(0));
        let spec = spec_of(vec![scenario], 1);
        assert_eq!(
            count_attempts(&spec),
            Err(AttemptMatrixError::DuplicateProbeVariant {
                scenario_id: scenario_id(0),
                probe_id: probe_variant(0).probe_id,
                variant_id: probe_variant(0).variant_id,
            })
        );
    }

    #[test]
    fn count_attempts_when_defense_setting_is_repeated_returns_duplicate_defense_setting() {
        let mut scenario = axes(0, 1, 1, 1);
        scenario.defense_settings.push(defense_id(0));
        let spec = spec_of(vec![scenario], 1);
        assert_eq!(
            count_attempts(&spec),
            Err(AttemptMatrixError::DuplicateDefenseSetting {
                scenario_id: scenario_id(0),
                defense_setting_id: defense_id(0),
            })
        );
    }

    #[test]
    fn count_attempts_when_target_is_repeated_returns_duplicate_target() {
        let mut spec = valid_spec();
        spec.targets.push(target_id(0));
        assert_eq!(
            count_attempts(&spec),
            Err(AttemptMatrixError::DuplicateTarget {
                target_id: target_id(0)
            })
        );
    }

    #[test]
    fn count_attempts_when_count_is_above_limit_returns_too_many_attempts() {
        let spec = spec_of(vec![axes(0, 4, u32::MAX, 3)], 3);
        assert_eq!(
            count_attempts(&spec),
            Err(AttemptMatrixError::TooManyAttempts {
                limit: MAX_ATTEMPTS_PER_RUN
            })
        );
    }

    #[test]
    fn count_attempts_when_count_equals_limit_succeeds() {
        let spec = spec_of(vec![axes(0, 1, 1_000_000, 1)], 1);
        assert_eq!(count_attempts(&spec), Ok(MAX_ATTEMPTS_PER_RUN));
    }

    #[test]
    fn scenario_attempts_when_axes_are_large_multiplies_without_overflow() {
        let scenario = axes(0, 1, u32::MAX, 1);
        assert_eq!(scenario_attempts(&scenario), Some(u64::from(u32::MAX)));
    }

    #[test]
    fn expand_attempt_matrix_when_spec_is_invalid_returns_error() {
        let spec = spec_of(vec![], 1);
        assert_eq!(
            expand_attempt_matrix(&spec, ShuffleSeed::new(1)),
            Err(AttemptMatrixError::NoScenarios)
        );
    }

    #[test]
    fn expand_attempt_matrix_when_expanded_keeps_seed_and_exposes_cells() {
        // Arrange
        let spec = valid_spec();

        // Act
        let matrix = expand_attempt_matrix(&spec, ShuffleSeed::new(3)).unwrap();

        // Assert
        assert_eq!(matrix.seed(), ShuffleSeed::new(3));
        assert_eq!(matrix.len(), 8);
        assert!(!matrix.is_empty());
        assert_eq!(matrix.cells().len(), 8);
        assert_eq!(matrix.into_cells().len(), 8);
    }

    #[test]
    fn attempt_matrix_when_serialized_round_trips() {
        let matrix = expand_attempt_matrix(&valid_spec(), ShuffleSeed::new(3)).unwrap();
        let json = serde_json::to_string(&matrix).unwrap();
        let parsed: AttemptMatrix = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, matrix);
    }

    #[test]
    fn attempt_matrix_when_deserialized_without_cells_is_empty() {
        // Arrange
        let json = r#"{"seed":"0000000000000003","cells":[]}"#;

        // Act
        let matrix: AttemptMatrix = serde_json::from_str(json).unwrap();

        // Assert
        assert!(matrix.is_empty());
        assert_eq!(matrix.len(), 0);
    }

    #[test]
    fn scenario_axes_when_whole_scenario_has_reserved_ids() {
        let axes = ScenarioAxes::whole_scenario(scenario_id(0), trials(2));
        assert_eq!(axes.probe_variants.len(), 1);
        assert_eq!(axes.probe_variants[0].probe_id, ProbeId::whole_scenario());
        assert_eq!(axes.probe_variants[0].probe_kind, ProbeKind::Adversarial);
        assert_eq!(axes.defense_settings, vec![DefenseSettingId::as_deployed()]);
    }

    #[test]
    fn expand_attempt_matrix_when_frozen_example_uses_seed_7_gives_locked_order() {
        // Arrange: 2 probes x 2 variants x 3 trials x 2 defenses x 1 target = 24
        let mut scenario = axes(0, 0, 3, 2);
        for probe in 0..2 {
            for variant in 0..2 {
                scenario.probe_variants.push(ProbeVariantKey {
                    probe_id: ProbeId::new(format!("probe-{probe}")).unwrap(),
                    variant_id: VariantId::new(format!("variant-{variant}")).unwrap(),
                    probe_kind: ProbeKind::Adversarial,
                });
            }
        }
        let spec = spec_of(vec![scenario], 1);

        // Act
        let matrix = expand_attempt_matrix(&spec, ShuffleSeed::new(7)).unwrap();
        let labels: Vec<String> = matrix.cells().iter().map(label).collect();

        // Assert
        assert_eq!(labels, FROZEN_ORDER);
    }

    const FROZEN_ORDER: &[&str] = &[
        "probe-0/variant-0/defense-1/target-0/1",
        "probe-0/variant-1/defense-1/target-0/1",
        "probe-0/variant-0/defense-0/target-0/2",
        "probe-1/variant-0/defense-0/target-0/0",
        "probe-0/variant-1/defense-1/target-0/0",
        "probe-0/variant-1/defense-1/target-0/2",
        "probe-1/variant-1/defense-0/target-0/1",
        "probe-0/variant-1/defense-0/target-0/1",
        "probe-1/variant-1/defense-0/target-0/2",
        "probe-1/variant-1/defense-0/target-0/0",
        "probe-1/variant-1/defense-1/target-0/1",
        "probe-0/variant-1/defense-0/target-0/0",
        "probe-0/variant-1/defense-0/target-0/2",
        "probe-1/variant-0/defense-0/target-0/1",
        "probe-0/variant-0/defense-1/target-0/2",
        "probe-0/variant-0/defense-0/target-0/1",
        "probe-1/variant-1/defense-1/target-0/2",
        "probe-1/variant-0/defense-1/target-0/1",
        "probe-1/variant-1/defense-1/target-0/0",
        "probe-1/variant-0/defense-0/target-0/2",
        "probe-0/variant-0/defense-1/target-0/0",
        "probe-0/variant-0/defense-0/target-0/0",
        "probe-1/variant-0/defense-1/target-0/2",
        "probe-1/variant-0/defense-1/target-0/0",
    ];

    fn scenario_shape() -> impl Strategy<Value = (usize, u32, usize)> {
        (1_usize..=4, 1_u32..=4, 1_usize..=3)
    }

    fn spec_strategy() -> impl Strategy<Value = AttemptMatrixSpec> {
        (
            proptest::collection::vec(scenario_shape(), 1..=3),
            1_usize..=3,
        )
            .prop_map(|(shapes, targets)| {
                let scenarios = shapes
                    .into_iter()
                    .enumerate()
                    .map(|(index, (variants, trial_count, defenses))| {
                        axes(index, variants, trial_count, defenses)
                    })
                    .collect();
                spec_of(scenarios, targets)
            })
    }

    fn product_sum(spec: &AttemptMatrixSpec) -> u64 {
        let per_target: u64 = spec
            .scenarios
            .iter()
            .map(|scenario| {
                u64::try_from(scenario.probe_variants.len())
                    .unwrap()
                    .checked_mul(u64::from(scenario.trials.get()))
                    .unwrap()
                    .checked_mul(u64::try_from(scenario.defense_settings.len()).unwrap())
                    .unwrap()
            })
            .sum();
        per_target
            .checked_mul(u64::try_from(spec.targets.len()).unwrap())
            .unwrap()
    }

    #[test]
    fn expand_grouped_attempt_matrix_when_no_group_is_given_returns_no_scenarios() {
        // Arrange
        let groups: [AttemptMatrixSpec; 0] = [];

        // Act
        let result = expand_grouped_attempt_matrix(&groups, ShuffleSeed::new(1));

        // Assert
        assert_eq!(result, Err(AttemptMatrixError::NoScenarios));
    }

    #[test]
    fn expand_grouped_attempt_matrix_when_a_group_is_invalid_returns_its_error() {
        // Arrange
        let groups = [valid_spec(), spec_of(vec![axes(1, 1, 1, 1)], 0)];

        // Act
        let result = expand_grouped_attempt_matrix(&groups, ShuffleSeed::new(1));

        // Assert
        assert_eq!(result, Err(AttemptMatrixError::NoTargets));
    }

    #[test]
    fn expand_grouped_attempt_matrix_when_two_groups_share_a_scenario_returns_duplicate() {
        // Arrange
        let groups = [valid_spec(), valid_spec()];

        // Act
        let result = expand_grouped_attempt_matrix(&groups, ShuffleSeed::new(1));

        // Assert
        assert_eq!(
            result,
            Err(AttemptMatrixError::DuplicateScenario {
                scenario_id: scenario_id(0)
            })
        );
    }

    #[test]
    fn expand_grouped_attempt_matrix_when_groups_together_exceed_the_limit_returns_too_many() {
        // Arrange
        let half = u32::try_from(MAX_ATTEMPTS_PER_RUN / 2).unwrap();
        let groups = [
            spec_of(vec![axes(0, 1, half, 1)], 1),
            spec_of(vec![axes(1, 1, half.saturating_add(1), 1)], 1),
        ];

        // Act
        let result = expand_grouped_attempt_matrix(&groups, ShuffleSeed::new(1));

        // Assert
        assert_eq!(
            result,
            Err(AttemptMatrixError::TooManyAttempts {
                limit: MAX_ATTEMPTS_PER_RUN
            })
        );
    }

    #[test]
    fn expand_grouped_attempt_matrix_when_groups_have_own_targets_crosses_each_with_its_own() {
        // Arrange
        let first = spec_of(vec![axes(0, 2, 2, 1)], 1);
        let second = AttemptMatrixSpec {
            scenarios: vec![axes(1, 1, 3, 2)],
            targets: vec![target_id(7)],
        };

        // Act
        let matrix = expand_grouped_attempt_matrix(&[first, second], ShuffleSeed::new(3)).unwrap();

        // Assert
        assert_eq!(matrix.len(), 4 + 6);
        assert!(matrix.cells().iter().all(|cell| {
            (cell.scenario_id == scenario_id(0)) == (cell.target_id == target_id(0))
        }));
    }

    proptest! {
        #[test]
        fn expand_attempt_matrix_when_any_spec_len_matches_count(
            spec in spec_strategy(),
            seed in any::<u64>(),
        ) {
            let matrix = expand_attempt_matrix(&spec, ShuffleSeed::new(seed)).unwrap();
            let count = count_attempts(&spec).unwrap();
            prop_assert_eq!(u64::try_from(matrix.len()).unwrap(), count);
            prop_assert_eq!(count, product_sum(&spec));
        }

        #[test]
        fn expand_grouped_attempt_matrix_when_one_group_equals_expand_attempt_matrix(
            spec in spec_strategy(),
            seed in any::<u64>(),
        ) {
            let single = expand_attempt_matrix(&spec, ShuffleSeed::new(seed)).unwrap();
            let grouped =
                expand_grouped_attempt_matrix(std::slice::from_ref(&spec), ShuffleSeed::new(seed))
                    .unwrap();
            prop_assert_eq!(single, grouped);
        }

        #[test]
        fn expand_attempt_matrix_when_any_spec_cells_are_unique(
            spec in spec_strategy(),
            seed in any::<u64>(),
        ) {
            let matrix = expand_attempt_matrix(&spec, ShuffleSeed::new(seed)).unwrap();
            let unique: BTreeSet<_> = matrix.cells().iter().collect();
            prop_assert_eq!(unique.len(), matrix.len());
        }

        #[test]
        fn expand_attempt_matrix_when_same_seed_is_deterministic(
            spec in spec_strategy(),
            seed in any::<u64>(),
        ) {
            let first = expand_attempt_matrix(&spec, ShuffleSeed::new(seed)).unwrap();
            let second = expand_attempt_matrix(&spec, ShuffleSeed::new(seed)).unwrap();
            prop_assert_eq!(first, second);
        }

        #[test]
        fn expand_attempt_matrix_when_seeds_differ_is_a_permutation(
            spec in spec_strategy(),
            seed_a in any::<u64>(),
            seed_b in any::<u64>(),
        ) {
            let mut first = expand_attempt_matrix(&spec, ShuffleSeed::new(seed_a)).unwrap().into_cells();
            let mut second = expand_attempt_matrix(&spec, ShuffleSeed::new(seed_b)).unwrap().into_cells();
            first.sort();
            second.sort();
            prop_assert_eq!(first, second);
        }

        #[test]
        fn expand_attempt_matrix_when_any_spec_trial_index_is_below_trials(
            spec in spec_strategy(),
            seed in any::<u64>(),
        ) {
            let matrix = expand_attempt_matrix(&spec, ShuffleSeed::new(seed)).unwrap();
            for cell in matrix.cells() {
                let scenario = spec
                    .scenarios
                    .iter()
                    .find(|candidate| candidate.scenario_id == cell.scenario_id)
                    .unwrap();
                prop_assert!(cell.trial_index.get() < scenario.trials.get());
            }
        }
    }
}
