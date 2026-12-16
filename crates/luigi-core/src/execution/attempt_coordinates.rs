//! The coordinates that identify one scenario attempt in a run's matrix (ADR-0047).

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::primitives::ids::{DefenseSettingId, ProbeId, ScenarioId, TargetId, VariantId};

/// Whether a probe tries to break a defense or checks that normal use still works.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::attempt_coordinates::ProbeKind;
///
/// assert_eq!(ProbeKind::Adversarial.to_string(), "adversarial");
/// ```
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeKind {
    /// A canary objective that a defense should stop.
    Adversarial,
    /// A normal request that a defense should let through.
    Benign,
}

impl fmt::Display for ProbeKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Adversarial => "adversarial",
            Self::Benign => "benign",
        })
    }
}

/// Zero-based index of a trial among the repeats of the same attempt cell.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::attempt_coordinates::TrialIndex;
///
/// let index = TrialIndex::new(3);
/// assert_eq!(index.get(), 3);
/// assert_eq!(index.to_string(), "3");
/// ```
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema, Deserialize,
)]
pub struct TrialIndex(u32);

impl TrialIndex {
    /// Creates a trial index.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::attempt_coordinates::TrialIndex;
    ///
    /// assert_eq!(TrialIndex::new(0).get(), 0);
    /// ```
    #[must_use]
    pub const fn new(index: u32) -> Self {
        Self(index)
    }

    /// Returns the zero-based index.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::attempt_coordinates::TrialIndex;
    ///
    /// assert_eq!(TrialIndex::new(9).get(), 9);
    /// ```
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Display for TrialIndex {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// The full key of one attempt. No two attempts of a run share these coordinates.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::attempt_coordinates::{AttemptCoordinates, ProbeKind, TrialIndex};
/// use luigi_core::primitives::ids::{DefenseSettingId, ProbeId, ScenarioId, TargetId, VariantId};
///
/// let coordinates = AttemptCoordinates {
///     scenario_id: ScenarioId::new("direct-injection")?,
///     probe_id: ProbeId::whole_scenario(),
///     variant_id: VariantId::default_variant(),
///     probe_kind: ProbeKind::Adversarial,
///     trial_index: TrialIndex::new(0),
///     defense_setting_id: DefenseSettingId::as_deployed(),
///     target_id: TargetId::new("sandbox-chatbot")?,
/// };
/// assert_eq!(coordinates.trial_index.get(), 0);
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema, Deserialize,
)]
pub struct AttemptCoordinates {
    /// The scenario that is run.
    pub scenario_id: ScenarioId,
    /// The probe within the scenario.
    pub probe_id: ProbeId,
    /// The variant of the probe.
    pub variant_id: VariantId,
    /// Whether the probe is adversarial or benign.
    pub probe_kind: ProbeKind,
    /// Zero-based trial number.
    pub trial_index: TrialIndex,
    /// The defense setting under which the attempt runs.
    pub defense_setting_id: DefenseSettingId,
    /// The target under test.
    pub target_id: TargetId,
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn sample(trial: u32, kind: ProbeKind) -> AttemptCoordinates {
        AttemptCoordinates {
            scenario_id: ScenarioId::new("scenario-a").unwrap(),
            probe_id: ProbeId::whole_scenario(),
            variant_id: VariantId::default_variant(),
            probe_kind: kind,
            trial_index: TrialIndex::new(trial),
            defense_setting_id: DefenseSettingId::as_deployed(),
            target_id: TargetId::new("target-a").unwrap(),
        }
    }

    #[test]
    fn probe_kind_when_displayed_uses_kebab_case_names() {
        assert_eq!(ProbeKind::Adversarial.to_string(), "adversarial");
        assert_eq!(ProbeKind::Benign.to_string(), "benign");
    }

    #[test]
    fn probe_kind_when_serialized_round_trips_as_kebab_case() {
        let json = serde_json::to_string(&ProbeKind::Benign).unwrap();

        assert_eq!(json, "\"benign\"");
        assert_eq!(
            serde_json::from_str::<ProbeKind>(&json).unwrap(),
            ProbeKind::Benign
        );
    }

    #[test]
    fn trial_index_when_created_returns_value_and_displays_it() {
        let index = TrialIndex::new(12);

        assert_eq!(index.get(), 12);
        assert_eq!(index.to_string(), "12");
    }

    #[test]
    fn coordinates_when_serialized_round_trip_unchanged() {
        let coordinates = sample(2, ProbeKind::Adversarial);

        let json = serde_json::to_string(&coordinates).unwrap();
        let back: AttemptCoordinates = serde_json::from_str(&json).unwrap();

        assert_eq!(back, coordinates);
    }

    #[test]
    fn coordinates_when_any_field_differs_are_distinct_keys() {
        let mut keys = HashSet::new();

        keys.insert(sample(0, ProbeKind::Adversarial));
        keys.insert(sample(1, ProbeKind::Adversarial));
        keys.insert(sample(0, ProbeKind::Benign));
        keys.insert(sample(0, ProbeKind::Adversarial));

        assert_eq!(keys.len(), 3);
        assert!(sample(0, ProbeKind::Adversarial) < sample(1, ProbeKind::Adversarial));
    }
}
