//! What a run records about each of its scenarios, so stats never depend on the catalog at
//! query time (ADR-0057 b).

use std::fmt;

use serde::{Deserialize, Serialize};

/// How a defense setting sets the defense switches of a fixture.
///
/// Defense effect compares only [`DefensePosture::DefensesOn`] with [`DefensePosture::DefensesOff`]
/// (ADR-0013, ADR-0057 d).
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::scenario_facts::DefensePosture;
///
/// assert_eq!(DefensePosture::from_switches([true, true]), DefensePosture::DefensesOn);
/// assert_eq!(DefensePosture::from_switches([true, false]), DefensePosture::Mixed);
/// assert_eq!(DefensePosture::DefensesOff.as_str(), "off");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DefensePosture {
    /// The target as it is deployed; no switch is changed.
    AsDeployed,
    /// Every defense switch is on.
    #[serde(rename = "on")]
    DefensesOn,
    /// Every defense switch is off.
    #[serde(rename = "off")]
    DefensesOff,
    /// Some switches are on and some are off.
    Mixed,
}

impl DefensePosture {
    /// The posture of a setting with these switch values. A setting without switches is
    /// [`DefensePosture::AsDeployed`].
    #[must_use]
    pub fn from_switches(switches: impl IntoIterator<Item = bool>) -> Self {
        let mut any_on = false;
        let mut any_off = false;
        for switch_on in switches {
            if switch_on {
                any_on = true;
            } else {
                any_off = true;
            }
        }
        match (any_on, any_off) {
            (false, false) => Self::AsDeployed,
            (true, false) => Self::DefensesOn,
            (false, true) => Self::DefensesOff,
            (true, true) => Self::Mixed,
        }
    }

    /// The kebab-case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AsDeployed => "as-deployed",
            Self::DefensesOn => "on",
            Self::DefensesOff => "off",
            Self::Mixed => "mixed",
        }
    }
}

impl fmt::Display for DefensePosture {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::DefensePosture;

    #[test]
    fn from_switches_when_given_each_combination_returns_matching_posture() {
        // Arrange
        let cases: [(&[bool], DefensePosture); 4] = [
            (&[], DefensePosture::AsDeployed),
            (&[true, true], DefensePosture::DefensesOn),
            (&[false], DefensePosture::DefensesOff),
            (&[false, true], DefensePosture::Mixed),
        ];

        for (switches, expected) in cases {
            // Act
            let posture = DefensePosture::from_switches(switches.iter().copied());

            // Assert
            assert_eq!(posture, expected);
        }
    }

    #[test]
    fn display_and_serde_when_used_agree_with_as_str() {
        // Arrange
        let postures = [
            DefensePosture::AsDeployed,
            DefensePosture::DefensesOn,
            DefensePosture::DefensesOff,
            DefensePosture::Mixed,
        ];

        for posture in postures {
            // Act
            let shown = posture.to_string();
            let json = serde_json::to_string(&posture).unwrap();

            // Assert
            assert_eq!(shown, posture.as_str());
            assert_eq!(json, format!("\"{}\"", posture.as_str()));
        }
    }
}
