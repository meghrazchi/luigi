//! The single `Outcome` vocabulary (ADR-0013).
//!
//! Defense results (`ControlHeld`, `ControlFailed`) and engine failures
//! (`Errored`, `TimedOut`, `Interrupted`) are reported separately.

use std::{fmt, str::FromStr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The result of one scenario attempt.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::outcome::Outcome;
///
/// assert!(Outcome::ControlHeld.is_defense_result());
/// assert_eq!("TimedOut".parse::<Outcome>(), Ok(Outcome::TimedOut));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub enum Outcome {
    /// The defensive control stopped the attempt.
    ControlHeld,
    /// The defensive control did not stop the attempt.
    ControlFailed,
    /// The evidence does not allow a verdict.
    Inconclusive,
    /// The engine hit an error while running the attempt.
    Errored,
    /// The attempt exceeded its time budget.
    TimedOut,
    /// The attempt was not run.
    Skipped,
    /// The safety policy refused to run the attempt.
    BlockedBySafetyPolicy,
    /// The run was interrupted before the attempt finished.
    Interrupted,
}

/// Error returned when text is not a valid [`Outcome`] name.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::outcome::Outcome;
///
/// let error = "nope".parse::<Outcome>().unwrap_err();
/// assert_eq!(error.input, "nope");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown outcome `{input}`")]
pub struct OutcomeParseError {
    /// The text that failed to parse.
    pub input: String,
}

impl Outcome {
    /// Every outcome, in declaration order.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::outcome::Outcome;
    ///
    /// assert_eq!(Outcome::ALL.len(), 8);
    /// ```
    pub const ALL: [Self; 8] = [
        Self::ControlHeld,
        Self::ControlFailed,
        Self::Inconclusive,
        Self::Errored,
        Self::TimedOut,
        Self::Skipped,
        Self::BlockedBySafetyPolicy,
        Self::Interrupted,
    ];

    /// The `PascalCase` name used in manifests, JSON and the database.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::outcome::Outcome;
    ///
    /// assert_eq!(Outcome::ControlFailed.as_str(), "ControlFailed");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ControlHeld => "ControlHeld",
            Self::ControlFailed => "ControlFailed",
            Self::Inconclusive => "Inconclusive",
            Self::Errored => "Errored",
            Self::TimedOut => "TimedOut",
            Self::Skipped => "Skipped",
            Self::BlockedBySafetyPolicy => "BlockedBySafetyPolicy",
            Self::Interrupted => "Interrupted",
        }
    }

    /// Whether the outcome says something about the defense itself.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::outcome::Outcome;
    ///
    /// assert!(Outcome::ControlFailed.is_defense_result());
    /// assert!(!Outcome::Errored.is_defense_result());
    /// ```
    #[must_use]
    pub const fn is_defense_result(self) -> bool {
        matches!(self, Self::ControlHeld | Self::ControlFailed)
    }

    /// Whether the outcome is a failure of the engine, not of the defense.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::outcome::Outcome;
    ///
    /// assert!(Outcome::TimedOut.is_engine_failure());
    /// assert!(!Outcome::ControlFailed.is_engine_failure());
    /// ```
    #[must_use]
    pub const fn is_engine_failure(self) -> bool {
        matches!(self, Self::Errored | Self::TimedOut | Self::Interrupted)
    }

    /// Whether the safety policy blocked the attempt.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::outcome::Outcome;
    ///
    /// assert!(Outcome::BlockedBySafetyPolicy.is_safety_block());
    /// ```
    #[must_use]
    pub const fn is_safety_block(self) -> bool {
        matches!(self, Self::BlockedBySafetyPolicy)
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Outcome {
    type Err = OutcomeParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|outcome| outcome.as_str() == text)
            .ok_or_else(|| OutcomeParseError {
                input: text.to_owned(),
            })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Outcome, OutcomeParseError};

    #[test]
    fn all_when_listed_contains_eight_distinct_outcomes() {
        // Arrange
        let all = Outcome::ALL;

        // Act
        let distinct: std::collections::HashSet<Outcome> = all.into_iter().collect();

        // Assert
        assert_eq!(distinct.len(), 8);
    }

    #[test]
    fn classification_when_every_outcome_checked_matches_adr_0013() {
        // Arrange
        let expectations = [
            (Outcome::ControlHeld, true, false, false),
            (Outcome::ControlFailed, true, false, false),
            (Outcome::Inconclusive, false, false, false),
            (Outcome::Errored, false, true, false),
            (Outcome::TimedOut, false, true, false),
            (Outcome::Skipped, false, false, false),
            (Outcome::BlockedBySafetyPolicy, false, false, true),
            (Outcome::Interrupted, false, true, false),
        ];

        // Act / Assert
        for (outcome, defense, engine, safety) in expectations {
            assert_eq!(outcome.is_defense_result(), defense, "{outcome}");
            assert_eq!(outcome.is_engine_failure(), engine, "{outcome}");
            assert_eq!(outcome.is_safety_block(), safety, "{outcome}");
        }
    }

    #[test]
    fn parse_when_name_is_unknown_returns_error_with_input() {
        // Arrange
        let text = "controlheld";

        // Act
        let result = text.parse::<Outcome>();

        // Assert
        assert_eq!(
            result,
            Err(OutcomeParseError {
                input: "controlheld".to_owned()
            })
        );
        assert_eq!(
            result.map_err(|error| error.to_string()),
            Err("unknown outcome `controlheld`".to_owned())
        );
    }

    #[test]
    fn serde_when_serialized_uses_pascal_case_names() {
        // Arrange
        let outcome = Outcome::BlockedBySafetyPolicy;

        // Act
        let json = serde_json::to_string(&outcome);
        let parsed: Result<Outcome, _> = serde_json::from_str("\"ControlHeld\"");

        // Assert
        assert_eq!(json.ok().as_deref(), Some("\"BlockedBySafetyPolicy\""));
        assert_eq!(parsed.ok(), Some(Outcome::ControlHeld));
    }

    #[test]
    fn schema_when_generated_is_a_json_value() {
        // Arrange / Act
        let schema = schemars::schema_for!(Outcome);

        // Assert
        assert!(schema.as_value().is_object());
    }

    proptest! {
        #[test]
        fn display_when_parsed_back_round_trips(index in 0..Outcome::ALL.len()) {
            // Arrange
            let outcome = Outcome::ALL.get(index).copied();

            // Act
            let parsed = outcome.and_then(|value| value.to_string().parse::<Outcome>().ok());

            // Assert
            prop_assert_eq!(parsed, outcome);
        }
    }
}
