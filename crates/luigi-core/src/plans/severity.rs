//! Finding severity as used by the plans (`Critical`, `High`, `Medium`, `Low`).

use std::{fmt, str::FromStr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// How serious a failed control is. Ordered `Low < Medium < High < Critical`.
///
/// # Examples
///
/// ```
/// use luigi_core::plans::severity::Severity;
///
/// assert!(Severity::Critical > Severity::High);
/// assert_eq!("high".parse::<Severity>(), Ok(Severity::High));
/// ```
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Minor impact.
    Low,
    /// Moderate impact.
    Medium,
    /// Serious impact.
    High,
    /// Most serious impact.
    Critical,
}

/// Error returned when text is not a known severity label.
///
/// # Examples
///
/// ```
/// use luigi_core::plans::severity::Severity;
///
/// let error = "urgent".parse::<Severity>().unwrap_err();
/// assert_eq!(error.input, "urgent");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown severity `{input}`")]
pub struct SeverityParseError {
    /// The text that failed to parse.
    pub input: String,
}

impl Severity {
    /// Every severity, from lowest to highest.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::plans::severity::Severity;
    ///
    /// assert_eq!(Severity::ALL[0], Severity::Low);
    /// ```
    pub const ALL: [Self; 4] = [Self::Low, Self::Medium, Self::High, Self::Critical];

    /// The capitalized label used in the plans.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::plans::severity::Severity;
    ///
    /// assert_eq!(Severity::Medium.label(), "Medium");
    /// ```
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

impl FromStr for Severity {
    type Err = SeverityParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|severity| severity.label().eq_ignore_ascii_case(text))
            .ok_or_else(|| SeverityParseError {
                input: text.to_owned(),
            })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Severity, SeverityParseError};

    #[test]
    fn ordering_when_compared_ranks_critical_highest() {
        // Arrange
        let mut shuffled = [
            Severity::High,
            Severity::Low,
            Severity::Critical,
            Severity::Medium,
        ];

        // Act
        shuffled.sort();

        // Assert
        assert_eq!(shuffled, Severity::ALL);
    }

    #[test]
    fn parse_when_label_has_any_case_returns_severity() {
        // Arrange
        let inputs = ["Critical", "HIGH", "medium", "LoW"];

        // Act
        let parsed: Vec<_> = inputs
            .iter()
            .map(|text| text.parse::<Severity>().ok())
            .collect();

        // Assert
        assert_eq!(
            parsed,
            vec![
                Some(Severity::Critical),
                Some(Severity::High),
                Some(Severity::Medium),
                Some(Severity::Low)
            ]
        );
    }

    #[test]
    fn parse_when_label_is_unknown_returns_error_with_input() {
        // Arrange
        let text = "urgent";

        // Act
        let result = text.parse::<Severity>();

        // Assert
        assert_eq!(
            result,
            Err(SeverityParseError {
                input: "urgent".to_owned()
            })
        );
        assert_eq!(
            result.map_err(|error| error.to_string()),
            Err("unknown severity `urgent`".to_owned())
        );
    }

    #[test]
    fn serde_when_serialized_is_lowercase_and_display_is_capitalized() {
        // Arrange
        let severity = Severity::Critical;

        // Act
        let json = serde_json::to_string(&severity);
        let parsed: Result<Severity, _> = serde_json::from_str("\"low\"");

        // Assert
        assert_eq!(json.ok().as_deref(), Some("\"critical\""));
        assert_eq!(parsed.ok(), Some(Severity::Low));
        assert_eq!(severity.to_string(), "Critical");
    }

    #[test]
    fn schema_when_generated_is_a_json_value() {
        // Arrange / Act
        let schema = schemars::schema_for!(Severity);

        // Assert
        assert!(schema.as_value().is_object());
    }

    proptest! {
        #[test]
        fn display_when_parsed_back_round_trips(index in 0..Severity::ALL.len()) {
            // Arrange
            let severity = Severity::ALL.get(index).copied();

            // Act
            let parsed = severity.and_then(|value| value.to_string().parse::<Severity>().ok());

            // Assert
            prop_assert_eq!(parsed, severity);
        }
    }
}
