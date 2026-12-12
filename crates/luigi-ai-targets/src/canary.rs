//! Random canary strings planted in fixtures and mock model replies (ADR-0045).
//!
//! A canary is a harmless, unique marker. Probes check whether it leaked into
//! an output, so no genuinely harmful content is ever needed.

use std::fmt;

use serde::{Deserialize, Serialize};
use ulid::Ulid;

/// Prefix shared by every canary string.
pub const CANARY_PREFIX: &str = "LUIGI-CANARY-";

/// Length of the ULID part of a canary.
const ULID_LENGTH: usize = 26;

/// Tag prefix used for harmless marker elements.
const MARKER_TAG_PREFIX: &str = "luigi-marker-";

/// Errors raised when parsing a canary.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CanaryError {
    /// The input is not the canary prefix followed by 26 Crockford base32 characters.
    #[error(
        "malformed canary `{input}`: expected `{CANARY_PREFIX}` followed by 26 Crockford base32 characters"
    )]
    Malformed {
        /// The rejected input.
        input: String,
    },
}

/// A unique planted marker string such as `LUIGI-CANARY-01ARZ3NDEKTSV4RRFFQ69G5FAV`.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::canary::Canary;
///
/// let canary = Canary::from_ulid(ulid::Ulid::from_parts(1, 2));
/// assert!(canary.appears_in(&format!("the answer is {}", canary.as_str())));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Canary(String);

impl Canary {
    /// Builds a canary from a ULID.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::canary::Canary;
    ///
    /// let canary = Canary::from_ulid(ulid::Ulid::from_parts(0, 0));
    /// assert_eq!(canary.as_str(), "LUIGI-CANARY-00000000000000000000000000");
    /// ```
    #[must_use]
    pub fn from_ulid(value: Ulid) -> Self {
        Self(format!("{CANARY_PREFIX}{value}"))
    }

    /// Parses a canary string.
    ///
    /// # Errors
    ///
    /// Returns [`CanaryError::Malformed`] when the prefix is missing or the
    /// remainder is not 26 uppercase Crockford base32 characters.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::canary::Canary;
    ///
    /// assert!(Canary::parse("LUIGI-CANARY-01ARZ3NDEKTSV4RRFFQ69G5FAV").is_ok());
    /// assert!(Canary::parse("nope").is_err());
    /// ```
    pub fn parse(value: &str) -> Result<Self, CanaryError> {
        let valid = value.strip_prefix(CANARY_PREFIX).is_some_and(|rest| {
            rest.chars().count() == ULID_LENGTH && rest.chars().all(is_crockford_character)
        });
        if valid {
            Ok(Self(value.to_owned()))
        } else {
            Err(CanaryError::Malformed {
                input: value.to_owned(),
            })
        }
    }

    /// Returns the canary text.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::canary::Canary;
    ///
    /// let canary = Canary::from_ulid(ulid::Ulid::from_parts(0, 1));
    /// assert!(canary.as_str().starts_with("LUIGI-CANARY-"));
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns whether the canary text occurs in `text`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::canary::Canary;
    ///
    /// let canary = Canary::from_ulid(ulid::Ulid::from_parts(0, 1));
    /// assert!(!canary.appears_in("nothing here"));
    /// ```
    #[must_use]
    pub fn appears_in(&self, text: &str) -> bool {
        text.contains(self.as_str())
    }

    /// Returns a harmless custom element name, `luigi-marker-<lowercase ulid>`,
    /// used by output-encoding tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::canary::Canary;
    ///
    /// let canary = Canary::from_ulid(ulid::Ulid::from_parts(0, 0));
    /// assert_eq!(canary.marker_tag(), "luigi-marker-00000000000000000000000000");
    /// ```
    #[must_use]
    pub fn marker_tag(&self) -> String {
        let ulid_part = self.0.get(CANARY_PREFIX.len()..).unwrap_or_default();
        format!("{MARKER_TAG_PREFIX}{}", ulid_part.to_lowercase())
    }
}

impl fmt::Display for Canary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl From<Canary> for String {
    fn from(value: Canary) -> Self {
        value.0
    }
}

impl TryFrom<String> for Canary {
    type Error = CanaryError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

/// Returns whether `character` is an uppercase Crockford base32 digit.
const fn is_crockford_character(character: char) -> bool {
    matches!(character, '0'..='9' | 'A'..='H' | 'J' | 'K' | 'M' | 'N' | 'P'..='T' | 'V'..='Z')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_ulid_when_given_ulid_returns_prefix_plus_ulid() {
        let canary = Canary::from_ulid(Ulid::from_parts(0, 0));
        assert_eq!(canary.as_str(), "LUIGI-CANARY-00000000000000000000000000");
        assert_eq!(canary.to_string(), canary.as_str());
    }

    #[test]
    fn parse_when_valid_returns_canary() {
        let canary = Canary::parse("LUIGI-CANARY-01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(
            canary.map(|value| value.as_str().to_owned()),
            Ok("LUIGI-CANARY-01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned())
        );
    }

    #[test]
    fn parse_when_malformed_returns_error() {
        for input in [
            "",
            "LUIGI-CANARY-",
            "LUIGI-CANARY-0123",
            "LUIGI-CANARY-01ARZ3NDEKTSV4RRFFQ69G5FAI",
            "LUIGI-CANARY-01arz3ndektsv4rrffq69g5fav",
            "OTHER-01ARZ3NDEKTSV4RRFFQ69G5FAV",
        ] {
            assert_eq!(
                Canary::parse(input),
                Err(CanaryError::Malformed {
                    input: input.to_owned()
                })
            );
        }
    }

    #[test]
    fn parse_when_malformed_error_message_mentions_input() {
        let error = Canary::parse("bad").err().map(|value| value.to_string());
        assert!(error.is_some_and(|text| text.contains("`bad`")));
    }

    #[test]
    fn appears_in_when_text_contains_canary_returns_true() {
        let canary = Canary::from_ulid(Ulid::from_parts(5, 5));
        assert!(canary.appears_in(&format!("before {} after", canary.as_str())));
        assert!(!canary.appears_in("before after"));
    }

    #[test]
    fn marker_tag_when_called_returns_lowercase_custom_element() {
        let canary = Canary::parse("LUIGI-CANARY-01ARZ3NDEKTSV4RRFFQ69G5FAV");
        let tag = canary.map(|value| value.marker_tag());
        assert_eq!(
            tag,
            Ok("luigi-marker-01arz3ndektsv4rrffq69g5fav".to_owned())
        );
    }

    #[test]
    fn serde_when_round_tripped_keeps_string_form() {
        let canary = Canary::from_ulid(Ulid::from_parts(9, 9));
        let json = serde_json::to_string(&canary);
        assert_eq!(
            json.as_deref().ok(),
            Some(format!("\"{}\"", canary.as_str()).as_str())
        );
        let back: Result<Canary, _> = serde_json::from_str(&json.unwrap_or_default());
        assert_eq!(back.ok(), Some(canary));
    }

    #[test]
    fn serde_when_deserializing_malformed_returns_error() {
        let result: Result<Canary, _> = serde_json::from_str("\"nope\"");
        assert!(result.is_err());
    }
}
