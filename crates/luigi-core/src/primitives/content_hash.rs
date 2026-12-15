//! BLAKE3 content hashes written as `blake3:<64 lowercase hex>` (ADR-0035).

use std::{borrow::Cow, fmt, str::FromStr};

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize};

/// Prefix of the textual form.
const PREFIX: &str = "blake3:";
/// Length of the hex digest in characters.
const HEX_LENGTH: usize = 64;

/// Error returned when a content hash string is malformed.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::content_hash::{ContentHash, ContentHashParseError};
///
/// let error = "sha256:00".parse::<ContentHash>().unwrap_err();
/// assert!(matches!(error, ContentHashParseError::MissingPrefix { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContentHashParseError {
    /// The text does not start with `blake3:`.
    #[error("content hash {input:?} must start with \"blake3:\"")]
    MissingPrefix {
        /// The rejected input.
        input: String,
    },
    /// The hex part is not exactly 64 characters.
    #[error("content hash {input:?} must have 64 hex characters, found {length}")]
    WrongLength {
        /// The rejected input.
        input: String,
        /// Length of the hex part in bytes.
        length: usize,
    },
    /// The hex part has characters other than lowercase hex digits.
    #[error("content hash {input:?} must use lowercase hex digits only")]
    NotHex {
        /// The rejected input.
        input: String,
    },
}

/// A 32-byte BLAKE3 digest of some content.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::content_hash::ContentHash;
///
/// let hash = ContentHash::of_text("hello\r\nworld");
/// assert_eq!(hash, ContentHash::of_text("hello\nworld"));
/// assert!(hash.to_string().starts_with("blake3:"));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ContentHash([u8; 32]);

impl ContentHash {
    /// Hashes raw bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::content_hash::ContentHash;
    ///
    /// assert_eq!(
    ///     ContentHash::of_bytes(b"").to_string(),
    ///     "blake3:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    /// );
    /// ```
    #[must_use]
    pub fn of_bytes(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }

    /// Hashes text after turning every `\r\n` into `\n`, so line endings do not matter.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::content_hash::ContentHash;
    ///
    /// assert_eq!(ContentHash::of_text("a\r\nb"), ContentHash::of_text("a\nb"));
    /// ```
    #[must_use]
    pub fn of_text(text: &str) -> Self {
        Self::of_bytes(text.replace("\r\n", "\n").as_bytes())
    }

    /// Wraps a BLAKE3 digest that was computed elsewhere, for example by a hash chain.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::content_hash::ContentHash;
    ///
    /// let digest = *ContentHash::of_bytes(b"x").as_bytes();
    /// assert_eq!(ContentHash::from_digest(digest), ContentHash::of_bytes(b"x"));
    /// ```
    #[must_use]
    pub const fn from_digest(digest: [u8; 32]) -> Self {
        Self(digest)
    }

    /// Returns the raw digest bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::content_hash::ContentHash;
    ///
    /// assert_eq!(ContentHash::of_bytes(b"x").as_bytes().len(), 32);
    /// ```
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for ContentHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{PREFIX}{}",
            blake3::Hash::from_bytes(self.0).to_hex()
        )
    }
}

impl FromStr for ContentHash {
    type Err = ContentHashParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let Some(hex) = text.strip_prefix(PREFIX) else {
            return Err(ContentHashParseError::MissingPrefix {
                input: text.to_owned(),
            });
        };
        if hex.len() != HEX_LENGTH {
            return Err(ContentHashParseError::WrongLength {
                input: text.to_owned(),
                length: hex.len(),
            });
        }
        blake3::Hash::from_hex(hex)
            .ok()
            .filter(|_| hex.bytes().all(|byte| !byte.is_ascii_uppercase()))
            .map(|hash| Self(*hash.as_bytes()))
            .ok_or_else(|| ContentHashParseError::NotHex {
                input: text.to_owned(),
            })
    }
}

impl TryFrom<String> for ContentHash {
    type Error = ContentHashParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<ContentHash> for String {
    fn from(value: ContentHash) -> Self {
        value.to_string()
    }
}

impl JsonSchema for ContentHash {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("ContentHash")
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({ "type": "string", "pattern": "^blake3:[0-9a-f]{64}$" })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const EMPTY_HASH: &str =
        "blake3:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";

    #[test]
    fn of_bytes_when_input_is_empty_matches_known_answer() {
        assert_eq!(ContentHash::of_bytes(b"").to_string(), EMPTY_HASH);
    }

    #[test]
    fn of_text_when_line_endings_differ_gives_same_hash() {
        assert_eq!(
            ContentHash::of_text("a\r\nb\r\n"),
            ContentHash::of_text("a\nb\n")
        );
        assert_ne!(ContentHash::of_text("a\nb"), ContentHash::of_text("a b"));
    }

    #[test]
    fn as_bytes_when_called_returns_the_digest() {
        let hash = ContentHash::of_bytes(b"x");

        assert_eq!(hash.as_bytes(), blake3::hash(b"x").as_bytes());
    }

    #[test]
    fn from_digest_when_given_raw_bytes_wraps_them_unchanged() {
        // Arrange
        let digest = [7_u8; 32];

        // Act
        let hash = ContentHash::from_digest(digest);

        // Assert
        assert_eq!(hash.as_bytes(), &digest);
    }

    #[test]
    fn from_str_when_valid_round_trips_through_display() {
        let hash: ContentHash = EMPTY_HASH.parse().unwrap();

        assert_eq!(hash, ContentHash::of_bytes(b""));
        assert_eq!(hash.to_string(), EMPTY_HASH);
    }

    #[test]
    fn from_str_when_prefix_is_missing_returns_missing_prefix() {
        let result = "af13".parse::<ContentHash>();

        assert!(
            matches!(&result, Err(ContentHashParseError::MissingPrefix { input }) if input == "af13")
        );
        assert!(result.unwrap_err().to_string().contains("blake3:"));
    }

    #[test]
    fn from_str_when_length_is_wrong_returns_wrong_length() {
        let result = "blake3:abcd".parse::<ContentHash>();

        assert!(matches!(
            &result,
            Err(ContentHashParseError::WrongLength { length: 4, .. })
        ));
        assert!(result.unwrap_err().to_string().contains('4'));
    }

    #[test]
    fn from_str_when_digits_are_not_lowercase_hex_returns_not_hex() {
        let upper = format!("blake3:{}", EMPTY_HASH[7..].to_uppercase());
        let letters = format!("blake3:{}", "g".repeat(64));

        for text in [upper, letters] {
            let result = text.parse::<ContentHash>();
            assert!(
                matches!(&result, Err(ContentHashParseError::NotHex { input }) if *input == text)
            );
            assert!(result.unwrap_err().to_string().contains("lowercase"));
        }
    }

    #[test]
    fn serde_when_round_tripped_uses_the_display_string() {
        let hash = ContentHash::of_bytes(b"");

        let json = serde_json::to_string(&hash).unwrap();

        assert_eq!(json, format!("\"{EMPTY_HASH}\""));
        assert_eq!(serde_json::from_str::<ContentHash>(&json).unwrap(), hash);
        assert!(serde_json::from_str::<ContentHash>("\"nope\"").is_err());
    }

    #[test]
    fn json_schema_when_generated_describes_a_pattern_string() {
        let schema = serde_json::to_value(schemars::schema_for!(ContentHash)).unwrap();

        assert_eq!(<ContentHash as JsonSchema>::schema_name(), "ContentHash");
        assert_eq!(schema["type"], "string");
        assert_eq!(schema["pattern"], "^blake3:[0-9a-f]{64}$");
    }

    proptest! {
        #[test]
        fn content_hash_when_displayed_round_trips(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let hash = ContentHash::of_bytes(&bytes);
            prop_assert_eq!(hash.to_string().parse::<ContentHash>().unwrap(), hash);
        }

        #[test]
        fn from_str_when_given_arbitrary_text_never_panics(text in any::<String>()) {
            let _ = text.parse::<ContentHash>();
        }

        #[test]
        fn of_text_when_lf_is_expanded_to_crlf_keeps_the_hash(text in "[a-z\n]{0,40}") {
            prop_assert_eq!(
                ContentHash::of_text(&text.replace('\n', "\r\n")),
                ContentHash::of_text(&text)
            );
        }
    }
}
