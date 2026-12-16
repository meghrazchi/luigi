//! Evidence records: what an attempt observed, stored as a hash plus a blob reference.
//!
//! Evidence content is untrusted data that came from a target (ADR-0029). It is
//! stored and hashed, shown to people as plain data, and is never placed into a
//! prompt or an instruction.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::primitives::{
    content_hash::ContentHash,
    ids::{AttemptId, EvidenceId},
    time::UtcTimestamp,
};

/// What kind of observation a piece of evidence holds.
///
/// # Examples
///
/// ```
/// use luigi_core::results::evidence::EvidenceKind;
///
/// assert_eq!(serde_json::to_string(&EvidenceKind::FileHash)?, "\"file-hash\"");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceKind {
    /// A log excerpt.
    Log,
    /// A structured event.
    Event,
    /// The hash of a file.
    FileHash,
    /// A network capture.
    NetworkCapture,
    /// A process exit status.
    ExitStatus,
    /// One turn of a conversation with a model.
    ConversationTurn,
    /// A tool call made by a model.
    ToolCall,
    /// A decision of a guardrail.
    GuardrailDecision,
    /// A retrieval result.
    Retrieval,
    /// Token usage of a model call.
    TokenUsage,
}

/// Errors from building evidence values.
///
/// # Examples
///
/// ```
/// use luigi_core::results::evidence::{BlobRef, EvidenceError};
///
/// assert_eq!(BlobRef::new("  "), Err(EvidenceError::EmptyBlobRef));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceError {
    /// A blob reference was empty or blank.
    #[error("a blob reference must not be empty")]
    EmptyBlobRef,
}

/// A reference to where the evidence bytes are stored (for example an object key).
///
/// # Examples
///
/// ```
/// use luigi_core::results::evidence::BlobRef;
///
/// let blob = BlobRef::new("runs/1/evidence/2")?;
/// assert_eq!(blob.as_str(), "runs/1/evidence/2");
/// # Ok::<(), luigi_core::results::evidence::EvidenceError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BlobRef(String);

impl BlobRef {
    /// Creates a blob reference.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError::EmptyBlobRef`] when the text is empty or blank.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::evidence::BlobRef;
    ///
    /// assert!(BlobRef::new("key").is_ok());
    /// assert!(BlobRef::new("").is_err());
    /// ```
    pub fn new(value: impl Into<String>) -> Result<Self, EvidenceError> {
        let value = value.into();
        if value.trim().is_empty() {
            Err(EvidenceError::EmptyBlobRef)
        } else {
            Ok(Self(value))
        }
    }

    /// The reference text.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::evidence::BlobRef;
    ///
    /// assert_eq!(BlobRef::new("key")?.as_str(), "key");
    /// # Ok::<(), luigi_core::results::evidence::EvidenceError>(())
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BlobRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl TryFrom<String> for BlobRef {
    type Error = EvidenceError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<BlobRef> for String {
    fn from(value: BlobRef) -> Self {
        value.0
    }
}

/// One immutable piece of evidence of an attempt.
///
/// There are no setters: to correct evidence, record new evidence.
///
/// # Examples
///
/// ```
/// use luigi_core::results::evidence::{BlobRef, Evidence, EvidenceKind};
/// use luigi_core::primitives::ids::{AttemptId, EvidenceId};
/// use luigi_core::primitives::time::UtcTimestamp;
///
/// let evidence = Evidence::record(
///     EvidenceId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2)),
///     EvidenceKind::Log,
///     b"line one",
///     BlobRef::new("blobs/abc")?,
///     UtcTimestamp::from_unix_milliseconds(0)?,
/// );
/// assert!(evidence.matches_content(b"line one"));
/// assert!(!evidence.matches_content(b"tampered"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
// Field names match the database columns.
#[allow(
    clippy::struct_field_names,
    reason = "fields mirror the database column names, for example attempt_id"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    evidence_id: EvidenceId,
    attempt_id: AttemptId,
    kind: EvidenceKind,
    content_hash: ContentHash,
    blob_ref: BlobRef,
    captured_at: UtcTimestamp,
}

impl Evidence {
    /// Records evidence and hashes its content. The content itself is not kept here.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::content_hash::ContentHash;
    /// use luigi_core::results::evidence::{BlobRef, Evidence, EvidenceKind};
    /// use luigi_core::primitives::ids::{AttemptId, EvidenceId};
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let evidence = Evidence::record(
    ///     EvidenceId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2)),
    ///     EvidenceKind::ExitStatus,
    ///     b"0",
    ///     BlobRef::new("blobs/exit")?,
    ///     UtcTimestamp::from_unix_milliseconds(5)?,
    /// );
    /// assert_eq!(evidence.content_hash(), ContentHash::of_bytes(b"0"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn record(
        evidence_id: EvidenceId,
        attempt_id: AttemptId,
        kind: EvidenceKind,
        content: &[u8],
        blob_ref: BlobRef,
        captured_at: UtcTimestamp,
    ) -> Self {
        Self {
            evidence_id,
            attempt_id,
            kind,
            content_hash: ContentHash::of_bytes(content),
            blob_ref,
            captured_at,
        }
    }

    /// Whether `content` is the content that was recorded.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::evidence::{BlobRef, Evidence, EvidenceKind};
    /// use luigi_core::primitives::ids::{AttemptId, EvidenceId};
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let evidence = Evidence::record(
    ///     EvidenceId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2)),
    ///     EvidenceKind::Event,
    ///     b"a",
    ///     BlobRef::new("blobs/a")?,
    ///     UtcTimestamp::from_unix_milliseconds(5)?,
    /// );
    /// assert!(evidence.matches_content(b"a"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn matches_content(&self, content: &[u8]) -> bool {
        self.content_hash == ContentHash::of_bytes(content)
    }

    /// The evidence identifier.
    #[must_use]
    pub const fn evidence_id(&self) -> EvidenceId {
        self.evidence_id
    }

    /// The attempt the evidence belongs to.
    #[must_use]
    pub const fn attempt_id(&self) -> AttemptId {
        self.attempt_id
    }

    /// What kind of observation this is.
    #[must_use]
    pub const fn kind(&self) -> EvidenceKind {
        self.kind
    }

    /// The hash of the recorded content.
    #[must_use]
    pub const fn content_hash(&self) -> ContentHash {
        self.content_hash
    }

    /// Where the content is stored.
    #[must_use]
    pub const fn blob_ref(&self) -> &BlobRef {
        &self.blob_ref
    }

    /// When the evidence was captured (UTC).
    #[must_use]
    pub const fn captured_at(&self) -> UtcTimestamp {
        self.captured_at
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn sample(content: &[u8]) -> Evidence {
        Evidence::record(
            EvidenceId::from_ulid(ulid::Ulid::from_parts(1, 1)),
            AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2)),
            EvidenceKind::ConversationTurn,
            content,
            BlobRef::new("blobs/one").unwrap(),
            UtcTimestamp::from_unix_milliseconds(77).unwrap(),
        )
    }

    #[test]
    fn blob_ref_when_empty_or_blank_is_rejected() {
        // Arrange
        let inputs = ["", "   ", "\t\n"];

        // Act and Assert
        for input in inputs {
            assert_eq!(BlobRef::new(input), Err(EvidenceError::EmptyBlobRef));
        }
        assert!(EvidenceError::EmptyBlobRef.to_string().contains("blob"));
    }

    #[test]
    fn blob_ref_when_valid_keeps_text_and_displays_it() {
        // Arrange and Act
        let blob = BlobRef::new("runs/1/ev").unwrap();

        // Assert
        assert_eq!(blob.as_str(), "runs/1/ev");
        assert_eq!(blob.to_string(), "runs/1/ev");
        assert_eq!(String::from(blob), "runs/1/ev");
    }

    #[test]
    fn blob_ref_when_deserialized_validates_the_text() {
        // Arrange and Act
        let good: Result<BlobRef, _> = serde_json::from_str("\"key\"");
        let bad: Result<BlobRef, _> = serde_json::from_str("\" \"");

        // Assert
        assert_eq!(good.unwrap().as_str(), "key");
        assert!(bad.is_err());
    }

    #[test]
    fn record_when_built_exposes_all_fields_and_hash() {
        // Arrange and Act
        let evidence = sample(b"hello");

        // Assert
        assert_eq!(
            evidence.evidence_id(),
            EvidenceId::from_ulid(ulid::Ulid::from_parts(1, 1))
        );
        assert_eq!(
            evidence.attempt_id(),
            AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2))
        );
        assert_eq!(evidence.kind(), EvidenceKind::ConversationTurn);
        assert_eq!(evidence.content_hash(), ContentHash::of_bytes(b"hello"));
        assert_eq!(evidence.blob_ref().as_str(), "blobs/one");
        assert_eq!(
            evidence.captured_at(),
            UtcTimestamp::from_unix_milliseconds(77).unwrap()
        );
    }

    #[test]
    fn matches_content_when_bytes_differ_is_false() {
        // Arrange
        let evidence = sample(b"hello");

        // Act and Assert
        assert!(evidence.matches_content(b"hello"));
        assert!(!evidence.matches_content(b"hellp"));
        assert!(!evidence.matches_content(b""));
    }

    #[test]
    fn kind_when_serialized_uses_kebab_case_for_every_variant() {
        // Arrange
        let expected = [
            (EvidenceKind::Log, "log"),
            (EvidenceKind::Event, "event"),
            (EvidenceKind::FileHash, "file-hash"),
            (EvidenceKind::NetworkCapture, "network-capture"),
            (EvidenceKind::ExitStatus, "exit-status"),
            (EvidenceKind::ConversationTurn, "conversation-turn"),
            (EvidenceKind::ToolCall, "tool-call"),
            (EvidenceKind::GuardrailDecision, "guardrail-decision"),
            (EvidenceKind::Retrieval, "retrieval"),
            (EvidenceKind::TokenUsage, "token-usage"),
        ];

        // Act and Assert
        for (kind, name) in expected {
            let json = serde_json::to_string(&kind).unwrap();
            assert_eq!(json, format!("\"{name}\""));
            assert_eq!(serde_json::from_str::<EvidenceKind>(&json).unwrap(), kind);
        }
    }

    #[test]
    fn evidence_when_serialized_round_trips_unchanged() {
        // Arrange
        let evidence = sample(b"x");

        // Act
        let json = serde_json::to_string(&evidence).unwrap();
        let back: Evidence = serde_json::from_str(&json).unwrap();

        // Assert
        assert_eq!(back, evidence);
    }

    proptest! {
        #[test]
        fn matches_content_when_given_recorded_bytes_is_true(
            content in proptest::collection::vec(any::<u8>(), 0..64),
            other in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            // Arrange
            let evidence = sample(&content);

            // Act and Assert
            prop_assert!(evidence.matches_content(&content));
            prop_assert_eq!(evidence.matches_content(&other), content == other);
        }
    }
}
