//! The `EvidenceSealerPort` trait: sealing live evidence before it is stored (ADR-0061 j).
//!
//! The engine judges what a live attempt returned in plain text, then hands every evidence body
//! (replies, tool-call traces, error excerpts) to the sealer before the body becomes a run event.
//! A sealed body is stored as text that starts with [`SEALED_TEXT_PREFIX`]; only the adapter that
//! holds the evidence key can open it. Verdicts, timings, token counts and canary-match flags stay
//! in plain text, so stats work without the key.
//!
//! The port is synchronous: sealing is pure CPU work on a few kilobytes.

use crate::primitives::ids::AttemptId;

/// The start of every sealed evidence text. The rest is the adapter's encoding of the sealed
/// bytes (the live adapter writes standard base64 with padding).
pub const SEALED_TEXT_PREFIX: &str = "luigi-sealed:v1:";

/// What replaces an evidence body that could not be sealed. The plain text is never stored.
pub const SEALING_FAILED_MARKER: &str = "[evidence withheld: sealing failed]";

/// Why a body could not be sealed. It never contains the body.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::evidence_sealer::EvidenceSealError;
///
/// let error = EvidenceSealError { reason: "no randomness".to_owned() };
/// assert!(error.to_string().starts_with("live evidence could not be sealed: no randomness"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "live evidence could not be sealed: {reason}; the attempt's evidence was withheld, so check the \
     evidence key and run the attempt again"
)]
pub struct EvidenceSealError {
    /// What went wrong, without the body.
    pub reason: String,
}

/// Whether a stored evidence text is sealed.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::evidence_sealer::{SEALED_TEXT_PREFIX, is_sealed_text};
///
/// assert!(is_sealed_text(&format!("{SEALED_TEXT_PREFIX}AAAA")));
/// assert!(!is_sealed_text("a plain reply"));
/// ```
#[must_use]
pub fn is_sealed_text(text: &str) -> bool {
    text.starts_with(SEALED_TEXT_PREFIX)
}

/// Seals evidence bodies of one live run.
///
/// The attempt ID is bound to every sealed body (as associated data), so a body cannot be moved
/// to another attempt without failing to open.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::evidence_sealer::{
///     EvidenceSealError, EvidenceSealerPort, SEALED_TEXT_PREFIX, is_sealed_text,
/// };
/// use luigi_core::primitives::ids::AttemptId;
///
/// /// A test sealer that only marks the text; a real one encrypts it.
/// struct MarkingSealer;
/// impl EvidenceSealerPort for MarkingSealer {
///     fn seal_text(&self, attempt_id: AttemptId, text: &str) -> Result<String, EvidenceSealError> {
///         Ok(format!("{SEALED_TEXT_PREFIX}{attempt_id}:{}", text.len()))
///     }
/// }
///
/// let attempt_id = AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1));
/// let sealed = MarkingSealer.seal_text(attempt_id, "reply")?;
/// assert!(is_sealed_text(&sealed));
/// # Ok::<(), EvidenceSealError>(())
/// ```
pub trait EvidenceSealerPort: Send + Sync {
    /// Seals one evidence body of an attempt and returns the text to store, starting with
    /// [`SEALED_TEXT_PREFIX`].
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceSealError`] when the body cannot be sealed; the caller then stores
    /// [`SEALING_FAILED_MARKER`] instead of the body.
    fn seal_text(&self, attempt_id: AttemptId, text: &str) -> Result<String, EvidenceSealError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MarkingSealer;

    impl EvidenceSealerPort for MarkingSealer {
        fn seal_text(
            &self,
            attempt_id: AttemptId,
            text: &str,
        ) -> Result<String, EvidenceSealError> {
            Ok(format!("{SEALED_TEXT_PREFIX}{attempt_id}:{}", text.len()))
        }
    }

    #[test]
    fn is_sealed_text_when_text_has_the_prefix_is_true() {
        // Arrange
        let attempt_id = AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1));

        // Act
        let sealed = MarkingSealer.seal_text(attempt_id, "reply").unwrap();

        // Assert
        assert!(is_sealed_text(&sealed));
        assert!(!is_sealed_text(SEALING_FAILED_MARKER));
    }

    #[test]
    fn evidence_seal_error_when_shown_names_the_reason_and_the_next_step() {
        // Arrange
        let error = EvidenceSealError {
            reason: "bad key".to_owned(),
        };

        // Act
        let message = error.to_string();

        // Assert
        assert!(message.contains("bad key"));
        assert!(message.contains("check the evidence key"));
    }
}
