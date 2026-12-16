//! The engine's evidence sealer for live runs (ADR-0061 j).
//!
//! [`EvidenceSealer`] implements the core's
//! [`EvidenceSealerPort`]: the engine hands it every evidence body of a live attempt after
//! judging and redaction, and stores the text it returns. That text is
//! [`SEALED_TEXT_PREFIX`] followed by the sealed bytes (see the [module docs](super)) in standard
//! base64 with padding. The associated data is the attempt ID's 26-character ULID text, so a
//! body moved to another attempt does not open. [`open_sealed_text`] reverses it for readers
//! that hold the key.

use base64::{Engine, engine::general_purpose::STANDARD};
use luigi_core::{
    ports::evidence_sealer::{EvidenceSealError, EvidenceSealerPort, SEALED_TEXT_PREFIX},
    primitives::ids::AttemptId,
};

use super::{EvidenceCipherError, EvidenceKey, RandomFill, open, seal_with};

/// Seals live evidence with one evidence key.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::evidence_sealer::{EvidenceSealerPort, is_sealed_text};
/// use luigi_core::primitives::ids::AttemptId;
/// use luigi_live::evidence_cipher::{EvidenceKey, EvidenceSealer, open_sealed_text};
///
/// let key = EvidenceKey::generate()?;
/// let key_copy = EvidenceKey::from_base64(key.to_base64().expose())?;
/// let sealer = EvidenceSealer::new(key);
/// let attempt_id = AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1));
/// let stored = sealer.seal_text(attempt_id, "the reply")?;
/// assert!(is_sealed_text(&stored));
/// assert_eq!(open_sealed_text(&[key_copy], attempt_id, &stored)?, "the reply");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct EvidenceSealer {
    key: EvidenceKey,
    fill: RandomFill,
}

impl EvidenceSealer {
    /// A sealer that uses `key` and the operating system's random source.
    #[must_use]
    pub fn new(key: EvidenceKey) -> Self {
        Self {
            key,
            fill: getrandom::fill,
        }
    }

    /// The ID of the key that seals, for the run record and for key rotation.
    #[must_use]
    pub const fn key_id(&self) -> super::KeyId {
        self.key.key_id()
    }
}

impl EvidenceSealerPort for EvidenceSealer {
    fn seal_text(&self, attempt_id: AttemptId, text: &str) -> Result<String, EvidenceSealError> {
        seal_with(
            self.fill,
            &self.key,
            text.as_bytes(),
            attempt_id.to_string().as_bytes(),
        )
        .map(|sealed| format!("{SEALED_TEXT_PREFIX}{}", STANDARD.encode(sealed)))
        .map_err(|error| EvidenceSealError {
            reason: error.to_string(),
        })
    }
}

/// Why a stored evidence text could not be opened.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpenSealedTextError {
    /// The text does not start with [`SEALED_TEXT_PREFIX`].
    #[error("the stored evidence is not sealed live evidence; open it as plain text")]
    NotSealed,
    /// The part after the prefix is not standard base64.
    #[error("the sealed evidence is damaged (not base64); it cannot be opened")]
    NotBase64,
    /// The sealed bytes do not open.
    #[error(transparent)]
    Cipher(#[from] EvidenceCipherError),
    /// The opened bytes are not UTF-8 text.
    #[error("the opened evidence is not UTF-8 text; it was not sealed by Luigi")]
    NotText,
}

/// Opens a stored evidence text of `attempt_id` with whichever of `keys` sealed it.
///
/// # Errors
///
/// Returns an [`OpenSealedTextError`] when the text is not sealed, damaged, sealed with an
/// unknown key, sealed for another attempt, or not text.
///
/// # Examples
///
/// See [`EvidenceSealer`].
pub fn open_sealed_text(
    keys: &[EvidenceKey],
    attempt_id: AttemptId,
    stored: &str,
) -> Result<String, OpenSealedTextError> {
    let encoded = stored
        .strip_prefix(SEALED_TEXT_PREFIX)
        .ok_or(OpenSealedTextError::NotSealed)?;
    let sealed = STANDARD
        .decode(encoded)
        .ok()
        .ok_or(OpenSealedTextError::NotBase64)?;
    let opened = open(keys, &sealed, attempt_id.to_string().as_bytes())?;
    String::from_utf8(opened)
        .ok()
        .ok_or(OpenSealedTextError::NotText)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence_cipher::{EVIDENCE_KEY_BYTES, seal};

    fn fixed_key(byte: u8) -> EvidenceKey {
        EvidenceKey::from_bytes([byte; EVIDENCE_KEY_BYTES])
    }

    fn attempt(low: u128) -> AttemptId {
        AttemptId::from_ulid(ulid::Ulid::from_parts(1, low))
    }

    #[test]
    fn seal_text_when_opened_for_the_same_attempt_returns_the_text() {
        // Arrange
        let sealer = EvidenceSealer::new(fixed_key(3));

        // Act
        let stored = sealer.seal_text(attempt(1), "reply with ünïcode").unwrap();

        // Assert
        assert!(stored.starts_with(SEALED_TEXT_PREFIX));
        assert!(!stored.contains("reply"));
        assert_eq!(sealer.key_id(), fixed_key(3).key_id());
        assert_eq!(
            open_sealed_text(&[fixed_key(3)], attempt(1), &stored).unwrap(),
            "reply with ünïcode"
        );
    }

    #[test]
    fn open_sealed_text_when_moved_to_another_attempt_fails_authentication() {
        // Arrange
        let stored = EvidenceSealer::new(fixed_key(3))
            .seal_text(attempt(1), "reply")
            .unwrap();

        // Act
        let error = open_sealed_text(&[fixed_key(3)], attempt(2), &stored).unwrap_err();

        // Assert
        assert_eq!(
            error,
            OpenSealedTextError::Cipher(EvidenceCipherError::Authentication)
        );
    }

    #[test]
    fn open_sealed_text_when_text_is_plain_damaged_or_binary_is_refused() {
        // Arrange
        let binary = seal(
            &fixed_key(3),
            &[0xff, 0xfe],
            attempt(1).to_string().as_bytes(),
        )
        .unwrap();
        let binary_text = format!("{SEALED_TEXT_PREFIX}{}", STANDARD.encode(binary));

        // Act and Assert
        assert_eq!(
            open_sealed_text(&[fixed_key(3)], attempt(1), "plain"),
            Err(OpenSealedTextError::NotSealed)
        );
        assert_eq!(
            open_sealed_text(
                &[fixed_key(3)],
                attempt(1),
                &format!("{SEALED_TEXT_PREFIX}*")
            ),
            Err(OpenSealedTextError::NotBase64)
        );
        assert_eq!(
            open_sealed_text(&[fixed_key(3)], attempt(1), &binary_text),
            Err(OpenSealedTextError::NotText)
        );
        assert!(OpenSealedTextError::NotText.to_string().contains("UTF-8"));
        assert!(
            OpenSealedTextError::NotSealed
                .to_string()
                .contains("plain text")
        );
        assert!(
            OpenSealedTextError::NotBase64
                .to_string()
                .contains("damaged")
        );
    }

    #[test]
    fn seal_text_when_randomness_fails_reports_it_without_the_text() {
        // Arrange
        let sealer = EvidenceSealer {
            key: fixed_key(3),
            fill: |_| Err(getrandom::Error::UNSUPPORTED),
        };

        // Act
        let error = sealer.seal_text(attempt(1), "secret reply").unwrap_err();

        // Assert
        assert!(!error.reason.contains("secret reply"));
        assert_ne!(error.reason, "");
    }
}
