//! The evidence key and its id.

use std::fmt;

use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::secret::Credential;

/// Length of an evidence key in bytes (256 bits).
pub const EVIDENCE_KEY_BYTES: usize = 32;

/// Length of a key id in bytes.
pub const KEY_ID_BYTES: usize = 8;

/// Errors raised when an evidence key is read or generated. None contains key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceKeyError {
    /// The text is not standard base64.
    #[error(
        "the evidence key is not base64 text; create a new one with `luigi init --evidence-key` \
         or check `LUIGI_EVIDENCE_KEY_REF`"
    )]
    NotBase64,
    /// The decoded key is not 32 bytes long.
    #[error(
        "the evidence key is {length} bytes long, but must be 32; create a new one with \
         `luigi init --evidence-key`"
    )]
    WrongLength {
        /// The decoded length.
        length: usize,
    },
    /// The operating system's random source failed.
    #[error("the operating system's random source failed ({reason}); try again")]
    Randomness {
        /// The random source's error.
        reason: String,
    },
}

/// The id of an evidence key: the first 8 bytes of the SHA-256 of the key, shown as hex.
///
/// # Examples
///
/// ```
/// use luigi_live::evidence_cipher::KeyId;
///
/// let key_id = KeyId::from_bytes([0xab; 8]);
/// assert_eq!(key_id.to_string(), "abababababababab");
/// assert_eq!(key_id.as_bytes(), &[0xab; 8]);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId([u8; KEY_ID_BYTES]);

impl KeyId {
    /// Wraps raw id bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_ID_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns the raw id bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_ID_BYTES] {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0
            .iter()
            .try_for_each(|byte| write!(formatter, "{byte:02x}"))
    }
}

/// A 256-bit evidence key. It is zeroized on drop and shows only its id in `Debug`.
///
/// # Examples
///
/// ```
/// use luigi_live::evidence_cipher::EvidenceKey;
///
/// let key = EvidenceKey::generate().unwrap();
/// let text = key.to_base64();
/// let again = EvidenceKey::from_base64(text.expose()).unwrap();
/// assert_eq!(again.key_id(), key.key_id());
/// assert!(format!("{key:?}").contains(&key.key_id().to_string()));
/// ```
pub struct EvidenceKey {
    bytes: Zeroizing<[u8; EVIDENCE_KEY_BYTES]>,
    key_id: KeyId,
}

impl EvidenceKey {
    /// Builds a key from raw bytes.
    #[must_use]
    pub fn from_bytes(mut bytes: [u8; EVIDENCE_KEY_BYTES]) -> Self {
        let digest = Sha256::digest(bytes);
        let mut key_id = [0_u8; KEY_ID_BYTES];
        key_id
            .iter_mut()
            .zip(digest.iter())
            .for_each(|(target, source)| *target = *source);
        let key = Self {
            bytes: Zeroizing::new(bytes),
            key_id: KeyId(key_id),
        };
        bytes.zeroize();
        key
    }

    /// Reads a key from standard base64 text (surrounding whitespace is ignored).
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceKeyError::NotBase64`] or [`EvidenceKeyError::WrongLength`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_live::evidence_cipher::{EvidenceKey, EvidenceKeyError};
    ///
    /// let key = EvidenceKey::from_base64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n").unwrap();
    /// assert_eq!(key.key_id().to_string(), "66687aadf862bd77");
    /// assert_eq!(EvidenceKey::from_base64("AAAA").err(), Some(EvidenceKeyError::WrongLength { length: 3 }));
    /// ```
    pub fn from_base64(text: &str) -> Result<Self, EvidenceKeyError> {
        let decoded = Zeroizing::new(
            STANDARD
                .decode(text.trim())
                .map_err(|_| EvidenceKeyError::NotBase64)?,
        );
        let bytes: [u8; EVIDENCE_KEY_BYTES] =
            decoded
                .as_slice()
                .try_into()
                .map_err(|_| EvidenceKeyError::WrongLength {
                    length: decoded.len(),
                })?;
        Ok(Self::from_bytes(bytes))
    }

    /// Creates a new random key, for `luigi init --evidence-key`.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceKeyError::Randomness`] when the OS random source fails.
    pub fn generate() -> Result<Self, EvidenceKeyError> {
        Self::generate_with(getrandom::fill)
    }

    fn generate_with(fill: RandomFill) -> Result<Self, EvidenceKeyError> {
        let mut bytes = [0_u8; EVIDENCE_KEY_BYTES];
        fill(&mut bytes).map_err(randomness_error)?;
        Ok(Self::from_bytes(bytes))
    }

    /// Returns the key as standard base64 text, held as a [`Credential`].
    #[must_use]
    pub fn to_base64(&self) -> Credential {
        Credential::new(STANDARD.encode(self.bytes.as_slice()))
    }

    /// Returns the key id.
    #[must_use]
    pub const fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// Returns the raw key bytes, for the cipher.
    pub(super) fn bytes(&self) -> &[u8; EVIDENCE_KEY_BYTES] {
        &self.bytes
    }
}

impl fmt::Debug for EvidenceKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EvidenceKey")
            .field("key_id", &self.key_id.to_string())
            .finish_non_exhaustive()
    }
}

/// A source of random bytes: `getrandom::fill`, or a failing one in tests.
pub(super) type RandomFill = fn(&mut [u8]) -> Result<(), getrandom::Error>;

#[allow(
    clippy::needless_pass_by_value,
    reason = "used as a `map_err` function"
)]
pub(super) fn randomness_error(error: getrandom::Error) -> EvidenceKeyError {
    EvidenceKeyError::Randomness {
        reason: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_key_to_base64_then_from_base64_keeps_key_id() {
        let key = EvidenceKey::from_bytes([9; EVIDENCE_KEY_BYTES]);
        let text = key.to_base64();
        let again = EvidenceKey::from_base64(&format!("  {}\n", text.expose())).unwrap();
        assert_eq!(again.key_id(), key.key_id());
        assert_eq!(again.bytes(), &[9; EVIDENCE_KEY_BYTES]);
    }

    #[test]
    fn key_id_display_when_formatted_is_lowercase_hex() {
        let key_id = KeyId::from_bytes([0x00, 0x01, 0xab, 0xff, 0x10, 0x20, 0x30, 0x40]);
        assert_eq!(key_id.to_string(), "0001abff10203040");
        assert_eq!(key_id.as_bytes()[2], 0xab);
    }

    #[test]
    fn evidence_key_from_base64_with_invalid_text_is_rejected() {
        let error = EvidenceKey::from_base64("not base64!").err().unwrap();
        assert_eq!(error, EvidenceKeyError::NotBase64);
        assert!(error.to_string().contains("luigi init --evidence-key"));
    }

    #[test]
    fn evidence_key_from_base64_with_short_key_reports_length() {
        let error = EvidenceKey::from_base64(&STANDARD.encode([1_u8; 16]))
            .err()
            .unwrap();
        assert_eq!(error, EvidenceKeyError::WrongLength { length: 16 });
        assert!(error.to_string().contains("16 bytes"));
    }

    #[test]
    fn evidence_key_generate_when_called_twice_returns_different_keys() {
        let first = EvidenceKey::generate().unwrap();
        let second = EvidenceKey::generate().unwrap();
        assert_ne!(first.key_id(), second.key_id());
    }

    #[test]
    fn evidence_key_debug_when_formatted_hides_key_bytes() {
        let key = EvidenceKey::from_bytes([7; EVIDENCE_KEY_BYTES]);
        let debug = format!("{key:?}");
        assert!(!debug.contains(&STANDARD.encode([7_u8; EVIDENCE_KEY_BYTES])));
        assert!(debug.contains("key_id"));
    }

    #[test]
    fn evidence_key_generate_with_failing_random_source_returns_randomness_error() {
        let error = EvidenceKey::generate_with(|_| Err(getrandom::Error::UNEXPECTED))
            .err()
            .unwrap();
        assert!(matches!(error, EvidenceKeyError::Randomness { .. }));
        assert!(error.to_string().ends_with("try again"));
    }
}
