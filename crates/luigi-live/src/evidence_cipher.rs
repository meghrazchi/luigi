//! Encryption of live evidence at rest (ADR-0061 j).
//!
//! Prompts, replies, tool-call traces and seeding responses of a live attempt are sealed with
//! XChaCha20-Poly1305 before they reach PostgreSQL. The attempt id is the associated data, so a
//! sealed value moved to another attempt does not open. A sealed value is:
//!
//! | Bytes | Content |
//! | --- | --- |
//! | 1 | format version, `1` |
//! | 8 | [`KeyId`] of the key that sealed it |
//! | 24 | random nonce |
//! | rest | ciphertext and 16-byte tag |
//!
//! [`open`] picks the key by id from a key list, so old keys can stay readable after rotation.

mod key;
mod sealer;

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};

use self::key::RandomFill;
pub use self::{
    key::{EVIDENCE_KEY_BYTES, EvidenceKey, EvidenceKeyError, KEY_ID_BYTES, KeyId},
    sealer::{EvidenceSealer, OpenSealedTextError, open_sealed_text},
};

/// The current sealed-format version.
pub const SEALED_FORMAT_VERSION: u8 = 1;

/// Length of the random nonce in bytes.
pub const NONCE_BYTES: usize = 24;

/// Length of the authentication tag in bytes.
pub const TAG_BYTES: usize = 16;

/// Bytes a sealed value adds in front of the ciphertext: version, key id and nonce.
pub const SEALED_HEADER_BYTES: usize = 1 + KEY_ID_BYTES + NONCE_BYTES;

/// Errors raised when evidence is sealed or opened. None contains plaintext or key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceCipherError {
    /// The value is shorter than the sealed format allows.
    #[error("the sealed evidence is truncated; the stored value is damaged and cannot be opened")]
    Truncated,
    /// The format version is not known to this Luigi.
    #[error(
        "the sealed evidence has format version {version}, which this Luigi does not know; \
         upgrade Luigi to read it"
    )]
    UnknownVersion {
        /// The version byte found.
        version: u8,
    },
    /// No configured key has this id.
    #[error(
        "the evidence was sealed with key {key_id}, which is not configured; add that key to \
         `LUIGI_EVIDENCE_KEY_REF` (keep old keys after a rotation)"
    )]
    UnknownKeyId {
        /// The key id found.
        key_id: KeyId,
    },
    /// The tag does not verify: the value was changed, or the associated data differs.
    #[error(
        "the sealed evidence failed authentication: it was changed or belongs to another attempt; \
         do not trust it"
    )]
    Authentication,
    /// Encryption failed (the plaintext is too long for the cipher).
    #[error("the evidence could not be encrypted; it is too long to seal in one value")]
    Encryption,
    /// The random nonce could not be created.
    #[error(transparent)]
    Key(#[from] EvidenceKeyError),
}

/// Seals `plaintext` with `key`, binding it to `associated_data` (the attempt id).
///
/// # Errors
///
/// Returns [`EvidenceCipherError::Key`] when the random source fails, or
/// [`EvidenceCipherError::Encryption`] for a plaintext too long for the cipher.
///
/// # Examples
///
/// ```
/// use luigi_live::evidence_cipher::{EvidenceKey, open, seal};
///
/// let key = EvidenceKey::generate().unwrap();
/// let sealed = seal(&key, b"reply text", b"attempt-01").unwrap();
/// assert_eq!(open(&[key], &sealed, b"attempt-01").unwrap(), b"reply text");
/// ```
pub fn seal(
    key: &EvidenceKey,
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, EvidenceCipherError> {
    seal_with(getrandom::fill, key, plaintext, associated_data)
}

fn seal_with(
    fill: RandomFill,
    key: &EvidenceKey,
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, EvidenceCipherError> {
    let mut nonce = [0_u8; NONCE_BYTES];
    fill(&mut nonce).map_err(key::randomness_error)?;
    cipher_for(key)
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: associated_data,
            },
        )
        .map(|ciphertext| {
            let mut sealed =
                Vec::with_capacity(ciphertext.len().saturating_add(SEALED_HEADER_BYTES));
            sealed.push(SEALED_FORMAT_VERSION);
            sealed.extend_from_slice(key.key_id().as_bytes());
            sealed.extend_from_slice(&nonce);
            sealed.extend_from_slice(&ciphertext);
            sealed
        })
        .map_err(encryption_error)
}

/// Opens a sealed value with whichever of `keys` has its key id.
///
/// # Errors
///
/// Returns [`EvidenceCipherError::Truncated`], [`EvidenceCipherError::UnknownVersion`],
/// [`EvidenceCipherError::UnknownKeyId`] or [`EvidenceCipherError::Authentication`].
///
/// # Examples
///
/// ```
/// use luigi_live::evidence_cipher::{EvidenceCipherError, EvidenceKey, open, seal};
///
/// let old_key = EvidenceKey::generate().unwrap();
/// let new_key = EvidenceKey::generate().unwrap();
/// let sealed = seal(&old_key, b"reply", b"attempt-01").unwrap();
/// let keys = [new_key, old_key];
/// assert_eq!(open(&keys, &sealed, b"attempt-01").unwrap(), b"reply");
/// assert_eq!(open(&keys, &sealed, b"attempt-02"), Err(EvidenceCipherError::Authentication));
/// ```
pub fn open(
    keys: &[EvidenceKey],
    sealed: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>, EvidenceCipherError> {
    let Some((&version, after_version)) = sealed.split_first() else {
        return Err(EvidenceCipherError::Truncated);
    };
    if version != SEALED_FORMAT_VERSION {
        return Err(EvidenceCipherError::UnknownVersion { version });
    }
    let Some((key_id_bytes, after_key_id)) = after_version.split_first_chunk::<KEY_ID_BYTES>()
    else {
        return Err(EvidenceCipherError::Truncated);
    };
    let Some((nonce, ciphertext)) = after_key_id.split_first_chunk::<NONCE_BYTES>() else {
        return Err(EvidenceCipherError::Truncated);
    };
    if ciphertext.len() < TAG_BYTES {
        return Err(EvidenceCipherError::Truncated);
    }
    let key_id = KeyId::from_bytes(*key_id_bytes);
    let Some(key) = keys.iter().find(|candidate| candidate.key_id() == key_id) else {
        return Err(EvidenceCipherError::UnknownKeyId { key_id });
    };
    cipher_for(key)
        .decrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad: associated_data,
            },
        )
        .map_err(authentication_error)
}

fn cipher_for(key: &EvidenceKey) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&(*key.bytes()).into())
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "used as a `map_err` function"
)]
const fn encryption_error(_error: chacha20poly1305::Error) -> EvidenceCipherError {
    EvidenceCipherError::Encryption
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "used as a `map_err` function"
)]
const fn authentication_error(_error: chacha20poly1305::Error) -> EvidenceCipherError {
    EvidenceCipherError::Authentication
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const ATTEMPT: &[u8] = b"01JATTEMPT";

    fn fixed_key(byte: u8) -> EvidenceKey {
        EvidenceKey::from_bytes([byte; EVIDENCE_KEY_BYTES])
    }

    #[test]
    fn seal_then_open_with_same_key_returns_plaintext() {
        let key = fixed_key(1);
        let sealed = seal(&key, b"canary reply", ATTEMPT).unwrap();
        assert_eq!(sealed[0], SEALED_FORMAT_VERSION);
        assert_eq!(&sealed[1..9], key.key_id().as_bytes());
        assert_eq!(sealed.len(), 1 + 8 + 24 + 12 + 16);
        assert_eq!(open(&[key], &sealed, ATTEMPT).unwrap(), b"canary reply");
    }

    #[test]
    fn seal_when_called_twice_uses_fresh_nonces() {
        let key = fixed_key(1);
        let first = seal(&key, b"same", ATTEMPT).unwrap();
        let second = seal(&key, b"same", ATTEMPT).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn open_with_tampered_byte_in_each_authenticated_region_is_rejected() {
        let key = fixed_key(2);
        let sealed = seal(&key, b"tool-call trace", ATTEMPT).unwrap();
        // Nonce (9..33), ciphertext (33..48) and tag (last 16 bytes).
        for index in [9, 20, 32, 33, 40, sealed.len() - 16, sealed.len() - 1] {
            let mut tampered = sealed.clone();
            tampered[index] ^= 0x01;
            assert_eq!(
                open(&[fixed_key(2)], &tampered, ATTEMPT),
                Err(EvidenceCipherError::Authentication),
                "byte {index}"
            );
        }
    }

    #[test]
    fn open_with_tampered_key_id_reports_unknown_key() {
        let key = fixed_key(3);
        let mut sealed = seal(&key, b"reply", ATTEMPT).unwrap();
        sealed[4] ^= 0xff;
        let error = open(&[key], &sealed, ATTEMPT).unwrap_err();
        assert!(matches!(error, EvidenceCipherError::UnknownKeyId { .. }));
        assert!(error.to_string().contains("LUIGI_EVIDENCE_KEY_REF"));
    }

    #[test]
    fn open_with_tampered_version_reports_unknown_version() {
        let key = fixed_key(3);
        let mut sealed = seal(&key, b"reply", ATTEMPT).unwrap();
        sealed[0] = 9;
        assert_eq!(
            open(&[key], &sealed, ATTEMPT),
            Err(EvidenceCipherError::UnknownVersion { version: 9 })
        );
    }

    #[test]
    fn open_with_other_key_reports_unknown_key_id() {
        let sealed = seal(&fixed_key(4), b"reply", ATTEMPT).unwrap();
        let error = open(&[fixed_key(5)], &sealed, ATTEMPT).unwrap_err();
        assert_eq!(
            error,
            EvidenceCipherError::UnknownKeyId {
                key_id: fixed_key(4).key_id()
            }
        );
    }

    #[test]
    fn open_with_other_associated_data_fails_authentication() {
        let sealed = seal(&fixed_key(6), b"reply", ATTEMPT).unwrap();
        let error = open(&[fixed_key(6)], &sealed, b"other-attempt").unwrap_err();
        assert_eq!(error, EvidenceCipherError::Authentication);
        assert!(error.to_string().contains("another attempt"));
    }

    #[test]
    fn open_with_truncated_input_reports_truncated() {
        let sealed = seal(&fixed_key(7), b"", ATTEMPT).unwrap();
        assert_eq!(sealed.len(), 1 + 8 + 24 + 16);
        for length in [0, 1, 5, 9, 20, 33, sealed.len() - 1] {
            assert_eq!(
                open(&[fixed_key(7)], &sealed[..length], ATTEMPT),
                Err(EvidenceCipherError::Truncated),
                "length {length}"
            );
        }
        assert_eq!(open(&[fixed_key(7)], &sealed, ATTEMPT).unwrap(), b"");
    }

    #[test]
    fn seal_with_failing_random_source_returns_key_error() {
        let error = seal_with(
            |_| Err(getrandom::Error::UNEXPECTED),
            &fixed_key(8),
            b"x",
            ATTEMPT,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            EvidenceCipherError::Key(EvidenceKeyError::Randomness { .. })
        ));
    }

    #[test]
    fn encryption_error_when_displayed_names_length() {
        let error = encryption_error(chacha20poly1305::Error);
        assert!(error.to_string().contains("too long"));
    }

    proptest! {
        #[test]
        fn seal_then_open_round_trips_any_plaintext(
            key_bytes in any::<[u8; 32]>(),
            plaintext in proptest::collection::vec(any::<u8>(), 0..2048),
            associated_data in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            let key = EvidenceKey::from_bytes(key_bytes);
            let sealed = seal(&key, &plaintext, &associated_data).unwrap();
            prop_assert_eq!(open(&[key], &sealed, &associated_data).unwrap(), plaintext);
        }
    }
}
