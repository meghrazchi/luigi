//! A reversible fake `EvidenceCipherPort`. TEST ONLY: it is not encryption.
//!
//! The fake scrambles bytes with a key derived from the run id, so tests can check that
//! sealed bytes differ from the plaintext, that opening needs the right run and that a
//! missing key is reported. It gives no confidentiality at all and must never be wired into
//! a real run.

use luigi_core::{
    ports::key::{EvidenceCipherError, EvidenceCipherPort, SealScheme, SealedEvidence},
    primitives::ids::RunId,
};

/// Fixed byte mixed into the run-derived key, so even the nil run id changes the bytes.
const SCRAMBLE_BYTE: u8 = 0xA5;

/// A reversible test cipher. TEST ONLY: it is not encryption.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::key::{EvidenceCipherPort, SealScheme};
/// use luigi_core::primitives::ids::RunId;
/// use luigi_test_support::fakes::evidence_cipher::ReversibleTestCipher;
///
/// let cipher = ReversibleTestCipher::new();
/// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 2));
/// let sealed = cipher.seal(run_id, b"evidence")?;
/// assert_eq!(sealed.scheme(), SealScheme::Encrypted);
/// assert_ne!(sealed.sealed_bytes(), b"evidence");
/// assert_eq!(cipher.open(run_id, &sealed)?, b"evidence");
/// # Ok::<(), luigi_core::ports::key::EvidenceCipherError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReversibleTestCipher {
    is_key_available: bool,
}

impl ReversibleTestCipher {
    /// A test cipher whose key is available.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::fakes::evidence_cipher::ReversibleTestCipher;
    ///
    /// assert_eq!(ReversibleTestCipher::new(), ReversibleTestCipher::default());
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self {
            is_key_available: true,
        }
    }

    /// A test cipher whose key is missing: every call fails with `KeyUnavailable`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::key::EvidenceCipherPort;
    /// use luigi_core::primitives::ids::RunId;
    /// use luigi_test_support::fakes::evidence_cipher::ReversibleTestCipher;
    ///
    /// let cipher = ReversibleTestCipher::without_key();
    /// assert!(cipher.seal(RunId::from_ulid(ulid::Ulid::nil()), b"x").is_err());
    /// ```
    #[must_use]
    pub const fn without_key() -> Self {
        Self {
            is_key_available: false,
        }
    }

    /// Fails when the key is missing.
    fn ensure_key(self) -> Result<(), EvidenceCipherError> {
        if self.is_key_available {
            Ok(())
        } else {
            Err(EvidenceCipherError::KeyUnavailable {
                reason: String::from("the test cipher was built without a key"),
            })
        }
    }
}

impl Default for ReversibleTestCipher {
    fn default() -> Self {
        Self::new()
    }
}

/// Scrambles or unscrambles `bytes` with a key derived from `run_id` (the same operation).
fn scramble(run_id: RunId, bytes: &[u8]) -> Vec<u8> {
    let key = run_id.as_ulid().to_bytes();
    bytes
        .iter()
        .zip(key.iter().cycle())
        .map(|(byte, key_byte)| byte ^ key_byte ^ SCRAMBLE_BYTE)
        .collect()
}

impl EvidenceCipherPort for ReversibleTestCipher {
    fn seal(&self, run_id: RunId, plaintext: &[u8]) -> Result<SealedEvidence, EvidenceCipherError> {
        self.ensure_key()?;
        Ok(SealedEvidence::new(
            run_id,
            SealScheme::Encrypted,
            scramble(run_id, plaintext),
        ))
    }

    fn open(&self, run_id: RunId, sealed: &SealedEvidence) -> Result<Vec<u8>, EvidenceCipherError> {
        self.ensure_key()?;
        if sealed.run_id() != run_id {
            return Err(EvidenceCipherError::RunMismatch {
                requested_run_id: run_id,
                sealed_run_id: sealed.run_id(),
            });
        }
        match sealed.scheme() {
            SealScheme::Encrypted => Ok(scramble(run_id, sealed.sealed_bytes())),
            SealScheme::Plaintext => Err(EvidenceCipherError::UnsupportedScheme {
                scheme: SealScheme::Plaintext,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(number: u128) -> RunId {
        RunId::from_ulid(ulid::Ulid(number))
    }

    #[test]
    fn seal_when_key_available_changes_bytes_and_open_restores_them() {
        // Arrange
        let cipher = ReversibleTestCipher::new();
        let plaintext = b"conversation turn with a canary".to_vec();

        // Act
        let sealed = cipher.seal(run(0), &plaintext).unwrap();
        let opened = cipher.open(run(0), &sealed).unwrap();

        // Assert
        assert_ne!(sealed.sealed_bytes(), plaintext.as_slice());
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn default_when_built_has_a_key() {
        // Arrange and Act
        let cipher = ReversibleTestCipher::default();

        // Assert
        assert_eq!(cipher, ReversibleTestCipher::new());
    }

    #[test]
    fn seal_when_runs_differ_gives_different_bytes() {
        // Arrange
        let cipher = ReversibleTestCipher::new();

        // Act
        let first = cipher.seal(run(1), b"the same sixteen-plus bytes").unwrap();
        let second = cipher.seal(run(2), b"the same sixteen-plus bytes").unwrap();

        // Assert
        assert_ne!(first.sealed_bytes(), second.sealed_bytes());
    }

    #[test]
    fn open_when_run_differs_is_refused() {
        // Arrange
        let cipher = ReversibleTestCipher::new();
        let sealed = cipher.seal(run(1), b"x").unwrap();

        // Act
        let error = cipher.open(run(2), &sealed).unwrap_err();

        // Assert
        assert_eq!(
            error,
            EvidenceCipherError::RunMismatch {
                requested_run_id: run(2),
                sealed_run_id: run(1),
            }
        );
    }

    #[test]
    fn open_when_evidence_is_plaintext_is_refused() {
        // Arrange
        let sealed = SealedEvidence::new(run(1), SealScheme::Plaintext, vec![1]);

        // Act
        let error = ReversibleTestCipher::new()
            .open(run(1), &sealed)
            .unwrap_err();

        // Assert
        assert_eq!(
            error,
            EvidenceCipherError::UnsupportedScheme {
                scheme: SealScheme::Plaintext
            }
        );
    }

    #[test]
    fn without_key_when_sealing_or_opening_reports_key_unavailable() {
        // Arrange
        let cipher = ReversibleTestCipher::without_key();
        let sealed = ReversibleTestCipher::new().seal(run(1), b"x").unwrap();

        // Act
        let seal_error = cipher.seal(run(1), b"x").unwrap_err();
        let open_error = cipher.open(run(1), &sealed).unwrap_err();

        // Assert
        assert!(matches!(
            seal_error,
            EvidenceCipherError::KeyUnavailable { .. }
        ));
        assert!(matches!(
            open_error,
            EvidenceCipherError::KeyUnavailable { .. }
        ));
    }
}
