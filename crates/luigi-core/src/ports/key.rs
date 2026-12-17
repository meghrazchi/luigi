//! The evidence cipher hook for live-mode encryption at rest (ADR-0033).
//!
//! Live evidence is encrypted with a per-run data key wrapped by a KMS or Vault key. That
//! adapter comes later; this module defines only the seam: the sync [`EvidenceCipherPort`],
//! the [`SealedEvidence`] it produces and [`PlaintextSandboxCipher`], which stores sandbox
//! evidence as is (it is synthetic fixture data and stays searchable).

use std::fmt;

use crate::{execution::mode::ExecutionMode, primitives::ids::RunId};

/// How sealed evidence bytes are protected.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::key::SealScheme;
///
/// assert_eq!(SealScheme::Plaintext.as_str(), "plaintext");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SealScheme {
    /// Stored as is. Sandbox evidence only.
    Plaintext,
    /// Encrypted with the run's data key.
    Encrypted,
}

impl SealScheme {
    /// The lowercase name used in storage and messages.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::key::SealScheme;
    ///
    /// assert_eq!(SealScheme::Encrypted.as_str(), "encrypted");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plaintext => "plaintext",
            Self::Encrypted => "encrypted",
        }
    }
}

impl fmt::Display for SealScheme {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Errors from sealing or opening evidence. They never contain evidence bytes.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::mode::ExecutionMode;
/// use luigi_core::ports::key::{EvidenceCipherError, PlaintextSandboxCipher};
///
/// assert_eq!(
///     PlaintextSandboxCipher::for_mode(ExecutionMode::Live),
///     Err(EvidenceCipherError::PlaintextNotAllowedInLiveMode)
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceCipherError {
    /// Live evidence must be encrypted.
    #[error(
        "the plaintext evidence cipher is for sandbox runs only; live evidence must be encrypted \
         at rest (ADR-0033), so configure a key provider for live mode"
    )]
    PlaintextNotAllowedInLiveMode,
    /// The sealed evidence belongs to another run.
    #[error(
        "sealed evidence belongs to run {sealed_run_id}, not run {requested_run_id}; open it with \
         the run it was sealed for"
    )]
    RunMismatch {
        /// The run the caller asked for.
        requested_run_id: RunId,
        /// The run the evidence was sealed for.
        sealed_run_id: RunId,
    },
    /// This cipher cannot open evidence sealed with that scheme.
    #[error("this cipher cannot open `{scheme}` evidence; open it with the cipher that sealed it")]
    UnsupportedScheme {
        /// The scheme of the sealed evidence.
        scheme: SealScheme,
    },
    /// The run's data key is not available, for example because it expired and was shredded.
    #[error(
        "the evidence key is not available ({reason}); check the key provider (KMS or Vault), or \
         the retention policy if the key has expired"
    )]
    KeyUnavailable {
        /// Why the key is not available. Never contains evidence bytes.
        reason: String,
    },
}

/// Evidence bytes as stored, with the run they belong to and how they are protected.
///
/// `Debug` shows the byte count only, never the bytes.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::key::{SealScheme, SealedEvidence};
/// use luigi_core::primitives::ids::RunId;
///
/// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 2));
/// let sealed = SealedEvidence::new(run_id, SealScheme::Plaintext, b"secret".to_vec());
/// assert_eq!(sealed.sealed_bytes(), b"secret");
/// assert!(!format!("{sealed:?}").contains("secret"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SealedEvidence {
    run_id: RunId,
    scheme: SealScheme,
    sealed_bytes: Vec<u8>,
}

impl SealedEvidence {
    /// Wraps sealed bytes, for example when reading them back from storage.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::key::{SealScheme, SealedEvidence};
    /// use luigi_core::primitives::ids::RunId;
    ///
    /// let sealed = SealedEvidence::new(RunId::from_ulid(ulid::Ulid::nil()), SealScheme::Encrypted, vec![1]);
    /// assert_eq!(sealed.scheme(), SealScheme::Encrypted);
    /// ```
    #[must_use]
    pub const fn new(run_id: RunId, scheme: SealScheme, sealed_bytes: Vec<u8>) -> Self {
        Self {
            run_id,
            scheme,
            sealed_bytes,
        }
    }

    /// The run the evidence belongs to.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::key::{SealScheme, SealedEvidence};
    /// use luigi_core::primitives::ids::RunId;
    ///
    /// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(3, 4));
    /// assert_eq!(SealedEvidence::new(run_id, SealScheme::Plaintext, Vec::new()).run_id(), run_id);
    /// ```
    #[must_use]
    pub const fn run_id(&self) -> RunId {
        self.run_id
    }

    /// How the bytes are protected.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::key::{SealScheme, SealedEvidence};
    /// use luigi_core::primitives::ids::RunId;
    ///
    /// let sealed = SealedEvidence::new(RunId::from_ulid(ulid::Ulid::nil()), SealScheme::Plaintext, Vec::new());
    /// assert_eq!(sealed.scheme(), SealScheme::Plaintext);
    /// ```
    #[must_use]
    pub const fn scheme(&self) -> SealScheme {
        self.scheme
    }

    /// The bytes as stored.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::key::{SealScheme, SealedEvidence};
    /// use luigi_core::primitives::ids::RunId;
    ///
    /// let sealed = SealedEvidence::new(RunId::from_ulid(ulid::Ulid::nil()), SealScheme::Encrypted, vec![7]);
    /// assert_eq!(sealed.sealed_bytes(), &[7]);
    /// ```
    #[must_use]
    pub fn sealed_bytes(&self) -> &[u8] {
        &self.sealed_bytes
    }
}

impl fmt::Debug for SealedEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealedEvidence")
            .field("run_id", &self.run_id)
            .field("scheme", &self.scheme)
            .field("sealed_byte_count", &self.sealed_bytes.len())
            .finish()
    }
}

/// Seals evidence content before storage and opens it for people allowed to see it.
///
/// The port is sync because sealing is CPU work on bytes already in memory; a KMS adapter
/// unwraps the run's data key once, before the run starts. Implementations are `Send + Sync`
/// so one cipher serves parallel attempts (ADR-0047).
///
/// # Examples
///
/// ```
/// use luigi_core::execution::mode::ExecutionMode;
/// use luigi_core::ports::key::{EvidenceCipherPort, PlaintextSandboxCipher};
/// use luigi_core::primitives::ids::RunId;
///
/// let cipher = PlaintextSandboxCipher::for_mode(ExecutionMode::Sandbox)?;
/// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 1));
/// let sealed = cipher.seal(run_id, b"fixture output")?;
/// assert_eq!(cipher.open(run_id, &sealed)?, b"fixture output");
/// # Ok::<(), luigi_core::ports::key::EvidenceCipherError>(())
/// ```
pub trait EvidenceCipherPort: Send + Sync {
    /// Seals `plaintext` for `run_id`.
    ///
    /// # Errors
    ///
    /// Returns an [`EvidenceCipherError`] when the run's key is not available.
    fn seal(&self, run_id: RunId, plaintext: &[u8]) -> Result<SealedEvidence, EvidenceCipherError>;

    /// Opens evidence sealed for `run_id`.
    ///
    /// # Errors
    ///
    /// Returns an [`EvidenceCipherError`] when the evidence belongs to another run, uses a
    /// scheme this cipher cannot open, or the key is not available.
    fn open(&self, run_id: RunId, sealed: &SealedEvidence) -> Result<Vec<u8>, EvidenceCipherError>;
}

/// The no-op cipher for sandbox runs: evidence is stored as is.
///
/// It can only be built for [`ExecutionMode::Sandbox`], so live evidence is never stored
/// unencrypted by mistake.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::mode::ExecutionMode;
/// use luigi_core::ports::key::PlaintextSandboxCipher;
///
/// assert!(PlaintextSandboxCipher::for_mode(ExecutionMode::Sandbox).is_ok());
/// assert!(PlaintextSandboxCipher::for_mode(ExecutionMode::Live).is_err());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaintextSandboxCipher(());

impl PlaintextSandboxCipher {
    /// Creates the cipher for a run in `mode`.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceCipherError::PlaintextNotAllowedInLiveMode`] for live mode.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::mode::ExecutionMode;
    /// use luigi_core::ports::key::PlaintextSandboxCipher;
    ///
    /// assert!(PlaintextSandboxCipher::for_mode(ExecutionMode::default()).is_ok());
    /// ```
    pub const fn for_mode(mode: ExecutionMode) -> Result<Self, EvidenceCipherError> {
        match mode {
            ExecutionMode::Sandbox => Ok(Self(())),
            ExecutionMode::Live => Err(EvidenceCipherError::PlaintextNotAllowedInLiveMode),
        }
    }
}

impl EvidenceCipherPort for PlaintextSandboxCipher {
    fn seal(&self, run_id: RunId, plaintext: &[u8]) -> Result<SealedEvidence, EvidenceCipherError> {
        Ok(SealedEvidence::new(
            run_id,
            SealScheme::Plaintext,
            plaintext.to_vec(),
        ))
    }

    fn open(&self, run_id: RunId, sealed: &SealedEvidence) -> Result<Vec<u8>, EvidenceCipherError> {
        if sealed.run_id != run_id {
            return Err(EvidenceCipherError::RunMismatch {
                requested_run_id: run_id,
                sealed_run_id: sealed.run_id,
            });
        }
        match sealed.scheme {
            SealScheme::Plaintext => Ok(sealed.sealed_bytes.clone()),
            SealScheme::Encrypted => Err(EvidenceCipherError::UnsupportedScheme {
                scheme: sealed.scheme,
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

    fn sandbox_cipher() -> PlaintextSandboxCipher {
        PlaintextSandboxCipher::for_mode(ExecutionMode::Sandbox).unwrap()
    }

    #[test]
    fn seal_scheme_when_displayed_uses_lowercase_names() {
        // Arrange and Act
        let names = [SealScheme::Plaintext, SealScheme::Encrypted].map(|scheme| scheme.to_string());

        // Assert
        assert_eq!(names, ["plaintext", "encrypted"]);
    }

    #[test]
    fn plaintext_cipher_when_live_mode_is_refused_with_a_hint() {
        // Arrange and Act
        let error = PlaintextSandboxCipher::for_mode(ExecutionMode::Live).unwrap_err();

        // Assert
        assert_eq!(error, EvidenceCipherError::PlaintextNotAllowedInLiveMode);
        assert!(error.to_string().contains("configure a key provider"));
    }

    #[test]
    fn plaintext_cipher_when_sealed_then_opened_round_trips() {
        // Arrange
        let cipher = sandbox_cipher();

        // Act
        let sealed = cipher.seal(run(1), b"fixture").unwrap();
        let opened = cipher.open(run(1), &sealed).unwrap();

        // Assert
        assert_eq!(sealed.scheme(), SealScheme::Plaintext);
        assert_eq!(sealed.run_id(), run(1));
        assert_eq!(sealed.sealed_bytes(), b"fixture");
        assert_eq!(opened, b"fixture");
    }

    #[test]
    fn plaintext_cipher_open_when_run_differs_is_refused() {
        // Arrange
        let cipher = sandbox_cipher();
        let sealed = cipher.seal(run(1), b"fixture").unwrap();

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
        assert!(error.to_string().contains("the run it was sealed for"));
    }

    #[test]
    fn plaintext_cipher_open_when_evidence_is_encrypted_is_refused() {
        // Arrange
        let sealed = SealedEvidence::new(run(1), SealScheme::Encrypted, vec![1, 2]);

        // Act
        let error = sandbox_cipher().open(run(1), &sealed).unwrap_err();

        // Assert
        assert_eq!(
            error,
            EvidenceCipherError::UnsupportedScheme {
                scheme: SealScheme::Encrypted
            }
        );
        assert!(error.to_string().contains("`encrypted`"));
    }

    #[test]
    fn key_unavailable_when_displayed_names_reason_and_hint() {
        // Arrange
        let error = EvidenceCipherError::KeyUnavailable {
            reason: String::from("key shredded"),
        };

        // Act
        let message = error.to_string();

        // Assert
        assert!(message.contains("key shredded"));
        assert!(message.contains("retention policy"));
    }

    #[test]
    fn sealed_evidence_when_debugged_shows_byte_count_only() {
        // Arrange
        let sealed = SealedEvidence::new(run(1), SealScheme::Plaintext, b"password".to_vec());

        // Act
        let debug = format!("{sealed:?}");

        // Assert
        assert!(!debug.contains("password"));
        assert!(debug.contains("sealed_byte_count: 8"));
    }
}
