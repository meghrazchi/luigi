//! The contract suite for `EvidenceCipherPort`.
//!
//! The sandbox cipher, the test fake and the later KMS-backed adapter must all pass it, so
//! every adapter seals and opens alike (ADR-0033, ADR-0055).

use std::fmt;

use luigi_core::{
    ports::key::{EvidenceCipherError, EvidenceCipherPort},
    primitives::ids::RunId,
};

/// Content sealed by the suite. Synthetic, never real evidence.
const SAMPLE_EVIDENCE: &[u8] = b"contract sample evidence LUIGI-CANARY-00000000000000000000000000";

/// A broken cipher contract: which check failed and why.
///
/// # Examples
///
/// ```
/// use luigi_test_support::contracts::evidence_cipher::CipherContractViolation;
///
/// let violation = CipherContractViolation {
///     check: "round-trip",
///     detail: "opened bytes differ".to_owned(),
/// };
/// assert!(violation.to_string().contains("round-trip"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CipherContractViolation {
    /// The name of the failed check.
    pub check: &'static str,
    /// What went wrong.
    pub detail: String,
}

impl fmt::Display for CipherContractViolation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "evidence cipher contract violated by check `{}`: {}",
            self.check, self.detail
        )
    }
}

impl std::error::Error for CipherContractViolation {}

/// Builds a violation for a check whose operation failed.
fn failed(check: &'static str, error: &EvidenceCipherError) -> CipherContractViolation {
    CipherContractViolation {
        check,
        detail: error.to_string(),
    }
}

/// Builds a violation for a check whose operation succeeded but gave a wrong result.
fn wrong_result(check: &'static str, detail: &str) -> CipherContractViolation {
    CipherContractViolation {
        check,
        detail: detail.to_owned(),
    }
}

/// Runs the contract suite against `port`:
///
/// 1. `round-trip`: sealed evidence names its run and opens to the original bytes;
/// 2. `other-run-refused`: opening it for another run fails with `RunMismatch`.
///
/// # Errors
///
/// Returns the first [`CipherContractViolation`].
///
/// # Examples
///
/// ```
/// use luigi_test_support::contracts::evidence_cipher::check_evidence_cipher_contract;
/// use luigi_test_support::fakes::evidence_cipher::ReversibleTestCipher;
///
/// assert_eq!(check_evidence_cipher_contract(&ReversibleTestCipher::new()), Ok(()));
/// ```
pub fn check_evidence_cipher_contract(
    port: &dyn EvidenceCipherPort,
) -> Result<(), CipherContractViolation> {
    let sealed_run = RunId::from_ulid(ulid::Ulid::from_parts(1, 1));
    let other_run = RunId::from_ulid(ulid::Ulid::from_parts(2, 2));
    let sealed = port
        .seal(sealed_run, SAMPLE_EVIDENCE)
        .map_err(|error| failed("round-trip", &error))?;
    if sealed.run_id() != sealed_run {
        return Err(wrong_result(
            "round-trip",
            "sealed evidence names another run",
        ));
    }
    let opened = port
        .open(sealed_run, &sealed)
        .map_err(|error| failed("round-trip", &error))?;
    if opened != SAMPLE_EVIDENCE {
        return Err(wrong_result(
            "round-trip",
            "opened bytes differ from the sealed bytes",
        ));
    }
    match port.open(other_run, &sealed) {
        Err(EvidenceCipherError::RunMismatch { .. }) => Ok(()),
        Err(_) | Ok(_) => Err(wrong_result(
            "other-run-refused",
            "opening for another run did not fail with RunMismatch",
        )),
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::{
        execution::mode::ExecutionMode,
        ports::key::{PlaintextSandboxCipher, SealScheme, SealedEvidence},
    };

    use super::*;
    use crate::fakes::evidence_cipher::ReversibleTestCipher;

    /// Ways a test cipher can break the contract.
    #[derive(Clone, Copy)]
    enum Defect {
        WrongRunOnSeal,
        OpenFails,
        WrongBytes,
        OpensForAnyRun,
    }

    /// A deliberately broken cipher.
    struct BrokenCipher(Defect);

    impl EvidenceCipherPort for BrokenCipher {
        fn seal(
            &self,
            run_id: RunId,
            plaintext: &[u8],
        ) -> Result<SealedEvidence, EvidenceCipherError> {
            let named_run = match self.0 {
                Defect::WrongRunOnSeal => RunId::from_ulid(ulid::Ulid::nil()),
                Defect::OpenFails | Defect::WrongBytes | Defect::OpensForAnyRun => run_id,
            };
            Ok(SealedEvidence::new(
                named_run,
                SealScheme::Plaintext,
                plaintext.to_vec(),
            ))
        }

        fn open(
            &self,
            _run_id: RunId,
            sealed: &SealedEvidence,
        ) -> Result<Vec<u8>, EvidenceCipherError> {
            match self.0 {
                Defect::OpenFails => Err(EvidenceCipherError::KeyUnavailable {
                    reason: String::from("broken"),
                }),
                Defect::WrongBytes => Ok(Vec::new()),
                Defect::WrongRunOnSeal | Defect::OpensForAnyRun => {
                    Ok(sealed.sealed_bytes().to_vec())
                }
            }
        }
    }

    #[test]
    fn contract_when_run_against_real_and_fake_ciphers_passes() {
        // Arrange
        let sandbox = PlaintextSandboxCipher::for_mode(ExecutionMode::Sandbox).unwrap();

        // Act and Assert
        assert_eq!(check_evidence_cipher_contract(&sandbox), Ok(()));
        assert_eq!(
            check_evidence_cipher_contract(&ReversibleTestCipher::new()),
            Ok(())
        );
    }

    #[test]
    fn contract_when_cipher_breaks_names_the_failed_check() {
        // Arrange
        let cases: [(&dyn EvidenceCipherPort, &str); 5] = [
            (&ReversibleTestCipher::without_key(), "round-trip"),
            (&BrokenCipher(Defect::WrongRunOnSeal), "round-trip"),
            (&BrokenCipher(Defect::OpenFails), "round-trip"),
            (&BrokenCipher(Defect::WrongBytes), "round-trip"),
            (&BrokenCipher(Defect::OpensForAnyRun), "other-run-refused"),
        ];

        // Act and Assert
        for (port, expected_check) in cases {
            let violation = check_evidence_cipher_contract(port).unwrap_err();
            assert_eq!(violation.check, expected_check);
            assert!(violation.to_string().contains(expected_check));
        }
    }
}
