//! Evidence keys: creating one, loading the key a live run seals with, and the keys readers open
//! sealed evidence with (ADR-0061 j).
//!
//! - A key is 32 random bytes, stored as standard base64 in the OS keychain under service
//!   [`EVIDENCE_KEY_SERVICE`] and account `evidence-key-<key id>` by `luigi init --evidence-key`.
//! - A live run seals with the key that [`EVIDENCE_KEY_REF_VARIABLE`] names: `env:NAME` (a
//!   variable holding the base64 key) or `keychain:<service>/<account>`. Without it the dry run
//!   refuses.
//! - Readers try the key of [`EVIDENCE_KEY_REF_VARIABLE`] and every key of
//!   [`EVIDENCE_KEY_REFS_VARIABLE`] (comma-separated references), so evidence sealed before a key
//!   rotation still opens. Each sealed text names its key, so the right one is found.
//!
//! Keys never reach logs, audit records or output: only the key id is shown.

use luigi_core::live::credential::{CredentialReference, CredentialReferenceError};
use luigi_live::{
    evidence_cipher::{EvidenceKey, EvidenceKeyError},
    secret::{CredentialError, KeychainError, KeychainStore, resolve_credential_in},
};
use schemars::JsonSchema;
use serde::Serialize;

use super::error::LiveError;
use crate::setup::Environment;

/// The variable that names the key live runs seal with.
pub const EVIDENCE_KEY_REF_VARIABLE: &str = "LUIGI_EVIDENCE_KEY_REF";

/// The variable that names older keys readers also try, comma-separated.
pub const EVIDENCE_KEY_REFS_VARIABLE: &str = "LUIGI_EVIDENCE_KEY_REFS";

/// The keychain service of the keys `luigi init --evidence-key` creates.
pub const EVIDENCE_KEY_SERVICE: &str = "luigi";

/// The start of the keychain account of a created key; the key id follows.
pub const EVIDENCE_KEY_ACCOUNT_PREFIX: &str = "evidence-key-";

/// Why an evidence key reference could not be loaded. It never contains the key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceKeyRefError {
    /// The reference is not `env:NAME` or `keychain:<service>/<account>`.
    #[error("the evidence key reference `{reference}` is invalid: {source}")]
    InvalidReference {
        /// The reference.
        reference: String,
        /// Why.
        #[source]
        source: CredentialReferenceError,
    },
    /// The reference does not resolve.
    #[error("the evidence key `{reference}` cannot be read: {source}")]
    Unresolved {
        /// The reference.
        reference: String,
        /// Why.
        #[source]
        source: CredentialError,
    },
    /// The value is not an evidence key.
    #[error(
        "the evidence key `{reference}` is not a 32-byte base64 key ({source}); create one \
         with `luigi init --evidence-key`"
    )]
    NotAKey {
        /// The reference.
        reference: String,
        /// Why.
        #[source]
        source: EvidenceKeyError,
    },
}

/// Loads the key a reference names.
///
/// # Errors
///
/// [`EvidenceKeyRefError`] when the reference is invalid, does not resolve, or does not hold a
/// key.
///
/// # Examples
///
/// ```
/// use luigi_app::live::evidence_keys::load_evidence_key;
/// use luigi_live::secret::OsKeychain;
///
/// let environment = |name: &str| {
///     (name == "KEY").then(|| "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned())
/// };
/// let key = load_evidence_key("env:KEY", &OsKeychain::new(), &environment)?;
/// assert_eq!(key.key_id().to_string(), "66687aadf862bd77");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn load_evidence_key(
    reference: &str,
    keychain: &dyn KeychainStore,
    environment: Environment<'_>,
) -> Result<EvidenceKey, EvidenceKeyRefError> {
    let shown = reference.trim().to_owned();
    let parsed: CredentialReference =
        shown
            .parse()
            .map_err(|source| EvidenceKeyRefError::InvalidReference {
                reference: shown.clone(),
                source,
            })?;
    let value = resolve_credential_in(&parsed, keychain, environment).map_err(|source| {
        EvidenceKeyRefError::Unresolved {
            reference: shown.clone(),
            source,
        }
    })?;
    EvidenceKey::from_base64(value.expose()).map_err(|source| EvidenceKeyRefError::NotAKey {
        reference: shown,
        source,
    })
}

/// Loads the key a live run seals with, from [`EVIDENCE_KEY_REF_VARIABLE`].
///
/// # Errors
///
/// [`LiveError::EvidenceKeyMissing`] when the variable is not set, and
/// [`LiveError::EvidenceKey`] when the key cannot be loaded.
///
/// # Examples
///
/// ```
/// use luigi_app::live::{error::LiveError, evidence_keys::run_evidence_key};
/// use luigi_live::secret::OsKeychain;
///
/// let missing = run_evidence_key(&|_| None, &OsKeychain::new());
/// assert!(matches!(missing, Err(LiveError::EvidenceKeyMissing)));
/// ```
pub fn run_evidence_key(
    environment: Environment<'_>,
    keychain: &dyn KeychainStore,
) -> Result<EvidenceKey, LiveError> {
    let reference = environment(EVIDENCE_KEY_REF_VARIABLE)
        .filter(|value| !value.trim().is_empty())
        .ok_or(LiveError::EvidenceKeyMissing)?;
    load_evidence_key(&reference, keychain, environment).map_err(LiveError::EvidenceKey)
}

/// The keys a reader opens sealed evidence with, and the references that did not load.
#[derive(Debug, Default)]
pub struct EvidenceKeyRing {
    /// The loaded keys.
    pub keys: Vec<EvidenceKey>,
    /// Why each failed reference did not load.
    pub problems: Vec<String>,
}

impl EvidenceKeyRing {
    /// No keys: sealed evidence stays sealed.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(luigi_app::live::evidence_keys::EvidenceKeyRing::none().keys.is_empty());
    /// ```
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Loads the key of [`EVIDENCE_KEY_REF_VARIABLE`] and the keys of
    /// [`EVIDENCE_KEY_REFS_VARIABLE`]. A reference that does not load is listed in
    /// [`Self::problems`] and the others are still used.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::live::evidence_keys::EvidenceKeyRing;
    /// use luigi_live::secret::OsKeychain;
    ///
    /// let environment = |name: &str| (name == "LUIGI_EVIDENCE_KEY_REFS").then(|| "env:UNSET, ".to_owned());
    /// let ring = EvidenceKeyRing::load(&environment, &OsKeychain::new());
    /// assert!(ring.keys.is_empty());
    /// assert_eq!(ring.problems.len(), 1);
    /// ```
    #[must_use]
    pub fn load(environment: Environment<'_>, keychain: &dyn KeychainStore) -> Self {
        let current = environment(EVIDENCE_KEY_REF_VARIABLE).unwrap_or_default();
        let older = environment(EVIDENCE_KEY_REFS_VARIABLE).unwrap_or_default();
        let mut ring = Self::default();
        for reference in std::iter::once(current.as_str()).chain(older.split(',')) {
            if reference.trim().is_empty() {
                continue;
            }
            match load_evidence_key(reference, keychain, environment) {
                Ok(key) => ring.keys.push(key),
                Err(error) => ring.problems.push(error.to_string()),
            }
        }
        ring
    }
}

/// A key `luigi init --evidence-key` created.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct CreatedEvidenceKey {
    /// The key id, which sealed evidence records.
    pub key_id: String,
    /// The reference to put in [`EVIDENCE_KEY_REF_VARIABLE`].
    pub reference: String,
}

/// Why a key could not be created.
#[derive(Debug, thiserror::Error)]
pub enum CreateEvidenceKeyError {
    /// The OS random source failed.
    #[error("{0}")]
    Generate(#[source] EvidenceKeyError),
    /// The keychain refused the key.
    #[error("the evidence key cannot be stored in the OS keychain: {0}")]
    Store(#[source] KeychainError),
}

/// Creates a key and stores it in the keychain; only its id and reference are returned.
///
/// # Errors
///
/// [`CreateEvidenceKeyError`] when no key can be made or stored.
///
/// # Examples
///
/// See the tests; the real keychain is not used in examples.
pub fn create_evidence_key(
    keychain: &dyn KeychainStore,
) -> Result<CreatedEvidenceKey, CreateEvidenceKeyError> {
    // One chain, so a failed generation and a failed store leave by the same path.
    EvidenceKey::generate()
        .map_err(CreateEvidenceKeyError::Generate)
        .and_then(|key| {
            let account = format!("{EVIDENCE_KEY_ACCOUNT_PREFIX}{}", key.key_id());
            keychain
                .store_password(EVIDENCE_KEY_SERVICE, &account, &key.to_base64())
                .map_err(CreateEvidenceKeyError::Store)?;
            Ok(CreatedEvidenceKey {
                key_id: key.key_id().to_string(),
                reference: format!("keychain:{EVIDENCE_KEY_SERVICE}/{account}"),
            })
        })
}

#[cfg(test)]
mod tests {
    use luigi_test_support::fakes::keychain::MemoryKeychain;

    use super::*;

    const ZERO_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[test]
    fn create_evidence_key_when_stored_loads_back_by_its_reference() {
        // Arrange
        let keychain = MemoryKeychain::default();

        // Act
        let created = create_evidence_key(&keychain).unwrap();
        let loaded = load_evidence_key(&created.reference, &keychain, &|_| None).unwrap();

        // Assert
        assert_eq!(loaded.key_id().to_string(), created.key_id);
        assert!(
            created
                .reference
                .starts_with("keychain:luigi/evidence-key-")
        );
    }

    #[test]
    fn create_evidence_key_when_the_keychain_refuses_reports_it() {
        let error = create_evidence_key(&MemoryKeychain::refusing()).unwrap_err();
        assert!(matches!(error, CreateEvidenceKeyError::Store(_)));
        assert!(error.to_string().contains("OS keychain"));
    }

    #[test]
    fn load_evidence_key_when_the_reference_is_bad_names_the_problem_without_a_value() {
        // Arrange
        let environment = |name: &str| (name == "SHORT").then(|| "AAAA".to_owned());
        let keychain = MemoryKeychain::default();

        // Act
        let invalid = load_evidence_key("vault:key", &keychain, &environment).unwrap_err();
        let unresolved = load_evidence_key("env:UNSET", &keychain, &environment).unwrap_err();
        let short = load_evidence_key("env:SHORT", &keychain, &environment).unwrap_err();

        // Assert
        assert!(matches!(
            invalid,
            EvidenceKeyRefError::InvalidReference { .. }
        ));
        assert!(matches!(unresolved, EvidenceKeyRefError::Unresolved { .. }));
        assert!(matches!(short, EvidenceKeyRefError::NotAKey { .. }));
        assert!(!short.to_string().contains("AAAA"));
    }

    #[test]
    fn run_evidence_key_when_the_variable_is_set_loads_it_or_reports_the_problem() {
        // Arrange
        let keychain = MemoryKeychain::default();
        let variables = [(EVIDENCE_KEY_REF_VARIABLE, "env:KEY"), ("KEY", ZERO_KEY)];
        let good = |name: &str| {
            variables
                .iter()
                .find(|(variable, _)| *variable == name)
                .map(|(_, value)| (*value).to_owned())
        };
        let bad = |name: &str| (name == EVIDENCE_KEY_REF_VARIABLE).then(|| "env:UNSET".to_owned());
        let blank = |name: &str| (name == EVIDENCE_KEY_REF_VARIABLE).then(|| " ".to_owned());

        // Act / Assert
        assert_eq!(
            run_evidence_key(&good, &keychain)
                .unwrap()
                .key_id()
                .to_string(),
            "66687aadf862bd77"
        );
        assert!(matches!(
            run_evidence_key(&bad, &keychain),
            Err(LiveError::EvidenceKey(_))
        ));
        assert!(matches!(
            run_evidence_key(&blank, &keychain),
            Err(LiveError::EvidenceKeyMissing)
        ));
    }

    #[test]
    fn load_when_current_and_older_keys_are_named_loads_each_and_lists_problems() {
        // Arrange
        let keychain = MemoryKeychain::default();
        let created = create_evidence_key(&keychain).unwrap();
        let older = format!("{}, env:UNSET,,", created.reference);
        let environment = move |name: &str| match name {
            EVIDENCE_KEY_REF_VARIABLE => Some("env:KEY".to_owned()),
            EVIDENCE_KEY_REFS_VARIABLE => Some(older.clone()),
            "KEY" => Some(ZERO_KEY.to_owned()),
            _ => None,
        };

        // Act
        let ring = EvidenceKeyRing::load(&environment, &keychain);

        // Assert
        assert_eq!(ring.keys.len(), 2);
        assert_eq!(ring.problems.len(), 1);
        assert!(EvidenceKeyRing::none().keys.is_empty());
    }
}
