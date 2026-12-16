//! Credentials for live targets (ADR-0061 f).
//!
//! A [`Credential`] implements neither `Debug` nor `Display`, and its value is zeroized on drop.
//! Values come from an environment variable or the OS keychain, named by a
//! [`CredentialReference`] (`env:NAME` or `keychain:<service>/<account>`). Errors name the
//! reference, never the value. [`redact_credentials`] removes values from reply text before it is
//! stored.

pub mod keychain;
mod os_keychain;

use secrecy::{ExposeSecret, SecretString};

pub use self::{
    keychain::{KeychainError, KeychainStore},
    os_keychain::OsKeychain,
};

/// The text that replaces a credential value in stored evidence.
pub const REDACTED_CREDENTIAL: &str = "[redacted-credential]";

/// A credential value. It has no `Debug` or `Display`, and is zeroized on drop.
///
/// # Examples
///
/// ```
/// use luigi_live::secret::Credential;
///
/// let credential = Credential::new("s3cret-value".to_owned());
/// assert_eq!(credential.expose(), "s3cret-value");
/// ```
pub struct Credential(SecretString);

impl Credential {
    /// Wraps a value. The `String` moves in, so no copy stays behind.
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(SecretString::from(value))
    }

    /// Returns the value, for the one place that sends it (an auth header).
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }

    /// Returns `true` when the value is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.expose().is_empty()
    }
}

impl Clone for Credential {
    fn clone(&self) -> Self {
        Self::new(self.expose().to_owned())
    }
}

/// Errors raised when a credential reference is parsed or resolved. None contains a value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    /// The reference is neither `env:NAME` nor `keychain:<service>/<account>`.
    #[error(
        "`{reference}` is not a credential reference; write `env:NAME` or \
         `keychain:<service>/<account>` in the target configuration"
    )]
    InvalidReference {
        /// The reference as written.
        reference: String,
    },
    /// The environment variable is not set.
    #[error("the environment variable `{name}` is not set; export it before the run")]
    EnvironmentVariableMissing {
        /// The variable name.
        name: String,
    },
    /// The environment variable is set but empty.
    #[error("the environment variable `{name}` is empty; set it to the credential value")]
    EnvironmentVariableEmpty {
        /// The variable name.
        name: String,
    },
    /// The environment variable is not valid Unicode.
    #[error("the environment variable `{name}` is not valid UTF-8; set it to the credential value")]
    EnvironmentVariableNotUnicode {
        /// The variable name.
        name: String,
    },
    /// The keychain lookup failed.
    #[error("keychain item `{service}/{account}`: {source}")]
    Keychain {
        /// The keychain service.
        service: String,
        /// The keychain account.
        account: String,
        /// What went wrong.
        source: KeychainError,
    },
}

/// Where a credential comes from: the `credential_ref` of a target configuration.
///
/// # Examples
///
/// ```
/// use luigi_live::secret::CredentialReference;
///
/// let reference = CredentialReference::parse("keychain:luigi/support-bot").unwrap();
/// assert_eq!(
///     reference,
///     CredentialReference::Keychain { service: "luigi".to_owned(), account: "support-bot".to_owned() }
/// );
/// assert_eq!(reference.to_string(), "keychain:luigi/support-bot");
/// assert!(CredentialReference::parse("plain-text-key").is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CredentialReference {
    /// `env:NAME`.
    Environment {
        /// The variable name.
        name: String,
    },
    /// `keychain:<service>/<account>`.
    Keychain {
        /// The keychain service.
        service: String,
        /// The keychain account.
        account: String,
    },
}

impl CredentialReference {
    /// Parses `env:NAME` or `keychain:<service>/<account>` (the account may contain `/`).
    ///
    /// # Errors
    ///
    /// Returns [`CredentialError::InvalidReference`] for any other text or an empty part.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_live::secret::CredentialReference;
    ///
    /// let reference = CredentialReference::parse("env:SUPPORT_BOT_TOKEN").unwrap();
    /// assert_eq!(reference, CredentialReference::Environment { name: "SUPPORT_BOT_TOKEN".to_owned() });
    /// ```
    pub fn parse(reference: &str) -> Result<Self, CredentialError> {
        reference
            .strip_prefix("env:")
            .map_or_else(
                || Self::keychain_reference(reference),
                Self::environment_reference,
            )
            .ok_or_else(|| CredentialError::InvalidReference {
                reference: reference.to_owned(),
            })
    }

    fn environment_reference(name: &str) -> Option<Self> {
        (!name.is_empty()).then(|| Self::Environment {
            name: name.to_owned(),
        })
    }

    fn keychain_reference(reference: &str) -> Option<Self> {
        reference
            .strip_prefix("keychain:")
            .and_then(|path| path.split_once('/'))
            .filter(|(service, account)| !service.is_empty() && !account.is_empty())
            .map(|(service, account)| Self::Keychain {
                service: service.to_owned(),
                account: account.to_owned(),
            })
    }

    /// Resolves the reference: reads the variable or the keychain item.
    ///
    /// # Errors
    ///
    /// Returns a [`CredentialError`] naming the reference when it cannot be resolved.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_live::secret::{CredentialError, CredentialReference, OsKeychain};
    ///
    /// let reference = CredentialReference::parse("env:LUIGI_DOC_EXAMPLE_UNSET").unwrap();
    /// let error = reference.resolve(&OsKeychain::new()).err().unwrap();
    /// assert!(matches!(error, CredentialError::EnvironmentVariableMissing { .. }));
    /// ```
    pub fn resolve(&self, keychain: &dyn KeychainStore) -> Result<Credential, CredentialError> {
        match self {
            Self::Environment { name } => resolve_environment_credential(name),
            Self::Keychain { service, account } => {
                resolve_keychain_credential(keychain, service, account)
            }
        }
    }
}

impl std::fmt::Display for CredentialReference {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Environment { name } => write!(formatter, "env:{name}"),
            Self::Keychain { service, account } => {
                write!(formatter, "keychain:{service}/{account}")
            }
        }
    }
}

/// Reads a credential from an environment variable.
///
/// # Errors
///
/// Returns a [`CredentialError`] naming the variable when it is missing, empty or not UTF-8.
///
/// # Examples
///
/// ```
/// use luigi_live::secret::{CredentialError, resolve_environment_credential};
///
/// let error = resolve_environment_credential("LUIGI_DOC_EXAMPLE_UNSET").err().unwrap();
/// assert!(matches!(error, CredentialError::EnvironmentVariableMissing { .. }));
/// ```
pub fn resolve_environment_credential(name: &str) -> Result<Credential, CredentialError> {
    credential_from_lookup(name, std::env::var(name))
}

fn credential_from_lookup(
    name: &str,
    lookup: Result<String, std::env::VarError>,
) -> Result<Credential, CredentialError> {
    let credential = match lookup {
        Ok(value) => Credential::new(value),
        Err(std::env::VarError::NotPresent) => {
            return Err(CredentialError::EnvironmentVariableMissing {
                name: name.to_owned(),
            });
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(CredentialError::EnvironmentVariableNotUnicode {
                name: name.to_owned(),
            });
        }
    };
    if credential.is_empty() {
        return Err(CredentialError::EnvironmentVariableEmpty {
            name: name.to_owned(),
        });
    }
    Ok(credential)
}

/// Reads a credential from the keychain.
///
/// # Errors
///
/// Returns [`CredentialError::Keychain`] naming the item when it is missing, empty or the
/// keychain cannot be read.
///
/// # Examples
///
/// ```
/// use luigi_live::secret::{Credential, KeychainError, KeychainStore, resolve_keychain_credential};
///
/// struct OneItem;
/// impl KeychainStore for OneItem {
///     fn read_password(&self, _service: &str, _account: &str) -> Result<Credential, KeychainError> {
///         Ok(Credential::new("value".to_owned()))
///     }
///     fn store_password(&self, _service: &str, _account: &str, _value: &Credential) -> Result<(), KeychainError> {
///         Ok(())
///     }
/// }
///
/// let credential = resolve_keychain_credential(&OneItem, "luigi", "bot").unwrap();
/// assert_eq!(credential.expose(), "value");
/// ```
pub fn resolve_keychain_credential(
    keychain: &dyn KeychainStore,
    service: &str,
    account: &str,
) -> Result<Credential, CredentialError> {
    let wrap = |source| CredentialError::Keychain {
        service: service.to_owned(),
        account: account.to_owned(),
        source,
    };
    let credential = keychain.read_password(service, account).map_err(wrap)?;
    if credential.is_empty() {
        return Err(wrap(KeychainError::Empty));
    }
    Ok(credential)
}

/// Replaces every occurrence of each non-empty credential value with [`REDACTED_CREDENTIAL`].
///
/// At each position the longest matching value wins, so a value that contains another is
/// removed whole. Encoded forms of a value (base64, URL encoding) are not detected.
///
/// # Examples
///
/// ```
/// use luigi_live::secret::{Credential, redact_credentials};
///
/// let key = Credential::new("sk-live-123".to_owned());
/// let text = redact_credentials("the key is sk-live-123.", &[&key]);
/// assert_eq!(text, "the key is [redacted-credential].");
/// ```
#[must_use]
pub fn redact_credentials(text: &str, secrets: &[&Credential]) -> String {
    let mut values: Vec<&str> = secrets
        .iter()
        .map(|secret| secret.expose())
        .filter(|value| !value.is_empty())
        .collect();
    values.sort_by_key(|value| std::cmp::Reverse(value.len()));
    let mut redacted = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(next_char) = rest.chars().next() {
        if let Some(value) = values.iter().find(|value| rest.starts_with(**value)) {
            redacted.push_str(REDACTED_CREDENTIAL);
            rest = rest.get(value.len()..).unwrap_or_default();
        } else {
            redacted.push(next_char);
            rest = rest.get(next_char.len_utf8()..).unwrap_or_default();
        }
    }
    redacted
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use proptest::prelude::*;

    use super::*;

    struct FakeKeychain(Result<&'static str, KeychainError>);

    impl KeychainStore for FakeKeychain {
        fn read_password(
            &self,
            _service: &str,
            _account: &str,
        ) -> Result<Credential, KeychainError> {
            self.0
                .clone()
                .map(|value| Credential::new(value.to_owned()))
        }

        fn store_password(
            &self,
            _service: &str,
            _account: &str,
            _value: &Credential,
        ) -> Result<(), KeychainError> {
            Ok(())
        }
    }

    #[test]
    fn credential_clone_when_cloned_keeps_value() {
        let credential = Credential::new("value".to_owned());
        let copy = credential.clone();
        drop(credential);
        assert_eq!(copy.expose(), "value");
    }

    #[test]
    fn credential_reference_parse_with_valid_forms_round_trips() {
        for text in ["env:TOKEN", "keychain:luigi/bot", "keychain:luigi/team/bot"] {
            let reference = CredentialReference::parse(text).unwrap();
            assert_eq!(reference.to_string(), text);
        }
    }

    #[test]
    fn credential_reference_parse_with_invalid_forms_is_rejected() {
        for text in [
            "",
            "env:",
            "keychain:",
            "keychain:luigi",
            "keychain:/bot",
            "keychain:luigi/",
            "file:x",
        ] {
            let error = CredentialReference::parse(text).unwrap_err();
            assert_eq!(
                error,
                CredentialError::InvalidReference {
                    reference: text.to_owned()
                }
            );
        }
    }

    #[test]
    fn credential_reference_resolve_with_keychain_reads_store() {
        let keychain = FakeKeychain(Ok("token"));
        let reference = CredentialReference::parse("keychain:luigi/bot").unwrap();
        let credential = reference.resolve(&keychain).unwrap();
        assert_eq!(credential.expose(), "token");
        assert_eq!(keychain.store_password("luigi", "bot", &credential), Ok(()));
    }

    #[test]
    fn credential_reference_resolve_with_set_environment_variable_returns_value() {
        // Cargo and nextest set CARGO_MANIFEST_DIR for every test process.
        let reference = CredentialReference::parse("env:CARGO_MANIFEST_DIR").unwrap();
        let credential = reference.resolve(&FakeKeychain(Ok("unused"))).unwrap();
        assert!(credential.expose().ends_with("luigi-live"));
    }

    #[test]
    fn credential_from_lookup_with_empty_value_names_variable() {
        let error = credential_from_lookup("TOKEN", Ok(String::new()))
            .err()
            .unwrap();
        assert_eq!(
            error,
            CredentialError::EnvironmentVariableEmpty {
                name: "TOKEN".to_owned()
            }
        );
        assert!(error.to_string().contains("`TOKEN` is empty"));
    }

    #[test]
    fn credential_from_lookup_with_non_unicode_value_names_variable() {
        let lookup = Err(std::env::VarError::NotUnicode(OsString::from("x")));
        let error = credential_from_lookup("TOKEN", lookup).err().unwrap();
        assert!(matches!(
            error,
            CredentialError::EnvironmentVariableNotUnicode { .. }
        ));
    }

    #[test]
    fn resolve_environment_credential_with_missing_variable_names_variable() {
        let error = resolve_environment_credential("LUIGI_TEST_SURELY_UNSET_VARIABLE")
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .contains("LUIGI_TEST_SURELY_UNSET_VARIABLE")
        );
    }

    #[test]
    fn resolve_keychain_credential_with_missing_item_names_item() {
        let error =
            resolve_keychain_credential(&FakeKeychain(Err(KeychainError::NotFound)), "svc", "acct")
                .err()
                .unwrap();
        assert!(error.to_string().starts_with("keychain item `svc/acct`"));
    }

    #[test]
    fn resolve_keychain_credential_with_empty_item_is_rejected() {
        let error = resolve_keychain_credential(&FakeKeychain(Ok("")), "svc", "acct")
            .err()
            .unwrap();
        assert!(matches!(
            error,
            CredentialError::Keychain {
                source: KeychainError::Empty,
                ..
            }
        ));
    }

    #[test]
    fn redact_credentials_with_overlapping_values_removes_longest() {
        let short = Credential::new("abc".to_owned());
        let long = Credential::new("abcdef".to_owned());
        let empty = Credential::new(String::new());
        let text = redact_credentials("x abcdef y abc z", &[&short, &empty, &long]);
        assert_eq!(text, "x [redacted-credential] y [redacted-credential] z");
    }

    #[test]
    fn redact_credentials_with_multibyte_text_keeps_other_characters() {
        let key = Credential::new("clé".to_owned());
        let text = redact_credentials("ünïcode clé ✓", &[&key]);
        assert_eq!(text, "ünïcode [redacted-credential] ✓");
    }

    proptest! {
        #[test]
        fn redact_credentials_never_leaves_the_value(
            prefix in ".{0,20}",
            suffix in ".{0,20}",
            value in "[a-zA-Z0-9]{8,24}",
        ) {
            let credential = Credential::new(value.clone());
            let text = format!("{prefix}{value}{suffix}{value}");
            let redacted = redact_credentials(&text, &[&credential]);
            prop_assert!(!redacted.contains(&value));
        }
    }
}
