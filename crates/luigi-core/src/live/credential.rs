//! Credential references (ADR-0061 f).
//!
//! A target configuration names where a credential lives, never the credential itself:
//! `env:NAME` for an environment variable, or `keychain:<service>/<account>` for the operating
//! system's keychain. The service may itself contain `/`; the account is the text after the
//! last `/`. Resolving a reference to its value is the live adapter's job, and the value never
//! enters the core.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

/// The prefix of an environment-variable reference.
const ENVIRONMENT_PREFIX: &str = "env:";
/// The prefix of a keychain reference.
const KEYCHAIN_PREFIX: &str = "keychain:";

/// Why a credential reference was refused. Each message says what to write instead.
///
/// # Examples
///
/// ```
/// use luigi_core::live::credential::{CredentialReference, CredentialReferenceError};
///
/// let error = "sk-live-123".parse::<CredentialReference>().unwrap_err();
/// assert!(matches!(error, CredentialReferenceError::UnknownKind { .. }));
/// assert!(!error.to_string().contains("sk-live-123"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredentialReferenceError {
    /// The text starts with neither `env:` nor `keychain:`. The text is not echoed, because it
    /// may be a pasted secret.
    #[error(
        "a credential reference must start with env: or keychain:, such as env:SUPPORT_BOT_TOKEN \
         or keychain:luigi/support-bot/test-a; never put the credential itself in the file"
    )]
    UnknownKind {
        /// The length of the refused text, in characters.
        length: usize,
    },
    /// The environment variable name is not `[A-Z_][A-Z0-9_]*`.
    #[error(
        "environment variable name {name:?} is invalid; use upper-case letters, digits and \
         underscores, not starting with a digit"
    )]
    InvalidEnvironmentName {
        /// The refused name.
        name: String,
    },
    /// The keychain reference is not `<service>/<account>` with both parts non-empty.
    #[error(
        "keychain reference {reference:?} must be keychain:<service>/<account> with a non-empty \
         service and account and no control characters"
    )]
    InvalidKeychainReference {
        /// The refused reference, without the `keychain:` prefix.
        reference: String,
    },
}

/// Where a credential lives. It holds no secret.
///
/// # Examples
///
/// ```
/// use luigi_core::live::credential::CredentialReference;
///
/// let reference: CredentialReference = "keychain:luigi/support-bot/test-a".parse()?;
/// assert_eq!(
///     reference,
///     CredentialReference::Keychain {
///         service: "luigi/support-bot".to_owned(),
///         account: "test-a".to_owned(),
///     }
/// );
/// assert_eq!(reference.to_string(), "keychain:luigi/support-bot/test-a");
/// # Ok::<(), luigi_core::live::credential::CredentialReferenceError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum CredentialReference {
    /// An environment variable, `env:NAME`.
    Environment {
        /// The variable name, matching `[A-Z_][A-Z0-9_]*`.
        variable_name: String,
    },
    /// An entry in the operating system's keychain, `keychain:<service>/<account>`.
    Keychain {
        /// The keychain service, which may contain `/`.
        service: String,
        /// The keychain account: the text after the last `/`.
        account: String,
    },
}

/// Whether a name matches `[A-Z_][A-Z0-9_]*`.
fn is_environment_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_uppercase() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

impl fmt::Display for CredentialReference {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Environment { variable_name } => {
                write!(formatter, "{ENVIRONMENT_PREFIX}{variable_name}")
            }
            Self::Keychain { service, account } => {
                write!(formatter, "{KEYCHAIN_PREFIX}{service}/{account}")
            }
        }
    }
}

impl FromStr for CredentialReference {
    type Err = CredentialReferenceError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if let Some(name) = text.strip_prefix(ENVIRONMENT_PREFIX) {
            return if is_environment_name(name) {
                Ok(Self::Environment {
                    variable_name: name.to_owned(),
                })
            } else {
                Err(CredentialReferenceError::InvalidEnvironmentName {
                    name: name.to_owned(),
                })
            };
        }
        if let Some(reference) = text.strip_prefix(KEYCHAIN_PREFIX) {
            let invalid = || CredentialReferenceError::InvalidKeychainReference {
                reference: reference.to_owned(),
            };
            if reference.chars().any(char::is_control) {
                return Err(invalid());
            }
            let (service, account) = reference.rsplit_once('/').ok_or_else(invalid)?;
            if service.trim().is_empty() || account.trim().is_empty() {
                return Err(invalid());
            }
            return Ok(Self::Keychain {
                service: service.to_owned(),
                account: account.to_owned(),
            });
        }
        Err(CredentialReferenceError::UnknownKind {
            length: text.chars().count(),
        })
    }
}

impl TryFrom<String> for CredentialReference {
    type Error = CredentialReferenceError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<CredentialReference> for String {
    fn from(reference: CredentialReference) -> Self {
        reference.to_string()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn parse_when_environment_reference_is_valid_returns_the_name() {
        let parsed: CredentialReference = "env:SUPPORT_BOT_TOKEN_2".parse().unwrap();

        assert_eq!(
            parsed,
            CredentialReference::Environment {
                variable_name: "SUPPORT_BOT_TOKEN_2".to_owned()
            }
        );
        assert_eq!(parsed.to_string(), "env:SUPPORT_BOT_TOKEN_2");
        assert!("env:_PRIVATE".parse::<CredentialReference>().is_ok());
    }

    #[test]
    fn parse_when_environment_name_is_invalid_returns_error() {
        for name in ["", "1TOKEN", "token", "TOKEN-A", "TOKEN A"] {
            let error = format!("env:{name}")
                .parse::<CredentialReference>()
                .unwrap_err();

            assert_eq!(
                error,
                CredentialReferenceError::InvalidEnvironmentName {
                    name: name.to_owned()
                }
            );
            assert!(error.to_string().contains("upper-case"));
        }
    }

    #[test]
    fn parse_when_keychain_reference_is_invalid_returns_error() {
        for reference in [
            "",
            "service",
            "/account",
            "service/",
            " /account",
            "a/\u{0}b",
        ] {
            let error = format!("keychain:{reference}")
                .parse::<CredentialReference>()
                .unwrap_err();

            assert!(
                matches!(
                    error,
                    CredentialReferenceError::InvalidKeychainReference { .. }
                ),
                "{reference:?}"
            );
            assert!(error.to_string().contains("keychain:<service>/<account>"));
        }
    }

    #[test]
    fn parse_when_kind_is_unknown_never_echoes_the_text() {
        let error = "Bearer abc.def".parse::<CredentialReference>().unwrap_err();

        assert_eq!(error, CredentialReferenceError::UnknownKind { length: 14 });
        assert!(!error.to_string().contains("abc.def"));
    }

    #[test]
    fn credential_reference_when_serialized_round_trips_as_text() {
        let reference: CredentialReference = "keychain:luigi/bot/a".parse().unwrap();

        let json = serde_json::to_string(&reference).unwrap();

        assert_eq!(json, "\"keychain:luigi/bot/a\"");
        assert_eq!(
            serde_json::from_str::<CredentialReference>(&json).unwrap(),
            reference
        );
        assert!(serde_json::from_str::<CredentialReference>("\"plain\"").is_err());
        assert_eq!(String::from(reference), "keychain:luigi/bot/a");
    }

    proptest! {
        #[test]
        fn credential_reference_when_valid_round_trips(
            name in "[A-Z_][A-Z0-9_]{0,20}",
            service in "[a-z][a-z/-]{0,12}[a-z]",
            account in "[a-z0-9-]{1,10}",
        ) {
            let environment = format!("env:{name}");
            let keychain = format!("keychain:{service}/{account}");

            let parsed_environment: CredentialReference = environment.parse().unwrap();
            let parsed_keychain: CredentialReference = keychain.parse().unwrap();

            prop_assert_eq!(parsed_environment.to_string(), environment);
            prop_assert_eq!(parsed_keychain.to_string(), keychain);
        }

        #[test]
        fn credential_reference_when_parsing_any_text_never_panics(text in "\\PC{0,40}") {
            let _result = text.parse::<CredentialReference>();
        }
    }
}
