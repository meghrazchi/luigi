//! The keychain port: reading and storing credentials in the OS credential store.
//!
//! [`OsKeychain`](super::OsKeychain) is the real store (`keyring-core`: macOS Keychain, Linux Secret
//! Service); tests use a fake. Calls block, so async callers run them with
//! `tokio::task::spawn_blocking`.

use super::Credential;

/// Errors of a keychain store. None contains a stored value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeychainError {
    /// No item exists for the service and account.
    #[error(
        "no such item; create it (for example with `luigi init --evidence-key`) or fix the \
         `keychain:<service>/<account>` reference"
    )]
    NotFound,
    /// The item exists but is empty.
    #[error("the item is empty; store the credential value in it")]
    Empty,
    /// The credential store cannot be reached or is locked.
    #[error(
        "the OS credential store is not available ({reason}); unlock it, or on Linux start a \
         Secret Service provider such as GNOME Keyring, or use an `env:` reference"
    )]
    Unavailable {
        /// The platform's reason.
        reason: String,
    },
    /// No credential store was set up for this platform.
    #[error(
        "this platform has no supported credential store; use an `env:` reference, or run on \
         macOS or on Linux with a Secret Service provider"
    )]
    NoStore,
    /// The item cannot be read or written as text.
    #[error("the item cannot be used ({reason}); store the credential again as plain text")]
    Unusable {
        /// What went wrong, without the stored value.
        reason: String,
    },
}

/// A credential store keyed by service and account.
///
/// # Examples
///
/// ```
/// use std::{collections::BTreeMap, sync::Mutex};
/// use luigi_live::secret::{Credential, KeychainError, KeychainStore};
///
/// #[derive(Default)]
/// struct MemoryKeychain(Mutex<BTreeMap<(String, String), String>>);
///
/// impl KeychainStore for MemoryKeychain {
///     fn read_password(&self, service: &str, account: &str) -> Result<Credential, KeychainError> {
///         let items = self.0.lock().map_err(|_| KeychainError::NotFound)?;
///         items
///             .get(&(service.to_owned(), account.to_owned()))
///             .map(|value| Credential::new(value.clone()))
///             .ok_or(KeychainError::NotFound)
///     }
///     fn store_password(&self, service: &str, account: &str, value: &Credential) -> Result<(), KeychainError> {
///         let mut items = self.0.lock().map_err(|_| KeychainError::NotFound)?;
///         items.insert((service.to_owned(), account.to_owned()), value.expose().to_owned());
///         Ok(())
///     }
/// }
///
/// let keychain = MemoryKeychain::default();
/// keychain.store_password("luigi", "evidence-key", &Credential::new("k".to_owned())).unwrap();
/// assert_eq!(keychain.read_password("luigi", "evidence-key").unwrap().expose(), "k");
/// ```
pub trait KeychainStore: Send + Sync {
    /// Reads the item's value.
    ///
    /// # Errors
    ///
    /// Returns a [`KeychainError`] when the item is missing or the store fails.
    fn read_password(&self, service: &str, account: &str) -> Result<Credential, KeychainError>;

    /// Creates or replaces the item's value.
    ///
    /// # Errors
    ///
    /// Returns a [`KeychainError`] when the store fails.
    fn store_password(
        &self,
        service: &str,
        account: &str,
        value: &Credential,
    ) -> Result<(), KeychainError>;
}

/// Maps a `keyring-core` error to a [`KeychainError`] without the stored bytes some variants carry.
pub(super) fn keychain_error_from(error: &keyring_core::Error) -> KeychainError {
    match error {
        keyring_core::Error::NoEntry => KeychainError::NotFound,
        keyring_core::Error::PlatformFailure(_)
        | keyring_core::Error::NoStorageAccess(_)
        | keyring_core::Error::NoDefaultStore => KeychainError::Unavailable {
            reason: error.to_string(),
        },
        keyring_core::Error::BadEncoding(_) | keyring_core::Error::BadDataFormat(..) => {
            KeychainError::Unusable {
                reason: "the stored value is not UTF-8 text".to_owned(),
            }
        }
        _ => KeychainError::Unusable {
            reason: error.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keychain_error_from_for_each_variant_maps_without_stored_bytes() {
        let platform = || -> Box<dyn std::error::Error + Send + Sync> {
            Box::new(std::io::Error::other("locked"))
        };
        let cases = [
            (keyring_core::Error::NoEntry, KeychainError::NotFound),
            (
                keyring_core::Error::NoDefaultStore,
                KeychainError::Unavailable {
                    reason: keyring_core::Error::NoDefaultStore.to_string(),
                },
            ),
            (
                keyring_core::Error::BadEncoding(b"hidden-secret".to_vec()),
                KeychainError::Unusable {
                    reason: "the stored value is not UTF-8 text".to_owned(),
                },
            ),
            (
                keyring_core::Error::BadDataFormat(b"hidden-secret".to_vec(), platform()),
                KeychainError::Unusable {
                    reason: "the stored value is not UTF-8 text".to_owned(),
                },
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(keychain_error_from(&error), expected);
        }
        assert!(matches!(
            keychain_error_from(&keyring_core::Error::PlatformFailure(platform())),
            KeychainError::Unavailable { .. }
        ));
        assert!(matches!(
            keychain_error_from(&keyring_core::Error::NoStorageAccess(platform())),
            KeychainError::Unavailable { .. }
        ));
        let too_long = keychain_error_from(&keyring_core::Error::TooLong("account".to_owned(), 8));
        assert!(matches!(too_long, KeychainError::Unusable { .. }));
        assert!(!too_long.to_string().contains("hidden-secret"));
    }
}
