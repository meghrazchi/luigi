//! The OS credential store through `keyring-core`: macOS Keychain, Linux Secret Service.
//!
//! Luigi picks the platform store itself (ADR-0091) and sets it as the `keyring-core` default
//! once per process. [`OsKeychain`] asks for that store on every call, then reads or writes
//! through `keyring-core`, so tests run the same code against the in-memory mock store of
//! `keyring-core` and never touch the real keychain.

use std::sync::{Arc, LazyLock};

use keyring_core::{CredentialStore, api::CredentialStoreApi};

use super::{
    Credential,
    keychain::{KeychainError, KeychainStore, keychain_error_from},
};

/// Returns the credential store to use, or why there is none.
type StoreSource = fn() -> Result<Arc<CredentialStore>, KeychainError>;

/// The operating system's credential store.
///
/// # Examples
///
/// ```no_run
/// use luigi_live::secret::{KeychainStore, OsKeychain};
///
/// let credential = OsKeychain::new().read_password("luigi", "evidence-key");
/// ```
#[derive(Debug, Clone, Copy)]
pub struct OsKeychain {
    store_source: StoreSource,
}

impl Default for OsKeychain {
    fn default() -> Self {
        Self::new()
    }
}

impl OsKeychain {
    /// Uses the platform store: macOS Keychain or the Linux Secret Service.
    #[must_use]
    pub fn new() -> Self {
        Self {
            store_source: platform_store,
        }
    }
}

impl KeychainStore for OsKeychain {
    fn read_password(&self, service: &str, account: &str) -> Result<Credential, KeychainError> {
        let store = (self.store_source)()?;
        keyring_core::Entry::new_in_store(&store, service, account)
            .and_then(|entry| entry.get_password())
            .map(Credential::new)
            .map_err(owned_keychain_error)
    }

    fn store_password(
        &self,
        service: &str,
        account: &str,
        value: &Credential,
    ) -> Result<(), KeychainError> {
        let store = (self.store_source)()?;
        keyring_core::Entry::new_in_store(&store, service, account)
            .and_then(|entry| entry.set_password(value.expose()))
            .map_err(owned_keychain_error)
    }
}

/// The result of setting up the platform store, done once per process on first use.
static PLATFORM_STORE_STATUS: LazyLock<Result<(), KeychainError>> =
    LazyLock::new(|| install_default_store(new_platform_store));

/// Initializes the platform store (once per process) and returns it.
fn platform_store() -> Result<Arc<CredentialStore>, KeychainError> {
    PLATFORM_STORE_STATUS
        .clone()
        .and_then(initialized_default_store)
}

/// Builds a store and makes it the `keyring-core` default.
fn install_default_store(build_store: StoreSource) -> Result<(), KeychainError> {
    build_store().map(keyring_core::set_default_store)
}

/// Opens the macOS Keychain.
#[cfg(target_os = "macos")]
fn new_platform_store() -> Result<Arc<CredentialStore>, KeychainError> {
    shared_store(apple_native_keyring_store::keychain::Store::new())
}

/// Connects to the Linux Secret Service over zbus.
#[cfg(all(
    unix,
    not(any(target_os = "macos", target_os = "ios", target_os = "android"))
))]
fn new_platform_store() -> Result<Arc<CredentialStore>, KeychainError> {
    shared_store(zbus_secret_service_keyring_store::Store::new())
}

/// Other platforms (Windows is deferred, ADR-0028) have no supported store.
#[cfg(not(any(
    target_os = "macos",
    all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    )
)))]
fn new_platform_store() -> Result<Arc<CredentialStore>, KeychainError> {
    Err(KeychainError::NoStore)
}

/// Turns a newly built store, or why it could not be built, into the store `keyring-core` keeps.
///
/// Generic so tests cover both outcomes with the mock store; a CI runner has no Secret Service.
#[cfg_attr(
    not(any(
        target_os = "macos",
        all(
            unix,
            not(any(target_os = "macos", target_os = "ios", target_os = "android"))
        )
    )),
    allow(dead_code, reason = "only the macOS and Linux stores use it")
)]
fn shared_store<Store: CredentialStoreApi + Send + Sync + 'static>(
    built: keyring_core::Result<Arc<Store>>,
) -> Result<Arc<CredentialStore>, KeychainError> {
    match built {
        Ok(store) => Ok(store),
        Err(error) => Err(keychain_error_from(&error)),
    }
}

/// Returns the default store set during initialization.
fn initialized_default_store(_initialized: ()) -> Result<Arc<CredentialStore>, KeychainError> {
    keyring_core::get_default_store().ok_or(KeychainError::NoStore)
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "used as a `map_err` function"
)]
fn owned_keychain_error(error: keyring_core::Error) -> KeychainError {
    keychain_error_from(&error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::unnecessary_wraps, reason = "it is a `StoreSource`")]
    fn mock_store() -> Result<Arc<CredentialStore>, KeychainError> {
        let store: Arc<CredentialStore> = keyring_core::mock::Store::new().unwrap();
        Ok(store)
    }

    fn missing_store() -> Result<Arc<CredentialStore>, KeychainError> {
        Err(KeychainError::NoStore)
    }

    #[test]
    fn os_keychain_with_mock_store_writes_and_reads_through_keyring() {
        // The mock store keeps nothing between entries, so a read after a write finds nothing.
        let keychain = OsKeychain {
            store_source: mock_store,
        };
        let value = Credential::new("key".to_owned());
        assert_eq!(keychain.store_password("luigi", "bot", &value), Ok(()));
        let error = keychain.read_password("luigi", "bot").err().unwrap();
        assert_eq!(error, KeychainError::NotFound);
    }

    #[test]
    fn os_keychain_without_store_reports_no_store() {
        let keychain = OsKeychain {
            store_source: missing_store,
        };
        let value = Credential::new("key".to_owned());
        assert_eq!(
            keychain.store_password("luigi", "bot", &value),
            Err(KeychainError::NoStore)
        );
        assert_eq!(
            keychain.read_password("luigi", "bot").err(),
            Some(KeychainError::NoStore)
        );
    }

    #[test]
    fn platform_store_when_called_returns_store_or_reason() {
        // macOS has a keychain; a CI runner without a Secret Service session has none. Neither
        // case reads or writes an item.
        let error = platform_store().err();
        assert!(matches!(
            error,
            None | Some(KeychainError::Unavailable { .. } | KeychainError::NoStore)
        ));
    }

    #[test]
    fn initialized_default_store_when_called_matches_global_default() {
        // Initialize first, so a test running in parallel cannot change the default in between.
        let _status = platform_store();
        let result = initialized_default_store(());
        assert_eq!(result.is_ok(), keyring_core::get_default_store().is_some());
    }

    #[test]
    fn shared_store_for_each_outcome_returns_store_or_mapped_error() {
        assert!(shared_store(keyring_core::mock::Store::new()).is_ok());
        let failed: keyring_core::Result<Arc<keyring_core::mock::Store>> =
            Err(keyring_core::Error::NoEntry);
        assert_eq!(shared_store(failed).err(), Some(KeychainError::NotFound));
    }

    #[test]
    fn install_default_store_with_store_sets_it_as_default() {
        assert_eq!(install_default_store(mock_store), Ok(()));
        assert!(keyring_core::get_default_store().is_some());
    }

    #[test]
    fn install_default_store_without_store_reports_why() {
        assert_eq!(
            install_default_store(missing_store),
            Err(KeychainError::NoStore)
        );
    }

    #[test]
    fn os_keychain_new_when_built_uses_platform_store() {
        let keychain = OsKeychain::default();
        let expected: StoreSource = platform_store;
        assert!(std::ptr::fn_addr_eq(keychain.store_source, expected));
    }
}
