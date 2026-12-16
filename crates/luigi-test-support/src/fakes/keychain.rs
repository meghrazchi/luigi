//! An in-memory keychain for tests, so no test reads or writes the real OS keychain.

use std::{
    collections::BTreeMap,
    sync::{Mutex, PoisonError},
};

use luigi_live::secret::{Credential, KeychainError, KeychainStore};

/// A keychain that keeps items in memory, or refuses every write.
///
/// # Examples
///
/// ```
/// use luigi_live::secret::{Credential, KeychainError, KeychainStore};
/// use luigi_test_support::fakes::keychain::MemoryKeychain;
///
/// let keychain = MemoryKeychain::default().with_item("luigi", "bot", "t0ken");
/// assert_eq!(keychain.read_password("luigi", "bot")?.expose(), "t0ken");
/// assert_eq!(keychain.read_password("luigi", "other").err(), Some(KeychainError::NotFound));
/// let refusing = MemoryKeychain::refusing();
/// assert!(refusing.store_password("luigi", "k", &Credential::new("v".to_owned())).is_err());
/// # Ok::<(), KeychainError>(())
/// ```
#[derive(Debug, Default)]
pub struct MemoryKeychain {
    items: Mutex<BTreeMap<(String, String), String>>,
    is_refusing: bool,
}

impl MemoryKeychain {
    /// A keychain whose writes fail as a locked keychain's do.
    #[must_use]
    pub fn refusing() -> Self {
        Self {
            is_refusing: true,
            ..Self::default()
        }
    }

    /// The same keychain with one more item.
    #[must_use]
    pub fn with_item(self, service: &str, account: &str, value: &str) -> Self {
        self.lock()
            .insert((service.to_owned(), account.to_owned()), value.to_owned());
        self
    }

    /// How many items it holds.
    #[must_use]
    pub fn item_count(&self) -> usize {
        self.lock().len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<(String, String), String>> {
        self.items.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl KeychainStore for MemoryKeychain {
    fn read_password(&self, service: &str, account: &str) -> Result<Credential, KeychainError> {
        self.lock()
            .get(&(service.to_owned(), account.to_owned()))
            .map(|value| Credential::new(value.clone()))
            .ok_or(KeychainError::NotFound)
    }

    fn store_password(
        &self,
        service: &str,
        account: &str,
        value: &Credential,
    ) -> Result<(), KeychainError> {
        if self.is_refusing {
            return Err(KeychainError::Unavailable {
                reason: "locked".to_owned(),
            });
        }
        self.lock().insert(
            (service.to_owned(), account.to_owned()),
            value.expose().to_owned(),
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_password_when_not_refusing_keeps_the_item_and_refusing_keeps_nothing() {
        // Arrange
        let keychain = MemoryKeychain::default();
        let refusing = MemoryKeychain::refusing();
        let value = Credential::new("v".to_owned());

        // Act
        keychain.store_password("luigi", "a", &value).unwrap();
        let refused = refusing.store_password("luigi", "a", &value);

        // Assert
        assert_eq!(keychain.item_count(), 1);
        assert_eq!(keychain.read_password("luigi", "a").unwrap().expose(), "v");
        assert!(refused.is_err());
        assert_eq!(refusing.item_count(), 0);
        let filled = MemoryKeychain::default().with_item("luigi", "b", "w");
        assert_eq!(filled.read_password("luigi", "b").unwrap().expose(), "w");
        assert!(filled.read_password("luigi", "c").is_err());
    }
}
