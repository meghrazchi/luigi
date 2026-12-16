//! Instance identifiers (26-char ULID) used for jail directories and cgroups.
//!
//! The counter is a process-wide `static`, so two [`SystemIdSource`] values in one process never
//! return the same identifier. The random part of the ULID holds the low 16 bits of the process id
//! above the 64-bit counter (a ULID keeps 80 random bits).

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use luigi_core::primitives::ids::IdSourcePort;

/// Process-wide counter shared by every [`SystemIdSource`].
static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Identifier source backed by the system clock, the process id and a process-wide counter.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::IdSourcePort;
/// use luigi_sandbox::host::instance_ids::SystemIdSource;
///
/// let source = SystemIdSource;
/// assert_ne!(source.next_ulid(), source.next_ulid());
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemIdSource;

impl IdSourcePort for SystemIdSource {
    fn next_ulid(&self) -> ulid::Ulid {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            });
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let random = u128::from(std::process::id()).rotate_left(64) | u128::from(counter);
        ulid::Ulid::from_parts(millis, random)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use luigi_core::primitives::ids::IdSourcePort;

    use super::SystemIdSource;

    #[test]
    fn next_ulid_when_called_a_thousand_times_returns_unique_ids() {
        // Arrange
        let source = SystemIdSource;

        // Act
        let ids: HashSet<_> = (0..1000).map(|_| source.next_ulid()).collect();

        // Assert
        assert_eq!(ids.len(), 1000);
    }

    #[test]
    fn next_ulid_when_two_sources_are_used_returns_unique_ids() {
        // Arrange
        let first = SystemIdSource;
        let second = SystemIdSource;

        // Act
        let ids: HashSet<_> = (0..100)
            .flat_map(|_| [first.next_ulid(), second.next_ulid()])
            .collect();

        // Assert
        assert_eq!(ids.len(), 200);
    }
}
