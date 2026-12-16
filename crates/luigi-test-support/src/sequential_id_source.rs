//! A sequential `IdSourcePort` fake for tests.

use std::sync::atomic::{AtomicU64, Ordering};

use luigi_core::primitives::ids::IdSourcePort;

/// An ID source that returns deterministic, strictly increasing ULIDs.
///
/// Every ULID has the fixed timestamp given at construction and a counter as
/// its random part, so ids are reproducible and unique across threads.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::IdSourcePort;
/// use luigi_test_support::sequential_id_source::SequentialIdSource;
///
/// let source = SequentialIdSource::new(5);
/// assert_eq!(source.next_ulid(), ulid::Ulid::from_parts(5, 0));
/// assert_eq!(source.next_ulid(), ulid::Ulid::from_parts(5, 1));
/// assert_eq!(source.issued_count(), 2);
/// ```
#[derive(Debug)]
pub struct SequentialIdSource {
    timestamp_milliseconds: u64,
    counter: AtomicU64,
}

impl SequentialIdSource {
    /// Creates a source whose ULIDs carry `timestamp_milliseconds`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::sequential_id_source::SequentialIdSource;
    ///
    /// assert_eq!(SequentialIdSource::new(1).issued_count(), 0);
    /// ```
    #[must_use]
    pub const fn new(timestamp_milliseconds: u64) -> Self {
        Self {
            timestamp_milliseconds,
            counter: AtomicU64::new(0),
        }
    }

    /// Returns how many ULIDs have been issued.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::IdSourcePort;
    /// use luigi_test_support::sequential_id_source::SequentialIdSource;
    ///
    /// let source = SequentialIdSource::new(1);
    /// source.next_ulid();
    /// assert_eq!(source.issued_count(), 1);
    /// ```
    #[must_use]
    pub fn issued_count(&self) -> u64 {
        self.counter.load(Ordering::SeqCst)
    }
}

impl IdSourcePort for SequentialIdSource {
    fn next_ulid(&self) -> ulid::Ulid {
        // `fetch_add` wraps on overflow, so this never panics.
        let previous = self.counter.fetch_add(1, Ordering::SeqCst);
        ulid::Ulid::from_parts(self.timestamp_milliseconds, u128::from(previous))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn next_ulid_when_same_start_is_deterministic() {
        // Arrange
        let first = SequentialIdSource::new(9);
        let second = SequentialIdSource::new(9);

        // Act
        let left: Vec<_> = (0..3).map(|_| first.next_ulid()).collect();
        let right: Vec<_> = (0..3).map(|_| second.next_ulid()).collect();

        // Assert
        assert_eq!(left, right);
        assert_eq!(left[0], ulid::Ulid::from_parts(9, 0));
    }

    #[test]
    fn next_ulid_when_called_repeatedly_is_strictly_increasing() {
        // Arrange
        let source = SequentialIdSource::new(1);

        // Act
        let ids: Vec<_> = (0..10).map(|_| source.next_ulid()).collect();

        // Assert
        assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(source.issued_count(), 10);
    }

    #[test]
    fn next_ulid_when_shared_across_threads_returns_unique_ids() {
        // Arrange
        let source = SequentialIdSource::new(1);

        // Act
        let ids: Vec<ulid::Ulid> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| (0..100).map(|_| source.next_ulid()).collect::<Vec<_>>()))
                .collect();
            handles
                .into_iter()
                .flat_map(|handle| handle.join().unwrap())
                .collect()
        });

        // Assert
        let unique: HashSet<_> = ids.iter().collect();
        assert_eq!(unique.len(), 400);
        assert_eq!(source.issued_count(), 400);
    }
}
