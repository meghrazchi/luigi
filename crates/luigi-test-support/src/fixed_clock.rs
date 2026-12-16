//! A fixed `ClockPort` fake for tests.

use std::sync::atomic::{AtomicI64, Ordering};

use luigi_core::primitives::time::{ClockPort, TimeError, UtcTimestamp};

/// A clock that returns a stored instant until a test moves it.
///
/// The instant is kept as Unix milliseconds in an atomic, so the clock is
/// `Send + Sync` without locks. Only values that came from a valid
/// [`UtcTimestamp`] are ever stored.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::time::{ClockPort, UtcTimestamp};
/// use luigi_test_support::fixed_clock::FixedClock;
///
/// let clock = FixedClock::new(UtcTimestamp::from_unix_milliseconds(1_000)?);
/// assert_eq!(clock.now().as_unix_milliseconds(), 1_000);
/// clock.advance_by_milliseconds(500)?;
/// assert_eq!(clock.now().as_unix_milliseconds(), 1_500);
/// # Ok::<(), luigi_core::primitives::time::TimeError>(())
/// ```
#[derive(Debug)]
pub struct FixedClock {
    unix_milliseconds: AtomicI64,
    fallback: UtcTimestamp,
}

impl FixedClock {
    /// Creates a clock fixed at `start`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::time::{ClockPort, UtcTimestamp};
    /// use luigi_test_support::fixed_clock::FixedClock;
    ///
    /// let start = UtcTimestamp::from_unix_milliseconds(7)?;
    /// assert_eq!(FixedClock::new(start).now(), start);
    /// # Ok::<(), luigi_core::primitives::time::TimeError>(())
    /// ```
    #[must_use]
    pub fn new(start: UtcTimestamp) -> Self {
        Self {
            unix_milliseconds: AtomicI64::new(start.as_unix_milliseconds()),
            fallback: start,
        }
    }

    /// Moves the clock to `instant`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::time::{ClockPort, UtcTimestamp};
    /// use luigi_test_support::fixed_clock::FixedClock;
    ///
    /// let clock = FixedClock::new(UtcTimestamp::from_unix_milliseconds(0)?);
    /// let later = UtcTimestamp::from_unix_milliseconds(9)?;
    /// clock.set(later);
    /// assert_eq!(clock.now(), later);
    /// # Ok::<(), luigi_core::primitives::time::TimeError>(())
    /// ```
    pub fn set(&self, instant: UtcTimestamp) {
        self.unix_milliseconds
            .store(instant.as_unix_milliseconds(), Ordering::SeqCst);
    }

    /// Moves the clock by `milliseconds` (negative moves it back) and returns the new instant.
    ///
    /// The update is a load followed by a store, so it is meant for a single
    /// writer; concurrent advances can overwrite each other. When the addition
    /// overflows or the result is outside the timestamp range, the error is
    /// returned and the stored value is unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`TimeError::OutOfRange`] on overflow or an unrepresentable result.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::time::UtcTimestamp;
    /// use luigi_test_support::fixed_clock::FixedClock;
    ///
    /// let clock = FixedClock::new(UtcTimestamp::from_unix_milliseconds(0)?);
    /// assert_eq!(clock.advance_by_milliseconds(2)?.as_unix_milliseconds(), 2);
    /// assert!(clock.advance_by_milliseconds(i64::MAX).is_err());
    /// # Ok::<(), luigi_core::primitives::time::TimeError>(())
    /// ```
    pub fn advance_by_milliseconds(&self, milliseconds: i64) -> Result<UtcTimestamp, TimeError> {
        let current = self.unix_milliseconds.load(Ordering::SeqCst);
        let next = current
            .checked_add(milliseconds)
            .ok_or_else(|| TimeError::OutOfRange {
                operation: "advance_by_milliseconds",
                reason: format!("{current} + {milliseconds} overflows"),
            })?;
        let instant = UtcTimestamp::from_unix_milliseconds(next)?;
        self.unix_milliseconds.store(next, Ordering::SeqCst);
        Ok(instant)
    }
}

impl ClockPort for FixedClock {
    fn now(&self) -> UtcTimestamp {
        // Stored values always come from a valid timestamp, so the fallback (the start instant) is unreachable.
        UtcTimestamp::from_unix_milliseconds(self.unix_milliseconds.load(Ordering::SeqCst))
            .unwrap_or(self.fallback)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn instant_at(milliseconds: i64) -> UtcTimestamp {
        UtcTimestamp::from_unix_milliseconds(milliseconds).unwrap()
    }

    #[test]
    fn now_when_created_returns_start() {
        // Arrange
        let clock = FixedClock::new(instant_at(1_000));

        // Act
        let actual = clock.now();

        // Assert
        assert_eq!(actual, instant_at(1_000));
    }

    #[test]
    fn set_when_called_moves_clock() {
        // Arrange
        let clock = FixedClock::new(instant_at(0));

        // Act
        clock.set(instant_at(55));

        // Assert
        assert_eq!(clock.now(), instant_at(55));
    }

    #[test]
    fn advance_by_milliseconds_when_valid_moves_clock_forward_and_back() {
        // Arrange
        let clock = FixedClock::new(instant_at(100));

        // Act
        let forward = clock.advance_by_milliseconds(50).unwrap();
        let back = clock.advance_by_milliseconds(-120).unwrap();

        // Assert
        assert_eq!(forward, instant_at(150));
        assert_eq!(back, instant_at(30));
        assert_eq!(clock.now(), instant_at(30));
    }

    #[test]
    fn advance_by_milliseconds_when_overflowing_returns_error_and_keeps_value() {
        // Arrange
        let clock = FixedClock::new(instant_at(10));

        // Act
        let result = clock.advance_by_milliseconds(i64::MAX);

        // Assert
        assert!(matches!(result, Err(TimeError::OutOfRange { .. })));
        assert_eq!(clock.now(), instant_at(10));
    }

    #[test]
    fn advance_by_milliseconds_when_out_of_range_returns_error_and_keeps_value() {
        // Arrange
        let clock = FixedClock::new(instant_at(10));

        // Act
        let result = clock.advance_by_milliseconds(i64::MAX - 100);

        // Assert
        assert!(matches!(result, Err(TimeError::OutOfRange { .. })));
        assert_eq!(clock.now(), instant_at(10));
    }

    #[test]
    fn now_when_stored_value_is_invalid_falls_back_to_start() {
        // Arrange
        let clock = FixedClock::new(instant_at(10));
        clock.unix_milliseconds.store(i64::MAX, Ordering::SeqCst);

        // Act
        let actual = clock.now();

        // Assert
        assert_eq!(actual, instant_at(10));
    }
}
