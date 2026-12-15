//! The engine clock: UTC timestamps that advance with tokio time.
//!
//! The scheduler's rate limiter reads the time through [`ClockPort`] and the executor then sleeps
//! with tokio until the limiter allows the next attempt. Both must use the same time line, so the
//! engine clock is a UTC anchor plus the tokio [`Instant`] elapsed since the anchor was taken.
//! When tokio time is paused in tests, the clock pauses and jumps with it.

use jiff::SignedDuration;
use luigi_core::primitives::time::{ClockPort, UtcTimestamp};
use tokio::time::Instant;

/// A [`ClockPort`] that advances with tokio time from a UTC anchor.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::time::{ClockPort, UtcTimestamp};
/// use luigi_engine::clock::TokioClock;
///
/// let anchor = UtcTimestamp::from_unix_milliseconds(1_000)?;
/// let clock = TokioClock::starting_at(anchor);
/// assert!(clock.now() >= anchor);
/// # Ok::<(), luigi_core::primitives::time::TimeError>(())
/// ```
#[derive(Clone, Copy, Debug)]
pub struct TokioClock {
    anchor: UtcTimestamp,
    anchored_at: Instant,
}

impl TokioClock {
    /// Starts the clock at `anchor`, now.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::time::{ClockPort, UtcTimestamp};
    /// use luigi_engine::clock::TokioClock;
    ///
    /// let anchor = UtcTimestamp::from_unix_milliseconds(0)?;
    /// assert!(TokioClock::starting_at(anchor).now() >= anchor);
    /// # Ok::<(), luigi_core::primitives::time::TimeError>(())
    /// ```
    #[must_use]
    pub fn starting_at(anchor: UtcTimestamp) -> Self {
        Self {
            anchor,
            anchored_at: Instant::now(),
        }
    }

    /// Starts the clock at the system's current UTC time.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::time::{ClockPort, UtcTimestamp};
    /// use luigi_engine::clock::TokioClock;
    ///
    /// let clock = TokioClock::from_system_time();
    /// assert!(clock.now() > UtcTimestamp::from_unix_milliseconds(0)?);
    /// # Ok::<(), luigi_core::primitives::time::TimeError>(())
    /// ```
    #[must_use]
    pub fn from_system_time() -> Self {
        Self::starting_at(UtcTimestamp::from_jiff(jiff::Timestamp::now()))
    }
}

impl ClockPort for TokioClock {
    fn now(&self) -> UtcTimestamp {
        SignedDuration::try_from(self.anchored_at.elapsed())
            .ok()
            .and_then(|elapsed| self.anchor.checked_add(elapsed).ok())
            .unwrap_or(self.anchor)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn now_when_tokio_time_advances_moves_by_the_same_amount() {
        // Arrange
        let anchor = UtcTimestamp::from_unix_milliseconds(5_000).unwrap();
        let clock = TokioClock::starting_at(anchor);

        // Act
        tokio::time::advance(Duration::from_millis(1_500)).await;

        // Assert
        assert_eq!(clock.now().as_unix_milliseconds(), 6_500);
    }

    #[tokio::test(start_paused = true)]
    async fn now_when_the_anchor_cannot_move_further_stays_at_the_anchor() {
        // Arrange
        let anchor = UtcTimestamp::from_jiff(jiff::Timestamp::MAX);
        let clock = TokioClock::starting_at(anchor);

        // Act
        tokio::time::advance(Duration::from_secs(1)).await;

        // Assert
        assert_eq!(clock.now(), anchor);
    }
}
