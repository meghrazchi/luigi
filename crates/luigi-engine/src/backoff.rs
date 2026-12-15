//! Back-off for retrying storage that is temporarily unavailable.
//!
//! The run repository and the audit log report `Unavailable` when the database cannot be reached.
//! Appends are idempotent by ID, so the same batch or entry is retried with an exponential delay.
//! Any other error is returned at once.

use std::{future::Future, time::Duration};

/// The first delay of the default back-off.
pub const DEFAULT_FIRST_DELAY: Duration = Duration::from_millis(50);

/// The largest delay of the default back-off.
pub const DEFAULT_MAX_DELAY: Duration = Duration::from_secs(5);

/// How many times the default back-off retries before it gives up (about two minutes).
pub const DEFAULT_MAX_RETRIES: u32 = 30;

/// An exponential back-off with a cap and a retry limit.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
///
/// use luigi_engine::backoff::StorageBackoff;
///
/// let backoff = StorageBackoff::new(Duration::from_millis(10), Duration::from_millis(25), 3);
/// assert_eq!(backoff.delay(1), Duration::from_millis(10));
/// assert_eq!(backoff.delay(2), Duration::from_millis(20));
/// assert_eq!(backoff.delay(3), Duration::from_millis(25));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StorageBackoff {
    first_delay: Duration,
    max_delay: Duration,
    max_retries: u32,
}

impl StorageBackoff {
    /// 50 ms doubling up to 5 s, at most 30 retries.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_engine::backoff::{DEFAULT_MAX_RETRIES, StorageBackoff};
    ///
    /// assert_eq!(StorageBackoff::DEFAULT.max_retries(), DEFAULT_MAX_RETRIES);
    /// ```
    pub const DEFAULT: Self =
        Self::new(DEFAULT_FIRST_DELAY, DEFAULT_MAX_DELAY, DEFAULT_MAX_RETRIES);

    /// Makes a back-off. A first delay above the cap is treated as the cap.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use luigi_engine::backoff::StorageBackoff;
    ///
    /// let backoff = StorageBackoff::new(Duration::from_millis(1), Duration::from_millis(4), 0);
    /// assert_eq!(backoff.max_retries(), 0);
    /// ```
    #[must_use]
    pub const fn new(first_delay: Duration, max_delay: Duration, max_retries: u32) -> Self {
        Self {
            first_delay,
            max_delay,
            max_retries,
        }
    }

    /// How many times an unavailable call is retried before the error is returned.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use luigi_engine::backoff::StorageBackoff;
    ///
    /// assert_eq!(StorageBackoff::new(Duration::ZERO, Duration::ZERO, 7).max_retries(), 7);
    /// ```
    #[must_use]
    pub const fn max_retries(&self) -> u32 {
        self.max_retries
    }

    /// The delay before retry number `retry_number` (counted from 1): the first delay doubled
    /// for every earlier retry, capped at the maximum delay.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use luigi_engine::backoff::StorageBackoff;
    ///
    /// let backoff = StorageBackoff::new(Duration::from_millis(5), Duration::from_secs(1), 9);
    /// assert_eq!(backoff.delay(4), Duration::from_millis(40));
    /// assert_eq!(backoff.delay(200), Duration::from_secs(1));
    /// ```
    #[must_use]
    pub fn delay(&self, retry_number: u32) -> Duration {
        let factor = 1_u32
            .checked_shl(retry_number.saturating_sub(1))
            .unwrap_or(u32::MAX);
        self.first_delay
            .checked_mul(factor)
            .unwrap_or(self.max_delay)
            .min(self.max_delay)
    }

    /// Runs `operation`, retrying it while it fails with an error that `is_retryable` accepts and
    /// retries are left.
    pub(crate) async fn retry<Value, Failure, Operation, Pending>(
        &self,
        is_retryable: fn(&Failure) -> bool,
        mut operation: Operation,
    ) -> Result<Value, Failure>
    where
        Operation: FnMut() -> Pending,
        Pending: Future<Output = Result<Value, Failure>>,
    {
        let mut retries_done = 0_u32;
        loop {
            match operation().await {
                Err(failure) if is_retryable(&failure) && retries_done < self.max_retries => {
                    drop(failure);
                    retries_done = retries_done.saturating_add(1);
                    tokio::time::sleep(self.delay(retries_done)).await;
                }
                result => return result,
            }
        }
    }
}

impl Default for StorageBackoff {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    #[allow(
        clippy::trivially_copy_pass_by_ref,
        reason = "the retry predicate takes the error by reference"
    )]
    fn is_even(value: &u32) -> bool {
        value.is_multiple_of(2)
    }

    #[test]
    fn delay_when_shift_overflows_is_capped() {
        // Arrange
        let backoff = StorageBackoff::new(Duration::from_secs(1), Duration::from_secs(3), 1);

        // Act
        let delay = backoff.delay(40);

        // Assert
        assert_eq!(delay, Duration::from_secs(3));
    }

    #[test]
    fn default_when_built_matches_the_constant() {
        // Arrange and Act
        let backoff = StorageBackoff::default();

        // Assert
        assert_eq!(backoff, StorageBackoff::DEFAULT);
        assert_eq!(backoff.delay(1), DEFAULT_FIRST_DELAY);
    }

    #[test]
    fn max_retries_when_built_returns_the_given_count() {
        // Arrange
        let backoff = StorageBackoff::new(Duration::from_secs(1), Duration::from_secs(3), 7);

        // Act
        let max_retries = backoff.max_retries();

        // Assert
        assert_eq!(max_retries, 7);
    }

    #[tokio::test(start_paused = true)]
    async fn retry_when_failures_are_retryable_succeeds_after_them() {
        // Arrange
        let backoff = StorageBackoff::new(Duration::from_millis(1), Duration::from_millis(2), 5);
        let calls = AtomicU32::new(0);

        // Act
        let result: Result<u32, u32> = backoff
            .retry(is_even, || {
                let call = calls.fetch_add(1, Ordering::SeqCst);
                std::future::ready(if call < 3 { Err(2) } else { Ok(call) })
            })
            .await;

        // Assert
        assert_eq!(result, Ok(3));
    }

    #[tokio::test(start_paused = true)]
    async fn retry_when_retries_run_out_returns_the_last_error() {
        // Arrange
        let backoff = StorageBackoff::new(Duration::from_millis(1), Duration::from_millis(2), 2);
        let calls = AtomicU32::new(0);

        // Act
        let result: Result<u32, u32> = backoff
            .retry(is_even, || {
                calls.fetch_add(1, Ordering::SeqCst);
                std::future::ready(Err(4))
            })
            .await;

        // Assert
        assert_eq!(result, Err(4));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn retry_when_error_is_not_retryable_returns_at_once() {
        // Arrange
        let backoff = StorageBackoff::DEFAULT;
        let calls = AtomicU32::new(0);

        // Act
        let result: Result<u32, u32> = backoff
            .retry(is_even, || {
                calls.fetch_add(1, Ordering::SeqCst);
                std::future::ready(Err(5))
            })
            .await;

        // Assert
        assert_eq!(result, Err(5));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
