//! A token-bucket rate limiter driven by timestamps passed in (ADR-0047, ADR-0055).
//!
//! The bucket is the generic cell rate algorithm in exact integer arithmetic: times are kept in nanoseconds scaled by
//! the number of permits, so there is no rounding and the rate is never exceeded. It reads no clock.

use jiff::SignedDuration;

use crate::{execution::scheduling::limits::RequestRate, primitives::time::UtcTimestamp};

/// Nanoseconds in one millisecond.
const NANOS_PER_MILLI: i128 = 1_000_000;

/// When a request that the bucket refused may be tried again.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
/// use luigi_core::execution::scheduling::limits::RequestRate;
/// use luigi_core::execution::scheduling::rate_limiter::TokenBucket;
/// use luigi_core::primitives::time::UtcTimestamp;
///
/// let mut bucket = TokenBucket::new(RequestRate::per_second(NonZeroU32::MIN));
/// let now = UtcTimestamp::from_unix_milliseconds(0)?;
/// assert!(bucket.try_acquire(now).is_ok());
/// let retry = bucket.try_acquire(now).unwrap_err();
/// assert_eq!(retry.wait.as_millis(), 1_000);
/// assert_eq!(retry.not_before.as_unix_milliseconds(), 1_000);
/// # Ok::<(), luigi_core::primitives::time::TimeError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryAfter {
    /// How long to wait from the time that was passed in.
    pub wait: SignedDuration,
    /// The first time at which the request is allowed.
    pub not_before: UtcTimestamp,
}

/// A token bucket holding up to `permits` tokens that refills at `permits` per period.
///
/// Over any window of length `W`, it admits at most `permits + floor(W * permits / period)` requests.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
/// use luigi_core::execution::scheduling::limits::RequestRate;
/// use luigi_core::execution::scheduling::rate_limiter::TokenBucket;
/// use luigi_core::primitives::time::UtcTimestamp;
///
/// let mut bucket = TokenBucket::new(RequestRate::per_second(NonZeroU32::new(2).unwrap()));
/// let start = UtcTimestamp::from_unix_milliseconds(0)?;
/// assert!(bucket.try_acquire(start).is_ok());
/// assert!(bucket.try_acquire(start).is_ok());
/// assert!(bucket.try_acquire(start).is_err());
/// assert!(bucket.try_acquire(UtcTimestamp::from_unix_milliseconds(500)?).is_ok());
/// # Ok::<(), luigi_core::primitives::time::TimeError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenBucket {
    rate: RequestRate,
    /// The theoretical arrival time of the next request, in nanoseconds scaled by the permits.
    theoretical_arrival: Option<i128>,
}

impl TokenBucket {
    /// A full bucket for `rate`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::RequestRate;
    /// use luigi_core::execution::scheduling::rate_limiter::TokenBucket;
    ///
    /// let bucket = TokenBucket::new(RequestRate::per_second(std::num::NonZeroU32::MIN));
    /// assert_eq!(bucket.rate().permits().get(), 1);
    /// ```
    #[must_use]
    pub const fn new(rate: RequestRate) -> Self {
        Self {
            rate,
            theoretical_arrival: None,
        }
    }

    /// The rate this bucket enforces.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::RequestRate;
    /// use luigi_core::execution::scheduling::rate_limiter::TokenBucket;
    ///
    /// let rate = RequestRate::per_second(std::num::NonZeroU32::MIN);
    /// assert_eq!(TokenBucket::new(rate).rate(), rate);
    /// ```
    #[must_use]
    pub const fn rate(&self) -> RequestRate {
        self.rate
    }

    /// Checks whether a request at `now` is allowed, without taking a token.
    ///
    /// # Errors
    ///
    /// Returns [`RetryAfter`] with the earliest time a request is allowed when the bucket is empty.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::RequestRate;
    /// use luigi_core::execution::scheduling::rate_limiter::TokenBucket;
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let bucket = TokenBucket::new(RequestRate::per_second(std::num::NonZeroU32::MIN));
    /// let now = UtcTimestamp::from_unix_milliseconds(0)?;
    /// assert!(bucket.check(now).is_ok());
    /// assert!(bucket.check(now).is_ok());
    /// # Ok::<(), luigi_core::primitives::time::TimeError>(())
    /// ```
    pub fn check(&self, now: UtcTimestamp) -> Result<(), RetryAfter> {
        let Some(theoretical_arrival) = self.theoretical_arrival else {
            return Ok(());
        };
        let scaled_now = self.scaled(now);
        let allowed_at = theoretical_arrival.saturating_sub(self.tolerance());
        if scaled_now >= allowed_at {
            return Ok(());
        }
        let scaled_wait = allowed_at.saturating_sub(scaled_now);
        let permits = i128::from(self.rate.permits().get());
        // Round up so that retrying at `not_before` is always allowed.
        let wait_nanos = scaled_wait
            .saturating_add(permits.saturating_sub(1))
            .checked_div(permits)
            .unwrap_or(scaled_wait);
        let wait = SignedDuration::from_nanos(i64::try_from(wait_nanos).unwrap_or(i64::MAX));
        let not_before = now
            .checked_add(wait)
            .unwrap_or(UtcTimestamp::from_jiff(jiff::Timestamp::MAX));
        Err(RetryAfter { wait, not_before })
    }

    /// Takes a token for a request at `now` without checking first. Use it only right after [`TokenBucket::check`]
    /// allowed the same `now`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::RequestRate;
    /// use luigi_core::execution::scheduling::rate_limiter::TokenBucket;
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let mut bucket = TokenBucket::new(RequestRate::per_second(std::num::NonZeroU32::MIN));
    /// let now = UtcTimestamp::from_unix_milliseconds(0)?;
    /// bucket.record(now);
    /// assert!(bucket.check(now).is_err());
    /// # Ok::<(), luigi_core::primitives::time::TimeError>(())
    /// ```
    pub fn record(&mut self, now: UtcTimestamp) {
        let scaled_now = self.scaled(now);
        let start = self
            .theoretical_arrival
            .map_or(scaled_now, |arrival| arrival.max(scaled_now));
        self.theoretical_arrival = Some(start.saturating_add(self.emission_interval()));
    }

    /// Takes a token for a request at `now` when one is available.
    ///
    /// # Errors
    ///
    /// Returns [`RetryAfter`] with the earliest time a request is allowed when the bucket is empty. Nothing is taken.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::RequestRate;
    /// use luigi_core::execution::scheduling::rate_limiter::TokenBucket;
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let mut bucket = TokenBucket::new(RequestRate::per_second(std::num::NonZeroU32::MIN));
    /// let now = UtcTimestamp::from_unix_milliseconds(0)?;
    /// assert!(bucket.try_acquire(now).is_ok());
    /// assert!(bucket.try_acquire(now).is_err());
    /// # Ok::<(), luigi_core::primitives::time::TimeError>(())
    /// ```
    pub fn try_acquire(&mut self, now: UtcTimestamp) -> Result<(), RetryAfter> {
        self.check(now)?;
        self.record(now);
        Ok(())
    }

    /// `now` in nanoseconds scaled by the permits.
    fn scaled(&self, now: UtcTimestamp) -> i128 {
        now.as_jiff()
            .as_nanosecond()
            .saturating_mul(i128::from(self.rate.permits().get()))
    }

    /// The scaled time between two requests: the period in nanoseconds.
    fn emission_interval(&self) -> i128 {
        i128::from(self.rate.period_millis().get()).saturating_mul(NANOS_PER_MILLI)
    }

    /// The scaled burst tolerance: `permits - 1` emission intervals.
    fn tolerance(&self) -> i128 {
        self.emission_interval()
            .saturating_mul(i128::from(self.rate.permits().get().saturating_sub(1)))
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use proptest::prelude::*;

    use super::*;

    fn moment(milliseconds: i64) -> UtcTimestamp {
        UtcTimestamp::from_unix_milliseconds(milliseconds).unwrap()
    }

    fn rate(permits: u32, period_millis: u32) -> RequestRate {
        RequestRate::new(
            NonZeroU32::new(permits).unwrap(),
            NonZeroU32::new(period_millis).unwrap(),
        )
    }

    #[test]
    fn try_acquire_when_bucket_is_full_allows_a_burst_of_permits() {
        // Arrange
        let mut bucket = TokenBucket::new(rate(3, 1_000));
        let now = moment(10_000);

        // Act
        let results: Vec<_> = (0..4).map(|_| bucket.try_acquire(now)).collect();

        // Assert
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 3);
        assert!(results.last().unwrap().is_err());
    }

    #[test]
    fn try_acquire_when_empty_reports_rounded_up_wait() {
        // Arrange
        let mut bucket = TokenBucket::new(rate(3, 1_000));
        let now = moment(0);
        for _ in 0..3 {
            bucket.try_acquire(now).unwrap();
        }

        // Act
        let retry = bucket.try_acquire(now).unwrap_err();

        // Assert
        assert_eq!(retry.wait, SignedDuration::from_nanos(333_333_334));
        assert_eq!(retry.not_before, now.checked_add(retry.wait).unwrap());
        assert!(bucket.try_acquire(retry.not_before).is_ok());
    }

    #[test]
    fn check_when_refused_takes_no_token() {
        // Arrange
        let mut bucket = TokenBucket::new(rate(1, 1_000));
        bucket.record(moment(0));
        let before = bucket.clone();

        // Act
        let result = bucket.try_acquire(moment(500));

        // Assert
        assert_eq!(result.unwrap_err().wait, SignedDuration::from_millis(500));
        assert_eq!(bucket, before);
    }

    #[test]
    fn check_when_clock_goes_backwards_waits_for_the_recorded_slot() {
        // Arrange
        let mut bucket = TokenBucket::new(rate(1, 1_000));
        bucket.record(moment(5_000));

        // Act
        let retry = bucket.check(moment(4_000)).unwrap_err();

        // Assert
        assert_eq!(retry.not_before, moment(6_000));
    }

    #[test]
    fn check_when_wait_passes_the_last_timestamp_saturates() {
        // Arrange
        let mut bucket = TokenBucket::new(rate(1, u32::MAX));
        let latest = UtcTimestamp::from_jiff(jiff::Timestamp::MAX);
        bucket.record(latest);

        // Act
        let retry = bucket.check(latest).unwrap_err();

        // Assert
        assert_eq!(retry.not_before, latest);
    }

    #[test]
    fn check_when_wait_exceeds_duration_range_saturates_wait() {
        // Arrange
        let mut bucket = TokenBucket::new(rate(1, 1_000));
        bucket.record(UtcTimestamp::from_jiff(jiff::Timestamp::MAX));

        // Act
        let retry = bucket
            .check(UtcTimestamp::from_jiff(jiff::Timestamp::MIN))
            .unwrap_err();

        // Assert
        assert_eq!(retry.wait, SignedDuration::from_nanos(i64::MAX));
    }

    #[test]
    fn rate_when_read_returns_configured_rate() {
        // Arrange
        let configured = rate(4, 250);

        // Act
        let bucket = TokenBucket::new(configured);

        // Assert
        assert_eq!(bucket.rate(), configured);
    }

    proptest! {
        #[test]
        fn try_acquire_when_driven_never_exceeds_rate_in_any_window(
            permits in 1_u32..6,
            period_millis in 1_u32..2_000,
            gaps in proptest::collection::vec(0_i64..700, 1..120),
        ) {
            // Arrange
            let mut bucket = TokenBucket::new(rate(permits, period_millis));
            let mut now_millis = 0_i64;
            let mut admitted = Vec::new();

            // Act
            for gap in gaps {
                now_millis = now_millis.saturating_add(gap);
                if bucket.try_acquire(moment(now_millis)).is_ok() {
                    admitted.push(now_millis);
                }
            }

            // Assert
            for (first, start) in admitted.iter().enumerate() {
                for (last, end) in admitted.iter().enumerate().skip(first) {
                    let count = u64::try_from(last.saturating_sub(first).saturating_add(1)).unwrap();
                    let window = u64::try_from(end.saturating_sub(*start)).unwrap();
                    let refill = window
                        .saturating_mul(u64::from(permits))
                        .checked_div(u64::from(period_millis))
                        .unwrap();
                    prop_assert!(count <= u64::from(permits).saturating_add(refill));
                }
            }
        }

        #[test]
        fn try_acquire_when_retried_at_not_before_is_allowed(
            permits in 1_u32..8,
            period_millis in 1_u32..5_000,
            start in 0_i64..1_000_000,
        ) {
            // Arrange
            let mut bucket = TokenBucket::new(rate(permits, period_millis));
            let now = moment(start);
            while bucket.try_acquire(now).is_ok() {}

            // Act
            let retry = bucket.try_acquire(now).unwrap_err();

            // Assert
            prop_assert!(retry.wait.is_positive());
            prop_assert!(bucket.try_acquire(retry.not_before).is_ok());
        }
    }
}
