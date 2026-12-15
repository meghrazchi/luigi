//! The attempt timeout policy (ADR-0047, ADR-0055).
//!
//! A scenario may ask for its own timeout. The policy clamps it to a global maximum, so no scenario can hold a slot
//! for longer than the operator allows. An attempt that passes its timeout ends as `TimedOut`.

use jiff::SignedDuration;

use crate::primitives::time::UtcTimestamp;

/// Default attempt timeout when a scenario sets none: 2 minutes.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::timeout::DEFAULT_ATTEMPT_TIMEOUT;
///
/// assert_eq!(DEFAULT_ATTEMPT_TIMEOUT.as_secs(), 120);
/// ```
pub const DEFAULT_ATTEMPT_TIMEOUT: SignedDuration = SignedDuration::from_secs(120);

/// Default largest attempt timeout: 10 minutes.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::timeout::MAX_ATTEMPT_TIMEOUT;
///
/// assert_eq!(MAX_ATTEMPT_TIMEOUT.as_secs(), 600);
/// ```
pub const MAX_ATTEMPT_TIMEOUT: SignedDuration = SignedDuration::from_secs(600);

/// Errors from building a timeout policy.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::timeout::TimeoutPolicyError;
///
/// assert!(TimeoutPolicyError::NotPositive.to_string().contains("positive"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TimeoutPolicyError {
    /// A timeout is zero or negative.
    #[error(
        "attempt timeouts must be positive; set the default and the maximum to at least one millisecond"
    )]
    NotPositive,
    /// The default is longer than the maximum.
    #[error(
        "the default attempt timeout {default} is above the maximum {max}; lower the default or raise the maximum"
    )]
    DefaultAboveMax {
        /// The rejected default.
        default: SignedDuration,
        /// The maximum.
        max: SignedDuration,
    },
}

/// The default and largest attempt timeout.
///
/// # Examples
///
/// ```
/// use jiff::SignedDuration;
/// use luigi_core::execution::scheduling::timeout::AttemptTimeoutPolicy;
///
/// let policy = AttemptTimeoutPolicy::default();
/// assert_eq!(policy.effective(None), SignedDuration::from_secs(120));
/// assert_eq!(policy.effective(Some(SignedDuration::from_secs(30))), SignedDuration::from_secs(30));
/// assert_eq!(policy.effective(Some(SignedDuration::from_secs(9_000))), SignedDuration::from_secs(600));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AttemptTimeoutPolicy {
    default: SignedDuration,
    max: SignedDuration,
}

impl AttemptTimeoutPolicy {
    /// Builds a timeout policy.
    ///
    /// # Errors
    ///
    /// Returns [`TimeoutPolicyError::NotPositive`] when either value is not positive, and
    /// [`TimeoutPolicyError::DefaultAboveMax`] when `default` is longer than `max`.
    ///
    /// # Examples
    ///
    /// ```
    /// use jiff::SignedDuration;
    /// use luigi_core::execution::scheduling::timeout::AttemptTimeoutPolicy;
    ///
    /// let policy = AttemptTimeoutPolicy::new(SignedDuration::from_secs(10), SignedDuration::from_secs(60))?;
    /// assert_eq!(policy.max(), SignedDuration::from_secs(60));
    /// # Ok::<(), luigi_core::execution::scheduling::timeout::TimeoutPolicyError>(())
    /// ```
    pub fn new(default: SignedDuration, max: SignedDuration) -> Result<Self, TimeoutPolicyError> {
        if !default.is_positive() || !max.is_positive() {
            return Err(TimeoutPolicyError::NotPositive);
        }
        if default > max {
            return Err(TimeoutPolicyError::DefaultAboveMax { default, max });
        }
        Ok(Self { default, max })
    }

    /// The timeout used when a scenario sets none.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::timeout::AttemptTimeoutPolicy;
    ///
    /// assert_eq!(AttemptTimeoutPolicy::default().default_timeout().as_secs(), 120);
    /// ```
    #[must_use]
    pub const fn default_timeout(&self) -> SignedDuration {
        self.default
    }

    /// The largest timeout any attempt gets.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::timeout::AttemptTimeoutPolicy;
    ///
    /// assert_eq!(AttemptTimeoutPolicy::default().max().as_secs(), 600);
    /// ```
    #[must_use]
    pub const fn max(&self) -> SignedDuration {
        self.max
    }

    /// The timeout for an attempt whose scenario asked for `requested`. A missing, zero or negative request gets the
    /// default; anything above the maximum is clamped to it.
    ///
    /// # Examples
    ///
    /// ```
    /// use jiff::SignedDuration;
    /// use luigi_core::execution::scheduling::timeout::AttemptTimeoutPolicy;
    ///
    /// let policy = AttemptTimeoutPolicy::default();
    /// assert_eq!(policy.effective(Some(SignedDuration::ZERO)), policy.default_timeout());
    /// ```
    #[must_use]
    pub fn effective(&self, requested: Option<SignedDuration>) -> SignedDuration {
        requested
            .filter(SignedDuration::is_positive)
            .map_or(self.default, |timeout| timeout.min(self.max))
    }

    /// When an attempt that started at `started_at` times out. Saturates at the last representable timestamp.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::timeout::AttemptTimeoutPolicy;
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let start = UtcTimestamp::from_unix_milliseconds(0)?;
    /// let deadline = AttemptTimeoutPolicy::default().deadline(start, None);
    /// assert_eq!(deadline.as_unix_milliseconds(), 120_000);
    /// # Ok::<(), luigi_core::primitives::time::TimeError>(())
    /// ```
    #[must_use]
    pub fn deadline(
        &self,
        started_at: UtcTimestamp,
        requested: Option<SignedDuration>,
    ) -> UtcTimestamp {
        started_at
            .checked_add(self.effective(requested))
            .unwrap_or(UtcTimestamp::from_jiff(jiff::Timestamp::MAX))
    }
}

impl Default for AttemptTimeoutPolicy {
    /// [`DEFAULT_ATTEMPT_TIMEOUT`] by default, at most [`MAX_ATTEMPT_TIMEOUT`].
    fn default() -> Self {
        Self {
            default: DEFAULT_ATTEMPT_TIMEOUT,
            max: MAX_ATTEMPT_TIMEOUT,
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn new_when_default_is_zero_is_rejected() {
        // Arrange
        let default = SignedDuration::ZERO;

        // Act
        let result = AttemptTimeoutPolicy::new(default, SignedDuration::from_secs(1));

        // Assert
        assert_eq!(result, Err(TimeoutPolicyError::NotPositive));
    }

    #[test]
    fn new_when_max_is_negative_is_rejected() {
        // Arrange
        let max = SignedDuration::from_secs(-1);

        // Act
        let result = AttemptTimeoutPolicy::new(SignedDuration::from_secs(1), max);

        // Assert
        assert_eq!(result, Err(TimeoutPolicyError::NotPositive));
    }

    #[test]
    fn new_when_default_is_above_max_is_rejected() {
        // Arrange
        let default = SignedDuration::from_secs(10);
        let max = SignedDuration::from_secs(5);

        // Act
        let result = AttemptTimeoutPolicy::new(default, max);

        // Assert
        assert_eq!(
            result,
            Err(TimeoutPolicyError::DefaultAboveMax { default, max })
        );
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("raise the maximum")
        );
    }

    #[test]
    fn new_when_valid_keeps_values() {
        // Arrange
        let default = SignedDuration::from_secs(3);
        let max = SignedDuration::from_secs(3);

        // Act
        let policy = AttemptTimeoutPolicy::new(default, max).unwrap();

        // Assert
        assert_eq!(policy.default_timeout(), default);
        assert_eq!(policy.max(), max);
    }

    #[test]
    fn deadline_when_start_is_last_timestamp_saturates() {
        // Arrange
        let latest = UtcTimestamp::from_jiff(jiff::Timestamp::MAX);

        // Act
        let deadline = AttemptTimeoutPolicy::default().deadline(latest, None);

        // Assert
        assert_eq!(deadline, latest);
    }

    proptest! {
        #[test]
        fn effective_when_requested_is_any_value_stays_in_range(seconds in -1_000_i64..100_000) {
            // Arrange
            let policy = AttemptTimeoutPolicy::default();

            // Act
            let timeout = policy.effective(Some(SignedDuration::from_secs(seconds)));

            // Assert
            prop_assert!(timeout.is_positive());
            prop_assert!(timeout <= policy.max());
        }
    }
}
