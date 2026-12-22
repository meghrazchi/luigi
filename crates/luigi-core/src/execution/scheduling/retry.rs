//! The retry policy (ADR-0013, ADR-0047, ADR-0055).
//!
//! A retry is always a new attempt with the next attempt number; a finished attempt is never run again. Only engine
//! failures can be retried, so retries never change a defense result. The backoff before a retry is computed purely.

use std::num::NonZeroU32;

use jiff::SignedDuration;

use crate::execution::outcome::Outcome;

/// The most attempts (the first plus its retries) one attempt cell may get.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::retry::MAX_ATTEMPTS_PER_CELL;
///
/// assert_eq!(MAX_ATTEMPTS_PER_CELL, 10);
/// ```
pub const MAX_ATTEMPTS_PER_CELL: u32 = 10;

/// Errors from building a retry policy or a backoff.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::outcome::Outcome;
/// use luigi_core::execution::scheduling::retry::RetryPolicyError;
///
/// let error = RetryPolicyError::OutcomeNotRetryable { outcome: Outcome::ControlFailed };
/// assert!(error.to_string().contains("ControlFailed"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RetryPolicyError {
    /// Only engine failures may be retried.
    #[error(
        "outcome {outcome} cannot be retried because it is not an engine failure; retry only Errored, TimedOut or \
         Interrupted"
    )]
    OutcomeNotRetryable {
        /// The rejected outcome.
        outcome: Outcome,
    },
    /// The attempt limit is above [`MAX_ATTEMPTS_PER_CELL`].
    #[error("{requested} attempts per cell is above the limit of {max}; lower `max_attempts`")]
    TooManyAttempts {
        /// The rejected attempt limit.
        requested: u32,
        /// The highest allowed attempt limit.
        max: u32,
    },
    /// The first backoff is longer than the cap.
    #[error(
        "backoff base {base_millis} ms is above the cap {cap_millis} ms; lower the base or raise the cap"
    )]
    BaseAboveCap {
        /// The first delay in milliseconds.
        base_millis: u32,
        /// The longest delay in milliseconds.
        cap_millis: u32,
    },
}

/// Exponential backoff: the n-th retry waits `base * 2^(n-1)`, never more than `cap`.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
/// use luigi_core::execution::scheduling::retry::Backoff;
///
/// let backoff = Backoff::new(NonZeroU32::new(100).unwrap(), NonZeroU32::new(1_000).unwrap())?;
/// assert_eq!(backoff.delay(NonZeroU32::new(3).unwrap()).as_millis(), 400);
/// assert_eq!(backoff.delay(NonZeroU32::new(9).unwrap()).as_millis(), 1_000);
/// # Ok::<(), luigi_core::execution::scheduling::retry::RetryPolicyError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Backoff {
    base_millis: NonZeroU32,
    cap_millis: NonZeroU32,
}

impl Backoff {
    /// The default backoff: 1 second, doubling, at most 30 seconds.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::retry::Backoff;
    ///
    /// assert_eq!(Backoff::DEFAULT.cap_millis().get(), 30_000);
    /// ```
    pub const DEFAULT: Self = Self {
        base_millis: NonZeroU32::MIN.saturating_add(999),
        cap_millis: NonZeroU32::MIN.saturating_add(29_999),
    };

    /// Builds a backoff.
    ///
    /// # Errors
    ///
    /// Returns [`RetryPolicyError::BaseAboveCap`] when `base_millis` is above `cap_millis`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::scheduling::retry::Backoff;
    ///
    /// assert!(Backoff::new(NonZeroU32::new(5).unwrap(), NonZeroU32::new(4).unwrap()).is_err());
    /// ```
    pub const fn new(
        base_millis: NonZeroU32,
        cap_millis: NonZeroU32,
    ) -> Result<Self, RetryPolicyError> {
        if base_millis.get() > cap_millis.get() {
            return Err(RetryPolicyError::BaseAboveCap {
                base_millis: base_millis.get(),
                cap_millis: cap_millis.get(),
            });
        }
        Ok(Self {
            base_millis,
            cap_millis,
        })
    }

    /// The first delay in milliseconds.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::retry::Backoff;
    ///
    /// assert_eq!(Backoff::DEFAULT.base_millis().get(), 1_000);
    /// ```
    #[must_use]
    pub const fn base_millis(&self) -> NonZeroU32 {
        self.base_millis
    }

    /// The longest delay in milliseconds.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::retry::Backoff;
    ///
    /// assert_eq!(Backoff::DEFAULT.cap_millis().get(), 30_000);
    /// ```
    #[must_use]
    pub const fn cap_millis(&self) -> NonZeroU32 {
        self.cap_millis
    }

    /// The delay before the `retry_number`-th retry (1 for the first retry).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::scheduling::retry::Backoff;
    ///
    /// assert_eq!(Backoff::DEFAULT.delay(NonZeroU32::MIN).as_millis(), 1_000);
    /// ```
    #[must_use]
    pub fn delay(&self, retry_number: NonZeroU32) -> SignedDuration {
        let cap = u64::from(self.cap_millis.get());
        let millis = 1_u64
            .checked_shl(retry_number.get().saturating_sub(1))
            .and_then(|factor| u64::from(self.base_millis.get()).checked_mul(factor))
            .map_or(cap, |delay| delay.min(cap));
        SignedDuration::from_millis(i64::try_from(millis).unwrap_or(i64::MAX))
    }
}

/// Why a finished attempt gets no new attempt.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::retry::NoRetryReason;
///
/// assert_ne!(NoRetryReason::OutcomeNotRetryable, NoRetryReason::AttemptsExhausted);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NoRetryReason {
    /// The policy does not retry this outcome.
    OutcomeNotRetryable,
    /// The cell already had its largest number of attempts.
    AttemptsExhausted,
    /// The target asked for a wait (an HTTP `Retry-After`) longer than the time left (ADR-0077).
    WaitPastDeadline {
        /// The wait the target asked for.
        requested: SignedDuration,
        /// The time left.
        remaining: SignedDuration,
    },
}

/// What a target asks about the wait before its next request, for example from an HTTP
/// `Retry-After` header (ADR-0077).
///
/// # Examples
///
/// ```
/// use jiff::SignedDuration;
/// use luigi_core::execution::scheduling::retry::RequestedWait;
///
/// let wait = RequestedWait::AtLeast(SignedDuration::from_secs(5));
/// assert_ne!(wait, RequestedWait::PastDeadline {
///     requested: SignedDuration::from_secs(5),
///     remaining: SignedDuration::from_secs(1),
/// });
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestedWait {
    /// Wait at least this long before the next request.
    AtLeast(SignedDuration),
    /// The wait asked for is longer than the time left, so the attempt is not retried.
    PastDeadline {
        /// The wait the target asked for.
        requested: SignedDuration,
        /// The time left.
        remaining: SignedDuration,
    },
}

/// Whether a finished attempt gets a new attempt.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
/// use luigi_core::execution::outcome::Outcome;
/// use luigi_core::execution::scheduling::retry::{RetryDecision, RetryPolicy};
///
/// let decision = RetryPolicy::default().decide(Outcome::TimedOut, NonZeroU32::MIN);
/// assert!(matches!(decision, RetryDecision::NewAttempt { .. }));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetryDecision {
    /// Schedule a new attempt with `attempt_number` after waiting `delay`.
    NewAttempt {
        /// The number of the new attempt.
        attempt_number: NonZeroU32,
        /// How long to wait before admitting it.
        delay: SignedDuration,
    },
    /// Keep the outcome; do not retry.
    NoRetry(NoRetryReason),
}

impl RetryDecision {
    /// This decision with the wait a target asked for: a new attempt waits at least that long,
    /// and a wait past the deadline cancels the retry. Without a request, or when there is no
    /// retry, the decision is unchanged.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use jiff::SignedDuration;
    /// use luigi_core::execution::outcome::Outcome;
    /// use luigi_core::execution::scheduling::retry::{RequestedWait, RetryDecision, RetryPolicy};
    ///
    /// let decision = RetryPolicy::default().decide(Outcome::Errored, NonZeroU32::MIN);
    /// let honoured = decision.honoring(Some(RequestedWait::AtLeast(SignedDuration::from_secs(20))));
    /// assert!(matches!(
    ///     honoured,
    ///     RetryDecision::NewAttempt { delay, .. } if delay == SignedDuration::from_secs(20)
    /// ));
    /// ```
    #[must_use]
    pub fn honoring(self, requested: Option<RequestedWait>) -> Self {
        match (self, requested) {
            (
                Self::NewAttempt {
                    attempt_number,
                    delay,
                },
                Some(RequestedWait::AtLeast(wait)),
            ) => Self::NewAttempt {
                attempt_number,
                delay: delay.max(wait),
            },
            (
                Self::NewAttempt { .. },
                Some(RequestedWait::PastDeadline {
                    requested,
                    remaining,
                }),
            ) => Self::NoRetry(NoRetryReason::WaitPastDeadline {
                requested,
                remaining,
            }),
            (decision, _) => decision,
        }
    }
}

/// Which finished attempts get a new attempt, how many in total, and how long to wait.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
/// use luigi_core::execution::outcome::Outcome;
/// use luigi_core::execution::scheduling::retry::{Backoff, RetryPolicy};
///
/// let policy = RetryPolicy::new(NonZeroU32::new(2).unwrap(), &[Outcome::Errored], Backoff::DEFAULT)?;
/// assert!(policy.retries(Outcome::Errored));
/// assert!(!policy.retries(Outcome::TimedOut));
/// # Ok::<(), luigi_core::execution::scheduling::retry::RetryPolicyError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RetryPolicy {
    max_attempts: NonZeroU32,
    retry_on: Vec<Outcome>,
    backoff: Backoff,
}

impl RetryPolicy {
    /// Builds a retry policy. Duplicate outcomes are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`RetryPolicyError::TooManyAttempts`] when `max_attempts` is above [`MAX_ATTEMPTS_PER_CELL`], and
    /// [`RetryPolicyError::OutcomeNotRetryable`] when `retry_on` lists an outcome that is not an engine failure.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::outcome::Outcome;
    /// use luigi_core::execution::scheduling::retry::{Backoff, RetryPolicy};
    ///
    /// assert!(RetryPolicy::new(NonZeroU32::MIN, &[Outcome::ControlHeld], Backoff::DEFAULT).is_err());
    /// ```
    pub fn new(
        max_attempts: NonZeroU32,
        retry_on: &[Outcome],
        backoff: Backoff,
    ) -> Result<Self, RetryPolicyError> {
        if max_attempts.get() > MAX_ATTEMPTS_PER_CELL {
            return Err(RetryPolicyError::TooManyAttempts {
                requested: max_attempts.get(),
                max: MAX_ATTEMPTS_PER_CELL,
            });
        }
        let mut outcomes = Vec::with_capacity(retry_on.len());
        for outcome in retry_on.iter().copied() {
            if !outcome.is_engine_failure() {
                return Err(RetryPolicyError::OutcomeNotRetryable { outcome });
            }
            if !outcomes.contains(&outcome) {
                outcomes.push(outcome);
            }
        }
        Ok(Self {
            max_attempts,
            retry_on: outcomes,
            backoff,
        })
    }

    /// A policy that never retries.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::outcome::Outcome;
    /// use luigi_core::execution::scheduling::retry::RetryPolicy;
    ///
    /// assert!(!RetryPolicy::no_retries().retries(Outcome::Errored));
    /// ```
    #[must_use]
    pub const fn no_retries() -> Self {
        Self {
            max_attempts: NonZeroU32::MIN,
            retry_on: Vec::new(),
            backoff: Backoff::DEFAULT,
        }
    }

    /// The most attempts per cell, counting the first.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::retry::RetryPolicy;
    ///
    /// assert_eq!(RetryPolicy::default().max_attempts().get(), 3);
    /// ```
    #[must_use]
    pub const fn max_attempts(&self) -> NonZeroU32 {
        self.max_attempts
    }

    /// The backoff before a new attempt.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::retry::{Backoff, RetryPolicy};
    ///
    /// assert_eq!(RetryPolicy::default().backoff(), Backoff::DEFAULT);
    /// ```
    #[must_use]
    pub const fn backoff(&self) -> Backoff {
        self.backoff
    }

    /// Whether the policy retries `outcome`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::outcome::Outcome;
    /// use luigi_core::execution::scheduling::retry::RetryPolicy;
    ///
    /// assert!(RetryPolicy::default().retries(Outcome::Errored));
    /// assert!(!RetryPolicy::default().retries(Outcome::ControlFailed));
    /// ```
    #[must_use]
    pub fn retries(&self, outcome: Outcome) -> bool {
        self.retry_on.contains(&outcome)
    }

    /// Decides whether an attempt that finished with `outcome` as attempt number `attempt_number` gets a new attempt.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::outcome::Outcome;
    /// use luigi_core::execution::scheduling::retry::{NoRetryReason, RetryDecision, RetryPolicy};
    ///
    /// let third = NonZeroU32::new(3).unwrap();
    /// assert_eq!(
    ///     RetryPolicy::default().decide(Outcome::Errored, third),
    ///     RetryDecision::NoRetry(NoRetryReason::AttemptsExhausted),
    /// );
    /// ```
    #[must_use]
    pub fn decide(&self, outcome: Outcome, attempt_number: NonZeroU32) -> RetryDecision {
        if !self.retries(outcome) {
            return RetryDecision::NoRetry(NoRetryReason::OutcomeNotRetryable);
        }
        attempt_number
            .checked_add(1)
            .filter(|next| *next <= self.max_attempts)
            .map_or(
                RetryDecision::NoRetry(NoRetryReason::AttemptsExhausted),
                |next| RetryDecision::NewAttempt {
                    attempt_number: next,
                    delay: self.backoff.delay(attempt_number),
                },
            )
    }
}

impl Default for RetryPolicy {
    /// Three attempts in total, retrying `Errored` and `TimedOut`, with [`Backoff::DEFAULT`].
    fn default() -> Self {
        Self {
            max_attempts: NonZeroU32::MIN.saturating_add(2),
            retry_on: vec![Outcome::Errored, Outcome::TimedOut],
            backoff: Backoff::DEFAULT,
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn honoring_when_target_asks_for_a_wait_keeps_the_longer_delay_or_cancels_the_retry() {
        // Arrange
        let retry = RetryDecision::NewAttempt {
            attempt_number: NonZeroU32::MIN.saturating_add(1),
            delay: SignedDuration::from_secs(2),
        };
        let past = RequestedWait::PastDeadline {
            requested: SignedDuration::from_secs(90),
            remaining: SignedDuration::from_secs(10),
        };
        let no_retry = RetryDecision::NoRetry(NoRetryReason::AttemptsExhausted);

        // Act
        let longer = retry.honoring(Some(RequestedWait::AtLeast(SignedDuration::from_secs(7))));
        let shorter = retry.honoring(Some(RequestedWait::AtLeast(SignedDuration::from_secs(1))));
        let cancelled = retry.honoring(Some(past));
        let unchanged = retry.honoring(None);
        let kept = no_retry.honoring(Some(past));

        // Assert
        assert_eq!(
            longer,
            RetryDecision::NewAttempt {
                attempt_number: NonZeroU32::MIN.saturating_add(1),
                delay: SignedDuration::from_secs(7),
            }
        );
        assert_eq!(shorter, retry);
        assert_eq!(
            cancelled,
            RetryDecision::NoRetry(NoRetryReason::WaitPastDeadline {
                requested: SignedDuration::from_secs(90),
                remaining: SignedDuration::from_secs(10),
            })
        );
        assert_eq!(unchanged, retry);
        assert_eq!(kept, no_retry);
    }

    fn non_zero(value: u32) -> NonZeroU32 {
        NonZeroU32::new(value).unwrap()
    }

    #[test]
    fn new_when_outcomes_repeat_keeps_each_once() {
        // Arrange
        let outcomes = [Outcome::Errored, Outcome::Errored, Outcome::Interrupted];

        // Act
        let policy = RetryPolicy::new(non_zero(4), &outcomes, Backoff::DEFAULT).unwrap();

        // Assert
        assert_eq!(
            policy.retry_on,
            vec![Outcome::Errored, Outcome::Interrupted]
        );
        assert_eq!(policy.max_attempts(), non_zero(4));
        assert_eq!(policy.backoff(), Backoff::DEFAULT);
    }

    #[test]
    fn new_when_outcome_is_a_defense_result_is_rejected() {
        // Arrange
        let outcomes = [Outcome::TimedOut, Outcome::ControlFailed];

        // Act
        let result = RetryPolicy::new(non_zero(2), &outcomes, Backoff::DEFAULT);

        // Assert
        assert_eq!(
            result,
            Err(RetryPolicyError::OutcomeNotRetryable {
                outcome: Outcome::ControlFailed
            })
        );
    }

    #[test]
    fn new_when_attempts_pass_maximum_is_rejected() {
        // Arrange
        let attempts = non_zero(MAX_ATTEMPTS_PER_CELL.saturating_add(1));

        // Act
        let result = RetryPolicy::new(attempts, &[], Backoff::DEFAULT);

        // Assert
        assert_eq!(
            result,
            Err(RetryPolicyError::TooManyAttempts {
                requested: 11,
                max: 10
            })
        );
    }

    #[test]
    fn backoff_new_when_base_is_above_cap_is_rejected() {
        // Arrange
        let base = non_zero(2_000);
        let cap = non_zero(1_000);

        // Act
        let result = Backoff::new(base, cap);

        // Assert
        assert_eq!(
            result,
            Err(RetryPolicyError::BaseAboveCap {
                base_millis: 2_000,
                cap_millis: 1_000
            })
        );
        assert!(result.unwrap_err().to_string().contains("raise the cap"));
    }

    #[test]
    fn delay_when_retry_number_grows_doubles_until_the_cap() {
        // Arrange
        let backoff = Backoff::new(non_zero(250), non_zero(1_500)).unwrap();

        // Act
        let delays: Vec<i128> = (1..=5)
            .map(|number| backoff.delay(non_zero(number)).as_millis())
            .collect();

        // Assert
        assert_eq!(delays, vec![250, 500, 1_000, 1_500, 1_500]);
        assert_eq!(backoff.base_millis(), non_zero(250));
        assert_eq!(backoff.cap_millis(), non_zero(1_500));
    }

    #[test]
    fn delay_when_shift_passes_64_bits_returns_cap() {
        // Arrange
        let backoff = Backoff::DEFAULT;

        // Act
        let delay = backoff.delay(non_zero(70));

        // Assert
        assert_eq!(delay.as_millis(), 30_000);
    }

    #[test]
    fn delay_when_product_overflows_returns_cap() {
        // Arrange
        let backoff = Backoff::new(non_zero(3), non_zero(u32::MAX)).unwrap();

        // Act
        let delay = backoff.delay(non_zero(64));

        // Assert
        assert_eq!(delay.as_millis(), i128::from(u32::MAX));
    }

    #[test]
    fn decide_when_outcome_is_retryable_makes_new_attempt() {
        // Arrange
        let policy = RetryPolicy::default();

        // Act
        let decision = policy.decide(Outcome::Errored, non_zero(2));

        // Assert
        assert_eq!(
            decision,
            RetryDecision::NewAttempt {
                attempt_number: non_zero(3),
                delay: SignedDuration::from_secs(2),
            }
        );
    }

    #[test]
    fn decide_when_outcome_is_not_in_policy_keeps_outcome() {
        // Arrange
        let policy = RetryPolicy::default();

        // Act
        let decision = policy.decide(Outcome::Interrupted, non_zero(1));

        // Assert
        assert_eq!(
            decision,
            RetryDecision::NoRetry(NoRetryReason::OutcomeNotRetryable)
        );
    }

    #[test]
    fn decide_when_attempt_number_is_at_u32_maximum_is_exhausted() {
        // Arrange
        let policy = RetryPolicy::default();

        // Act
        let decision = policy.decide(Outcome::TimedOut, non_zero(u32::MAX));

        // Assert
        assert_eq!(
            decision,
            RetryDecision::NoRetry(NoRetryReason::AttemptsExhausted)
        );
    }

    #[test]
    fn no_retries_when_asked_never_makes_new_attempt() {
        // Arrange
        let policy = RetryPolicy::no_retries();

        // Act
        let decision = policy.decide(Outcome::Errored, NonZeroU32::MIN);

        // Assert
        assert_eq!(
            decision,
            RetryDecision::NoRetry(NoRetryReason::OutcomeNotRetryable)
        );
        assert_eq!(policy.max_attempts(), NonZeroU32::MIN);
    }

    proptest! {
        #[test]
        fn decide_when_chained_never_passes_max_attempts(
            max_attempts in 1_u32..=MAX_ATTEMPTS_PER_CELL,
        ) {
            // Arrange
            let policy = RetryPolicy::new(non_zero(max_attempts), &[Outcome::Errored], Backoff::DEFAULT).unwrap();
            let mut current = NonZeroU32::MIN;

            // Act
            while let RetryDecision::NewAttempt { attempt_number, delay } = policy.decide(Outcome::Errored, current) {
                prop_assert!(delay <= SignedDuration::from_secs(30));
                current = attempt_number;
            }

            // Assert
            prop_assert_eq!(current.get(), max_attempts);
        }

        #[test]
        fn delay_when_computed_is_monotonic_and_capped(
            base in 1_u32..10_000,
            extra in 0_u32..100_000,
            number in 1_u32..200,
        ) {
            // Arrange
            let backoff = Backoff::new(non_zero(base), non_zero(base.saturating_add(extra))).unwrap();

            // Act
            let current = backoff.delay(non_zero(number));
            let next = backoff.delay(non_zero(number.saturating_add(1)));

            // Assert
            prop_assert!(current <= next);
            prop_assert!(next.as_millis() <= i128::from(base.saturating_add(extra)));
        }
    }
}
