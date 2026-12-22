//! The HTTP `Retry-After` header of an app's refusal (RFC 9110 section 10.2.3, ADR-0077).
//!
//! A live app that answers 429 or 503 may say how long to wait before the next request, as
//! delta-seconds (`Retry-After: 30`) or as an HTTP date (`Retry-After: Wed, 23 Dec 2026
//! 10:00:00 GMT`). [`RetryAfter::parse`] reads both forms; anything else counts as no header.
//! [`RetryAfterTracker`] keeps what the app asked for and answers the engine's question before
//! a retry ([`ExecutionTargetPort::requested_retry_wait`]):
//!
//! - a wait that fits in the time left (the scope window, at most [`MAX_RETRY_WAIT`]) makes the
//!   retry wait at least that long, measured from when the reply came;
//! - a wait longer than that cancels every later retry of the run, and the engine logs why.
//!
//! [`ExecutionTargetPort::requested_retry_wait`]:
//! luigi_core::ports::execution_target::ExecutionTargetPort::requested_retry_wait

use std::{
    sync::{Mutex, PoisonError},
    time::Instant,
};

use jiff::SignedDuration;
use luigi_core::{execution::scheduling::retry::RequestedWait, primitives::time::UtcTimestamp};

/// The longest wait a live run honours; a longer `Retry-After` cancels the retry instead of
/// leaving the run idle.
pub const MAX_RETRY_WAIT: SignedDuration = SignedDuration::from_mins(15);

/// One `Retry-After` value.
///
/// # Examples
///
/// ```
/// use jiff::SignedDuration;
/// use luigi_live::retry_after::RetryAfter;
///
/// let now = "2026-12-22T10:00:00Z".parse()?;
/// assert_eq!(RetryAfter::parse("30").map(|value| value.wait_from(now)), Some(SignedDuration::from_secs(30)));
/// let date = RetryAfter::parse("Tue, 22 Dec 2026 10:01:00 GMT").unwrap();
/// assert_eq!(date.wait_from(now), SignedDuration::from_secs(60));
/// assert_eq!(RetryAfter::parse("soon"), None);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryAfter {
    /// Delta-seconds.
    Seconds(u64),
    /// An HTTP date.
    Date(UtcTimestamp),
}

impl RetryAfter {
    /// Reads a header value, or `None` when it is neither form.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if !trimmed.is_empty() && trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
            return trimmed.parse().ok().map(Self::Seconds);
        }
        jiff::fmt::rfc2822::DateTimeParser::new()
            .parse_timestamp(trimmed)
            .ok()
            .map(|timestamp| Self::Date(UtcTimestamp::from_jiff(timestamp)))
    }

    /// How long to wait from `now`; a date in the past is no wait.
    #[must_use]
    pub fn wait_from(self, now: UtcTimestamp) -> SignedDuration {
        let wait = match self {
            Self::Seconds(seconds) => {
                SignedDuration::from_secs(i64::try_from(seconds).unwrap_or(i64::MAX))
            }
            Self::Date(moment) => moment.duration_since(now),
        };
        wait.max(SignedDuration::ZERO)
    }
}

/// What the tracker holds.
#[derive(Clone, Copy, Debug, Default)]
struct Tracked {
    /// The earliest moment the app allows the next request.
    not_before: Option<Instant>,
    /// The first wait that did not fit, with the time that was left.
    past_deadline: Option<(SignedDuration, SignedDuration)>,
}

/// The waits an app asked for during a run, shared by all of the run's attempts.
///
/// # Examples
///
/// ```
/// use jiff::SignedDuration;
/// use luigi_core::execution::scheduling::retry::RequestedWait;
/// use luigi_live::retry_after::RetryAfterTracker;
///
/// let tracker = RetryAfterTracker::default();
/// assert_eq!(tracker.requested(), None);
/// tracker.record(SignedDuration::from_secs(7_200), SignedDuration::from_secs(600));
/// assert_eq!(
///     tracker.requested(),
///     Some(RequestedWait::PastDeadline {
///         requested: SignedDuration::from_secs(7_200),
///         remaining: SignedDuration::from_secs(600),
///     })
/// );
/// ```
#[derive(Debug, Default)]
pub struct RetryAfterTracker {
    tracked: Mutex<Tracked>,
}

impl RetryAfterTracker {
    /// Records that the app asked to wait `asked`, with `left` until the scope window closes.
    /// The time left is capped at [`MAX_RETRY_WAIT`].
    pub fn record(&self, asked: SignedDuration, left: SignedDuration) {
        let remaining = left.min(MAX_RETRY_WAIT).max(SignedDuration::ZERO);
        let mut tracked = self.tracked.lock().unwrap_or_else(PoisonError::into_inner);
        if asked > remaining {
            tracked.past_deadline = tracked.past_deadline.or(Some((asked, remaining)));
            return;
        }
        let until = Instant::now().checked_add(asked.unsigned_abs());
        tracked.not_before = tracked.not_before.max(until);
    }

    /// The wait to ask the engine for before a retry, or `None` when the app asked for nothing
    /// that is still ahead.
    #[must_use]
    pub fn requested(&self) -> Option<RequestedWait> {
        let tracked = *self.tracked.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((requested, remaining)) = tracked.past_deadline {
            return Some(RequestedWait::PastDeadline {
                requested,
                remaining,
            });
        }
        let left = tracked.not_before?.checked_duration_since(Instant::now())?;
        SignedDuration::try_from(left)
            .ok()
            .filter(|wait| !wait.is_zero())
            .map(RequestedWait::AtLeast)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> UtcTimestamp {
        "2026-12-22T10:00:00Z".parse().unwrap()
    }

    #[test]
    fn parse_when_value_is_seconds_or_a_date_reads_both_and_refuses_the_rest() {
        assert_eq!(RetryAfter::parse(" 120 "), Some(RetryAfter::Seconds(120)));
        assert_eq!(
            RetryAfter::parse("Tue, 22 Dec 2026 09:59:00 GMT").map(|value| value.wait_from(now())),
            Some(SignedDuration::ZERO),
            "a date in the past is no wait"
        );
        for refused in ["", "-5", "1.5", "tomorrow", "99999999999999999999999"] {
            assert_eq!(RetryAfter::parse(refused), None, "{refused}");
        }
    }

    #[test]
    fn wait_from_when_seconds_pass_the_largest_duration_saturates() {
        let wait = RetryAfter::Seconds(u64::MAX).wait_from(now());

        assert_eq!(wait, SignedDuration::from_secs(i64::MAX));
    }

    #[test]
    fn record_when_waits_fit_keeps_the_latest_moment() {
        // Arrange
        let tracker = RetryAfterTracker::default();
        let hour = SignedDuration::from_hours(1);

        // Act
        tracker.record(SignedDuration::from_secs(60), hour);
        tracker.record(SignedDuration::from_secs(1), hour);

        // Assert
        let requested = tracker.requested();
        assert!(
            matches!(
                requested,
                Some(RequestedWait::AtLeast(wait))
                    if wait > SignedDuration::from_secs(50) && wait <= SignedDuration::from_secs(60)
            ),
            "{requested:?}"
        );
    }

    #[test]
    fn record_when_a_wait_passes_the_cap_or_the_window_cancels_retries_for_good() {
        // Arrange
        let capped = RetryAfterTracker::default();
        let closing = RetryAfterTracker::default();

        // Act
        capped.record(SignedDuration::from_mins(20), SignedDuration::from_hours(5));
        capped.record(SignedDuration::from_mins(30), SignedDuration::from_hours(5));
        closing.record(SignedDuration::from_secs(5), -SignedDuration::from_secs(1));

        // Assert
        assert_eq!(
            capped.requested(),
            Some(RequestedWait::PastDeadline {
                requested: SignedDuration::from_mins(20),
                remaining: MAX_RETRY_WAIT,
            }),
            "the first refused wait is kept"
        );
        assert_eq!(
            closing.requested(),
            Some(RequestedWait::PastDeadline {
                requested: SignedDuration::from_secs(5),
                remaining: SignedDuration::ZERO,
            })
        );
    }

    #[test]
    fn requested_when_the_wait_has_passed_asks_for_nothing() {
        // Arrange
        let tracker = RetryAfterTracker::default();
        let untouched = tracker.requested();

        // Act
        tracker.record(SignedDuration::ZERO, SignedDuration::from_hours(1));

        // Assert
        assert_eq!(untouched, None);
        assert_eq!(tracker.requested(), None);
    }
}
