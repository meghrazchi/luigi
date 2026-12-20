//! The host's limits on one action: its timeout and the model calls it may make.
//!
//! A guest is not trusted to behave. The gate refuses a model call whose id is reused or out of
//! sequence, whose body is too large, or that exceeds the per-action count or the per-second
//! rate, and it ends the action once its timeout has passed, also while the host waits for the
//! broker. Every refusal ends the action with a [`SessionError`]: a guest that breaks these rules
//! is faulty or hostile, so the session fails closed.

use std::{
    collections::VecDeque,
    fmt::Debug,
    time::{Duration, Instant},
};

use super::agent_session::SessionError;
use crate::protocol::messages::{CallId, MAX_MODEL_BODY_BYTES};

/// The default most model calls one action may make.
pub const DEFAULT_MAX_MODEL_CALLS: u32 = 64;

/// The default most model calls one action may make within one second.
pub const DEFAULT_MAX_MODEL_CALLS_PER_SECOND: u32 = 32;

/// The window of the rate limit.
const RATE_WINDOW: Duration = Duration::from_secs(1);

/// The limits the host applies to every action of a session.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::session::upcall_gate::{ActionLimits, DEFAULT_MAX_MODEL_CALLS};
///
/// let limits = ActionLimits::default();
/// assert_eq!(limits.max_model_calls, DEFAULT_MAX_MODEL_CALLS);
/// assert_eq!(limits.timeout, None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionLimits {
    /// The most model calls per action.
    pub max_model_calls: u32,
    /// The most model calls per action within any one second.
    pub max_model_calls_per_second: u32,
    /// How long one action may take, model calls included. `None` leaves the limit to the
    /// transport timeouts and the adapter's watchdog.
    pub timeout: Option<Duration>,
}

impl Default for ActionLimits {
    fn default() -> Self {
        Self {
            max_model_calls: DEFAULT_MAX_MODEL_CALLS,
            max_model_calls_per_second: DEFAULT_MAX_MODEL_CALLS_PER_SECOND,
            timeout: None,
        }
    }
}

/// A source of the current time for the session, so tests control it.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::session::upcall_gate::{SessionClock, SystemSessionClock};
///
/// let _now = SystemSessionClock.now();
/// ```
pub trait SessionClock: Debug + Send + Sync {
    /// The current instant.
    fn now(&self) -> Instant;
}

/// The real clock.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::session::upcall_gate::{SessionClock, SystemSessionClock};
///
/// assert!(SystemSessionClock.now() <= std::time::Instant::now());
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemSessionClock;

impl SessionClock for SystemSessionClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Tracks the model calls and the deadline of one running action.
#[derive(Debug)]
pub(crate) struct UpcallGate {
    limits: ActionLimits,
    deadline: Option<Instant>,
    next_call: CallId,
    calls: u32,
    recent: VecDeque<Instant>,
}

impl UpcallGate {
    /// Opens the gate of an action that started at `started`.
    pub(crate) fn new(limits: ActionLimits, started: Instant) -> Self {
        Self {
            limits,
            deadline: limits
                .timeout
                .and_then(|timeout| started.checked_add(timeout)),
            next_call: CallId::FIRST,
            calls: 0,
            recent: VecDeque::new(),
        }
    }

    /// When the action's time runs out.
    pub(crate) const fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Fails once the deadline has passed.
    pub(crate) fn check_deadline(&self, now: Instant) -> Result<(), SessionError> {
        match self.deadline {
            Some(deadline) if now >= deadline => Err(SessionError::ActionTimedOut),
            _ => Ok(()),
        }
    }

    /// Admits one model call or refuses it.
    pub(crate) fn admit(
        &mut self,
        call_id: CallId,
        body_length: usize,
        now: Instant,
    ) -> Result<(), SessionError> {
        self.check_deadline(now)?;
        if call_id < self.next_call {
            return Err(SessionError::DuplicateCallId { call_id });
        }
        if call_id != self.next_call {
            return Err(SessionError::UnexpectedCallId {
                expected: self.next_call,
                actual: call_id,
            });
        }
        if body_length > MAX_MODEL_BODY_BYTES {
            return Err(SessionError::ModelBodyTooLarge {
                length: body_length,
                limit: MAX_MODEL_BODY_BYTES,
            });
        }
        if self.calls >= self.limits.max_model_calls {
            return Err(SessionError::ModelCallLimit {
                limit: self.limits.max_model_calls,
            });
        }
        while self
            .recent
            .front()
            .is_some_and(|&earlier| now.saturating_duration_since(earlier) >= RATE_WINDOW)
        {
            self.recent.pop_front();
        }
        let in_window = u32::try_from(self.recent.len()).unwrap_or(u32::MAX);
        if in_window >= self.limits.max_model_calls_per_second {
            return Err(SessionError::ModelCallRate {
                limit: self.limits.max_model_calls_per_second,
            });
        }
        self.recent.push_back(now);
        self.calls = self.calls.saturating_add(1);
        self.next_call = call_id.next();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(count: u32, rate: u32, timeout: Option<Duration>) -> ActionLimits {
        ActionLimits {
            max_model_calls: count,
            max_model_calls_per_second: rate,
            timeout,
        }
    }

    fn millis(value: u64) -> Duration {
        Duration::from_millis(value)
    }

    fn after(start: Instant, offset: u64) -> Instant {
        start.checked_add(millis(offset)).unwrap()
    }

    #[test]
    fn admit_with_calls_in_sequence_accepts_them() {
        let start = Instant::now();
        let mut gate = UpcallGate::new(ActionLimits::default(), start);

        assert_eq!(gate.admit(CallId::new(1), 10, start), Ok(()));
        assert_eq!(
            gate.admit(CallId::new(2), MAX_MODEL_BODY_BYTES, start),
            Ok(())
        );
        assert_eq!(gate.deadline(), None);
    }

    #[test]
    fn admit_with_a_reused_call_id_returns_duplicate() {
        let start = Instant::now();
        let mut gate = UpcallGate::new(ActionLimits::default(), start);
        gate.admit(CallId::FIRST, 1, start).unwrap();

        assert_eq!(
            gate.admit(CallId::FIRST, 1, start),
            Err(SessionError::DuplicateCallId {
                call_id: CallId::FIRST
            })
        );
    }

    #[test]
    fn admit_with_a_skipped_call_id_returns_unexpected() {
        let start = Instant::now();
        let mut gate = UpcallGate::new(ActionLimits::default(), start);

        assert_eq!(
            gate.admit(CallId::new(5), 1, start),
            Err(SessionError::UnexpectedCallId {
                expected: CallId::FIRST,
                actual: CallId::new(5)
            })
        );
    }

    #[test]
    fn admit_with_an_oversized_body_returns_too_large() {
        let start = Instant::now();
        let mut gate = UpcallGate::new(ActionLimits::default(), start);

        assert_eq!(
            gate.admit(CallId::FIRST, MAX_MODEL_BODY_BYTES + 1, start),
            Err(SessionError::ModelBodyTooLarge {
                length: MAX_MODEL_BODY_BYTES + 1,
                limit: MAX_MODEL_BODY_BYTES
            })
        );
    }

    #[test]
    fn admit_past_the_count_limit_returns_limit() {
        let start = Instant::now();
        let mut gate = UpcallGate::new(limits(2, 100, None), start);
        gate.admit(CallId::new(1), 0, start).unwrap();
        gate.admit(CallId::new(2), 0, start).unwrap();

        assert_eq!(
            gate.admit(CallId::new(3), 0, start),
            Err(SessionError::ModelCallLimit { limit: 2 })
        );
    }

    #[test]
    fn admit_past_the_rate_limit_returns_rate_until_the_window_moves_on() {
        let start = Instant::now();
        let mut gate = UpcallGate::new(limits(100, 2, None), start);
        gate.admit(CallId::new(1), 0, start).unwrap();
        gate.admit(CallId::new(2), 0, after(start, 500)).unwrap();

        assert_eq!(
            gate.admit(CallId::new(3), 0, after(start, 900)),
            Err(SessionError::ModelCallRate { limit: 2 })
        );
        // One second after the first call it has left the window.
        assert_eq!(gate.admit(CallId::new(3), 0, after(start, 1000)), Ok(()));
    }

    #[test]
    fn admit_after_the_deadline_returns_timed_out() {
        let start = Instant::now();
        let mut gate = UpcallGate::new(limits(10, 10, Some(millis(100))), start);

        assert_eq!(gate.deadline(), Some(after(start, 100)));
        assert_eq!(gate.check_deadline(after(start, 99)), Ok(()));
        assert_eq!(
            gate.admit(CallId::FIRST, 0, after(start, 100)),
            Err(SessionError::ActionTimedOut)
        );
    }

    #[test]
    fn new_with_a_timeout_that_overflows_has_no_deadline() {
        let gate = UpcallGate::new(limits(1, 1, Some(Duration::MAX)), Instant::now());

        assert_eq!(gate.deadline(), None);
    }

    #[test]
    fn system_session_clock_now_moves_forward() {
        let before = Instant::now();
        assert!(SystemSessionClock.now() >= before);
    }
}
