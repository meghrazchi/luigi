//! The asynchronous `RunLockPort`: one driver per run (ADR-0059 d).
//!
//! `luigi run` and `luigi run resume` hold the lock of a run for as long as they drive it. A run
//! left `Running` by a crash has no lock holder, which tells it apart from a run that another
//! process still drives. With several workers, leases replace the lock (ADR-0034).
//!
//! The port's methods return `impl Future + Send`, so `luigi-core` still depends on no async
//! runtime (ADR-0055 c). Every adapter must pass the contract suite in
//! `luigi_test_support::contracts::run_lock`.

use std::future::Future;

use crate::primitives::ids::RunId;

/// Errors of a run lock store.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::run_lock::RunLockError;
///
/// let error = RunLockError::Unavailable { reason: "connection refused".to_owned() };
/// assert!(error.to_string().contains("try again"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RunLockError {
    /// The store cannot be reached or timed out. No lock was taken or released by the call.
    #[error(
        "the run lock is unavailable: {reason}; check that the database is reachable and try \
         again"
    )]
    Unavailable {
        /// What went wrong.
        reason: String,
    },
}

/// The 64-bit key of a run's lock: the two halves of the run's ULID combined with XOR.
///
/// The same run ID always gives the same key, in every process and on every platform. Two runs
/// can share a key only by a 64-bit collision; that would refuse a resume, never allow two
/// drivers.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::run_lock::run_lock_key;
/// use luigi_core::primitives::ids::RunId;
///
/// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(0, 5));
/// assert_eq!(run_lock_key(run_id), 5);
/// assert_eq!(run_lock_key(run_id), run_lock_key(run_id));
/// ```
#[must_use]
pub fn run_lock_key(run_id: RunId) -> i64 {
    let bits = run_id.as_ulid().0;
    let high = u64::try_from(bits >> 64_u32).unwrap_or_default();
    let low = u64::try_from(bits & u128::from(u64::MAX)).unwrap_or_default();
    i64::from_be_bytes((high ^ low).to_be_bytes())
}

/// A lock this process holds on one run.
///
/// Releasing it with [`release`](Self::release) frees the run at once. Dropping it without a
/// release also frees the run, as soon as the store notices that the holder is gone (for
/// PostgreSQL, when its session ends); a crashed process therefore never keeps a run locked.
pub trait HeldRunLock: Send {
    /// The locked run.
    fn run_id(&self) -> RunId;

    /// Releases the lock.
    ///
    /// # Errors
    ///
    /// Returns [`RunLockError::Unavailable`] when the store cannot be reached; the lock is then
    /// freed when its holder is dropped.
    fn release(self) -> impl Future<Output = Result<(), RunLockError>> + Send;
}

/// Takes and checks the one-driver lock of runs.
///
/// Rules every adapter keeps (checked by the shared contract suite):
///
/// - [`try_lock_run`](Self::try_lock_run) never waits: it returns the held lock, or `None` when
///   another holder has the run, also another holder from the same adapter.
/// - Locks of different runs are independent.
/// - [`is_run_locked`](Self::is_run_locked) says whether anyone holds the run's lock.
/// - After [`HeldRunLock::release`] the run can be locked again at once.
///
/// # Examples
///
/// ```
/// use std::future::{ready, Future};
/// use std::pin::pin;
/// use std::task::{Context, Poll, Waker};
/// use luigi_core::ports::run_lock::*;
/// use luigi_core::primitives::ids::RunId;
///
/// struct Never;
/// struct NoLock;
/// impl HeldRunLock for NoLock {
///     fn run_id(&self) -> RunId {
///         RunId::from_ulid(ulid::Ulid::nil())
///     }
///     fn release(self) -> impl Future<Output = Result<(), RunLockError>> + Send {
///         ready(Ok(()))
///     }
/// }
/// impl RunLockPort for Never {
///     type Lock = NoLock;
///     fn try_lock_run(&self, _run_id: RunId) -> impl Future<Output = Result<Option<NoLock>, RunLockError>> + Send {
///         ready(Ok(None))
///     }
///     fn is_run_locked(&self, _run_id: RunId) -> impl Future<Output = Result<bool, RunLockError>> + Send {
///         ready(Ok(true))
///     }
/// }
///
/// let mut future = pin!(Never.is_run_locked(RunId::from_ulid(ulid::Ulid::nil())));
/// let polled = future.as_mut().poll(&mut Context::from_waker(Waker::noop()));
/// assert_eq!(polled, Poll::Ready(Ok(true)));
/// ```
pub trait RunLockPort: Send + Sync {
    /// The held lock this adapter returns.
    type Lock: HeldRunLock;

    /// Takes the run's lock if nobody holds it.
    ///
    /// # Errors
    ///
    /// Returns [`RunLockError::Unavailable`] when the store cannot be reached.
    fn try_lock_run(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Option<Self::Lock>, RunLockError>> + Send;

    /// Whether anyone, this process included, holds the run's lock.
    ///
    /// # Errors
    ///
    /// Returns [`RunLockError::Unavailable`] when the store cannot be reached.
    fn is_run_locked(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<bool, RunLockError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_lock_key_when_halves_differ_combines_them_with_xor() {
        // Arrange
        let run_id = RunId::from_ulid(ulid::Ulid::from_bytes([
            0, 0, 0, 0, 0, 0, 0xF0, 0x0F, 0, 0, 0, 0, 0, 0, 0x0F, 0x0F,
        ]));

        // Act
        let key = run_lock_key(run_id);

        // Assert
        assert_eq!(key, 0xFF00);
    }

    #[test]
    fn run_lock_key_when_the_top_bit_is_set_is_negative() {
        // Arrange
        let run_id = RunId::from_ulid(ulid::Ulid::from_bytes([
            0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]));

        // Act
        let key = run_lock_key(run_id);

        // Assert
        assert_eq!(key, i64::MIN);
    }

    #[test]
    fn run_lock_error_when_shown_says_what_to_do_next() {
        // Arrange
        let error = RunLockError::Unavailable {
            reason: "timeout".to_owned(),
        };

        // Act
        let text = error.to_string();

        // Assert
        assert_eq!(
            text,
            "the run lock is unavailable: timeout; check that the database is reachable and try \
             again"
        );
    }
}
