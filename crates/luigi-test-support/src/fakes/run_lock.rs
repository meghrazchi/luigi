//! The in-memory fake `RunLockPort`.
//!
//! Every lock taken from one [`InMemoryRunLocks`] (and its clones) shares one set of held runs,
//! as every session of one database does. Dropping a held lock frees the run, as the end of a
//! database session does. The fake can be told to fail the next calls with `Unavailable`.

use std::{
    collections::BTreeSet,
    future::{Future, ready},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use luigi_core::{
    ports::run_lock::{HeldRunLock, RunLockError, RunLockPort},
    primitives::ids::RunId,
};

/// The reason given by injected failures.
pub const INJECTED_FAILURE: &str = "injected failure";

/// What the fake shares between its clones and its held locks.
#[derive(Debug, Default)]
struct LockState {
    held: BTreeSet<RunId>,
    failures_remaining: usize,
}

impl LockState {
    /// Uses up one injected failure, if any are left.
    fn take_failure(&mut self) -> Result<(), RunLockError> {
        if self.failures_remaining == 0 {
            return Ok(());
        }
        self.failures_remaining = self.failures_remaining.saturating_sub(1);
        Err(RunLockError::Unavailable {
            reason: INJECTED_FAILURE.to_owned(),
        })
    }
}

/// Locks the shared state, recovering from a poisoned lock.
fn lock_state(state: &Mutex<LockState>) -> MutexGuard<'_, LockState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A `RunLockPort` that keeps the held runs in memory.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::run_lock::{HeldRunLock, RunLockPort};
/// use luigi_core::primitives::ids::RunId;
/// use luigi_test_support::fakes::run_lock::InMemoryRunLocks;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let locks = InMemoryRunLocks::new();
/// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 1));
/// let held = locks.try_lock_run(run_id).await?;
/// assert!(locks.try_lock_run(run_id).await?.is_none());
/// if let Some(held) = held {
///     held.release().await?;
/// }
/// assert!(!locks.is_run_locked(run_id).await?);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, Default)]
pub struct InMemoryRunLocks {
    state: Arc<Mutex<LockState>>,
}

impl InMemoryRunLocks {
    /// No run is locked.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes the next `count` calls (of any method, releases included) fail with
    /// [`RunLockError::Unavailable`].
    pub fn fail_next_calls(&self, count: usize) {
        lock_state(&self.state).failures_remaining = count;
    }

    /// The runs held now (for assertions).
    #[must_use]
    pub fn held_runs(&self) -> Vec<RunId> {
        lock_state(&self.state).held.iter().copied().collect()
    }

    /// Takes the lock now.
    fn try_lock_now(&self, run_id: RunId) -> Result<Option<InMemoryRunLock>, RunLockError> {
        let mut state = lock_state(&self.state);
        state.take_failure()?;
        let is_taken = state.held.insert(run_id);
        drop(state);
        Ok(is_taken.then(|| InMemoryRunLock {
            run_id,
            state: Some(Arc::clone(&self.state)),
        }))
    }

    /// Checks the lock now.
    fn is_locked_now(&self, run_id: RunId) -> Result<bool, RunLockError> {
        let mut state = lock_state(&self.state);
        state.take_failure()?;
        Ok(state.held.contains(&run_id))
    }
}

impl RunLockPort for InMemoryRunLocks {
    type Lock = InMemoryRunLock;

    fn try_lock_run(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Option<InMemoryRunLock>, RunLockError>> + Send {
        ready(self.try_lock_now(run_id))
    }

    fn is_run_locked(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<bool, RunLockError>> + Send {
        ready(self.is_locked_now(run_id))
    }
}

/// A run lock held from an [`InMemoryRunLocks`]. Dropping it frees the run.
#[derive(Debug)]
pub struct InMemoryRunLock {
    run_id: RunId,
    /// The shared state, until the lock is released.
    state: Option<Arc<Mutex<LockState>>>,
}

impl InMemoryRunLock {
    /// Frees the run, once.
    fn free(&mut self) {
        if let Some(state) = self.state.take() {
            lock_state(&state).held.remove(&self.run_id);
        }
    }

    /// Releases now, unless a failure is injected; a failed release keeps the lock until drop.
    fn release_now(mut self) -> Result<(), RunLockError> {
        self.state
            .as_ref()
            .map_or(Ok(()), |state| lock_state(state).take_failure())
            .map(|()| self.free())
    }
}

impl Drop for InMemoryRunLock {
    fn drop(&mut self) {
        self.free();
    }
}

impl HeldRunLock for InMemoryRunLock {
    fn run_id(&self) -> RunId {
        self.run_id
    }

    fn release(self) -> impl Future<Output = Result<(), RunLockError>> + Send {
        ready(self.release_now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::run_lock::RunLockContract;

    fn run(number: u128) -> RunId {
        RunId::from_ulid(ulid::Ulid::from_parts(7, number))
    }

    #[tokio::test]
    async fn contract_when_run_against_fake_passes() {
        // Arrange
        let contract = RunLockContract::new();

        // Act
        let result = contract.verify(|| async { InMemoryRunLocks::new() }).await;

        // Assert
        assert_eq!(result, Ok(()));
    }

    #[tokio::test]
    async fn drop_when_a_held_lock_is_dropped_frees_the_run() {
        // Arrange
        let locks = InMemoryRunLocks::new();
        let held = locks.try_lock_run(run(1)).await.unwrap();

        // Act
        drop(held);

        // Assert
        assert!(!locks.is_run_locked(run(1)).await.unwrap());
        assert_eq!(locks.held_runs(), Vec::<RunId>::new());
    }

    #[tokio::test]
    async fn fail_next_calls_when_set_fails_that_many_calls_then_recovers() {
        // Arrange
        let locks = InMemoryRunLocks::new();
        let held = locks.try_lock_run(run(2)).await.unwrap().unwrap();
        locks.fail_next_calls(3);

        // Act
        let failed = [
            locks.try_lock_run(run(3)).await.err(),
            locks.is_run_locked(run(2)).await.err(),
            held.release().await.err(),
        ];
        let recovered = locks.is_run_locked(run(2)).await;

        // Assert
        let unavailable = RunLockError::Unavailable {
            reason: INJECTED_FAILURE.to_owned(),
        };
        assert!(
            failed
                .iter()
                .all(|error| error.as_ref() == Some(&unavailable))
        );
        assert_eq!(
            recovered,
            Ok(false),
            "a failed release frees the run on drop"
        );
    }

    #[tokio::test]
    async fn held_runs_when_two_runs_are_locked_lists_both_in_order() {
        // Arrange
        let locks = InMemoryRunLocks::new();
        let second = locks.clone();

        // Act
        let first_lock = locks.try_lock_run(run(5)).await.unwrap().unwrap();
        let second_lock = second.try_lock_run(run(4)).await.unwrap().unwrap();

        // Assert
        assert_eq!(locks.held_runs(), vec![run(4), run(5)]);
        assert_eq!(
            (first_lock.run_id(), second_lock.run_id()),
            (run(5), run(4))
        );
    }
}
