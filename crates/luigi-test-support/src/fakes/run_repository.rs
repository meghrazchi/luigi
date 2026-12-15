//! The in-memory fake `RunRepositoryPort`.
//!
//! It keeps every event in memory, applies the same batch rules as the PostgreSQL adapter, and
//! can be told to fail the next calls with `Unavailable`, so retry paths of the engine can be
//! tested without a database (ADR-0047).

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    future::{Future, ready},
    sync::{Mutex, MutexGuard, PoisonError},
};

use luigi_core::{
    execution::events::{
        envelope::{EventSequence, RunEventEnvelope},
        payload::RunEventKind,
        progress::RunProgress,
    },
    ports::run_repository::{
        AppendConflict, AppendReceipt, RunRepositoryError, RunRepositoryPort, check_append_batch,
    },
    primitives::ids::{EventId, RunId},
};

/// The reason given by injected failures.
pub const INJECTED_FAILURE: &str = "injected failure";

/// Everything the fake stores.
#[derive(Debug, Default)]
struct RepositoryState {
    events: BTreeMap<EventId, RunEventEnvelope>,
    positions: BTreeMap<(RunId, EventSequence), EventId>,
    failures_remaining: usize,
}

impl RepositoryState {
    /// Uses up one injected failure, if any are left.
    fn take_failure(&mut self) -> Result<(), RunRepositoryError> {
        if self.failures_remaining == 0 {
            return Ok(());
        }
        self.failures_remaining = self.failures_remaining.saturating_sub(1);
        Err(RunRepositoryError::Unavailable {
            reason: INJECTED_FAILURE.to_owned(),
        })
    }

    /// The events of one run, ordered by sequence.
    fn run_events(&self, run_id: RunId) -> Vec<RunEventEnvelope> {
        self.positions
            .range((run_id, EventSequence::new(0))..=(run_id, EventSequence::new(u64::MAX)))
            .filter_map(|(_, event_id)| self.events.get(event_id).cloned())
            .collect()
    }
}

/// Turns a projection error into the repository's corruption error.
fn corrupted(error: impl fmt::Display) -> RunRepositoryError {
    RunRepositoryError::Corrupted {
        detail: error.to_string(),
    }
}

/// A `RunRepositoryPort` that keeps everything in memory.
///
/// It is `Send + Sync`; every call completes at once. One fake per test keeps tests independent.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::run_repository::RunRepositoryPort;
/// use luigi_test_support::fakes::run_repository::InMemoryRunRepository;
///
/// let repository = InMemoryRunRepository::new();
/// assert_eq!(repository.stored_event_count(), 0);
/// ```
#[derive(Debug, Default)]
pub struct InMemoryRunRepository {
    state: Mutex<RepositoryState>,
}

impl InMemoryRunRepository {
    /// An empty repository.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::fakes::run_repository::InMemoryRunRepository;
    ///
    /// assert_eq!(InMemoryRunRepository::new().stored_event_count(), 0);
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes the next `count` calls (of any method) fail with
    /// [`RunRepositoryError::Unavailable`] and store nothing.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::future::Future;
    /// use std::pin::pin;
    /// use std::task::{Context, Poll, Waker};
    /// use luigi_core::ports::run_repository::{RunRepositoryError, RunRepositoryPort};
    /// use luigi_test_support::fakes::run_repository::InMemoryRunRepository;
    ///
    /// let repository = InMemoryRunRepository::new();
    /// repository.fail_next_calls(1);
    /// let mut first = pin!(repository.list_unfinished_runs());
    /// let polled = first.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    /// assert!(matches!(polled, Poll::Ready(Err(RunRepositoryError::Unavailable { .. }))));
    /// ```
    pub fn fail_next_calls(&self, count: usize) {
        self.lock().failures_remaining = count;
    }

    /// How many distinct events are stored, across all runs.
    #[must_use]
    pub fn stored_event_count(&self) -> usize {
        self.lock().events.len()
    }

    /// Every stored event, ordered by run and then sequence. Injected failures do not apply.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::fakes::run_repository::InMemoryRunRepository;
    ///
    /// assert!(InMemoryRunRepository::new().stored_events().is_empty());
    /// ```
    #[must_use]
    pub fn stored_events(&self) -> Vec<RunEventEnvelope> {
        let state = self.lock();
        state
            .positions
            .values()
            .filter_map(|event_id| state.events.get(event_id).cloned())
            .collect()
    }

    /// Locks the state, recovering from a poisoned lock.
    fn lock(&self) -> MutexGuard<'_, RepositoryState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Appends a batch now.
    fn append_now(
        &self,
        batch: Vec<RunEventEnvelope>,
    ) -> Result<AppendReceipt, RunRepositoryError> {
        let mut state = self.lock();
        state.take_failure()?;
        check_append_batch(&batch)?;
        let mut receipt = AppendReceipt::default();
        let mut fresh = Vec::new();
        for event in batch {
            if let Some(stored) = state.events.get(&event.event_id()) {
                if *stored != event {
                    return Err(RunRepositoryError::Conflict {
                        conflict: AppendConflict::EventIdReused {
                            event_id: event.event_id(),
                        },
                    });
                }
                receipt.already_present = receipt.already_present.saturating_add(1);
                continue;
            }
            let position = (event.run_id(), event.sequence());
            if let Some(existing_event_id) = state.positions.get(&position) {
                return Err(RunRepositoryError::Conflict {
                    conflict: AppendConflict::SequenceTaken {
                        run_id: event.run_id(),
                        sequence: event.sequence(),
                        existing_event_id: *existing_event_id,
                    },
                });
            }
            fresh.push(event);
        }
        receipt.newly_stored = fresh.len();
        for event in fresh {
            state
                .positions
                .insert((event.run_id(), event.sequence()), event.event_id());
            state.events.insert(event.event_id(), event);
        }
        drop(state);
        Ok(receipt)
    }

    /// Loads one run's progress now.
    fn load_run_progress_now(
        &self,
        run_id: RunId,
    ) -> Result<Option<RunProgress>, RunRepositoryError> {
        let mut state = self.lock();
        state.take_failure()?;
        let events = state.run_events(run_id);
        drop(state);
        if events.is_empty() {
            return Ok(None);
        }
        RunProgress::from_events(run_id, &events)
            .map(Some)
            .map_err(corrupted)
    }

    /// Lists the unfinished runs now.
    fn list_unfinished_runs_now(&self) -> Result<Vec<RunId>, RunRepositoryError> {
        let mut state = self.lock();
        state.take_failure()?;
        let runs_with = |kind: RunEventKind| -> BTreeSet<RunId> {
            state
                .events
                .values()
                .filter(|event| event.kind() == kind)
                .map(RunEventEnvelope::run_id)
                .collect()
        };
        let started = runs_with(RunEventKind::RunStarted);
        let finished = runs_with(RunEventKind::RunFinished);
        drop(state);
        Ok(started.difference(&finished).copied().collect())
    }

    /// Loads one run's events now.
    fn load_run_events_now(
        &self,
        run_id: RunId,
    ) -> Result<Vec<RunEventEnvelope>, RunRepositoryError> {
        let mut state = self.lock();
        state.take_failure()?;
        Ok(state.run_events(run_id))
    }
}

impl RunRepositoryPort for InMemoryRunRepository {
    fn append_events(
        &self,
        batch: Vec<RunEventEnvelope>,
    ) -> impl Future<Output = Result<AppendReceipt, RunRepositoryError>> + Send {
        ready(self.append_now(batch))
    }

    fn load_run_progress(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Option<RunProgress>, RunRepositoryError>> + Send {
        ready(self.load_run_progress_now(run_id))
    }

    fn list_unfinished_runs(
        &self,
    ) -> impl Future<Output = Result<Vec<RunId>, RunRepositoryError>> + Send {
        ready(self.list_unfinished_runs_now())
    }

    fn load_run_events(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Vec<RunEventEnvelope>, RunRepositoryError>> + Send {
        ready(self.load_run_events_now(run_id))
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet, sync::Arc};

    use luigi_core::execution::events::progress::RunProgressError;

    use super::*;
    use crate::contracts::run_repository::{RunRepositoryContract, fixture_run_id};

    fn story() -> Vec<RunEventEnvelope> {
        RunRepositoryContract::new()
            .unwrap()
            .story_events()
            .to_vec()
    }

    #[tokio::test]
    async fn contract_when_run_against_fake_passes() {
        // Arrange
        let contract = RunRepositoryContract::new().unwrap();

        // Act
        let result = contract
            .verify(|| async { InMemoryRunRepository::new() })
            .await;

        // Assert
        assert_eq!(result, Ok(()));
    }

    #[tokio::test]
    async fn fail_next_calls_when_set_fails_that_many_calls_then_recovers() {
        // Arrange
        let repository = InMemoryRunRepository::new();
        let events = story();
        let run_id = fixture_run_id(1);
        repository.fail_next_calls(4);

        // Act
        let failed = [
            repository.append_events(events.clone()).await.err(),
            repository.load_run_progress(run_id).await.err(),
            repository.list_unfinished_runs().await.err(),
            repository.load_run_events(run_id).await.err(),
        ];
        let recovered = repository.append_events(events.clone()).await;

        // Assert
        let unavailable = RunRepositoryError::Unavailable {
            reason: INJECTED_FAILURE.to_owned(),
        };
        assert!(
            failed
                .iter()
                .all(|error| error.as_ref() == Some(&unavailable))
        );
        assert_eq!(recovered.unwrap().newly_stored, events.len());
        assert_eq!(repository.stored_event_count(), events.len());
    }

    #[tokio::test]
    async fn stored_events_when_runs_were_appended_out_of_order_lists_them_by_run_and_sequence() {
        // Arrange
        let repository = InMemoryRunRepository::new();
        let events = story();
        let reversed: Vec<RunEventEnvelope> = events.iter().rev().cloned().collect();
        repository.append_events(reversed).await.unwrap();
        repository.fail_next_calls(1);

        // Act
        let stored = repository.stored_events();

        // Assert
        assert_eq!(stored, events);
    }

    #[test]
    fn corrupted_when_given_a_projection_error_keeps_its_message() {
        // Arrange
        let error = RunProgressError::ForeignRun {
            expected: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
            actual: RunId::from_ulid(ulid::Ulid::from_parts(2, 2)),
        };

        // Act
        let mapped = corrupted(&error);

        // Assert
        assert_eq!(
            mapped,
            RunRepositoryError::Corrupted {
                detail: error.to_string()
            }
        );
    }

    #[test]
    fn parallel_threads_when_appending_the_same_batch_store_each_event_once() {
        // Arrange
        let repository = Arc::new(InMemoryRunRepository::new());
        let events = story();

        // Act
        #[allow(
            clippy::needless_collect,
            reason = "every thread must start before the first join"
        )]
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let shared = Arc::clone(&repository);
                let batch = events.clone();
                std::thread::spawn(move || shared.append_now(batch).unwrap())
            })
            .collect();
        let receipts: Vec<AppendReceipt> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();

        // Assert
        let newly_stored: usize = receipts.iter().map(|receipt| receipt.newly_stored).sum();
        assert_eq!(newly_stored, events.len());
        assert!(
            receipts
                .iter()
                .all(|receipt| receipt.total() == events.len())
        );
        assert_eq!(repository.stored_event_count(), events.len());
        let distinct: BTreeSet<EventId> = events.iter().map(RunEventEnvelope::event_id).collect();
        assert_eq!(distinct.len(), events.len());
    }
}
