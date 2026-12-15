//! The asynchronous `RunRepositoryPort`: append run events, read what resume needs (ADR-0055).
//!
//! The port's methods return `impl Future + Send`, so `luigi-core` still depends on no async
//! runtime (ADR-0011 as clarified by ADR-0055 (c)). Every adapter must pass the contract suite in
//! `luigi_test_support::contracts::run_repository`.

use std::{collections::BTreeSet, future::Future};

use crate::{
    execution::events::{
        envelope::{EventSequence, RunEventEnvelope},
        progress::RunProgress,
    },
    primitives::ids::{EventId, RunId},
};

/// The most events one append may carry.
pub const MAX_APPEND_BATCH_EVENTS: usize = 1_000;

/// What an append did.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::run_repository::AppendReceipt;
///
/// let receipt = AppendReceipt { newly_stored: 3, already_present: 1 };
/// assert_eq!(receipt.total(), 4);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AppendReceipt {
    /// Events stored by this call.
    pub newly_stored: usize,
    /// Events whose ID was already stored with the same content; replays are not errors.
    pub already_present: usize,
}

impl AppendReceipt {
    /// All events of the batch.
    #[must_use]
    pub const fn total(self) -> usize {
        self.newly_stored.saturating_add(self.already_present)
    }
}

/// Why a batch was rejected before anything was stored.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::run_repository::InvalidBatchReason;
///
/// assert_eq!(InvalidBatchReason::Empty.to_string(), "the batch is empty");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidBatchReason {
    /// The batch has no events.
    #[error("the batch is empty")]
    Empty,
    /// The batch has more than [`MAX_APPEND_BATCH_EVENTS`] events.
    #[error("the batch has {event_count} events, above the limit of {limit}")]
    TooLarge {
        /// Events in the batch.
        event_count: usize,
        /// The limit.
        limit: usize,
    },
    /// Two events of the batch share an ID.
    #[error("event {event_id} appears twice in the batch")]
    DuplicateEventId {
        /// The repeated ID.
        event_id: EventId,
    },
    /// Two events of the batch share a run and sequence number.
    #[error("run {run_id} has two events with sequence {sequence} in the batch")]
    DuplicateSequence {
        /// The run.
        run_id: RunId,
        /// The repeated sequence number.
        sequence: EventSequence,
    },
}

/// An append that contradicts what is already stored.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::run_repository::AppendConflict;
/// use luigi_core::primitives::ids::EventId;
///
/// let conflict = AppendConflict::EventIdReused { event_id: EventId::from_ulid(ulid::Ulid::from_parts(1, 1)) };
/// assert!(conflict.to_string().contains("different content"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AppendConflict {
    /// The event ID is stored with different content.
    #[error("event {event_id} is already stored with different content")]
    EventIdReused {
        /// The reused ID.
        event_id: EventId,
    },
    /// Another event already holds this run's sequence number.
    #[error("run {run_id} already has event {existing_event_id} at sequence {sequence}")]
    SequenceTaken {
        /// The run.
        run_id: RunId,
        /// The taken sequence number.
        sequence: EventSequence,
        /// The event that holds it.
        existing_event_id: EventId,
    },
}

/// Errors of a run repository.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::run_repository::RunRepositoryError;
///
/// let error = RunRepositoryError::Unavailable { reason: "connection refused".to_owned() };
/// assert!(error.is_retryable());
/// assert!(error.to_string().contains("retry"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RunRepositoryError {
    /// The store cannot be reached or timed out. Nothing from the call was stored.
    #[error("run repository unavailable: {reason}; retry the same batch with back-off")]
    Unavailable {
        /// What went wrong.
        reason: String,
    },
    /// The batch contradicts stored events. Nothing from the batch was stored.
    #[error("run event append conflict: {conflict}; this is an event writer bug, do not retry")]
    Conflict {
        /// What contradicts.
        conflict: AppendConflict,
    },
    /// The batch is malformed. Nothing from the batch was stored.
    #[error("invalid run event batch: {reason}; fix or split the batch")]
    InvalidBatch {
        /// What is wrong.
        reason: InvalidBatchReason,
    },
    /// Stored data cannot be read back as valid events.
    #[error(
        "stored run events are corrupted: {detail}; check the database and restore from a backup"
    )]
    Corrupted {
        /// What could not be read.
        detail: String,
    },
}

impl RunRepositoryError {
    /// Whether the same call may succeed when retried.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::run_repository::{InvalidBatchReason, RunRepositoryError};
    ///
    /// assert!(!RunRepositoryError::InvalidBatch { reason: InvalidBatchReason::Empty }.is_retryable());
    /// ```
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::Unavailable { .. })
    }
}

/// Checks the rules every adapter applies to a batch before storing anything: not empty, at most
/// [`MAX_APPEND_BATCH_EVENTS`] events, no repeated event ID, no repeated run and sequence.
///
/// # Errors
///
/// Returns [`RunRepositoryError::InvalidBatch`] naming the first broken rule.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::run_repository::{check_append_batch, InvalidBatchReason, RunRepositoryError};
///
/// assert_eq!(
///     check_append_batch(&[]),
///     Err(RunRepositoryError::InvalidBatch { reason: InvalidBatchReason::Empty })
/// );
/// ```
pub fn check_append_batch(batch: &[RunEventEnvelope]) -> Result<(), RunRepositoryError> {
    let invalid = |reason| Err(RunRepositoryError::InvalidBatch { reason });
    if batch.is_empty() {
        return invalid(InvalidBatchReason::Empty);
    }
    if batch.len() > MAX_APPEND_BATCH_EVENTS {
        return invalid(InvalidBatchReason::TooLarge {
            event_count: batch.len(),
            limit: MAX_APPEND_BATCH_EVENTS,
        });
    }
    let mut event_ids = BTreeSet::new();
    let mut positions = BTreeSet::new();
    for event in batch {
        if !event_ids.insert(event.event_id()) {
            return invalid(InvalidBatchReason::DuplicateEventId {
                event_id: event.event_id(),
            });
        }
        if !positions.insert((event.run_id(), event.sequence())) {
            return invalid(InvalidBatchReason::DuplicateSequence {
                run_id: event.run_id(),
                sequence: event.sequence(),
            });
        }
    }
    Ok(())
}

/// Stores run events and reads the projections that resume and reconciliation need.
///
/// Rules every adapter keeps (checked by the shared contract suite):
///
/// - [`append_events`](Self::append_events) first applies [`check_append_batch`]. It is atomic:
///   all events are stored, or none. It is idempotent by [`EventId`]: an event stored before
///   with the same content counts as already present; with different content, or a sequence
///   number that another event of the run holds, the whole batch fails with
///   [`RunRepositoryError::Conflict`].
/// - [`load_run_events`](Self::load_run_events) returns a run's events ordered by sequence.
/// - [`load_run_progress`](Self::load_run_progress) returns the same projection as folding the
///   run's events with [`RunProgress::from_events`], or `None` for a run without events.
/// - [`list_unfinished_runs`](Self::list_unfinished_runs) lists runs with `run-started` but no
///   `run-finished`, in run ID order.
///
/// # Examples
///
/// ```
/// use std::future::{ready, Future};
/// use std::pin::pin;
/// use std::task::{Context, Poll, Waker};
/// use luigi_core::execution::events::{envelope::RunEventEnvelope, progress::RunProgress};
/// use luigi_core::ports::run_repository::*;
/// use luigi_core::primitives::ids::RunId;
///
/// struct Empty;
/// impl RunRepositoryPort for Empty {
///     fn append_events(
///         &self,
///         batch: Vec<RunEventEnvelope>,
///     ) -> impl Future<Output = Result<AppendReceipt, RunRepositoryError>> + Send {
///         ready(check_append_batch(&batch).map(|()| AppendReceipt { newly_stored: batch.len(), already_present: 0 }))
///     }
///     fn load_run_progress(
///         &self,
///         _run_id: RunId,
///     ) -> impl Future<Output = Result<Option<RunProgress>, RunRepositoryError>> + Send {
///         ready(Ok(None))
///     }
///     fn list_unfinished_runs(&self) -> impl Future<Output = Result<Vec<RunId>, RunRepositoryError>> + Send {
///         ready(Ok(Vec::new()))
///     }
///     fn load_run_events(
///         &self,
///         _run_id: RunId,
///     ) -> impl Future<Output = Result<Vec<RunEventEnvelope>, RunRepositoryError>> + Send {
///         ready(Ok(Vec::new()))
///     }
/// }
///
/// let mut future = pin!(Empty.list_unfinished_runs());
/// let polled = future.as_mut().poll(&mut Context::from_waker(Waker::noop()));
/// assert_eq!(polled, Poll::Ready(Ok(Vec::new())));
/// ```
pub trait RunRepositoryPort: Send + Sync {
    /// Appends a batch of events atomically and idempotently.
    ///
    /// # Errors
    ///
    /// Returns [`RunRepositoryError::InvalidBatch`] for a batch that breaks
    /// [`check_append_batch`], [`RunRepositoryError::Conflict`] when it contradicts stored
    /// events, and [`RunRepositoryError::Unavailable`] when the store cannot be reached.
    fn append_events(
        &self,
        batch: Vec<RunEventEnvelope>,
    ) -> impl Future<Output = Result<AppendReceipt, RunRepositoryError>> + Send;

    /// Loads the progress projection of one run, or `None` when the run has no events.
    ///
    /// # Errors
    ///
    /// Returns [`RunRepositoryError::Unavailable`] or [`RunRepositoryError::Corrupted`].
    fn load_run_progress(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Option<RunProgress>, RunRepositoryError>> + Send;

    /// Lists the runs that started and have not finished, in run ID order.
    ///
    /// # Errors
    ///
    /// Returns [`RunRepositoryError::Unavailable`] or [`RunRepositoryError::Corrupted`].
    fn list_unfinished_runs(
        &self,
    ) -> impl Future<Output = Result<Vec<RunId>, RunRepositoryError>> + Send;

    /// Loads every event of one run, ordered by sequence; empty for an unknown run.
    ///
    /// # Errors
    ///
    /// Returns [`RunRepositoryError::Unavailable`] or [`RunRepositoryError::Corrupted`].
    fn load_run_events(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Vec<RunEventEnvelope>, RunRepositoryError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        execution::events::{envelope::RunEventParts, payload::RunEventPayload},
        primitives::ids::AttemptId,
    };

    fn event(event_number: u128, run_number: u128, sequence: u64) -> RunEventEnvelope {
        RunEventEnvelope::new(RunEventParts {
            event_id: EventId::from_ulid(ulid::Ulid::from_parts(1, event_number)),
            run_id: RunId::from_ulid(ulid::Ulid::from_parts(2, run_number)),
            attempt_id: Some(AttemptId::from_ulid(ulid::Ulid::from_parts(3, 3))),
            sequence: EventSequence::new(sequence),
            occurred_at: crate::primitives::time::UtcTimestamp::from_unix_milliseconds(0).unwrap(),
            payload: RunEventPayload::AttemptStarted { sandbox_id: None },
        })
        .unwrap()
    }

    fn reason_of(batch: &[RunEventEnvelope]) -> Option<InvalidBatchReason> {
        match check_append_batch(batch) {
            Err(RunRepositoryError::InvalidBatch { reason }) => Some(reason),
            _ => None,
        }
    }

    #[test]
    fn check_append_batch_when_valid_accepts_same_sequence_in_different_runs() {
        // Arrange
        let batch = [event(1, 1, 1), event(2, 2, 1), event(3, 1, 2)];

        // Act
        let result = check_append_batch(&batch);

        // Assert
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn check_append_batch_when_empty_returns_empty() {
        // Arrange
        let batch: [RunEventEnvelope; 0] = [];

        // Act
        let reason = reason_of(&batch);

        // Assert
        assert_eq!(reason, Some(InvalidBatchReason::Empty));
    }

    #[test]
    fn check_append_batch_when_above_the_limit_returns_too_large() {
        // Arrange
        let batch: Vec<RunEventEnvelope> = (0..=MAX_APPEND_BATCH_EVENTS)
            .map(|position| {
                let number = u64::try_from(position).unwrap();
                event(u128::from(number), 1, number)
            })
            .collect();

        // Act
        let reason = reason_of(&batch);

        // Assert
        assert_eq!(
            reason,
            Some(InvalidBatchReason::TooLarge {
                event_count: 1_001,
                limit: MAX_APPEND_BATCH_EVENTS,
            })
        );
        assert_eq!(reason_of(&batch[..MAX_APPEND_BATCH_EVENTS]), None);
    }

    #[test]
    fn check_append_batch_when_an_event_id_repeats_returns_duplicate_event_id() {
        // Arrange
        let batch = [event(1, 1, 1), event(1, 1, 2)];

        // Act
        let reason = reason_of(&batch);

        // Assert
        assert_eq!(
            reason,
            Some(InvalidBatchReason::DuplicateEventId {
                event_id: EventId::from_ulid(ulid::Ulid::from_parts(1, 1)),
            })
        );
    }

    #[test]
    fn check_append_batch_when_a_sequence_repeats_in_a_run_returns_duplicate_sequence() {
        // Arrange
        let batch = [event(1, 1, 4), event(2, 1, 4)];

        // Act
        let reason = reason_of(&batch);

        // Assert
        assert_eq!(
            reason,
            Some(InvalidBatchReason::DuplicateSequence {
                run_id: RunId::from_ulid(ulid::Ulid::from_parts(2, 1)),
                sequence: EventSequence::new(4),
            })
        );
    }

    #[test]
    fn is_retryable_when_error_is_unavailable_is_the_only_true_case() {
        // Arrange
        let errors = [
            RunRepositoryError::Unavailable {
                reason: "down".to_owned(),
            },
            RunRepositoryError::Conflict {
                conflict: AppendConflict::SequenceTaken {
                    run_id: RunId::from_ulid(ulid::Ulid::from_parts(2, 1)),
                    sequence: EventSequence::FIRST,
                    existing_event_id: EventId::from_ulid(ulid::Ulid::from_parts(1, 1)),
                },
            },
            RunRepositoryError::InvalidBatch {
                reason: InvalidBatchReason::Empty,
            },
            RunRepositoryError::Corrupted {
                detail: "bad json".to_owned(),
            },
        ];

        // Act
        let retryable: Vec<bool> = errors
            .iter()
            .map(RunRepositoryError::is_retryable)
            .collect();

        // Assert
        assert_eq!(retryable, vec![true, false, false, false]);
        assert!(errors.iter().all(|error| !error.to_string().is_empty()));
    }

    #[test]
    fn batch_reasons_and_conflicts_when_displayed_name_the_offending_values() {
        // Arrange
        let event_id = EventId::from_ulid(ulid::Ulid::from_parts(1, 1));
        let run_id = RunId::from_ulid(ulid::Ulid::from_parts(2, 1));
        let reasons = [
            InvalidBatchReason::TooLarge {
                event_count: 1_001,
                limit: MAX_APPEND_BATCH_EVENTS,
            },
            InvalidBatchReason::DuplicateEventId { event_id },
            InvalidBatchReason::DuplicateSequence {
                run_id,
                sequence: EventSequence::new(4),
            },
        ];
        let conflict = AppendConflict::EventIdReused { event_id };

        // Act
        let messages: Vec<String> = reasons.iter().map(ToString::to_string).collect();

        // Assert
        assert!(messages[0].contains("1001"));
        assert!(messages[1].contains(&event_id.to_string()));
        assert!(messages[2].contains("sequence 4"));
        assert!(conflict.to_string().contains(&event_id.to_string()));
    }

    #[test]
    fn append_receipt_when_totalled_adds_both_counts() {
        // Arrange
        let receipt = AppendReceipt {
            newly_stored: 2,
            already_present: 5,
        };

        // Act
        let total = receipt.total();

        // Assert
        assert_eq!(total, 7);
        assert_eq!(AppendReceipt::default().total(), 0);
    }
}
