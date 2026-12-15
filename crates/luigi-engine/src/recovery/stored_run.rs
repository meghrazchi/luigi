//! The stored state of one run, folded from its events for reconciliation and resume.
#![allow(clippy::redundant_pub_crate)] // crate-visible on purpose: the executor resumes from it, and `unreachable_pub` forbids `pub`

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU32,
};

use luigi_core::{
    execution::{
        attempt_coordinates::AttemptCoordinates,
        events::{payload::RunEventPayload, progress::RunProgress},
        outcome::Outcome,
        run::{Run, RunStatus},
    },
    ports::run_repository::{RunRepositoryError, RunRepositoryPort},
    primitives::ids::{AttemptId, RunId},
};

use crate::{backoff::StorageBackoff, error::EngineError};

/// One stored attempt.
#[derive(Clone, Debug)]
struct StoredAttempt {
    /// Its matrix cell.
    coordinates: AttemptCoordinates,
    /// Its attempt number.
    attempt_number: NonZeroU32,
    /// Its outcome, once finished.
    outcome: Option<Outcome>,
}

/// An attempt to run again as a new attempt.
pub(crate) struct Requeued {
    /// The attempt it replaces.
    pub(crate) previous: AttemptId,
    /// The matrix cell.
    pub(crate) coordinates: AttemptCoordinates,
    /// The attempt number of the new attempt.
    pub(crate) attempt_number: NonZeroU32,
}

/// A run as its stored events describe it.
pub(crate) struct StoredRun {
    /// The run record from `RunStarted`.
    pub(crate) run: Run,
    /// The status of the last `RunFinished`, if any.
    pub(crate) final_status: Option<RunStatus>,
    /// The progress projection.
    pub(crate) progress: RunProgress,
    /// Attempts by ID.
    attempts: BTreeMap<AttemptId, StoredAttempt>,
    /// Attempts that a later attempt retries.
    superseded: BTreeSet<AttemptId>,
}

impl StoredRun {
    /// Loads and folds the events of `run_id`.
    pub(crate) async fn load<R: RunRepositoryPort>(
        repository: &R,
        run_id: RunId,
        backoff: StorageBackoff,
    ) -> Result<Self, EngineError> {
        let events = backoff
            .retry(RunRepositoryError::is_retryable, || {
                repository.load_run_events(run_id)
            })
            .await?;
        let progress = RunProgress::from_events(run_id, &events).map_err(|error| {
            EngineError::CorruptedRun {
                run_id,
                detail: error.to_string(),
            }
        })?;
        let mut run = None;
        let mut final_status = None;
        let mut attempts = BTreeMap::new();
        let mut superseded = BTreeSet::new();
        for event in &events {
            match event.payload() {
                RunEventPayload::RunStarted { run: started } => run = Some(started.clone()),
                RunEventPayload::RunFinished { status } => final_status = Some(*status),
                RunEventPayload::AttemptScheduled {
                    coordinates,
                    attempt_number,
                    retry_of,
                } => {
                    attempts.extend(event.attempt_id().map(|attempt_id| {
                        (
                            attempt_id,
                            StoredAttempt {
                                coordinates: coordinates.clone(),
                                attempt_number: *attempt_number,
                                outcome: None,
                            },
                        )
                    }));
                    superseded.extend(*retry_of);
                }
                RunEventPayload::AttemptFinished { outcome, .. } => {
                    event
                        .attempt_id()
                        .and_then(|attempt_id| attempts.get_mut(&attempt_id))
                        .into_iter()
                        .for_each(|attempt| attempt.outcome = Some(*outcome));
                }
                _ => {}
            }
        }
        let run = run.ok_or(EngineError::RunNotFound { run_id })?;
        Ok(Self {
            run,
            final_status,
            progress,
            attempts,
            superseded,
        })
    }

    /// Whether every planned matrix cell has a first attempt. When a crash cut the initial
    /// scheduling short, the missing cells are unknown and the run cannot complete.
    pub(crate) fn has_every_planned_cell(&self) -> bool {
        let first_attempts = self
            .attempts
            .values()
            .filter(|attempt| attempt.attempt_number == NonZeroU32::MIN)
            .count();
        u64::try_from(first_attempts).unwrap_or(u64::MAX) >= self.run.scheduled_attempt_count()
    }

    /// Attempts that were scheduled but never finished.
    pub(crate) fn unfinished(&self) -> Vec<AttemptId> {
        self.attempts
            .iter()
            .filter(|(_, attempt)| attempt.outcome.is_none())
            .map(|(attempt_id, _)| *attempt_id)
            .collect()
    }

    /// Attempts to run again: unfinished or `Interrupted`, and not already retried.
    pub(crate) fn requeued(&self) -> Vec<Requeued> {
        self.attempts
            .iter()
            .filter(|(attempt_id, attempt)| {
                !self.superseded.contains(attempt_id)
                    && attempt
                        .outcome
                        .is_none_or(|outcome| outcome == Outcome::Interrupted)
            })
            .map(|(attempt_id, attempt)| Requeued {
                previous: *attempt_id,
                coordinates: attempt.coordinates.clone(),
                attempt_number: attempt.attempt_number.saturating_add(1),
            })
            .collect()
    }
}
