//! The `RunProgress` projection: how far a run got, folded from its events (ADR-0034, ADR-0047).
//!
//! Resume uses it to find the attempts that did not finish, and the engine uses it for the rule
//! that a run is `Completed` only when every scheduled attempt is persisted as finished.
//!
//! The fold is order-independent and idempotent: applying the same events in any order, or
//! applying an event twice, gives the same projection.

use std::collections::BTreeSet;

use crate::{
    execution::{
        events::{
            envelope::{EventSequence, RunEventEnvelope},
            payload::RunEventPayload,
        },
        run::RunStatus,
    },
    primitives::ids::{AttemptId, EventId, RunId},
};

/// Errors from folding events into a [`RunProgress`].
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::progress::RunProgressError;
/// use luigi_core::primitives::ids::RunId;
///
/// let error = RunProgressError::ForeignRun {
///     expected: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     actual: RunId::from_ulid(ulid::Ulid::from_parts(2, 2)),
/// };
/// assert!(error.to_string().contains("load the events of one run"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RunProgressError {
    /// The event belongs to another run.
    #[error(
        "event of run {actual} cannot be folded into the progress of run {expected}; load the events of one run only"
    )]
    ForeignRun {
        /// The run the projection is for.
        expected: RunId,
        /// The run of the rejected event.
        actual: RunId,
    },
}

/// What [`RunProgress::apply`] did with an event.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::progress::Applied;
///
/// assert_ne!(Applied::Folded, Applied::Duplicate);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    /// The event was new and is now part of the projection.
    Folded,
    /// The event ID was already applied, so nothing changed.
    Duplicate,
}

/// How far one run got: which attempts are scheduled, started and finished.
///
/// In a projection loaded from the repository every counted event is persisted, so
/// [`RunProgress::finished_count`] is the persisted attempt count of ADR-0047.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::progress::RunProgress;
/// use luigi_core::primitives::ids::RunId;
///
/// let progress = RunProgress::new(RunId::from_ulid(ulid::Ulid::from_parts(1, 1)));
/// assert_eq!(progress.scheduled_count(), 0);
/// assert!(!progress.all_attempts_persisted());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunProgress {
    run_id: RunId,
    planned_attempt_count: Option<u64>,
    final_status: Option<RunStatus>,
    scheduled: BTreeSet<AttemptId>,
    started: BTreeSet<AttemptId>,
    finished: BTreeSet<AttemptId>,
    applied_events: BTreeSet<EventId>,
    last_sequence: Option<EventSequence>,
}

impl RunProgress {
    /// An empty projection for `run_id`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::progress::RunProgress;
    /// use luigi_core::primitives::ids::RunId;
    ///
    /// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 1));
    /// assert_eq!(RunProgress::new(run_id).run_id(), run_id);
    /// ```
    #[must_use]
    pub const fn new(run_id: RunId) -> Self {
        Self {
            run_id,
            planned_attempt_count: None,
            final_status: None,
            scheduled: BTreeSet::new(),
            started: BTreeSet::new(),
            finished: BTreeSet::new(),
            applied_events: BTreeSet::new(),
            last_sequence: None,
        }
    }

    /// Folds `events` into a new projection for `run_id`.
    ///
    /// # Errors
    ///
    /// Returns [`RunProgressError::ForeignRun`] when an event belongs to another run.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::progress::RunProgress;
    /// use luigi_core::primitives::ids::RunId;
    ///
    /// let progress = RunProgress::from_events(RunId::from_ulid(ulid::Ulid::from_parts(1, 1)), &[])?;
    /// assert_eq!(progress.event_count(), 0);
    /// # Ok::<(), luigi_core::execution::events::progress::RunProgressError>(())
    /// ```
    pub fn from_events(
        run_id: RunId,
        events: &[RunEventEnvelope],
    ) -> Result<Self, RunProgressError> {
        let mut progress = Self::new(run_id);
        for event in events {
            progress.apply(event)?;
        }
        Ok(progress)
    }

    /// Folds one event into the projection. An event ID that was already applied changes
    /// nothing.
    ///
    /// # Errors
    ///
    /// Returns [`RunProgressError::ForeignRun`] when the event belongs to another run.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::envelope::{EventSequence, RunEventEnvelope, RunEventParts};
    /// use luigi_core::execution::events::payload::RunEventPayload;
    /// use luigi_core::execution::events::progress::{Applied, RunProgress};
    /// use luigi_core::primitives::ids::{AttemptId, EventId, RunId};
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 1));
    /// let event = RunEventEnvelope::new(RunEventParts {
    ///     event_id: EventId::from_ulid(ulid::Ulid::from_parts(2, 2)),
    ///     run_id,
    ///     attempt_id: Some(AttemptId::from_ulid(ulid::Ulid::from_parts(3, 3))),
    ///     sequence: EventSequence::FIRST,
    ///     occurred_at: UtcTimestamp::from_unix_milliseconds(0)?,
    ///     payload: RunEventPayload::AttemptStarted { sandbox_id: None },
    /// })?;
    /// let mut progress = RunProgress::new(run_id);
    /// assert_eq!(progress.apply(&event)?, Applied::Folded);
    /// assert_eq!(progress.apply(&event)?, Applied::Duplicate);
    /// assert_eq!(progress.started_count(), 1);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn apply(&mut self, event: &RunEventEnvelope) -> Result<Applied, RunProgressError> {
        if event.run_id() != self.run_id {
            return Err(RunProgressError::ForeignRun {
                expected: self.run_id,
                actual: event.run_id(),
            });
        }
        if !self.applied_events.insert(event.event_id()) {
            return Ok(Applied::Duplicate);
        }
        self.record_sequence(event.sequence());
        let attempt_set = match event.payload() {
            RunEventPayload::RunStarted { run } => {
                self.planned_attempt_count = Some(run.scheduled_attempt_count());
                None
            }
            RunEventPayload::RunFinished { status } => {
                self.final_status = Some(*status);
                None
            }
            RunEventPayload::AttemptScheduled { .. } => Some(&mut self.scheduled),
            RunEventPayload::AttemptStarted { .. } => Some(&mut self.started),
            RunEventPayload::AttemptFinished { .. } => Some(&mut self.finished),
            _ => None,
        };
        if let (Some(set), Some(attempt_id)) = (attempt_set, event.attempt_id()) {
            set.insert(attempt_id);
        }
        Ok(Applied::Folded)
    }

    /// Raises the last known sequence number to `sequence` when it is higher. Adapters that build
    /// the projection from a subset of event kinds call this with the run's highest stored
    /// sequence number.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::envelope::EventSequence;
    /// use luigi_core::execution::events::progress::RunProgress;
    /// use luigi_core::primitives::ids::RunId;
    ///
    /// let mut progress = RunProgress::new(RunId::from_ulid(ulid::Ulid::from_parts(1, 1)));
    /// progress.record_sequence(EventSequence::new(7));
    /// progress.record_sequence(EventSequence::new(3));
    /// assert_eq!(progress.last_sequence(), Some(EventSequence::new(7)));
    /// ```
    pub fn record_sequence(&mut self, sequence: EventSequence) {
        self.last_sequence = self.last_sequence.max(Some(sequence));
    }

    /// The run the projection is for.
    #[must_use]
    pub const fn run_id(&self) -> RunId {
        self.run_id
    }

    /// How many attempts the run planned when it started, once `run-started` is seen.
    #[must_use]
    pub const fn planned_attempt_count(&self) -> Option<u64> {
        self.planned_attempt_count
    }

    /// Whether the `run-started` event is part of the projection.
    #[must_use]
    pub const fn has_started(&self) -> bool {
        self.planned_attempt_count.is_some()
    }

    /// The final status, once `run-finished` is seen.
    #[must_use]
    pub const fn final_status(&self) -> Option<RunStatus> {
        self.final_status
    }

    /// Whether the run started and has not finished, so startup reconciliation must look at it.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::progress::RunProgress;
    /// use luigi_core::primitives::ids::RunId;
    ///
    /// assert!(!RunProgress::new(RunId::from_ulid(ulid::Ulid::from_parts(1, 1))).is_unfinished_run());
    /// ```
    #[must_use]
    pub const fn is_unfinished_run(&self) -> bool {
        self.has_started() && self.final_status.is_none()
    }

    /// How many attempts have an `attempt-scheduled` event (retries included).
    #[must_use]
    pub fn scheduled_count(&self) -> usize {
        self.scheduled.len()
    }

    /// How many attempts have an `attempt-started` event.
    #[must_use]
    pub fn started_count(&self) -> usize {
        self.started.len()
    }

    /// How many attempts have an `attempt-finished` event; in a stored projection, the persisted
    /// attempt count.
    #[must_use]
    pub fn finished_count(&self) -> usize {
        self.finished.len()
    }

    /// How many distinct events were applied.
    #[must_use]
    pub fn event_count(&self) -> usize {
        self.applied_events.len()
    }

    /// The highest sequence number seen.
    #[must_use]
    pub const fn last_sequence(&self) -> Option<EventSequence> {
        self.last_sequence
    }

    /// The scheduled attempts that have not finished, in ID order. Resume re-queues them as new
    /// attempts (ADR-0034).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::progress::RunProgress;
    /// use luigi_core::primitives::ids::RunId;
    ///
    /// let progress = RunProgress::new(RunId::from_ulid(ulid::Ulid::from_parts(1, 1)));
    /// assert!(progress.unfinished_attempts().is_empty());
    /// ```
    #[must_use]
    pub fn unfinished_attempts(&self) -> Vec<AttemptId> {
        self.scheduled.difference(&self.finished).copied().collect()
    }

    /// Whether the run may be marked `Completed`: it started, at least the planned number of
    /// attempts is scheduled, and every scheduled attempt (and nothing else) is persisted as
    /// finished (ADR-0047, ADR-0055).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::progress::RunProgress;
    /// use luigi_core::primitives::ids::RunId;
    ///
    /// assert!(!RunProgress::new(RunId::from_ulid(ulid::Ulid::from_parts(1, 1))).all_attempts_persisted());
    /// ```
    #[must_use]
    pub fn all_attempts_persisted(&self) -> bool {
        let scheduled = u64::try_from(self.scheduled.len()).unwrap_or(u64::MAX);
        self.planned_attempt_count
            .is_some_and(|planned| scheduled >= planned)
            && self.scheduled == self.finished
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use proptest::prelude::*;

    use super::*;
    use crate::execution::{
        events::{
            envelope::RunEventParts,
            fixtures::{sample_coordinates, sample_run, timestamp_at},
            payload::Milliseconds,
        },
        outcome::Outcome,
    };

    fn run_id() -> RunId {
        RunId::from_ulid(ulid::Ulid::from_parts(1, 1))
    }

    fn attempt(number: u128) -> AttemptId {
        AttemptId::from_ulid(ulid::Ulid::from_parts(2, number))
    }

    /// Builds an event with a unique ID derived from `sequence`.
    fn event(
        sequence: u64,
        attempt_id: Option<AttemptId>,
        payload: RunEventPayload,
    ) -> RunEventEnvelope {
        RunEventEnvelope::new(RunEventParts {
            event_id: EventId::from_ulid(ulid::Ulid::from_parts(3, u128::from(sequence))),
            run_id: run_id(),
            attempt_id,
            sequence: EventSequence::new(sequence),
            occurred_at: timestamp_at(0),
            payload,
        })
        .unwrap()
    }

    fn run_started(sequence: u64, planned: u64) -> RunEventEnvelope {
        event(
            sequence,
            None,
            RunEventPayload::RunStarted {
                run: sample_run(run_id(), planned),
            },
        )
    }

    fn scheduled(sequence: u64, attempt_id: AttemptId) -> RunEventEnvelope {
        event(
            sequence,
            Some(attempt_id),
            RunEventPayload::AttemptScheduled {
                coordinates: sample_coordinates(0),
                attempt_number: NonZeroU32::MIN,
                retry_of: None,
            },
        )
    }

    fn started(sequence: u64, attempt_id: AttemptId) -> RunEventEnvelope {
        event(
            sequence,
            Some(attempt_id),
            RunEventPayload::AttemptStarted { sandbox_id: None },
        )
    }

    fn finished(sequence: u64, attempt_id: AttemptId) -> RunEventEnvelope {
        event(
            sequence,
            Some(attempt_id),
            RunEventPayload::AttemptFinished {
                outcome: Outcome::ControlHeld,
                duration: Milliseconds::new(1),
                usage: None,
            },
        )
    }

    fn log_line(sequence: u64, attempt_id: AttemptId) -> RunEventEnvelope {
        event(
            sequence,
            Some(attempt_id),
            RunEventPayload::AttemptLogLine {
                level: crate::execution::events::payload::LogLevel::Debug,
                message: "step".to_owned(),
            },
        )
    }

    fn run_finished(sequence: u64, status: RunStatus) -> RunEventEnvelope {
        event(sequence, None, RunEventPayload::RunFinished { status })
    }

    #[test]
    fn from_events_when_run_is_half_done_reports_counts_and_unfinished_attempts() {
        // Arrange
        let events = [
            run_started(1, 2),
            scheduled(2, attempt(1)),
            scheduled(3, attempt(2)),
            started(4, attempt(1)),
            log_line(5, attempt(1)),
            finished(6, attempt(1)),
        ];

        // Act
        let progress = RunProgress::from_events(run_id(), &events).unwrap();

        // Assert
        assert_eq!(progress.run_id(), run_id());
        assert_eq!(progress.planned_attempt_count(), Some(2));
        assert!(progress.has_started());
        assert!(progress.is_unfinished_run());
        assert_eq!(progress.final_status(), None);
        assert_eq!(progress.scheduled_count(), 2);
        assert_eq!(progress.started_count(), 1);
        assert_eq!(progress.finished_count(), 1);
        assert_eq!(progress.event_count(), 6);
        assert_eq!(progress.last_sequence(), Some(EventSequence::new(6)));
        assert_eq!(progress.unfinished_attempts(), vec![attempt(2)]);
        assert!(!progress.all_attempts_persisted());
    }

    #[test]
    fn new_when_no_event_is_folded_has_not_started_and_counts_nothing() {
        // Arrange / Act
        let progress = RunProgress::new(run_id());

        // Assert
        assert!(!progress.has_started());
        assert!(!progress.is_unfinished_run());
        assert_eq!(progress.started_count(), 0);
    }

    #[test]
    fn from_events_when_two_attempts_started_counts_both() {
        // Arrange
        let events = [
            run_started(1, 2),
            scheduled(2, attempt(1)),
            scheduled(3, attempt(2)),
            started(4, attempt(1)),
            started(5, attempt(2)),
        ];

        // Act
        let progress = RunProgress::from_events(run_id(), &events).unwrap();

        // Assert
        assert_eq!(progress.started_count(), 2);
    }

    #[test]
    fn all_attempts_persisted_when_every_scheduled_attempt_finished_is_true() {
        // Arrange
        let events = [
            run_started(1, 1),
            scheduled(2, attempt(1)),
            finished(3, attempt(1)),
            run_finished(4, RunStatus::Completed),
        ];

        // Act
        let progress = RunProgress::from_events(run_id(), &events).unwrap();

        // Assert
        assert!(progress.all_attempts_persisted());
        assert_eq!(progress.final_status(), Some(RunStatus::Completed));
        assert!(!progress.is_unfinished_run());
    }

    #[test]
    fn all_attempts_persisted_when_fewer_scheduled_than_planned_is_false() {
        // Arrange
        let events = [
            run_started(1, 3),
            scheduled(2, attempt(1)),
            finished(3, attempt(1)),
        ];

        // Act
        let progress = RunProgress::from_events(run_id(), &events).unwrap();

        // Assert
        assert!(!progress.all_attempts_persisted());
    }

    #[test]
    fn all_attempts_persisted_when_a_finished_attempt_was_never_scheduled_is_false() {
        // Arrange
        let events = [
            run_started(1, 1),
            scheduled(2, attempt(1)),
            finished(3, attempt(1)),
            finished(4, attempt(2)),
        ];

        // Act
        let progress = RunProgress::from_events(run_id(), &events).unwrap();

        // Assert
        assert!(!progress.all_attempts_persisted());
    }

    #[test]
    fn apply_when_event_belongs_to_another_run_returns_foreign_run() {
        // Arrange
        let other_run = RunId::from_ulid(ulid::Ulid::from_parts(9, 9));
        let mut progress = RunProgress::new(other_run);

        // Act
        let result = progress.apply(&started(1, attempt(1)));

        // Assert
        assert_eq!(
            result,
            Err(RunProgressError::ForeignRun {
                expected: other_run,
                actual: run_id(),
            })
        );
        assert_eq!(progress.event_count(), 0);
    }

    #[test]
    fn from_events_when_an_event_is_foreign_returns_foreign_run() {
        // Arrange
        let other_run = RunId::from_ulid(ulid::Ulid::from_parts(9, 9));

        // Act
        let result = RunProgress::from_events(other_run, &[run_started(1, 1)]);

        // Assert
        assert!(matches!(result, Err(RunProgressError::ForeignRun { .. })));
    }

    #[test]
    fn apply_when_event_id_repeats_returns_duplicate_and_changes_nothing() {
        // Arrange
        let mut progress = RunProgress::new(run_id());
        let first = scheduled(1, attempt(1));
        progress.apply(&first).unwrap();
        let before = progress.clone();

        // Act
        let applied = progress.apply(&first).unwrap();

        // Assert
        assert_eq!(applied, Applied::Duplicate);
        assert_eq!(progress, before);
    }

    /// One attempt's fate in a generated run.
    #[derive(Clone, Copy, Debug)]
    struct Fate {
        started: bool,
        finished: bool,
    }

    /// Builds every event of a generated run, numbered from 1.
    fn generated_events(planned: u64, fates: &[Fate], run_ended: bool) -> Vec<RunEventEnvelope> {
        let mut events = vec![run_started(1, planned)];
        let mut sequence = 1_u64;
        let mut next = || {
            sequence = sequence.saturating_add(1);
            sequence
        };
        for (position, fate) in (1_u128..).zip(fates) {
            events.push(scheduled(next(), attempt(position)));
            if fate.started {
                events.push(started(next(), attempt(position)));
            }
            if fate.finished {
                events.push(finished(next(), attempt(position)));
            }
        }
        if run_ended {
            events.push(run_finished(next(), RunStatus::Interrupted));
        }
        events
    }

    fn fates() -> impl Strategy<Value = Vec<Fate>> {
        proptest::collection::vec(
            (any::<bool>(), any::<bool>())
                .prop_map(|(started, finished)| Fate { started, finished }),
            0..8,
        )
    }

    proptest! {
        #[test]
        fn from_events_when_events_are_shuffled_gives_the_same_projection(
            (events, shuffled) in (0_u64..10, fates(), any::<bool>()).prop_flat_map(|(planned, fates, ended)| {
                let events = generated_events(planned, &fates, ended);
                (Just(events.clone()), Just(events).prop_shuffle())
            })
        ) {
            let in_order = RunProgress::from_events(run_id(), &events).unwrap();
            let out_of_order = RunProgress::from_events(run_id(), &shuffled).unwrap();

            prop_assert_eq!(in_order, out_of_order);
        }

        #[test]
        fn from_events_when_events_are_replayed_gives_the_same_projection(
            planned in 0_u64..10, fates in fates(), ended in any::<bool>(), replay_every in 1_usize..4
        ) {
            let events = generated_events(planned, &fates, ended);
            let with_replays: Vec<RunEventEnvelope> = events
                .iter()
                .chain(events.iter().step_by(replay_every))
                .cloned()
                .collect();

            let once = RunProgress::from_events(run_id(), &events).unwrap();
            let replayed = RunProgress::from_events(run_id(), &with_replays).unwrap();

            prop_assert_eq!(once, replayed);
        }

        #[test]
        fn unfinished_attempts_when_generated_are_exactly_the_attempts_without_a_finish(
            planned in 0_u64..10, fates in fates()
        ) {
            let events = generated_events(planned, &fates, false);

            let progress = RunProgress::from_events(run_id(), &events).unwrap();

            let expected: Vec<AttemptId> = (1_u128..)
                .zip(&fates)
                .filter(|(_, fate)| !fate.finished)
                .map(|(position, _)| attempt(position))
                .collect();
            prop_assert_eq!(progress.unfinished_attempts(), expected);
            prop_assert_eq!(progress.finished_count(), fates.iter().filter(|fate| fate.finished).count());
            let all_finished = fates.iter().all(|fate| fate.finished);
            let enough = u64::try_from(fates.len()).unwrap() >= planned;
            prop_assert_eq!(progress.all_attempts_persisted(), all_finished && enough);
        }
    }
}
