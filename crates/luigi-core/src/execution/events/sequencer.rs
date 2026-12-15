//! Hands out per-run event sequence numbers and seals payloads into envelopes.

use crate::{
    execution::events::{
        envelope::{EventSequence, RunEventEnvelope, RunEventError, RunEventParts},
        payload::RunEventPayload,
    },
    primitives::{
        ids::{AttemptId, EventId, RunId},
        time::UtcTimestamp,
    },
};

/// Numbers the events of one run: 1, 2, 3 and so on, with no gaps.
///
/// The sequencer is pure state. The engine keeps one per run; after a restart it resumes after
/// the last stored sequence number ([`RunEventSequencer::resume_after`]).
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::envelope::EventSequence;
/// use luigi_core::execution::events::payload::RunEventPayload;
/// use luigi_core::execution::events::sequencer::RunEventSequencer;
/// use luigi_core::primitives::ids::{AttemptId, EventId, RunId};
/// use luigi_core::primitives::time::UtcTimestamp;
///
/// let mut sequencer = RunEventSequencer::new(RunId::from_ulid(ulid::Ulid::from_parts(1, 1)));
/// let envelope = sequencer.seal(
///     EventId::from_ulid(ulid::Ulid::from_parts(2, 2)),
///     Some(AttemptId::from_ulid(ulid::Ulid::from_parts(3, 3))),
///     UtcTimestamp::from_unix_milliseconds(0)?,
///     RunEventPayload::AttemptStarted { sandbox_id: None },
/// )?;
/// assert_eq!(envelope.sequence(), EventSequence::FIRST);
/// assert_eq!(sequencer.last_issued(), Some(EventSequence::FIRST));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunEventSequencer {
    run_id: RunId,
    last_issued: Option<EventSequence>,
}

impl RunEventSequencer {
    /// Starts numbering a new run at [`EventSequence::FIRST`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::sequencer::RunEventSequencer;
    /// use luigi_core::primitives::ids::RunId;
    ///
    /// let sequencer = RunEventSequencer::new(RunId::from_ulid(ulid::Ulid::from_parts(1, 1)));
    /// assert_eq!(sequencer.last_issued(), None);
    /// ```
    #[must_use]
    pub const fn new(run_id: RunId) -> Self {
        Self {
            run_id,
            last_issued: None,
        }
    }

    /// Continues numbering a run whose last stored event had `last_stored` (`None` when the run
    /// has no stored events yet).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::envelope::EventSequence;
    /// use luigi_core::execution::events::sequencer::RunEventSequencer;
    /// use luigi_core::primitives::ids::RunId;
    ///
    /// let mut sequencer = RunEventSequencer::resume_after(
    ///     RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     Some(EventSequence::new(41)),
    /// );
    /// assert_eq!(sequencer.next_sequence()?, EventSequence::new(42));
    /// # Ok::<(), luigi_core::execution::events::envelope::RunEventError>(())
    /// ```
    #[must_use]
    pub const fn resume_after(run_id: RunId, last_stored: Option<EventSequence>) -> Self {
        Self {
            run_id,
            last_issued: last_stored,
        }
    }

    /// The run being numbered.
    #[must_use]
    pub const fn run_id(&self) -> RunId {
        self.run_id
    }

    /// The last sequence number handed out, if any.
    #[must_use]
    pub const fn last_issued(&self) -> Option<EventSequence> {
        self.last_issued
    }

    /// Returns the sequence number that the next call would hand out, without using it.
    fn peek(&self) -> Result<EventSequence, RunEventError> {
        self.last_issued.map_or(Ok(EventSequence::FIRST), |last| {
            last.next().ok_or(RunEventError::SequenceExhausted {
                run_id: self.run_id,
            })
        })
    }

    /// Hands out the next sequence number.
    ///
    /// # Errors
    ///
    /// Returns [`RunEventError::SequenceExhausted`] after `u64::MAX`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::envelope::EventSequence;
    /// use luigi_core::execution::events::sequencer::RunEventSequencer;
    /// use luigi_core::primitives::ids::RunId;
    ///
    /// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 1));
    /// let mut full = RunEventSequencer::resume_after(run_id, Some(EventSequence::new(u64::MAX)));
    /// assert!(full.next_sequence().is_err());
    /// ```
    pub fn next_sequence(&mut self) -> Result<EventSequence, RunEventError> {
        let sequence = self.peek()?;
        self.last_issued = Some(sequence);
        Ok(sequence)
    }

    /// Builds the run's next envelope. The sequence number is used only when the envelope is
    /// valid, so a rejected payload leaves no gap.
    ///
    /// # Errors
    ///
    /// Returns [`RunEventError::SequenceExhausted`] after `u64::MAX`, or any error of
    /// [`RunEventEnvelope::new`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::payload::RunEventPayload;
    /// use luigi_core::execution::events::sequencer::RunEventSequencer;
    /// use luigi_core::primitives::ids::{EventId, RunId};
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let mut sequencer = RunEventSequencer::new(RunId::from_ulid(ulid::Ulid::from_parts(1, 1)));
    /// let rejected = sequencer.seal(
    ///     EventId::from_ulid(ulid::Ulid::from_parts(2, 2)),
    ///     None,
    ///     UtcTimestamp::from_unix_milliseconds(0)?,
    ///     RunEventPayload::AttemptStarted { sandbox_id: None },
    /// );
    /// assert!(rejected.is_err());
    /// assert_eq!(sequencer.last_issued(), None);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn seal(
        &mut self,
        event_id: EventId,
        attempt_id: Option<AttemptId>,
        occurred_at: UtcTimestamp,
        payload: RunEventPayload,
    ) -> Result<RunEventEnvelope, RunEventError> {
        let sequence = self.peek()?;
        let envelope = RunEventEnvelope::new(RunEventParts {
            event_id,
            run_id: self.run_id,
            attempt_id,
            sequence,
            occurred_at,
            payload,
        })?;
        self.last_issued = Some(sequence);
        Ok(envelope)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::execution::events::fixtures::timestamp_at;

    fn run_id() -> RunId {
        RunId::from_ulid(ulid::Ulid::from_parts(1, 1))
    }

    fn started() -> RunEventPayload {
        RunEventPayload::AttemptStarted { sandbox_id: None }
    }

    fn attempt() -> AttemptId {
        AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2))
    }

    #[test]
    fn seal_when_called_repeatedly_numbers_events_without_gaps() {
        // Arrange
        let mut sequencer = RunEventSequencer::new(run_id());

        // Act
        let numbers: Vec<u64> = (0..3_u128)
            .map(|counter| {
                sequencer
                    .seal(
                        EventId::from_ulid(ulid::Ulid::from_parts(3, counter)),
                        Some(attempt()),
                        timestamp_at(0),
                        started(),
                    )
                    .unwrap()
                    .sequence()
                    .get()
            })
            .collect();

        // Assert
        assert_eq!(numbers, vec![1, 2, 3]);
        assert_eq!(sequencer.last_issued(), Some(EventSequence::new(3)));
        assert_eq!(sequencer.run_id(), run_id());
    }

    #[test]
    fn seal_when_payload_is_invalid_does_not_use_a_number() {
        // Arrange
        let mut sequencer = RunEventSequencer::new(run_id());
        let event_id = EventId::from_ulid(ulid::Ulid::from_parts(3, 3));

        // Act
        let rejected = sequencer.seal(event_id, None, timestamp_at(0), started());
        let accepted = sequencer.seal(event_id, Some(attempt()), timestamp_at(0), started());

        // Assert
        assert!(matches!(
            rejected,
            Err(RunEventError::MissingAttemptId { .. })
        ));
        assert_eq!(accepted.unwrap().sequence(), EventSequence::FIRST);
    }

    #[test]
    fn seal_when_sequence_is_exhausted_returns_sequence_exhausted() {
        // Arrange
        let mut sequencer =
            RunEventSequencer::resume_after(run_id(), Some(EventSequence::new(u64::MAX)));

        // Act
        let result = sequencer.seal(
            EventId::from_ulid(ulid::Ulid::from_parts(3, 3)),
            Some(attempt()),
            timestamp_at(0),
            started(),
        );

        // Assert
        assert_eq!(
            result,
            Err(RunEventError::SequenceExhausted { run_id: run_id() })
        );
        assert_eq!(
            sequencer.next_sequence(),
            Err(RunEventError::SequenceExhausted { run_id: run_id() })
        );
    }

    proptest! {
        #[test]
        fn next_sequence_when_resumed_continues_right_after_the_stored_number(
            last in 0_u64..u64::MAX, steps in 1_usize..20
        ) {
            let mut sequencer = RunEventSequencer::resume_after(run_id(), Some(EventSequence::new(last)));

            let issued: Vec<u64> = (0..steps)
                .map_while(|_| sequencer.next_sequence().ok().map(EventSequence::get))
                .collect();

            prop_assert_eq!(issued.first().copied(), last.checked_add(1));
            prop_assert!(issued.windows(2).all(|pair| pair[0].checked_add(1) == Some(pair[1])));
        }
    }
}
