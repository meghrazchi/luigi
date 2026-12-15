//! The run event envelope: identity, order and time around one payload (ADR-0055).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{
    execution::{
        events::payload::{EventScope, RunEventKind, RunEventPayload},
        run::RunStatus,
    },
    primitives::{
        ids::{AttemptId, EventId, RunId},
        time::UtcTimestamp,
    },
};

/// The position of an event in its run, starting at 1 and increasing by 1 per event.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::envelope::EventSequence;
///
/// let first = EventSequence::FIRST;
/// assert_eq!(first.get(), 1);
/// assert_eq!(first.next(), Some(EventSequence::new(2)));
/// assert_eq!(EventSequence::new(u64::MAX).next(), None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EventSequence(u64);

impl EventSequence {
    /// The sequence number of the first event of a run.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::envelope::EventSequence;
    ///
    /// assert_eq!(EventSequence::FIRST, EventSequence::new(1));
    /// ```
    pub const FIRST: Self = Self(1);

    /// Wraps a sequence number.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::envelope::EventSequence;
    ///
    /// assert_eq!(EventSequence::new(5).get(), 5);
    /// ```
    #[must_use]
    pub const fn new(sequence: u64) -> Self {
        Self(sequence)
    }

    /// Returns the sequence number.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::envelope::EventSequence;
    ///
    /// assert_eq!(EventSequence::new(8).get(), 8);
    /// ```
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Returns the following sequence number, or `None` when it would overflow.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::envelope::EventSequence;
    ///
    /// assert_eq!(EventSequence::new(1).next(), Some(EventSequence::new(2)));
    /// ```
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(following) => Some(Self(following)),
            None => None,
        }
    }
}

impl fmt::Display for EventSequence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// Errors from building or sequencing run events.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::envelope::RunEventError;
/// use luigi_core::execution::events::payload::RunEventKind;
///
/// let error = RunEventError::MissingAttemptId { kind: RunEventKind::AttemptStarted };
/// assert!(error.to_string().contains("attempt-started"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RunEventError {
    /// An attempt-level event has no attempt ID.
    #[error("{kind} event needs an attempt ID; pass the ID of the attempt it belongs to")]
    MissingAttemptId {
        /// The event kind.
        kind: RunEventKind,
    },
    /// A run-level event carries an attempt ID.
    #[error("{kind} event belongs to the run and must not carry attempt ID {attempt_id}")]
    UnexpectedAttemptId {
        /// The event kind.
        kind: RunEventKind,
        /// The attempt ID that was given.
        attempt_id: AttemptId,
    },
    /// The run record in a `run-started` event belongs to another run.
    #[error(
        "run-started event of run {envelope_run_id} carries the record of run {payload_run_id}"
    )]
    RunIdMismatch {
        /// The run ID of the envelope.
        envelope_run_id: RunId,
        /// The run ID inside the payload.
        payload_run_id: RunId,
    },
    /// Evidence or a verdict belongs to another attempt than the envelope.
    #[error(
        "{kind} event of attempt {envelope_attempt_id} carries data of attempt {payload_attempt_id}"
    )]
    AttemptIdMismatch {
        /// The event kind.
        kind: RunEventKind,
        /// The attempt ID of the envelope.
        envelope_attempt_id: AttemptId,
        /// The attempt ID inside the payload.
        payload_attempt_id: AttemptId,
    },
    /// A `run-finished` event has the non-final status `Running`.
    #[error("run-finished event of run {run_id} needs a final status, not {status:?}")]
    NotAFinalStatus {
        /// The run.
        run_id: RunId,
        /// The rejected status.
        status: RunStatus,
    },
    /// The run has used every sequence number.
    #[error("run {run_id} has no event sequence numbers left; start a new run")]
    SequenceExhausted {
        /// The run.
        run_id: RunId,
    },
}

/// Everything needed to build a [`RunEventEnvelope`]. It is also the envelope's JSON form.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::envelope::{EventSequence, RunEventEnvelope, RunEventParts};
/// use luigi_core::execution::events::payload::RunEventPayload;
/// use luigi_core::primitives::ids::{AttemptId, EventId, RunId};
/// use luigi_core::primitives::time::UtcTimestamp;
///
/// let envelope = RunEventEnvelope::new(RunEventParts {
///     event_id: EventId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     run_id: RunId::from_ulid(ulid::Ulid::from_parts(2, 2)),
///     attempt_id: Some(AttemptId::from_ulid(ulid::Ulid::from_parts(3, 3))),
///     sequence: EventSequence::FIRST,
///     occurred_at: UtcTimestamp::from_unix_milliseconds(0)?,
///     payload: RunEventPayload::AttemptStarted { sandbox_id: None },
/// })?;
/// assert_eq!(envelope.sequence(), EventSequence::FIRST);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RunEventParts {
    /// The event's identifier; appends are idempotent by it.
    pub event_id: EventId,
    /// The run the event belongs to.
    pub run_id: RunId,
    /// The attempt, for attempt-level events; `None` for run-level events.
    pub attempt_id: Option<AttemptId>,
    /// The event's position in its run.
    pub sequence: EventSequence,
    /// When the event happened (UTC).
    pub occurred_at: UtcTimestamp,
    /// What the event records.
    pub payload: RunEventPayload,
}

/// One immutable, validated run event.
///
/// The envelope guarantees that attempt-level events carry an attempt ID and run-level events do
/// not, that the IDs inside the payload match the envelope, and that a `run-finished` event has a
/// final status. Deserializing applies the same checks.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::envelope::{EventSequence, RunEventEnvelope, RunEventError, RunEventParts};
/// use luigi_core::execution::events::payload::RunEventPayload;
/// use luigi_core::primitives::ids::{EventId, RunId};
/// use luigi_core::primitives::time::UtcTimestamp;
///
/// let without_attempt = RunEventEnvelope::new(RunEventParts {
///     event_id: EventId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     run_id: RunId::from_ulid(ulid::Ulid::from_parts(2, 2)),
///     attempt_id: None,
///     sequence: EventSequence::FIRST,
///     occurred_at: UtcTimestamp::from_unix_milliseconds(0)?,
///     payload: RunEventPayload::AttemptStarted { sandbox_id: None },
/// });
/// assert!(matches!(without_attempt, Err(RunEventError::MissingAttemptId { .. })));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
// Field names match the database columns.
#[allow(
    clippy::struct_field_names,
    reason = "fields mirror the database column names, for example event_id"
)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "RunEventParts")]
pub struct RunEventEnvelope {
    event_id: EventId,
    run_id: RunId,
    attempt_id: Option<AttemptId>,
    sequence: EventSequence,
    occurred_at: UtcTimestamp,
    payload: RunEventPayload,
}

/// Checks that the attempt ID fits the payload's scope and the payload's own attempt ID.
fn check_attempt_id(
    kind: RunEventKind,
    attempt_id: Option<AttemptId>,
    payload_attempt_id: Option<AttemptId>,
) -> Result<(), RunEventError> {
    match (kind.scope(), attempt_id) {
        (EventScope::Run, Some(attempt_id)) => {
            Err(RunEventError::UnexpectedAttemptId { kind, attempt_id })
        }
        (EventScope::Attempt, None) => Err(RunEventError::MissingAttemptId { kind }),
        (EventScope::Attempt, Some(envelope_attempt_id)) => match payload_attempt_id {
            Some(payload_attempt_id) if payload_attempt_id != envelope_attempt_id => {
                Err(RunEventError::AttemptIdMismatch {
                    kind,
                    envelope_attempt_id,
                    payload_attempt_id,
                })
            }
            _ => Ok(()),
        },
        (EventScope::Run, None) => Ok(()),
    }
}

impl RunEventEnvelope {
    /// Builds a validated envelope.
    ///
    /// # Errors
    ///
    /// Returns [`RunEventError::MissingAttemptId`] or [`RunEventError::UnexpectedAttemptId`]
    /// when the attempt ID does not fit the payload's scope,
    /// [`RunEventError::RunIdMismatch`] or [`RunEventError::AttemptIdMismatch`] when the payload
    /// belongs elsewhere, and [`RunEventError::NotAFinalStatus`] for `run-finished` with
    /// `Running`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::envelope::{EventSequence, RunEventEnvelope, RunEventParts};
    /// use luigi_core::execution::events::payload::RunEventPayload;
    /// use luigi_core::execution::run::RunStatus;
    /// use luigi_core::primitives::ids::{EventId, RunId};
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let parts = RunEventParts {
    ///     event_id: EventId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     run_id: RunId::from_ulid(ulid::Ulid::from_parts(2, 2)),
    ///     attempt_id: None,
    ///     sequence: EventSequence::new(9),
    ///     occurred_at: UtcTimestamp::from_unix_milliseconds(0)?,
    ///     payload: RunEventPayload::RunFinished { status: RunStatus::Running },
    /// };
    /// assert!(RunEventEnvelope::new(parts).is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn new(parts: RunEventParts) -> Result<Self, RunEventError> {
        let kind = parts.payload.kind();
        let payload_attempt_id = match &parts.payload {
            RunEventPayload::RunStarted { run } if run.run_id() != parts.run_id => {
                return Err(RunEventError::RunIdMismatch {
                    envelope_run_id: parts.run_id,
                    payload_run_id: run.run_id(),
                });
            }
            RunEventPayload::RunFinished { status } if !status.is_final() => {
                return Err(RunEventError::NotAFinalStatus {
                    run_id: parts.run_id,
                    status: *status,
                });
            }
            RunEventPayload::EvidenceRecorded { evidence } => Some(evidence.attempt_id()),
            RunEventPayload::VerdictRecorded { verdict } => Some(verdict.attempt_id()),
            _ => None,
        };
        check_attempt_id(kind, parts.attempt_id, payload_attempt_id)?;
        Ok(Self {
            event_id: parts.event_id,
            run_id: parts.run_id,
            attempt_id: parts.attempt_id,
            sequence: parts.sequence,
            occurred_at: parts.occurred_at,
            payload: parts.payload,
        })
    }

    /// The event's identifier.
    #[must_use]
    pub const fn event_id(&self) -> EventId {
        self.event_id
    }

    /// The run the event belongs to.
    #[must_use]
    pub const fn run_id(&self) -> RunId {
        self.run_id
    }

    /// The attempt, for attempt-level events.
    #[must_use]
    pub const fn attempt_id(&self) -> Option<AttemptId> {
        self.attempt_id
    }

    /// The event's position in its run.
    #[must_use]
    pub const fn sequence(&self) -> EventSequence {
        self.sequence
    }

    /// When the event happened (UTC).
    #[must_use]
    pub const fn occurred_at(&self) -> UtcTimestamp {
        self.occurred_at
    }

    /// What the event records.
    #[must_use]
    pub const fn payload(&self) -> &RunEventPayload {
        &self.payload
    }

    /// The kind of the payload.
    #[must_use]
    pub const fn kind(&self) -> RunEventKind {
        self.payload.kind()
    }

    /// Takes the envelope apart again.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::envelope::{EventSequence, RunEventEnvelope, RunEventParts};
    /// use luigi_core::execution::events::payload::RunEventPayload;
    /// use luigi_core::primitives::ids::{AttemptId, EventId, RunId};
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let parts = RunEventParts {
    ///     event_id: EventId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     run_id: RunId::from_ulid(ulid::Ulid::from_parts(2, 2)),
    ///     attempt_id: Some(AttemptId::from_ulid(ulid::Ulid::from_parts(3, 3))),
    ///     sequence: EventSequence::FIRST,
    ///     occurred_at: UtcTimestamp::from_unix_milliseconds(0)?,
    ///     payload: RunEventPayload::AttemptStarted { sandbox_id: None },
    /// };
    /// assert_eq!(RunEventEnvelope::new(parts.clone())?.into_parts(), parts);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn into_parts(self) -> RunEventParts {
        RunEventParts {
            event_id: self.event_id,
            run_id: self.run_id,
            attempt_id: self.attempt_id,
            sequence: self.sequence,
            occurred_at: self.occurred_at,
            payload: self.payload,
        }
    }
}

impl TryFrom<RunEventParts> for RunEventEnvelope {
    type Error = RunEventError;

    fn try_from(parts: RunEventParts) -> Result<Self, Self::Error> {
        Self::new(parts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::events::fixtures::{
        one_payload_of_each_kind, sample_evidence, sample_run, sample_verdict, timestamp_at,
    };

    fn run_id() -> RunId {
        RunId::from_ulid(ulid::Ulid::from_parts(1, 1))
    }

    fn attempt_id() -> AttemptId {
        AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2))
    }

    fn other_attempt_id() -> AttemptId {
        AttemptId::from_ulid(ulid::Ulid::from_parts(3, 3))
    }

    fn parts(attempt_id: Option<AttemptId>, payload: RunEventPayload) -> RunEventParts {
        RunEventParts {
            event_id: EventId::from_ulid(ulid::Ulid::from_parts(4, 4)),
            run_id: run_id(),
            attempt_id,
            sequence: EventSequence::new(3),
            occurred_at: timestamp_at(10),
            payload,
        }
    }

    /// The attempt ID that fits a payload's scope.
    fn fitting_attempt_id(payload: &RunEventPayload) -> Option<AttemptId> {
        match payload.kind().scope() {
            EventScope::Run => None,
            EventScope::Attempt => Some(attempt_id()),
        }
    }

    #[test]
    fn new_when_every_kind_has_a_fitting_attempt_id_accepts_and_exposes_the_parts() {
        // Arrange
        let payloads = one_payload_of_each_kind(run_id(), attempt_id());

        for payload in payloads {
            let given = parts(fitting_attempt_id(&payload), payload);

            // Act
            let envelope = RunEventEnvelope::new(given.clone()).unwrap();

            // Assert
            assert_eq!(envelope.event_id(), given.event_id);
            assert_eq!(envelope.run_id(), given.run_id);
            assert_eq!(envelope.attempt_id(), given.attempt_id);
            assert_eq!(envelope.sequence(), given.sequence);
            assert_eq!(envelope.occurred_at(), given.occurred_at);
            assert_eq!(envelope.payload(), &given.payload);
            assert_eq!(envelope.kind(), given.payload.kind());
            assert_eq!(envelope.into_parts(), given);
        }
    }

    #[test]
    fn new_when_attempt_event_has_no_attempt_id_returns_missing_attempt_id() {
        // Arrange
        let given = parts(None, RunEventPayload::AttemptStarted { sandbox_id: None });

        // Act
        let result = RunEventEnvelope::new(given);

        // Assert
        assert_eq!(
            result,
            Err(RunEventError::MissingAttemptId {
                kind: RunEventKind::AttemptStarted
            })
        );
    }

    #[test]
    fn new_when_run_event_has_attempt_id_returns_unexpected_attempt_id() {
        // Arrange
        let given = parts(
            Some(attempt_id()),
            RunEventPayload::RunFinished {
                status: RunStatus::Aborted,
            },
        );

        // Act
        let result = RunEventEnvelope::new(given);

        // Assert
        assert_eq!(
            result,
            Err(RunEventError::UnexpectedAttemptId {
                kind: RunEventKind::RunFinished,
                attempt_id: attempt_id(),
            })
        );
    }

    #[test]
    fn new_when_run_record_belongs_to_another_run_returns_run_id_mismatch() {
        // Arrange
        let other_run = RunId::from_ulid(ulid::Ulid::from_parts(5, 5));
        let given = parts(
            None,
            RunEventPayload::RunStarted {
                run: sample_run(other_run, 1),
            },
        );

        // Act
        let result = RunEventEnvelope::new(given);

        // Assert
        assert_eq!(
            result,
            Err(RunEventError::RunIdMismatch {
                envelope_run_id: run_id(),
                payload_run_id: other_run,
            })
        );
    }

    #[test]
    fn new_when_evidence_or_verdict_belongs_to_another_attempt_returns_attempt_id_mismatch() {
        // Arrange
        let payloads = [
            RunEventPayload::EvidenceRecorded {
                evidence: sample_evidence(other_attempt_id()),
            },
            RunEventPayload::VerdictRecorded {
                verdict: sample_verdict(other_attempt_id()),
            },
        ];

        for payload in payloads {
            let kind = payload.kind();

            // Act
            let result = RunEventEnvelope::new(parts(Some(attempt_id()), payload));

            // Assert
            assert_eq!(
                result,
                Err(RunEventError::AttemptIdMismatch {
                    kind,
                    envelope_attempt_id: attempt_id(),
                    payload_attempt_id: other_attempt_id(),
                })
            );
        }
    }

    #[test]
    fn new_when_run_finished_is_running_returns_not_a_final_status() {
        // Arrange
        let given = parts(
            None,
            RunEventPayload::RunFinished {
                status: RunStatus::Running,
            },
        );

        // Act
        let result = RunEventEnvelope::new(given);

        // Assert
        assert_eq!(
            result,
            Err(RunEventError::NotAFinalStatus {
                run_id: run_id(),
                status: RunStatus::Running,
            })
        );
    }

    #[test]
    fn serde_when_round_tripped_keeps_the_envelope() {
        // Arrange
        let envelope = RunEventEnvelope::new(parts(
            Some(attempt_id()),
            RunEventPayload::AttemptStarted {
                sandbox_id: Some("box-1".to_owned()),
            },
        ))
        .unwrap();

        // Act
        let json = serde_json::to_value(&envelope).unwrap();
        let back: RunEventEnvelope = serde_json::from_value(json.clone()).unwrap();

        // Assert
        assert_eq!(back, envelope);
        assert_eq!(json["sequence"], 3);
        assert_eq!(json["payload"]["event"], "attempt-started");
    }

    #[test]
    fn deserialize_when_parts_break_a_rule_is_rejected() {
        // Arrange
        let invalid = serde_json::to_value(parts(
            None,
            RunEventPayload::AttemptStarted { sandbox_id: None },
        ))
        .unwrap();

        // Act
        let result = serde_json::from_value::<RunEventEnvelope>(invalid);

        // Assert
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("needs an attempt ID")
        );
    }

    #[test]
    fn event_sequence_when_stepped_and_displayed_behaves_like_a_counter() {
        // Arrange
        let sequence = EventSequence::new(41);

        // Act
        let following = sequence.next();

        // Assert
        assert_eq!(following.map(EventSequence::get), Some(42));
        assert_eq!(EventSequence::new(u64::MAX).next(), None);
        assert_eq!(sequence.to_string(), "41");
        assert_eq!(serde_json::to_string(&sequence).unwrap(), "41");
    }

    #[test]
    fn run_event_error_when_displayed_explains_what_to_do() {
        // Arrange
        let errors = [
            RunEventError::MissingAttemptId {
                kind: RunEventKind::AttemptStarted,
            },
            RunEventError::UnexpectedAttemptId {
                kind: RunEventKind::RunStarted,
                attempt_id: attempt_id(),
            },
            RunEventError::RunIdMismatch {
                envelope_run_id: run_id(),
                payload_run_id: run_id(),
            },
            RunEventError::AttemptIdMismatch {
                kind: RunEventKind::VerdictRecorded,
                envelope_attempt_id: attempt_id(),
                payload_attempt_id: other_attempt_id(),
            },
            RunEventError::NotAFinalStatus {
                run_id: run_id(),
                status: RunStatus::Running,
            },
            RunEventError::SequenceExhausted { run_id: run_id() },
        ];

        // Act
        let messages: Vec<String> = errors.iter().map(ToString::to_string).collect();

        // Assert
        assert!(messages.iter().all(|message| !message.is_empty()));
        assert!(
            messages
                .iter()
                .any(|message| message.contains("start a new run"))
        );
    }
}
