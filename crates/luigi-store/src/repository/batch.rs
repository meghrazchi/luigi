//! A batch of run events turned into the column arrays one multi-row statement binds.

use luigi_core::{
    execution::events::{
        envelope::RunEventEnvelope,
        payload::{RunEventKind, RunEventPayload},
    },
    ports::run_repository::RunRepositoryError,
};
use serde_json::Value;
use ulid::Ulid;
use uuid::Uuid;

use super::to_uuid;

/// One event, converted once for every statement of its batch.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct PreparedEvent {
    /// The event ID.
    pub(super) event_id: Uuid,
    /// The run.
    pub(super) run_id: Uuid,
    /// The attempt as UUID text for attempt-level events, `null` for run-level events. JSON,
    /// because a nullable `uuid[]` parameter cannot be type-checked by `sqlx::query!`.
    pub(super) attempt_id: Value,
    /// The run sequence number.
    pub(super) sequence: i64,
    /// When the event happened, as RFC 3339 text that PostgreSQL casts to `timestamptz`.
    pub(super) occurred_at: String,
    /// The event kind.
    pub(super) kind: RunEventKind,
    /// The whole envelope (`RunEventParts` JSON): what `events.payload` stores.
    pub(super) envelope: Value,
    /// The one ID inside the payload that a projection keys on (retried attempt, evidence or
    /// verdict), as UUID text, or `null`.
    pub(super) linked_id: Value,
    /// The evidence a verdict cites, as an array of UUID text, or `null`.
    pub(super) linked_ids: Value,
}

/// A UUID as JSON text.
fn uuid_json(ulid: Ulid) -> Value {
    Value::String(to_uuid(ulid).to_string())
}

/// The payload IDs the projections key on.
fn linked(payload: &RunEventPayload) -> (Value, Value) {
    match payload {
        RunEventPayload::AttemptScheduled { retry_of, .. } => (
            retry_of.map_or(Value::Null, |attempt_id| uuid_json(attempt_id.as_ulid())),
            Value::Null,
        ),
        RunEventPayload::EvidenceRecorded { evidence } => {
            (uuid_json(evidence.evidence_id().as_ulid()), Value::Null)
        }
        RunEventPayload::VerdictRecorded { verdict } => (
            uuid_json(verdict.verdict_id().as_ulid()),
            verdict
                .evidence_ids()
                .iter()
                .map(|evidence_id| uuid_json(evidence_id.as_ulid()))
                .collect(),
        ),
        _ => (Value::Null, Value::Null),
    }
}

/// Converts every event of a checked batch.
///
/// # Errors
///
/// Returns [`RunRepositoryError::Corrupted`] for a sequence number above `i64::MAX`, the
/// largest the `bigint` column keeps. No sequencer gets there, so it is a writer bug.
pub(super) fn prepare(
    batch: &[RunEventEnvelope],
) -> Result<Vec<PreparedEvent>, RunRepositoryError> {
    batch
        .iter()
        .map(|event| {
            let sequence = i64::try_from(event.sequence().get()).map_err(|_| {
                RunRepositoryError::Corrupted {
                    detail: format!(
                        "event {} has sequence {}, above the largest sequence the store keeps \
                         ({}); this is an event writer bug, do not retry",
                        event.event_id(),
                        event.sequence(),
                        i64::MAX
                    ),
                }
            })?;
            let (linked_id, linked_ids) = linked(event.payload());
            Ok(PreparedEvent {
                event_id: to_uuid(event.event_id().as_ulid()),
                run_id: to_uuid(event.run_id().as_ulid()),
                attempt_id: event
                    .attempt_id()
                    .map_or(Value::Null, |attempt_id| uuid_json(attempt_id.as_ulid())),
                sequence,
                occurred_at: event.occurred_at().to_string(),
                kind: event.kind(),
                // Serializing an envelope cannot fail: every JSON object key is a string.
                envelope: serde_json::to_value(event).unwrap_or_default(),
                linked_id,
                linked_ids,
            })
        })
        .collect()
}

/// The column arrays of a set of events, in the same order.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct EventColumns {
    pub(super) event_ids: Vec<Uuid>,
    pub(super) run_ids: Vec<Uuid>,
    pub(super) attempt_ids: Vec<Value>,
    pub(super) sequences: Vec<i64>,
    pub(super) occurred_at: Vec<String>,
    pub(super) kinds: Vec<String>,
    pub(super) envelopes: Vec<Value>,
    pub(super) linked_ids: Vec<Value>,
    pub(super) linked_id_lists: Vec<Value>,
}

impl EventColumns {
    /// Collects the columns of `events`.
    pub(super) fn from_events<'events>(
        events: impl IntoIterator<Item = &'events PreparedEvent>,
    ) -> Self {
        let mut columns = Self::default();
        for event in events {
            columns.event_ids.push(event.event_id);
            columns.run_ids.push(event.run_id);
            columns.attempt_ids.push(event.attempt_id.clone());
            columns.sequences.push(event.sequence);
            columns.occurred_at.push(event.occurred_at.clone());
            columns.kinds.push(event.kind.as_str().to_owned());
            columns.envelopes.push(event.envelope.clone());
            columns.linked_ids.push(event.linked_id.clone());
            columns.linked_id_lists.push(event.linked_ids.clone());
        }
        columns
    }

    /// The columns of the events of one kind.
    pub(super) fn of_kind(events: &[&PreparedEvent], kind: RunEventKind) -> Self {
        Self::from_events(events.iter().copied().filter(|event| event.kind == kind))
    }

    /// Whether there are no events.
    pub(super) const fn is_empty(&self) -> bool {
        self.event_ids.is_empty()
    }
}
