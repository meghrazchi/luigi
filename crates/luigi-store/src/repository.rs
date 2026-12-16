//! The PostgreSQL adapter of `RunRepositoryPort` (ADR-0012, ADR-0055 d and j).
//!
//! An append runs in one transaction: one multi-row statement writes the dedupe guard
//! `event_ids` and the `events` log, then one statement per event kind writes the projections
//! (`runs`, `attempts`, `conversation_turns`, `sampling_parameters`, `tool_calls`,
//! `retrievals`, `guardrail_decisions`, `attempt_logs`, `evidence`, `verdicts`) for the events
//! that were new. A replayed batch therefore stores nothing and changes no projection.
//!
//! Conflicts are found by the database, not by a read before the write, so two writers cannot
//! race past each other:
//!
//! - an event ID that is already stored is skipped by `ON CONFLICT (event_id) DO NOTHING`; the
//!   adapter then compares the stored run, sequence and envelope with the batch, and a
//!   difference fails the batch with `AppendConflict::EventIdReused`;
//! - a run sequence number that another event holds violates `event_ids_run_sequence_unique`;
//!   the adapter rolls back and names the event that holds it with
//!   `AppendConflict::SequenceTaken`.
//!
//! The repository stores what it is given. Redaction of secrets and personal data (ADR-0033)
//! happens in the engine before events reach the repository, and evidence encryption for live
//! runs is the engine's `KeyPort` hook.
//!
//! Every partitioned table needs a partition for the month of each row. The engine calls
//! [`PgRunRepository::prepare_partitions`] when a run starts; a row in a month without a
//! partition fails the append with a retryable error that says so.

mod batch;
mod projections;

use std::collections::BTreeSet;

use luigi_core::{
    execution::events::{
        envelope::{EventSequence, RunEventEnvelope},
        progress::RunProgress,
    },
    ports::run_repository::{
        AppendConflict, AppendReceipt, RunRepositoryError, RunRepositoryPort, check_append_batch,
    },
    primitives::{
        ids::{EventId, RunId},
        time::UtcTimestamp,
    },
};
use uuid::Uuid;

use self::{
    batch::{EventColumns, PreparedEvent, prepare},
    projections::write_projections,
};
use crate::{
    error::{Failure, StoreError, classify, violated_constraint},
    pool::StorePool,
    schema::{PartitionReport, ensure_partitions},
};

/// How many months after the current one [`PgRunRepository::prepare_partitions`] covers, so a
/// run that crosses a month boundary keeps writing.
pub const RUN_PARTITION_MONTHS_AHEAD: u16 = 1;

/// The unique constraint that keeps one event per run sequence number.
const RUN_SEQUENCE_CONSTRAINT: &str = "event_ids_run_sequence_unique";

/// Converts a ULID-based identifier to the UUID that PostgreSQL stores (ADR-0055 g).
pub(crate) fn to_uuid(ulid: ulid::Ulid) -> Uuid {
    Uuid::from(ulid)
}

/// Converts a stored UUID back to a ULID.
pub(crate) fn to_ulid(uuid: Uuid) -> ulid::Ulid {
    ulid::Ulid::from(uuid)
}

/// Maps a driver error to the port's error.
fn repository_error(error: &sqlx::Error) -> RunRepositoryError {
    match classify(error) {
        Failure::Transient(reason) => RunRepositoryError::Unavailable { reason },
        Failure::MissingPartition(reason) => RunRepositoryError::Unavailable {
            reason: format!(
                "an event of this batch falls in a month without a partition ({reason}); call \
                 PgRunRepository::prepare_partitions for that month, or let the daily \
                 partition job run, before retrying"
            ),
        },
        Failure::Rejected(detail) => RunRepositoryError::Corrupted {
            detail: format!("the database rejected the run events: {detail}"),
        },
    }
}

/// Maps a driver error to the port's error, for `map_err`.
#[expect(
    clippy::needless_pass_by_value,
    reason = "used as a `map_err` function, which passes the error by value"
)]
fn store_failed(error: sqlx::Error) -> RunRepositoryError {
    repository_error(&error)
}

/// The PostgreSQL run repository.
///
/// Cloning is cheap and shares the pool. Connect as a login role that is a member of
/// `luigi_app`: the adapter only reads and inserts events and maintains projections.
///
/// # Examples
///
/// ```no_run
/// use luigi_core::execution::events::envelope::RunEventEnvelope;
/// use luigi_core::ports::run_repository::RunRepositoryPort;
/// use luigi_store::{config::StoreConfig, pool::connect, repository::PgRunRepository};
/// use secrecy::SecretString;
///
/// # async fn example(batch: Vec<RunEventEnvelope>) -> Result<(), Box<dyn std::error::Error>> {
/// let config = StoreConfig::from_url(&SecretString::from("postgres://luigi@localhost/luigi"))?;
/// let repository = PgRunRepository::new(connect(&config).await?);
/// repository.prepare_partitions("2026-12-15T10:00:00Z".parse()?).await?;
/// let receipt = repository.append_events(batch).await?;
/// assert_eq!(receipt.already_present, 0);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct PgRunRepository {
    pool: StorePool,
}

impl PgRunRepository {
    /// Wraps a pool.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn example(pool: luigi_store::pool::StorePool) {
    /// let repository = luigi_store::repository::PgRunRepository::new(pool);
    /// # drop(repository);
    /// # }
    /// ```
    #[must_use]
    pub const fn new(pool: StorePool) -> Self {
        Self { pool }
    }

    /// Makes sure every partitioned table has partitions for the month of `now` (UTC) and the
    /// [`RUN_PARTITION_MONTHS_AHEAD`] months after it. The engine calls this when a run starts;
    /// it is cheap when the partitions exist.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Query`] when the database is not migrated or cannot be reached.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn example(repository: luigi_store::repository::PgRunRepository) -> Result<(), Box<dyn std::error::Error>> {
    /// let report = repository.prepare_partitions("2026-12-15T10:00:00Z".parse()?).await?;
    /// assert_eq!(report.first_month.to_string(), "2026-12-01");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn prepare_partitions(
        &self,
        now: UtcTimestamp,
    ) -> Result<PartitionReport, StoreError> {
        ensure_partitions(&self.pool, now, RUN_PARTITION_MONTHS_AHEAD).await
    }

    /// The append, after the batch rules are checked.
    async fn append_checked(
        &self,
        batch: &[RunEventEnvelope],
    ) -> Result<AppendReceipt, RunRepositoryError> {
        let prepared = prepare(batch)?;
        let columns = EventColumns::from_events(&prepared);
        let mut transaction = self.pool.as_pg_pool().begin().await.map_err(store_failed)?;
        let fresh_ids = match insert_events(&mut transaction, &columns).await {
            Ok(fresh_ids) => fresh_ids,
            Err(error) if violated_constraint(&error) == Some(RUN_SEQUENCE_CONSTRAINT) => {
                drop(transaction);
                return Err(self.taken_sequence(&columns).await);
            }
            Err(error) => return Err(repository_error(&error)),
        };
        if fresh_ids.len() < prepared.len()
            && let Some(event_id) = find_reused_event_id(&mut transaction, &columns).await?
        {
            return Err(RunRepositoryError::Conflict {
                conflict: AppendConflict::EventIdReused {
                    event_id: EventId::from_ulid(to_ulid(event_id)),
                },
            });
        }
        let fresh: BTreeSet<Uuid> = fresh_ids.into_iter().collect();
        let new_events: Vec<&PreparedEvent> = prepared
            .iter()
            .filter(|event| fresh.contains(&event.event_id))
            .collect();
        write_projections(&mut transaction, &new_events)
            .await
            .map_err(store_failed)?;
        transaction.commit().await.map_err(store_failed)?;
        Ok(AppendReceipt {
            newly_stored: new_events.len(),
            already_present: prepared.len().saturating_sub(new_events.len()),
        })
    }

    /// Names the stored event that holds a sequence number of the batch. Runs after the
    /// failed transaction was rolled back.
    async fn taken_sequence(&self, columns: &EventColumns) -> RunRepositoryError {
        let holder = sqlx::query!(
            r#"
            SELECT stored.run_id, stored.sequence, stored.event_id
            FROM unnest($1::uuid[], $2::uuid[], $3::bigint[]) WITH ORDINALITY
                AS batch (event_id, run_id, sequence, position)
            JOIN event_ids AS stored
                ON stored.run_id = batch.run_id AND stored.sequence = batch.sequence
                AND stored.event_id <> batch.event_id
            ORDER BY batch.position
            LIMIT 1
            "#,
            &columns.event_ids,
            &columns.run_ids,
            &columns.sequences,
        )
        .fetch_optional(self.pool.as_pg_pool())
        .await;
        match holder {
            Ok(Some(holder)) => RunRepositoryError::Conflict {
                conflict: AppendConflict::SequenceTaken {
                    run_id: RunId::from_ulid(to_ulid(holder.run_id)),
                    // The column's check keeps sequence numbers non-negative.
                    sequence: EventSequence::new(
                        u64::try_from(holder.sequence).unwrap_or_default(),
                    ),
                    existing_event_id: EventId::from_ulid(to_ulid(holder.event_id)),
                },
            },
            Ok(None) => RunRepositoryError::Unavailable {
                reason: "a concurrent append took and released a sequence number of this \
                         batch"
                    .to_owned(),
            },
            Err(error) => repository_error(&error),
        }
    }
}

/// Inserts the batch into `event_ids` and `events`, skipping stored event IDs. Returns the IDs
/// that were new.
async fn insert_events(
    connection: &mut sqlx::PgConnection,
    columns: &EventColumns,
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar!(
        r#"
        WITH batch AS (
            SELECT *
            FROM unnest(
                $1::uuid[], $2::uuid[], $3::jsonb[], $4::bigint[], $5::text[], $6::text[],
                $7::jsonb[]
            ) AS batch (event_id, run_id, attempt_ref, sequence, occurred_at, kind, payload)
        ), fresh AS (
            INSERT INTO event_ids (event_id, run_id, sequence, occurred_at)
            SELECT event_id, run_id, sequence, occurred_at::timestamptz FROM batch
            ON CONFLICT (event_id) DO NOTHING
            RETURNING event_id
        )
        INSERT INTO events (event_id, run_id, attempt_id, sequence, occurred_at, kind, payload)
        SELECT batch.event_id, batch.run_id, (batch.attempt_ref #>> '{}')::uuid, batch.sequence,
               batch.occurred_at::timestamptz, batch.kind, batch.payload
        FROM batch JOIN fresh USING (event_id)
        RETURNING event_id
        "#,
        &columns.event_ids,
        &columns.run_ids,
        &columns.attempt_ids,
        &columns.sequences,
        &columns.occurred_at,
        &columns.kinds,
        &columns.envelopes,
    )
    .fetch_all(connection)
    .await
}

/// The first event of the batch whose ID is stored with other content, if any.
///
/// The run, sequence number and whole envelope must match. When retention dropped the event's
/// month, only the run and sequence number in `event_ids` are left to compare.
async fn find_reused_event_id(
    connection: &mut sqlx::PgConnection,
    columns: &EventColumns,
) -> Result<Option<Uuid>, RunRepositoryError> {
    sqlx::query_scalar!(
        r#"
        SELECT batch.event_id AS "event_id!"
        FROM unnest($1::uuid[], $2::uuid[], $3::bigint[], $4::jsonb[]) WITH ORDINALITY
            AS batch (event_id, run_id, sequence, payload, position)
        JOIN event_ids AS stored ON stored.event_id = batch.event_id
        LEFT JOIN events AS logged
            ON logged.event_id = stored.event_id AND logged.occurred_at = stored.occurred_at
        WHERE stored.run_id <> batch.run_id
            OR stored.sequence <> batch.sequence
            OR (logged.event_id IS NOT NULL AND logged.payload <> batch.payload)
        ORDER BY batch.position
        LIMIT 1
        "#,
        &columns.event_ids,
        &columns.run_ids,
        &columns.sequences,
        &columns.envelopes,
    )
    .fetch_optional(connection)
    .await
    .map_err(store_failed)
}

/// Decodes stored envelopes.
fn decode_events(
    run_id: RunId,
    payloads: Vec<serde_json::Value>,
) -> Result<Vec<RunEventEnvelope>, RunRepositoryError> {
    payloads
        .into_iter()
        .map(|payload| {
            serde_json::from_value(payload).map_err(|error| RunRepositoryError::Corrupted {
                detail: format!("an event of run {run_id} does not decode: {error}"),
            })
        })
        .collect()
}

impl RunRepositoryPort for PgRunRepository {
    async fn append_events(
        &self,
        batch: Vec<RunEventEnvelope>,
    ) -> Result<AppendReceipt, RunRepositoryError> {
        check_append_batch(&batch)?;
        self.append_checked(&batch).await
    }

    async fn load_run_progress(
        &self,
        run_id: RunId,
    ) -> Result<Option<RunProgress>, RunRepositoryError> {
        let events = self.load_run_events(run_id).await?;
        if events.is_empty() {
            return Ok(None);
        }
        // Every loaded event belongs to `run_id`, so the fold cannot fail.
        Ok(RunProgress::from_events(run_id, &events).ok())
    }

    async fn list_unfinished_runs(&self) -> Result<Vec<RunId>, RunRepositoryError> {
        // The literals are `RunEventKind::as_str` of the two run lifecycle kinds; they
        // match the partial index `events_run_lifecycle`.
        let run_ids = sqlx::query_scalar!(
            r#"
            SELECT run_id AS "run_id!"
            FROM events
            WHERE kind IN ('run-started', 'run-finished')
            GROUP BY run_id
            HAVING bool_or(kind = 'run-started') AND NOT bool_or(kind = 'run-finished')
            ORDER BY run_id
            "#
        )
        .fetch_all(self.pool.as_pg_pool())
        .await
        .map_err(store_failed)?;
        Ok(run_ids
            .into_iter()
            .map(|run_id| RunId::from_ulid(to_ulid(run_id)))
            .collect())
    }

    async fn load_run_events(
        &self,
        run_id: RunId,
    ) -> Result<Vec<RunEventEnvelope>, RunRepositoryError> {
        let payloads = sqlx::query_scalar!(
            r#"SELECT payload FROM events WHERE run_id = $1 ORDER BY sequence"#,
            to_uuid(run_id.as_ulid()),
        )
        .fetch_all(self.pool.as_pg_pool())
        .await
        .map_err(store_failed)?;
        decode_events(run_id, payloads)
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::ports::run_repository::RunRepositoryError;

    use super::{repository_error, to_ulid, to_uuid};
    use crate::test_doubles::database_error;

    #[test]
    fn repository_error_when_partition_is_missing_says_how_to_fix_it() {
        // Arrange
        let error = database_error(Some("23514"), None);

        // Act
        let mapped = repository_error(&error);

        // Assert
        assert!(mapped.is_retryable());
        assert!(mapped.to_string().contains("prepare_partitions"));
    }

    #[test]
    fn repository_error_when_statement_is_rejected_is_not_retryable() {
        // Arrange
        let error = database_error(Some("22P05"), None);

        // Act
        let mapped = repository_error(&error);

        // Assert
        assert!(matches!(mapped, RunRepositoryError::Corrupted { .. }));
        assert!(repository_error(&sqlx::Error::PoolTimedOut).is_retryable());
    }

    #[test]
    fn to_uuid_when_converted_back_returns_the_same_ulid() {
        // Arrange
        let ulid = ulid::Ulid::from_parts(1_765_792_800_000, 42);

        // Act
        let round_trip = to_ulid(to_uuid(ulid));

        // Assert
        assert_eq!(round_trip, ulid);
        assert_eq!(to_uuid(ulid).as_u128(), ulid.0);
    }
}
