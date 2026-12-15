//! The PostgreSQL adapter of `AuditLogPort`: the hash-chained audit log (ADR-0021, ADR-0055).
//!
//! An append takes a transaction-scoped advisory lock, so appends from every task and every
//! server process run one after another. Under the lock it checks whether the audit ID is
//! stored, reads the head, links the entry with [`AuditChain::resume`] and inserts the record.
//! The chain therefore never forks, and the `sequence` primary key and the `entry_id` unique
//! constraint stop any writer that bypasses the lock.
//!
//! The `entry` column keeps the entry exactly as appended, because the chain hashes its
//! canonical JSON, timestamp included to the nanosecond. The other columns are copies for
//! queries.

use luigi_core::{
    ports::audit_log::{AuditLogError, AuditLogPort, AuditReceipt, check_audit_range},
    primitives::content_hash::ContentHash,
    results::audit_chain::{
        AuditChain, AuditChainError, AuditEntry, AuditHead, AuditRecord, AuditSequence, ChainBreak,
        ChainBreakReason, entry_hash,
    },
};

use crate::{
    error::{Failure, classify},
    pool::StorePool,
    repository::to_uuid,
};

/// The advisory lock key that serializes audit appends (the ASCII bytes of "luigiaud").
const AUDIT_APPEND_LOCK: i64 = 0x6c75_6967_6961_7564;

/// Maps a driver error to the port's error. The port has no variant for a refused statement,
/// so every database error is reported as unavailable with its SQLSTATE.
#[expect(
    clippy::needless_pass_by_value,
    reason = "used as a `map_err` function, which passes the error by value"
)]
fn audit_failed(error: sqlx::Error) -> AuditLogError {
    let reason = match classify(&error) {
        Failure::Transient(reason) | Failure::MissingPartition(reason) => reason,
        Failure::Rejected(reason) => format!("the database refused the statement: {reason}"),
    };
    AuditLogError::Unavailable { reason }
}

/// A stored 32-byte hash. The column checks keep it exactly 32 bytes long.
fn stored_hash(bytes: Vec<u8>) -> ContentHash {
    ContentHash::from_digest(<[u8; 32]>::try_from(bytes).unwrap_or_default())
}

/// A stored sequence number. The column check keeps it at 1 or above.
fn stored_sequence(sequence: i64) -> AuditSequence {
    AuditSequence::new(u64::try_from(sequence).unwrap_or_default())
}

/// A sequence number as the `bigint` column holds it; numbers past `i64::MAX` are never stored.
fn column_sequence(sequence: AuditSequence) -> i64 {
    i64::try_from(sequence.get()).unwrap_or(i64::MAX)
}

/// The largest sequence number the `bigint` column keeps.
const LAST_STORED_SEQUENCE: u64 = i64::MAX.unsigned_abs();

/// Links `entry` to `head`. The chain runs out of sequence numbers at `u64::MAX`, the column
/// already at `i64::MAX`, so both limits report [`AuditChainError::SequenceExhausted`].
fn link(head: AuditHead, entry: AuditEntry) -> Result<AuditRecord, AuditLogError> {
    let record = AuditChain::resume(head).append(entry)?;
    if record.sequence.get() > LAST_STORED_SEQUENCE {
        return Err(AuditChainError::SequenceExhausted.into());
    }
    Ok(record)
}

/// The PostgreSQL audit log.
///
/// Cloning is cheap and shares the pool. Connect as a login role that is a member of
/// `luigi_app`, which may only read and insert audit records.
///
/// # Examples
///
/// ```no_run
/// use luigi_core::ports::audit_log::AuditLogPort;
/// use luigi_store::{audit::PgAuditLog, config::StoreConfig, pool::connect};
/// use secrecy::SecretString;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let config = StoreConfig::from_url(&SecretString::from("postgres://luigi@localhost/luigi"))?;
/// let audit_log = PgAuditLog::new(connect(&config).await?);
/// let head = audit_log.latest_head().await?;
/// assert!(head.sequence.get() < u64::MAX);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct PgAuditLog {
    pool: StorePool,
}

impl PgAuditLog {
    /// Wraps a pool.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn example(pool: luigi_store::pool::StorePool) {
    /// let audit_log = luigi_store::audit::PgAuditLog::new(pool);
    /// # drop(audit_log);
    /// # }
    /// ```
    #[must_use]
    pub const fn new(pool: StorePool) -> Self {
        Self { pool }
    }

    /// The append, in one transaction under the advisory lock.
    async fn append_locked(&self, entry: AuditEntry) -> Result<AuditReceipt, AuditLogError> {
        let mut transaction = self.pool.as_pg_pool().begin().await.map_err(audit_failed)?;
        sqlx::query_scalar!(
            r#"SELECT true AS "locked!" FROM pg_advisory_xact_lock($1)"#,
            AUDIT_APPEND_LOCK
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(audit_failed)?;
        let audit_id = to_uuid(entry.audit_id.as_ulid());
        let stored = sqlx::query!(
            "SELECT sequence, previous_hash, entry_hash FROM audit_log WHERE entry_id = $1",
            audit_id
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(audit_failed)?;
        if let Some(stored) = stored {
            let receipt = AuditReceipt {
                sequence: stored_sequence(stored.sequence),
                entry_hash: stored_hash(stored.entry_hash),
            };
            // Same previous hash and same canonical entry give the same hash.
            if entry_hash(&stored_hash(stored.previous_hash), &entry) == receipt.entry_hash {
                return Ok(receipt);
            }
            return Err(AuditLogError::Conflict {
                audit_id: entry.audit_id,
            });
        }
        let head = read_head(&mut transaction).await?;
        let record = link(head, entry)?;
        // Serializing an entry cannot fail: every JSON object key is a string.
        let entry_json = serde_json::to_value(&record.entry).unwrap_or_default();
        sqlx::query!(
            r#"
            INSERT INTO audit_log (
                sequence, entry_id, occurred_at, actor, action, target, details, previous_hash,
                entry_hash, entry
            )
            SELECT $1, $2, ($3::jsonb->>'occurred_at')::timestamptz, ($3::jsonb->'actor')::text,
                   $3::jsonb->>'action', nullif($3::jsonb->>'target', ''), $3::jsonb->'details',
                   $4, $5, $3::jsonb
            "#,
            column_sequence(record.sequence),
            audit_id,
            entry_json,
            record.previous_hash.as_bytes().as_slice(),
            record.entry_hash.as_bytes().as_slice(),
        )
        .execute(&mut *transaction)
        .await
        .map_err(audit_failed)?;
        transaction.commit().await.map_err(audit_failed)?;
        Ok(AuditReceipt::from(&record))
    }
}

/// Reads the head of the chain, or the genesis head of an empty log.
async fn read_head(connection: &mut sqlx::PgConnection) -> Result<AuditHead, AuditLogError> {
    let head =
        sqlx::query!("SELECT sequence, entry_hash FROM audit_log ORDER BY sequence DESC LIMIT 1")
            .fetch_optional(connection)
            .await
            .map_err(audit_failed)?;
    Ok(head.map_or_else(AuditHead::genesis, |head| AuditHead {
        sequence: stored_sequence(head.sequence),
        entry_hash: stored_hash(head.entry_hash),
    }))
}

impl AuditLogPort for PgAuditLog {
    async fn append(&self, entry: AuditEntry) -> Result<AuditReceipt, AuditLogError> {
        self.append_locked(entry).await
    }

    async fn load_range(
        &self,
        first: AuditSequence,
        limit: usize,
    ) -> Result<Vec<AuditRecord>, AuditLogError> {
        check_audit_range(limit)?;
        let rows = sqlx::query!(
            r#"
            SELECT sequence, entry, previous_hash, entry_hash
            FROM audit_log
            WHERE sequence >= $1
            ORDER BY sequence
            LIMIT $2
            "#,
            column_sequence(first),
            // `check_audit_range` keeps the limit at most `MAX_AUDIT_RANGE`.
            i64::try_from(limit).unwrap_or(i64::MAX),
        )
        .fetch_all(self.pool.as_pg_pool())
        .await
        .map_err(audit_failed)?;
        rows.into_iter()
            .enumerate()
            .map(|(index, row)| {
                let sequence = stored_sequence(row.sequence);
                let entry = serde_json::from_value(row.entry).map_err(|_| ChainBreak {
                    index,
                    sequence,
                    reason: ChainBreakReason::EntryHashMismatch,
                })?;
                Ok(AuditRecord {
                    sequence,
                    entry,
                    previous_hash: stored_hash(row.previous_hash),
                    entry_hash: stored_hash(row.entry_hash),
                })
            })
            .collect()
    }

    async fn latest_head(&self) -> Result<AuditHead, AuditLogError> {
        let mut connection = self
            .pool
            .as_pg_pool()
            .acquire()
            .await
            .map_err(audit_failed)?;
        read_head(&mut connection).await
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::{
        ports::audit_log::AuditLogError,
        primitives::{content_hash::ContentHash, ids::AuditId, time::UtcTimestamp},
        results::audit_chain::{
            AuditActor, AuditChainError, AuditEntry, AuditHead, AuditSafetyDecision, AuditSequence,
        },
    };

    use super::{
        LAST_STORED_SEQUENCE, audit_failed, column_sequence, link, stored_hash, stored_sequence,
    };
    use crate::test_doubles::database_error;

    /// A head at `sequence`.
    fn head_at(sequence: u64) -> AuditHead {
        AuditHead {
            sequence: AuditSequence::new(sequence),
            entry_hash: ContentHash::of_text("head"),
        }
    }

    /// An audit entry.
    fn entry() -> AuditEntry {
        AuditEntry {
            audit_id: AuditId::from_ulid(ulid::Ulid::from_parts(1, 1)),
            occurred_at: UtcTimestamp::from_unix_milliseconds(0).unwrap(),
            actor: AuditActor::CliUser {
                user: "alice".to_owned(),
            },
            action: "run.start".to_owned(),
            target: "run".to_owned(),
            safety_decision: AuditSafetyDecision::Allowed,
            details: serde_json::Value::Null,
        }
    }

    #[test]
    fn link_when_a_sequence_limit_is_reached_returns_sequence_exhausted() {
        // Arrange
        let exhausted = AuditLogError::from(AuditChainError::SequenceExhausted);

        // Act
        let past_column = link(head_at(LAST_STORED_SEQUENCE), entry());
        let past_chain = link(head_at(u64::MAX), entry());
        let last_stored = link(head_at(LAST_STORED_SEQUENCE.saturating_sub(1)), entry());

        // Assert
        assert_eq!(past_column, Err(exhausted.clone()));
        assert_eq!(past_chain, Err(exhausted));
        assert_eq!(
            last_stored.map(|record| record.sequence),
            Ok(AuditSequence::new(LAST_STORED_SEQUENCE))
        );
    }

    #[test]
    fn audit_failed_when_statement_is_refused_names_it() {
        // Arrange
        let refused = database_error(Some("42501"), None);

        // Act
        let mapped = audit_failed(refused);

        // Assert
        assert!(
            matches!(&mapped, AuditLogError::Unavailable { reason } if reason.contains("refused"))
        );
        assert!(matches!(
            audit_failed(sqlx::Error::PoolClosed),
            AuditLogError::Unavailable { .. }
        ));
    }

    #[test]
    fn stored_values_when_out_of_range_fall_back_to_defaults() {
        // Arrange
        let short_hash = vec![1_u8; 3];

        // Act
        let hash = stored_hash(short_hash);

        // Assert
        assert_eq!(hash.as_bytes(), &[0_u8; 32]);
        assert_eq!(stored_sequence(-1), AuditSequence::new(0));
        assert_eq!(column_sequence(AuditSequence::new(u64::MAX)), i64::MAX);
    }
}
