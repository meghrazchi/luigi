//! `PgFindingTriage`: the append-only triage records of findings (ADR-0066 b, ADR-0012).
//!
//! Each triage change is one row of `finding_triage`, which the application role may read and
//! insert but never change or delete. The newest row of a finding (by `recorded_at`, then by the
//! order of insertion) is its current state. Times are written as UTC text and read back as
//! microseconds since the Unix epoch, PostgreSQL's own precision.

use std::{future::Future, str::FromStr};

use luigi_core::{
    execution::mode::ExecutionMode,
    ports::finding_triage::{FindingTriageError, FindingTriagePort, check_history_limit},
    primitives::{
        ids::{PlanId, TechniqueId},
        time::UtcTimestamp,
    },
    results::triage::{TriageKey, TriageReason, TriageRecord, TriageState},
};

use crate::{
    error::{Failure, classify},
    pool::StorePool,
};

/// Maps a driver error to the port's error. The port has no variant for a refused statement,
/// so every database error is reported as unavailable with its SQLSTATE.
#[expect(
    clippy::needless_pass_by_value,
    reason = "used as a `map_err` function, which passes the error by value"
)]
fn triage_failed(error: sqlx::Error) -> FindingTriageError {
    let reason = match classify(&error) {
        Failure::Transient(reason) | Failure::MissingPartition(reason) => reason,
        Failure::Rejected(reason) => format!("the database refused the statement: {reason}"),
    };
    FindingTriageError::Unavailable { reason }
}

/// One stored row, as it is read.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TriageRow {
    plan_id: String,
    technique_id: Option<String>,
    execution_mode: String,
    state: String,
    actor: String,
    reason: Option<String>,
    recorded_at_microseconds: i64,
}

/// A stored value that does not read back.
fn corrupted(what: &str, detail: impl std::fmt::Display) -> FindingTriageError {
    FindingTriageError::Corrupted {
        reason: format!("{what}: {detail}"),
    }
}

/// The record of a stored row; any value that does not read back is reported as corrupted.
fn record_from_row(row: TriageRow) -> Result<TriageRecord, FindingTriageError> {
    let plan_id = PlanId::new(row.plan_id).map_err(|error| corrupted("plan_id", error))?;
    let technique_id = row
        .technique_id
        .map(TechniqueId::new)
        .transpose()
        .map_err(|error| corrupted("technique_id", error))?;
    let execution_mode = ExecutionMode::from_str(&row.execution_mode)
        .map_err(|error| corrupted("execution_mode", error))?;
    let state = TriageState::from_str(&row.state).map_err(|error| corrupted("state", error))?;
    let reason = row
        .reason
        .as_deref()
        .map(TriageReason::new)
        .transpose()
        .map_err(|error| corrupted("reason", error))?
        .flatten();
    let recorded_at = jiff::Timestamp::from_microsecond(row.recorded_at_microseconds)
        .map(UtcTimestamp::from_jiff)
        .map_err(|error| corrupted("recorded_at", error))?;
    let key = TriageKey {
        plan_id,
        technique_id,
        execution_mode,
    };
    TriageRecord::new(key, state, &row.actor, recorded_at, reason)
        .map_err(|error| corrupted("record", error))
}

/// The records of stored rows.
fn records_from_rows(rows: Vec<TriageRow>) -> Result<Vec<TriageRecord>, FindingTriageError> {
    rows.into_iter().map(record_from_row).collect()
}

/// The PostgreSQL `FindingTriagePort`.
///
/// Cloning is cheap and shares the pool. Connect as a login role that is a member of
/// `luigi_app`, which may read and insert records but never change or delete them.
///
/// # Examples
///
/// ```no_run
/// use luigi_core::execution::mode::ExecutionMode;
/// use luigi_core::ports::finding_triage::FindingTriagePort;
/// use luigi_store::{config::StoreConfig, pool::connect, triage::PgFindingTriage};
/// use secrecy::SecretString;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let config = StoreConfig::from_url(&SecretString::from("postgres://luigi@localhost/luigi"))?;
/// let triage = PgFindingTriage::new(connect(&config).await?);
/// for record in triage.current_records(ExecutionMode::Sandbox).await? {
///     println!("{} is {}", record.key().plan_id, record.state());
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct PgFindingTriage {
    pool: StorePool,
}

impl PgFindingTriage {
    /// Wraps a pool.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn example(pool: luigi_store::pool::StorePool) {
    /// let triage = luigi_store::triage::PgFindingTriage::new(pool);
    /// # drop(triage);
    /// # }
    /// ```
    #[must_use]
    pub const fn new(pool: StorePool) -> Self {
        Self { pool }
    }

    /// Inserts one row.
    async fn insert(&self, record: &TriageRecord) -> Result<(), FindingTriageError> {
        let key = record.key();
        sqlx::query!(
            "INSERT INTO finding_triage \
                 (plan_id, technique_id, execution_mode, state, actor, recorded_at, reason) \
             VALUES ($1, $2, $3, $4, $5, $6::text::timestamptz, $7)",
            key.plan_id.as_str(),
            key.technique_id.as_ref().map(TechniqueId::as_str),
            key.execution_mode.as_str(),
            record.state().as_str(),
            record.actor(),
            record.recorded_at().to_string(),
            record.reason().map(TriageReason::as_str)
        )
        .execute(self.pool.as_pg_pool())
        .await
        .map_err(triage_failed)?;
        Ok(())
    }

    /// Reads one finding's rows, newest first.
    async fn select_history(
        &self,
        key: &TriageKey,
        limit: usize,
    ) -> Result<Vec<TriageRecord>, FindingTriageError> {
        check_history_limit(limit)?;
        let row_limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = sqlx::query_as!(
            TriageRow,
            r#"
            SELECT plan_id, technique_id, execution_mode, state, actor, reason,
                   (extract(epoch FROM recorded_at) * 1000000)::bigint
                       AS "recorded_at_microseconds!"
            FROM finding_triage
            WHERE plan_id = $1
              AND technique_id IS NOT DISTINCT FROM $2
              AND execution_mode = $3
            ORDER BY recorded_at DESC, record_id DESC
            LIMIT $4
            "#,
            key.plan_id.as_str(),
            key.technique_id.as_ref().map(TechniqueId::as_str),
            key.execution_mode.as_str(),
            row_limit
        )
        .fetch_all(self.pool.as_pg_pool())
        .await
        .map_err(triage_failed)?;
        records_from_rows(rows)
    }

    /// Reads the newest row of every finding of a mode.
    async fn select_current(
        &self,
        execution_mode: ExecutionMode,
    ) -> Result<Vec<TriageRecord>, FindingTriageError> {
        let rows = sqlx::query_as!(
            TriageRow,
            r#"
            SELECT DISTINCT ON (plan_id, technique_id)
                   plan_id, technique_id, execution_mode, state, actor, reason,
                   (extract(epoch FROM recorded_at) * 1000000)::bigint
                       AS "recorded_at_microseconds!"
            FROM finding_triage
            WHERE execution_mode = $1
            ORDER BY plan_id, technique_id, recorded_at DESC, record_id DESC
            "#,
            execution_mode.as_str()
        )
        .fetch_all(self.pool.as_pg_pool())
        .await
        .map_err(triage_failed)?;
        // Sorted here, not in SQL, so the order is Rust's byte order whatever the collation.
        let mut records = records_from_rows(rows)?;
        records.sort_by(|left, right| {
            (&left.key().plan_id, &left.key().technique_id)
                .cmp(&(&right.key().plan_id, &right.key().technique_id))
        });
        Ok(records)
    }
}

impl FindingTriagePort for PgFindingTriage {
    fn append(
        &self,
        record: &TriageRecord,
    ) -> impl Future<Output = Result<(), FindingTriageError>> + Send {
        self.insert(record)
    }

    fn history(
        &self,
        key: &TriageKey,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<TriageRecord>, FindingTriageError>> + Send {
        self.select_history(key, limit)
    }

    fn current_records(
        &self,
        execution_mode: ExecutionMode,
    ) -> impl Future<Output = Result<Vec<TriageRecord>, FindingTriageError>> + Send {
        self.select_current(execution_mode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> TriageRow {
        TriageRow {
            plan_id: "21-ai-ml-llm/01-direct-prompt-injection".to_owned(),
            technique_id: Some("instruction-override".to_owned()),
            execution_mode: "live".to_owned(),
            state: "accepted-risk".to_owned(),
            actor: "alice".to_owned(),
            reason: Some("Vendor fix due in Q1.".to_owned()),
            recorded_at_microseconds: 1_765_792_800_000_001,
        }
    }

    #[test]
    fn record_from_row_when_every_value_is_valid_reads_the_record() {
        // Act
        let record = record_from_row(row()).unwrap();

        // Assert
        assert_eq!(
            record.key().plan_id.as_str(),
            "21-ai-ml-llm/01-direct-prompt-injection"
        );
        assert_eq!(
            record.key().technique_id.as_ref().map(TechniqueId::as_str),
            Some("instruction-override")
        );
        assert_eq!(record.key().execution_mode, ExecutionMode::Live);
        assert_eq!(record.state(), TriageState::AcceptedRisk);
        assert_eq!(record.actor(), "alice");
        assert_eq!(
            record.reason().map(TriageReason::as_str),
            Some("Vendor fix due in Q1.")
        );
        assert_eq!(
            record.recorded_at().to_string(),
            "2025-12-15T10:00:00.000001Z"
        );
    }

    #[test]
    fn record_from_row_when_a_value_does_not_read_back_reports_it_as_corrupted() {
        // Arrange
        let broken = [
            (
                "plan_id",
                TriageRow {
                    plan_id: "not a plan".to_owned(),
                    ..row()
                },
            ),
            (
                "technique_id",
                TriageRow {
                    technique_id: Some("Bad Id".to_owned()),
                    ..row()
                },
            ),
            (
                "execution_mode",
                TriageRow {
                    execution_mode: "staging".to_owned(),
                    ..row()
                },
            ),
            (
                "state",
                TriageRow {
                    state: "resolved".to_owned(),
                    ..row()
                },
            ),
            (
                "reason",
                TriageRow {
                    reason: Some("a\u{1b}b".to_owned()),
                    ..row()
                },
            ),
            (
                "recorded_at",
                TriageRow {
                    recorded_at_microseconds: i64::MAX,
                    ..row()
                },
            ),
            (
                "record",
                TriageRow {
                    reason: None,
                    ..row()
                },
            ),
        ];

        for (column, broken_row) in broken {
            // Act
            let error = record_from_row(broken_row).unwrap_err();

            // Assert
            assert!(
                matches!(&error, FindingTriageError::Corrupted { reason } if reason.starts_with(column)),
                "{column}: {error}"
            );
        }
    }

    #[test]
    fn triage_failed_when_the_pool_is_closed_or_a_statement_is_refused_is_unavailable() {
        // Act
        let closed = triage_failed(sqlx::Error::PoolClosed);
        let refused = triage_failed(sqlx::Error::RowNotFound);

        // Assert
        assert!(matches!(closed, FindingTriageError::Unavailable { .. }));
        assert!(
            matches!(&refused, FindingTriageError::Unavailable { reason } if reason.contains("refused"))
        );
    }
}
