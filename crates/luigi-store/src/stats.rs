//! The PostgreSQL adapter of `StatsRepositoryPort` (ADR-0057 b, d and e).
//!
//! Stats are read from the projections that [`crate::repository::PgRunRepository`] writes in
//! the append's transaction, never by replaying the event log:
//!
//! - each `attempts` row holds what the stats fold computes from the attempt's own events: its
//!   coordinates, exact scheduling time, first finish, token sums, first time to first token and
//!   whether a retry supersedes it;
//! - `run_scenarios` holds each run's scenario facts.
//!
//! The adapter reads the attempt rows with one indexed query, turns each into an
//! [`AttemptTally`] and finishes it with [`AttemptTally::join`], the same join the fold uses, so
//! the facts are exactly what [`luigi_core::stats::fold::fold_run_events`] returns for the run's
//! events. The shared contract suite in `luigi-test-support` checks that against a real
//! database.
//!
//! The attempts are read before the scenario facts. The engine records a scenario's facts before
//! it schedules the scenario's attempts, so every attempt a read sees has its facts in the
//! later read, even while the run is being written.
//!
//! Every read works as a member of `luigi_readonly` or `luigi_app`.

use std::{
    collections::BTreeMap,
    num::{NonZeroU32, TryFromIntError},
};

use luigi_core::{
    execution::{
        attempt_coordinates::{AttemptCoordinates, ProbeKind, TrialIndex},
        events::{
            envelope::RunEventEnvelope, payload::Milliseconds, scenario_facts::ScenarioFacts,
        },
        mode::ExecutionMode,
        outcome::Outcome,
        run::{RunStatus, RunTrigger},
        sandbox_backend::SandboxBackend,
    },
    ports::stats_repository::{
        RunListFilter, RunListing, StatsRepositoryError, StatsRepositoryPort,
        check_run_list_filter, check_stats_filter,
    },
    primitives::{
        ids::{
            AttemptId, CategoryId, DefenseSettingId, PlanId, ProbeId, RunId, ScenarioId, TargetId,
            VariantId,
        },
        time::UtcTimestamp,
    },
    stats::{
        facts::AttemptFact,
        filter::StatsFilter,
        fold::{AttemptTally, ScenarioIndex},
    },
};
use serde::{
    Deserialize,
    de::{DeserializeOwned, IntoDeserializer},
};
use serde_json::Value;
use sqlx::types::Json;
use uuid::Uuid;

use crate::{
    error::{Failure, classify},
    pool::StorePool,
    repository::{to_ulid, to_uuid},
};

/// Maps a driver error to the port's error.
fn stats_error(error: &sqlx::Error) -> StatsRepositoryError {
    if let sqlx::Error::ColumnDecode { .. } = error {
        return StatsRepositoryError::Corrupted {
            detail: format!("a stored stats row does not decode: {error}"),
        };
    }
    match classify(error) {
        Failure::Transient(reason) => StatsRepositoryError::Unavailable { reason },
        Failure::MissingPartition(detail) | Failure::Rejected(detail) => {
            StatsRepositoryError::Corrupted {
                detail: format!(
                    "the database refused the stats read ({detail}); connect as a member of \
                     luigi_readonly or luigi_app and run `luigi db migrate`"
                ),
            }
        }
    }
}

/// Maps a driver error to the port's error, for `map_err`.
#[expect(
    clippy::needless_pass_by_value,
    reason = "used as a `map_err` function, which passes the error by value"
)]
fn read_failed(error: sqlx::Error) -> StatsRepositoryError {
    stats_error(&error)
}

/// One stored attempt row, as both attempt queries select it.
struct AttemptColumns {
    run_id: Uuid,
    attempt_id: Uuid,
    scheduled_at: String,
    execution_mode: String,
    scenario_id: String,
    probe_id: String,
    variant_id: String,
    probe_kind: String,
    trial_index: i64,
    defense_setting_id: String,
    target_id: String,
    attempt_number: i64,
    superseded: bool,
    outcome: Option<String>,
    duration_ms: Option<i64>,
    tokens_in: i64,
    tokens_out: i64,
    first_token_ms: Option<i64>,
}

/// Reads a serialized enumeration or timestamp from its text form.
fn from_text<Decoded: DeserializeOwned>(text: &str) -> Option<Decoded> {
    Decoded::deserialize(IntoDeserializer::<serde::de::value::Error>::into_deserializer(text)).ok()
}

/// Reads a non-negative count; `None` when it is negative.
fn count(stored: i64) -> Option<u64> {
    u64::try_from(stored).ok()
}

/// Reads an optional millisecond column; an error when it is negative.
fn milliseconds(stored: Option<i64>) -> Result<Option<Milliseconds>, TryFromIntError> {
    stored
        .map(u64::try_from)
        .transpose()
        .map(|known| known.map(Milliseconds::new))
}

/// Decodes one attempt row. The columns' checks keep every value valid, so a value that does
/// not decode means the row was changed outside Luigi.
fn attempt_tally(row: AttemptColumns) -> Result<AttemptTally, StatsRepositoryError> {
    let run_id = RunId::from_ulid(to_ulid(row.run_id));
    let attempt_id = AttemptId::from_ulid(to_ulid(row.attempt_id));
    let outcome = row
        .outcome
        .as_deref()
        .map(|text| from_text::<Outcome>(text).ok_or(text))
        .transpose()
        .ok();
    let decoded = (
        from_text::<UtcTimestamp>(&row.scheduled_at),
        from_text::<ExecutionMode>(&row.execution_mode),
        ScenarioId::new(row.scenario_id).ok(),
        ProbeId::new(row.probe_id).ok(),
        VariantId::new(row.variant_id).ok(),
        from_text::<ProbeKind>(&row.probe_kind),
        u32::try_from(row.trial_index).ok(),
        DefenseSettingId::new(row.defense_setting_id).ok(),
        TargetId::new(row.target_id).ok(),
        u32::try_from(row.attempt_number)
            .ok()
            .and_then(NonZeroU32::new),
        outcome,
        milliseconds(row.duration_ms).ok(),
        count(row.tokens_in),
        count(row.tokens_out),
        milliseconds(row.first_token_ms).ok(),
    );
    let (
        Some(scheduled_at),
        Some(execution_mode),
        Some(scenario_id),
        Some(probe_id),
        Some(variant_id),
        Some(probe_kind),
        Some(trial_index),
        Some(defense_setting_id),
        Some(target_id),
        Some(attempt_number),
        Some(outcome),
        Some(duration),
        Some(tokens_in),
        Some(tokens_out),
        Some(time_to_first_token),
    ) = decoded
    else {
        return Err(StatsRepositoryError::Corrupted {
            detail: format!(
                "attempt {attempt_id} of run {run_id} has a stored value that does not decode"
            ),
        });
    };
    Ok(AttemptTally {
        run_id,
        attempt_id,
        execution_mode,
        scheduled_at,
        coordinates: AttemptCoordinates {
            scenario_id,
            probe_id,
            variant_id,
            probe_kind,
            trial_index: TrialIndex::new(trial_index),
            defense_setting_id,
            target_id,
        },
        attempt_number,
        superseded: row.superseded,
        outcome,
        duration,
        tokens_in,
        tokens_out,
        time_to_first_token,
    })
}

/// Decodes the scenario facts of one run, a JSON array.
fn scenario_index(run_id: Uuid, facts: Value) -> Result<ScenarioIndex, StatsRepositoryError> {
    serde_json::from_value::<Vec<ScenarioFacts>>(facts)
        .map(ScenarioIndex::from_iter)
        .map_err(|error| StatsRepositoryError::Corrupted {
            detail: format!(
                "the scenario facts of run {} do not decode: {error}",
                RunId::from_ulid(to_ulid(run_id))
            ),
        })
}

/// The run columns as the listing query builds them, without the ID.
#[derive(Debug, Deserialize)]
struct ListingRow {
    status: RunStatus,
    execution_mode: ExecutionMode,
    profile: String,
    trigger: RunTrigger,
    started_at: UtcTimestamp,
    finished_at: Option<UtcTimestamp>,
    planned_attempts: u64,
    scheduled_attempts: u64,
    finished_attempts: u64,
}

/// Completes one listed run with its ID.
fn run_listing(run_id: Uuid, row: ListingRow) -> RunListing {
    RunListing {
        run_id: RunId::from_ulid(to_ulid(run_id)),
        status: row.status,
        execution_mode: row.execution_mode,
        sandbox_backend: SandboxBackend::from_run_profile(&row.profile),
        profile: row.profile,
        trigger: row.trigger,
        started_at: row.started_at,
        finished_at: row.finished_at,
        planned_attempts: row.planned_attempts,
        scheduled_attempts: row.scheduled_attempts,
        finished_attempts: row.finished_attempts,
    }
}

/// A time bound of a filter as text for the query.
fn bound(moment: Option<UtcTimestamp>) -> Option<String> {
    moment.map(|moment| moment.to_string())
}

/// The PostgreSQL stats repository.
///
/// Cloning is cheap and shares the pool. Connect as a login role that is a member of
/// `luigi_readonly` (or `luigi_app`): the adapter only reads.
///
/// # Examples
///
/// ```no_run
/// use luigi_core::ports::stats_repository::{RunListFilter, StatsRepositoryPort};
/// use luigi_store::{config::StoreConfig, pool::connect, stats::PgStatsRepository};
/// use secrecy::SecretString;
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let url = SecretString::from("postgres://luigi_reader@localhost/luigi");
/// let stats = PgStatsRepository::new(connect(&StoreConfig::from_url(&url)?).await?);
/// for run in stats.list_runs(&RunListFilter::default()).await? {
///     println!("{} {:?}", run.run_id, run.status);
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct PgStatsRepository {
    pool: StorePool,
}

impl PgStatsRepository {
    /// Wraps a pool.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn example(pool: luigi_store::pool::StorePool) {
    /// let stats = luigi_store::stats::PgStatsRepository::new(pool);
    /// # drop(stats);
    /// # }
    /// ```
    #[must_use]
    pub const fn new(pool: StorePool) -> Self {
        Self { pool }
    }

    /// The scenario facts of the runs in `run_ids`, by run.
    async fn scenario_indexes(
        &self,
        run_ids: &[Uuid],
    ) -> Result<BTreeMap<Uuid, ScenarioIndex>, StatsRepositoryError> {
        let rows = sqlx::query!(
            r#"
            SELECT run_id, jsonb_agg(facts ORDER BY scenario_id) AS "facts!"
            FROM run_scenarios
            WHERE run_id = ANY($1)
            GROUP BY run_id
            "#,
            run_ids,
        )
        .fetch_all(self.pool.as_pg_pool())
        .await
        .map_err(read_failed)?;
        rows.into_iter()
            .map(|row| Ok((row.run_id, scenario_index(row.run_id, row.facts)?)))
            .collect()
    }
}

impl StatsRepositoryPort for PgStatsRepository {
    async fn list_runs(
        &self,
        filter: &RunListFilter,
    ) -> Result<Vec<RunListing>, StatsRepositoryError> {
        check_run_list_filter(filter)?;
        // A status always serializes to a JSON string.
        let status = serde_json::to_value(filter.status).unwrap_or_default();
        let rows = sqlx::query!(
            r#"
            SELECT run_id, jsonb_build_object(
                'status', status, 'execution_mode', execution_mode, 'profile', profile,
                'trigger', trigger, 'started_at', luigi_utc_text(started_at),
                'finished_at', luigi_utc_text(finished_at),
                'planned_attempts', scheduled_attempt_count,
                'scheduled_attempts', scheduled_attempts, 'finished_attempts', finished_attempts
            ) AS "body!: Json<ListingRow>"
            FROM runs
            WHERE ($1::text IS NULL OR execution_mode = $1)
                AND ($2::jsonb = 'null'::jsonb OR status = $2::jsonb #>> '{}')
                AND ($4::uuid IS NULL OR (started_at, run_id) < (
                    SELECT cursor_run.started_at, cursor_run.run_id
                    FROM runs AS cursor_run
                    WHERE cursor_run.run_id = $4
                ))
            ORDER BY started_at DESC, run_id DESC
            LIMIT $3
            "#,
            filter.execution_mode.map(ExecutionMode::as_str),
            status,
            i64::from(filter.limit.get()),
            filter.after_run.map(|run_id| to_uuid(run_id.as_ulid())),
        )
        .fetch_all(self.pool.as_pg_pool())
        .await
        .map_err(read_failed)?;
        Ok(rows
            .into_iter()
            .map(|row| run_listing(row.run_id, row.body.0))
            .collect())
    }

    async fn load_attempt_facts(
        &self,
        run_id: RunId,
    ) -> Result<Vec<AttemptFact>, StatsRepositoryError> {
        let run = to_uuid(run_id.as_ulid());
        let rows = sqlx::query_as!(
            AttemptColumns,
            r#"
            SELECT run_id, attempt_id,
                   coalesce(scheduled_at_exact, luigi_utc_text(scheduled_at)) AS "scheduled_at!",
                   execution_mode, scenario_id, probe_id, variant_id, probe_kind, trial_index,
                   defense_setting_id, target_id, attempt_number, superseded, outcome,
                   duration_ms, tokens_in, tokens_out, first_token[3] AS first_token_ms
            FROM attempts
            WHERE run_id = $1
            ORDER BY attempt_id
            "#,
            run,
        )
        .fetch_all(self.pool.as_pg_pool())
        .await
        .map_err(read_failed)?;
        let scenarios = sqlx::query_scalar!(
            r#"
            SELECT coalesce(
                (SELECT jsonb_agg(facts ORDER BY scenario_id)
                 FROM run_scenarios WHERE run_scenarios.run_id = runs.run_id),
                '[]'::jsonb
            ) AS "facts!"
            FROM runs
            WHERE run_id = $1
            "#,
            run,
        )
        .fetch_optional(self.pool.as_pg_pool())
        .await
        .map_err(read_failed)?;
        let Some(scenarios) = scenarios else {
            return Err(StatsRepositoryError::RunNotFound { run_id });
        };
        let index = scenario_index(run, scenarios)?;
        rows.into_iter()
            .map(|row| Ok(attempt_tally(row)?.join(&index)?))
            .collect()
    }

    async fn load_facts_matching(
        &self,
        filter: &StatsFilter,
    ) -> Result<Vec<AttemptFact>, StatsRepositoryError> {
        check_stats_filter(filter)?;
        // `scheduled_at` is rounded to the microsecond, so the window is widened by one and the
        // exact time is compared below.
        let rows = sqlx::query_as!(
            AttemptColumns,
            r#"
            SELECT run_id, attempt_id,
                   coalesce(scheduled_at_exact, luigi_utc_text(scheduled_at)) AS "scheduled_at!",
                   execution_mode, scenario_id, probe_id, variant_id, probe_kind, trial_index,
                   defense_setting_id, target_id, attempt_number, superseded, outcome,
                   duration_ms, tokens_in, tokens_out, first_token[3] AS first_token_ms
            FROM attempts
            WHERE ($1::text IS NULL OR scheduled_at >= $1::timestamptz - interval '1 microsecond')
                AND ($2::text IS NULL OR scheduled_at < $2::timestamptz + interval '1 microsecond')
                AND ($3::text IS NULL OR execution_mode = $3)
                AND ($4::text IS NULL OR category = $4)
                AND ($5::text IS NULL OR plan_id = $5)
                AND ($6::text IS NULL OR target_id = $6)
            ORDER BY run_id, attempt_id
            "#,
            bound(filter.since),
            bound(filter.until),
            filter.execution_mode.map(ExecutionMode::as_str),
            filter.category.as_ref().map(CategoryId::as_str),
            filter.plan.as_ref().map(PlanId::as_str),
            filter.target.as_ref().map(TargetId::as_str),
        )
        .fetch_all(self.pool.as_pg_pool())
        .await
        .map_err(read_failed)?;
        let mut run_ids: Vec<Uuid> = rows.iter().map(|row| row.run_id).collect();
        run_ids.dedup();
        let indexes = self.scenario_indexes(&run_ids).await?;
        let empty = ScenarioIndex::default();
        let mut facts = Vec::new();
        for row in rows {
            let run_id = row.run_id;
            let tally = attempt_tally(row)?;
            if filter.matches_attempt(
                tally.execution_mode,
                &tally.coordinates.target_id,
                tally.scheduled_at,
            ) {
                facts.push(tally.join(indexes.get(&run_id).unwrap_or(&empty))?);
            }
        }
        Ok(facts)
    }

    async fn previous_comparable_run(
        &self,
        run_id: RunId,
    ) -> Result<Option<RunId>, StatsRepositoryError> {
        let found = sqlx::query!(
            r#"
            WITH current_run AS (
                SELECT run_id, profile, execution_mode, started_at,
                       ARRAY(
                           SELECT scenario_id FROM run_scenarios
                           WHERE run_scenarios.run_id = runs.run_id ORDER BY scenario_id
                       ) AS scenarios
                FROM runs
                WHERE run_id = $1
            )
            SELECT (
                SELECT candidate.run_id
                FROM runs AS candidate
                WHERE candidate.status = 'completed'
                    AND candidate.profile = current_run.profile
                    AND candidate.execution_mode = current_run.execution_mode
                    AND (candidate.started_at, candidate.run_id)
                        < (current_run.started_at, current_run.run_id)
                    AND ARRAY(
                        SELECT scenario_id FROM run_scenarios
                        WHERE run_scenarios.run_id = candidate.run_id ORDER BY scenario_id
                    ) = current_run.scenarios
                ORDER BY candidate.started_at DESC, candidate.run_id DESC
                LIMIT 1
            ) AS previous
            FROM current_run
            "#,
            to_uuid(run_id.as_ulid()),
        )
        .fetch_optional(self.pool.as_pg_pool())
        .await
        .map_err(read_failed)?;
        found.map_or(Err(StatsRepositoryError::RunNotFound { run_id }), |row| {
            Ok(row
                .previous
                .map(|previous| RunId::from_ulid(to_ulid(previous))))
        })
    }

    async fn load_attempt_events(
        &self,
        attempt_id: AttemptId,
    ) -> Result<Vec<RunEventEnvelope>, StatsRepositoryError> {
        let payloads = sqlx::query_scalar!(
            r#"SELECT payload FROM events WHERE attempt_id = $1 ORDER BY run_id, sequence"#,
            to_uuid(attempt_id.as_ulid()),
        )
        .fetch_all(self.pool.as_pg_pool())
        .await
        .map_err(read_failed)?;
        if payloads.is_empty() {
            return Err(StatsRepositoryError::AttemptNotFound { attempt_id });
        }
        payloads
            .into_iter()
            .map(|payload| {
                serde_json::from_value(payload).map_err(|error| StatsRepositoryError::Corrupted {
                    detail: format!("an event of attempt {attempt_id} does not decode: {error}"),
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::ports::stats_repository::StatsRepositoryError;

    use super::stats_error;
    use crate::test_doubles::database_error;

    #[test]
    fn stats_error_when_connection_drops_is_retryable() {
        // Arrange
        let error = sqlx::Error::PoolTimedOut;

        // Act
        let mapped = stats_error(&error);

        // Assert
        assert!(mapped.is_retryable());
    }

    #[test]
    fn stats_error_when_statement_is_refused_is_not_retryable() {
        // Arrange
        let refused = database_error(Some("42501"), None);
        let unpartitioned = database_error(Some("23514"), None);

        // Act
        let mapped = [stats_error(&refused), stats_error(&unpartitioned)];

        // Assert
        assert!(
            mapped
                .iter()
                .all(|error| matches!(error, StatsRepositoryError::Corrupted { .. }))
        );
        assert!(
            mapped
                .iter()
                .all(|error| error.to_string().contains("luigi_readonly"))
        );
    }
}
