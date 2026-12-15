//! Schema upkeep: forward-only migrations (ADR-0012, ADR-0035) and monthly partitions.
//!
//! The migrations live in `crates/luigi-store/migrations/` and are embedded at compile time.
//! `sqlx` records the applied versions in `_sqlx_migrations`, which is the schema version table.

use jiff::{civil::Date, tz::TimeZone};
use luigi_core::primitives::time::UtcTimestamp;
use sqlx::migrate::Migrator;

use crate::{
    error::{StoreError, query_failed},
    pool::StorePool,
};

/// The migrations embedded from `crates/luigi-store/migrations/`.
static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// The tables that are range-partitioned by month (ADR-0012). Retention drops their old
/// partitions (ADR-0033).
pub const PARTITIONED_TABLES: [&str; 8] = [
    "events",
    "attempts",
    "conversation_turns",
    "tool_calls",
    "retrievals",
    "guardrail_decisions",
    "attempt_logs",
    "evidence",
];

/// What [`migrate`] did.
///
/// # Examples
///
/// ```
/// use luigi_store::schema::MigrationReport;
///
/// let report = MigrationReport { newly_applied: vec![], latest_applied: Some(7) };
/// assert!(report.is_up_to_date_already());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationReport {
    /// The versions this call applied, oldest first.
    pub newly_applied: Vec<i64>,
    /// The newest applied version afterwards.
    pub latest_applied: Option<i64>,
}

impl MigrationReport {
    /// Whether the database was already up to date, so nothing was applied.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_store::schema::MigrationReport;
    ///
    /// let report = MigrationReport { newly_applied: vec![1, 2], latest_applied: Some(2) };
    /// assert!(!report.is_up_to_date_already());
    /// ```
    #[must_use]
    pub const fn is_up_to_date_already(&self) -> bool {
        self.newly_applied.is_empty()
    }
}

/// The versions of every migration built into this binary, oldest first.
///
/// # Examples
///
/// ```
/// let versions = luigi_store::schema::known_migration_versions();
/// assert!(versions.windows(2).all(|pair| pair[0] < pair[1]));
/// ```
#[must_use]
pub fn known_migration_versions() -> Vec<i64> {
    MIGRATOR.iter().map(|migration| migration.version).collect()
}

/// The newest migration built into this binary: the level a database must reach.
///
/// # Examples
///
/// ```
/// let latest = luigi_store::schema::latest_known_migration_version();
/// assert_eq!(Some(latest), luigi_store::schema::known_migration_versions().last().copied());
/// ```
#[must_use]
pub fn latest_known_migration_version() -> i64 {
    known_migration_versions()
        .into_iter()
        .max()
        .unwrap_or_default()
}

/// Applies every migration the database does not have yet. Running it again is a no-op.
///
/// Run it as the database owner: the first migration creates the three roles, which needs
/// `CREATEROLE`.
///
/// # Errors
///
/// Returns [`StoreError::Query`] when the applied versions cannot be read and
/// [`StoreError::Migrate`] when a migration fails (it is rolled back) or the database holds a
/// migration this binary does not know.
///
/// # Examples
///
/// ```no_run
/// # async fn example(pool: luigi_store::pool::StorePool) -> Result<(), luigi_store::error::StoreError> {
/// let report = luigi_store::schema::migrate(&pool).await?;
/// assert_eq!(report.latest_applied, Some(luigi_store::schema::latest_known_migration_version()));
/// # Ok(())
/// # }
/// ```
pub async fn migrate(pool: &StorePool) -> Result<MigrationReport, StoreError> {
    let applied_before = applied_migration_versions(pool).await?;
    MIGRATOR
        .run(pool.as_pg_pool())
        .await
        .map_err(|source| StoreError::Migrate { source })?;
    // A successful run means every built-in migration is applied, and sqlx has already refused
    // a database that holds versions this binary does not know.
    let known_versions = known_migration_versions();
    let latest_applied = known_versions.last().copied();
    let newly_applied = known_versions
        .into_iter()
        .filter(|version| !applied_before.contains(version))
        .collect();
    Ok(MigrationReport {
        newly_applied,
        latest_applied,
    })
}

/// The migration versions the database has applied successfully, oldest first. Empty for a
/// database that was never migrated.
///
/// # Errors
///
/// Returns [`StoreError::Query`] when the database cannot be read.
///
/// # Examples
///
/// ```no_run
/// # async fn example(pool: luigi_store::pool::StorePool) -> Result<(), luigi_store::error::StoreError> {
/// let applied = luigi_store::schema::applied_migration_versions(&pool).await?;
/// println!("schema level: {:?}", applied.last());
/// # Ok(())
/// # }
/// ```
pub async fn applied_migration_versions(pool: &StorePool) -> Result<Vec<i64>, StoreError> {
    let has_version_table: bool =
        sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
            .fetch_one(pool.as_pg_pool())
            .await
            .map_err(query_failed("checking for the migration table"))?;
    if !has_version_table {
        return Ok(Vec::new());
    }
    sqlx::query_scalar(
        "SELECT coalesce(array_agg(version ORDER BY version), '{}') \
         FROM _sqlx_migrations WHERE success",
    )
    .fetch_one(pool.as_pg_pool())
    .await
    .map_err(query_failed("reading the applied migrations"))
}

/// What [`ensure_partitions`] did.
///
/// # Examples
///
/// ```
/// use luigi_store::schema::PartitionReport;
///
/// let report = PartitionReport {
///     first_month: jiff::civil::date(2026, 12, 1),
///     months_ahead: 2,
///     created_partition_count: 0,
/// };
/// assert_eq!(report.first_month.to_string(), "2026-12-01");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionReport {
    /// The first day (UTC) of the first month that is now covered.
    pub first_month: Date,
    /// How many months after `first_month` are covered too.
    pub months_ahead: u16,
    /// How many partitions this call created over all [`PARTITIONED_TABLES`].
    pub created_partition_count: u64,
}

/// Makes sure every partitioned table has a partition for the month that contains `now` (in
/// UTC) and for the `months_ahead` months after it. Existing partitions are kept.
///
/// A row for a month without a partition is rejected by PostgreSQL (SQLSTATE 23514), so the
/// server calls this at start and daily. It uses the `luigi_ensure_monthly_partitions`
/// function, which `luigi_app` may run.
///
/// # Errors
///
/// Returns [`StoreError::Query`] when the database is not migrated, `months_ahead` is above
/// 120, or the partitions cannot be created.
///
/// # Examples
///
/// ```no_run
/// use luigi_core::primitives::time::UtcTimestamp;
///
/// # async fn example(pool: luigi_store::pool::StorePool) -> Result<(), Box<dyn std::error::Error>> {
/// let now: UtcTimestamp = "2026-12-15T10:00:00Z".parse()?;
/// let report = luigi_store::schema::ensure_partitions(&pool, now, 2).await?;
/// assert_eq!(report.first_month.to_string(), "2026-12-01");
/// # Ok(())
/// # }
/// ```
pub async fn ensure_partitions(
    pool: &StorePool,
    now: UtcTimestamp,
    months_ahead: u16,
) -> Result<PartitionReport, StoreError> {
    let first_month = TimeZone::UTC
        .to_datetime(now.as_jiff())
        .date()
        .first_of_month();
    let created_count: i64 = sqlx::query_scalar(
        "SELECT coalesce(sum(luigi_ensure_monthly_partitions(partitioned_table, $1::date, $2)), 0)::bigint \
         FROM unnest($3::text[]) AS partitioned_table",
    )
    .bind(first_month.to_string())
    .bind(i32::from(months_ahead))
    .bind(PARTITIONED_TABLES.as_slice())
    .fetch_one(pool.as_pg_pool())
    .await
    .map_err(query_failed("creating the monthly partitions"))?;
    Ok(PartitionReport {
        first_month,
        months_ahead,
        created_partition_count: u64::try_from(created_count).unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::{known_migration_versions, latest_known_migration_version};

    #[test]
    fn known_migration_versions_when_listed_are_ascending_and_non_empty() {
        // Arrange
        let versions = known_migration_versions();

        // Act
        let is_ascending = versions.windows(2).all(|pair| pair[0] < pair[1]);

        // Assert
        assert!(is_ascending);
        assert_ne!(versions, Vec::<i64>::new());
    }

    #[test]
    fn latest_known_migration_version_when_read_is_the_last_one() {
        // Arrange
        let versions = known_migration_versions();

        // Act
        let latest = latest_known_migration_version();

        // Assert
        assert_eq!(Some(latest), versions.last().copied());
    }
}
