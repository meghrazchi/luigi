//! Cross-process abort requests (ADR-0057 h, ADR-0034).
//!
//! `luigi abort <run-id>` runs in another process than the run. It checks the run's phase in the
//! event log, then appends a row to the append-only `abort_requests` table. The process that
//! executes the run polls [`PgAbortRequests::is_abort_requested`] and aborts through its own run
//! control. The event log, not the rebuildable `runs` projection, says whether a run exists and
//! whether it finished.

use luigi_core::primitives::{ids::RunId, time::UtcTimestamp};

use crate::{
    error::{StoreError, query_failed},
    pool::StorePool,
    repository::to_uuid,
};

/// Where a run is, as its stored lifecycle events say.
///
/// # Examples
///
/// ```
/// use luigi_store::abort::RunPhase;
///
/// assert_eq!(RunPhase::Running.as_str(), "running");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunPhase {
    /// No `RunStarted` event is stored for the run.
    NotFound,
    /// The run started and has no `RunFinished` event yet.
    Running,
    /// The run has a `RunFinished` event.
    Finished,
}

impl RunPhase {
    /// A short lowercase name.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_store::abort::RunPhase;
    ///
    /// assert_eq!(RunPhase::NotFound.as_str(), "not found");
    /// assert_eq!(RunPhase::Finished.as_str(), "finished");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "not found",
            Self::Running => "running",
            Self::Finished => "finished",
        }
    }

    /// The phase from whether the run's start and finish events are stored.
    const fn from_lifecycle(has_started: bool, has_finished: bool) -> Self {
        match (has_started, has_finished) {
            (false, _) => Self::NotFound,
            (true, false) => Self::Running,
            (true, true) => Self::Finished,
        }
    }
}

/// The PostgreSQL store of abort requests.
///
/// Cloning is cheap and shares the pool. Connect as a login role that is a member of
/// `luigi_app`, which may read and insert requests but never change or delete them.
///
/// # Examples
///
/// ```no_run
/// use luigi_core::primitives::ids::RunId;
/// use luigi_store::{abort::PgAbortRequests, config::StoreConfig, pool::connect};
/// use secrecy::SecretString;
///
/// # async fn example(run_id: RunId) -> Result<(), Box<dyn std::error::Error>> {
/// let config = StoreConfig::from_url(&SecretString::from("postgres://luigi@localhost/luigi"))?;
/// let requests = PgAbortRequests::new(connect(&config).await?);
/// if !requests.is_abort_requested(run_id).await? {
///     println!("run {run_id} keeps going");
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct PgAbortRequests {
    pool: StorePool,
}

impl PgAbortRequests {
    /// Wraps a pool.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn example(pool: luigi_store::pool::StorePool) {
    /// let requests = luigi_store::abort::PgAbortRequests::new(pool);
    /// # drop(requests);
    /// # }
    /// ```
    #[must_use]
    pub const fn new(pool: StorePool) -> Self {
        Self { pool }
    }

    /// Reads the run's phase from its stored lifecycle events.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Query`] when the database cannot be read.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn example(requests: luigi_store::abort::PgAbortRequests, run_id: luigi_core::primitives::ids::RunId) -> Result<(), luigi_store::error::StoreError> {
    /// let phase = requests.run_phase(run_id).await?;
    /// println!("run {run_id} is {}", phase.as_str());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn run_phase(&self, run_id: RunId) -> Result<RunPhase, StoreError> {
        // The literals are `RunEventKind::as_str` of the two run lifecycle kinds; they match the
        // partial index `events_run_lifecycle`.
        let lifecycle = sqlx::query!(
            r#"
            SELECT
                coalesce(bool_or(kind = 'run-started'), false) AS "has_started!",
                coalesce(bool_or(kind = 'run-finished'), false) AS "has_finished!"
            FROM events
            WHERE run_id = $1 AND kind IN ('run-started', 'run-finished')
            "#,
            to_uuid(run_id.as_ulid())
        )
        .fetch_one(self.pool.as_pg_pool())
        .await
        .map_err(query_failed("reading the run's lifecycle events"))?;
        Ok(RunPhase::from_lifecycle(
            lifecycle.has_started,
            lifecycle.has_finished,
        ))
    }

    /// Appends an abort request for the run. A second request is a second row.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Query`] when the request cannot be stored, for example when
    /// `requested_by` is empty or the database is not migrated.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn example(requests: luigi_store::abort::PgAbortRequests, run_id: luigi_core::primitives::ids::RunId) -> Result<(), Box<dyn std::error::Error>> {
    /// requests.request_abort(run_id, "2026-12-15T10:00:00Z".parse()?, "alice").await?;
    /// assert!(requests.is_abort_requested(run_id).await?);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn request_abort(
        &self,
        run_id: RunId,
        requested_at: UtcTimestamp,
        requested_by: &str,
    ) -> Result<(), StoreError> {
        sqlx::query!(
            "INSERT INTO abort_requests (run_id, requested_at, requested_by) \
             VALUES ($1, $2::text::timestamptz, $3)",
            to_uuid(run_id.as_ulid()),
            requested_at.to_string(),
            requested_by
        )
        .execute(self.pool.as_pg_pool())
        .await
        .map_err(query_failed("storing the abort request"))?;
        Ok(())
    }

    /// Whether anyone asked to abort the run.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Query`] when the database cannot be read.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn example(requests: luigi_store::abort::PgAbortRequests, run_id: luigi_core::primitives::ids::RunId) -> Result<(), luigi_store::error::StoreError> {
    /// let is_requested = requests.is_abort_requested(run_id).await?;
    /// println!("abort requested: {is_requested}");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn is_abort_requested(&self, run_id: RunId) -> Result<bool, StoreError> {
        sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM abort_requests WHERE run_id = $1) AS "is_requested!""#,
            to_uuid(run_id.as_ulid())
        )
        .fetch_one(self.pool.as_pg_pool())
        .await
        .map_err(query_failed("checking for abort requests"))
    }

    /// Whether anyone asked to abort the run at or after `since`.
    ///
    /// A driving session passes the time it started, so a request left over from an earlier
    /// session (for example an abort of a crashed run that nothing was driving) does not stop a
    /// later `luigi run resume` (ADR-0059).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Query`] when the database cannot be read.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn example(requests: luigi_store::abort::PgAbortRequests, run_id: luigi_core::primitives::ids::RunId) -> Result<(), Box<dyn std::error::Error>> {
    /// let is_requested = requests
    ///     .is_abort_requested_since(run_id, "2026-12-15T10:00:00Z".parse()?)
    ///     .await?;
    /// println!("abort requested in this session: {is_requested}");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn is_abort_requested_since(
        &self,
        run_id: RunId,
        since: UtcTimestamp,
    ) -> Result<bool, StoreError> {
        sqlx::query_scalar!(
            r#"SELECT EXISTS (
                SELECT 1 FROM abort_requests
                WHERE run_id = $1 AND requested_at >= $2::text::timestamptz
            ) AS "is_requested!""#,
            to_uuid(run_id.as_ulid()),
            since.to_string()
        )
        .fetch_one(self.pool.as_pg_pool())
        .await
        .map_err(query_failed("checking for abort requests"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_lifecycle_when_each_combination_is_given_names_the_phase() {
        // Arrange
        let combinations = [(false, false), (false, true), (true, false), (true, true)];

        // Act
        let phases =
            combinations.map(|(started, finished)| RunPhase::from_lifecycle(started, finished));

        // Assert
        assert_eq!(
            phases,
            [
                RunPhase::NotFound,
                RunPhase::NotFound,
                RunPhase::Running,
                RunPhase::Finished
            ]
        );
    }
}
