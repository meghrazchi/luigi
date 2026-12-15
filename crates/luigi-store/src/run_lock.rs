//! `PgRunLocks`: the one-driver lock of a run as a PostgreSQL session advisory lock
//! (ADR-0059 d).
//!
//! [`PgRunLocks::try_lock_run`] takes a connection out of the pool for good and calls
//! `pg_try_advisory_lock` on it with [`run_lock_key`]. The connection is held, idle, for as long
//! as the run is driven. [`HeldRunLock::release`] unlocks and closes it. When the process dies,
//! its session ends and PostgreSQL frees the lock, so a crashed run has no holder.
//!
//! [`PgRunLocks::is_run_locked`] reads `pg_locks`, so it sees the lock of any session of the
//! database, including the sessions of other processes.

use std::future::Future;

use luigi_core::{
    ports::run_lock::{HeldRunLock, RunLockError, RunLockPort, run_lock_key},
    primitives::ids::RunId,
};
use sqlx::{Connection, PgConnection};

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
fn lock_failed(error: sqlx::Error) -> RunLockError {
    let reason = match classify(&error) {
        Failure::Transient(reason) | Failure::MissingPartition(reason) => reason,
        Failure::Rejected(reason) => format!("the database refused the statement: {reason}"),
    };
    RunLockError::Unavailable { reason }
}

/// The PostgreSQL `RunLockPort`.
///
/// Cloning is cheap and shares the pool. Each held lock uses one connection taken out of the
/// pool, which the pool replaces.
///
/// # Examples
///
/// ```no_run
/// use luigi_core::ports::run_lock::{HeldRunLock, RunLockPort};
/// use luigi_core::primitives::ids::RunId;
/// use luigi_store::{config::StoreConfig, pool::connect, run_lock::PgRunLocks};
/// use secrecy::SecretString;
///
/// # async fn example(run_id: RunId) -> Result<(), Box<dyn std::error::Error>> {
/// let config = StoreConfig::from_url(&SecretString::from("postgres://luigi@localhost/luigi"))?;
/// let locks = PgRunLocks::new(connect(&config).await?);
/// if let Some(lock) = locks.try_lock_run(run_id).await? {
///     // drive the run
///     lock.release().await?;
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct PgRunLocks {
    pool: StorePool,
}

impl PgRunLocks {
    /// Wraps a pool.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn example(pool: luigi_store::pool::StorePool) {
    /// let locks = luigi_store::run_lock::PgRunLocks::new(pool);
    /// # drop(locks);
    /// # }
    /// ```
    #[must_use]
    pub const fn new(pool: StorePool) -> Self {
        Self { pool }
    }

    /// Takes the lock on a connection of its own.
    async fn try_lock_now(&self, run_id: RunId) -> Result<Option<PgRunLock>, RunLockError> {
        let key = run_lock_key(run_id);
        let mut connection = self
            .pool
            .as_pg_pool()
            .acquire()
            .await
            .map_err(lock_failed)?
            .detach();
        let is_locked =
            sqlx::query_scalar!(r#"SELECT pg_try_advisory_lock($1) AS "is_locked!""#, key)
                .fetch_one(&mut connection)
                .await
                .map_err(lock_failed)?;
        if is_locked {
            return Ok(Some(PgRunLock {
                run_id,
                key,
                connection,
            }));
        }
        // Closing a session that holds no lock cannot change any lock, so a failed close is
        // not reported; the socket is dropped either way.
        connection.close().await.ok();
        Ok(None)
    }

    /// Reads `pg_locks` for the run's key in this database.
    async fn is_locked_now(&self, run_id: RunId) -> Result<bool, RunLockError> {
        // A bigint advisory key is shown as its high half in `classid` and its low half in
        // `objid`, with `objsubid = 1`; the shift and `|` rebuild the signed key.
        sqlx::query_scalar!(
            r#"
            SELECT EXISTS (
                SELECT 1
                FROM pg_locks
                WHERE locktype = 'advisory'
                  AND granted
                  AND objsubid = 1
                  AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
                  AND ((classid::bigint << 32) | objid::bigint) = $1
            ) AS "is_locked!"
            "#,
            run_lock_key(run_id)
        )
        .fetch_one(self.pool.as_pg_pool())
        .await
        .map_err(lock_failed)
    }
}

impl RunLockPort for PgRunLocks {
    type Lock = PgRunLock;

    fn try_lock_run(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<Option<PgRunLock>, RunLockError>> + Send {
        self.try_lock_now(run_id)
    }

    fn is_run_locked(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<bool, RunLockError>> + Send {
        self.is_locked_now(run_id)
    }
}

/// A run lock held by one PostgreSQL session. Dropping it closes the socket, which ends the
/// session and frees the lock.
#[derive(Debug)]
pub struct PgRunLock {
    run_id: RunId,
    key: i64,
    connection: PgConnection,
}

impl PgRunLock {
    /// Unlocks, then closes the session.
    async fn release_now(mut self) -> Result<(), RunLockError> {
        sqlx::query_scalar!(
            r#"SELECT pg_advisory_unlock($1) AS "is_unlocked!""#,
            self.key
        )
        .fetch_one(&mut self.connection)
        .await
        .map_err(lock_failed)?;
        self.connection.close().await.map_err(lock_failed)
    }
}

impl HeldRunLock for PgRunLock {
    fn run_id(&self) -> RunId {
        self.run_id
    }

    fn release(self) -> impl Future<Output = Result<(), RunLockError>> + Send {
        self.release_now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_doubles::database_error;

    #[test]
    fn lock_failed_when_the_server_refuses_says_so() {
        // Arrange
        let refused = database_error(Some("42501"), None);

        // Act
        let error = lock_failed(refused);

        // Assert
        assert!(matches!(
            error,
            RunLockError::Unavailable { ref reason }
                if reason.starts_with("the database refused the statement: SQLSTATE 42501")
        ));
    }

    #[test]
    fn lock_failed_when_the_pool_is_closed_reports_it_as_unavailable() {
        // Act
        let error = lock_failed(sqlx::Error::PoolClosed);

        // Assert
        assert_eq!(
            error,
            RunLockError::Unavailable {
                reason: sqlx::Error::PoolClosed.to_string()
            }
        );
    }
}
