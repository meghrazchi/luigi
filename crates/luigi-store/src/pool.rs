//! The connection pool (ADR-0012).

use sqlx::{PgPool, postgres::PgPoolOptions};

use crate::{config::StoreConfig, error::StoreError};

/// A pool of PostgreSQL sessions, each set to UTC and to the configured time limits.
///
/// Cloning is cheap and shares the same pool.
///
/// # Examples
///
/// ```no_run
/// use luigi_store::{config::StoreConfig, pool::connect};
/// use secrecy::SecretString;
///
/// # async fn example() -> Result<(), luigi_store::error::StoreError> {
/// let config = StoreConfig::from_url(&SecretString::from("postgres://luigi@localhost/luigi"))?;
/// let pool = connect(&config).await?;
/// assert!(!pool.is_closed());
/// pool.close().await;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct StorePool {
    pool: PgPool,
}

impl StorePool {
    /// The underlying `sqlx` pool, for the repository adapters in this crate and its tests.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn example(pool: luigi_store::pool::StorePool) -> Result<(), sqlx::Error> {
    /// let answer: i32 = sqlx::query_scalar("SELECT 42").fetch_one(pool.as_pg_pool()).await?;
    /// assert_eq!(answer, 42);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub const fn as_pg_pool(&self) -> &PgPool {
        &self.pool
    }

    /// Closes every connection and waits until they are closed.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn example(pool: luigi_store::pool::StorePool) {
    /// pool.close().await;
    /// assert!(pool.is_closed());
    /// # }
    /// ```
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// Whether [`StorePool::close`] was called.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # fn example(pool: &luigi_store::pool::StorePool) {
    /// if pool.is_closed() {
    ///     // reconnect
    /// }
    /// # }
    /// ```
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.pool.is_closed()
    }
}

/// Opens the pool and its first connection, so a wrong URL or password fails here.
///
/// # Errors
///
/// Returns [`StoreError::InvalidPoolSettings`] for contradictory pool settings and
/// [`StoreError::Connect`] when the server cannot be reached or refuses the login.
///
/// # Examples
///
/// ```no_run
/// use luigi_store::{config::StoreConfig, pool::connect};
/// use secrecy::SecretString;
///
/// # async fn example() -> Result<(), luigi_store::error::StoreError> {
/// let config = StoreConfig::from_sources(&|name| std::env::var(name).ok(), None)?;
/// let pool = connect(&config).await?;
/// # drop(pool);
/// # Ok(())
/// # }
/// ```
pub async fn connect(config: &StoreConfig) -> Result<StorePool, StoreError> {
    let settings = config.pool_settings();
    settings.validate()?;
    let pool = PgPoolOptions::new()
        .max_connections(settings.max_connections)
        .min_connections(settings.min_connections)
        .acquire_timeout(settings.acquire_timeout)
        .connect_with(config.session_connect_options())
        .await
        .map_err(|source| StoreError::Connect {
            host: config.host().to_owned(),
            port: config.port(),
            source,
        })?;
    Ok(StorePool { pool })
}
