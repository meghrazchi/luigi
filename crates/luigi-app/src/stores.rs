//! Where a long-lived server reads and writes: the database of `LUIGI_DATABASE_URL` in
//! production, fakes in tests (ADR-0012). The MCP server and the HTTP API share it.
//!
//! The reads, aborts, resume checks, audit reads and triage changes of a server go through
//! [`Stores`]. The
//! server connects on the first request that needs the database and keeps the pool, so a
//! database that starts later is picked up on the next request. Runs and resumes connect on
//! their own, as `luigi run` does, because they drive the run for as long as it lasts.

use std::{future::Future, sync::Arc};

use luigi_core::ports::{
    audit_log::AuditLogPort, finding_triage::FindingTriagePort, run_lock::RunLockPort,
    run_repository::RunRepositoryPort, stats_repository::StatsRepositoryPort,
};
use luigi_store::{
    audit::PgAuditLog, repository::PgRunRepository, run_lock::PgRunLocks, stats::PgStatsRepository,
    triage::PgFindingTriage,
};
use tokio::sync::OnceCell;

use crate::{
    abort_run::{AbortStore, PgAbortStore},
    running::RunError,
    setup::{ready_pool, store_config},
};

/// Looks up the server's environment variables, such as `LUIGI_DATABASE_URL`.
pub type SharedEnvironment = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// The stores of one connection, borrowed from [`Stores`].
pub struct Connected<'stores, S: Stores + ?Sized> {
    /// The stats repository, for the read tools.
    pub stats: &'stores S::Stats,
    /// The event log, for `get_run` and the resume check.
    pub runs: &'stores S::Runs,
    /// The run locks, for the resume check.
    pub locks: &'stores S::Locks,
    /// The abort requests and the audit log, for `abort_run`.
    pub abort: &'stores S::Abort,
    /// The audit log, for audit reads and triage changes.
    pub audit: &'stores S::Audit,
    /// The triage records of findings.
    pub triage: &'stores S::Triage,
}

/// Where the tools read and write.
pub trait Stores: Send + Sync + 'static {
    /// The stats repository.
    type Stats: StatsRepositoryPort + 'static;
    /// The event log.
    type Runs: RunRepositoryPort + 'static;
    /// The run locks.
    type Locks: RunLockPort + 'static;
    /// The abort store.
    type Abort: AbortStore + 'static;
    /// The audit log.
    type Audit: AuditLogPort + 'static;
    /// The triage records.
    type Triage: FindingTriagePort + 'static;

    /// Connects, or returns the connection already made.
    ///
    /// # Errors
    ///
    /// The [`RunError`] of missing settings or a database that cannot be reached or is not ready.
    fn connect(&self) -> impl Future<Output = Result<Connected<'_, Self>, RunError>> + Send;
}

/// The PostgreSQL stores on one pool.
struct DatabaseHandles {
    stats: PgStatsRepository,
    runs: PgRunRepository,
    locks: PgRunLocks,
    abort: PgAbortStore,
    audit: PgAuditLog,
    triage: PgFindingTriage,
}

/// The production [`Stores`]: the database of `LUIGI_DATABASE_URL`, connected on first use and
/// checked as `luigi doctor` checks it.
pub struct DatabaseStores {
    environment: SharedEnvironment,
    handles: OnceCell<DatabaseHandles>,
}

impl DatabaseStores {
    /// Stores that read their settings from `environment` when they first connect.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    ///
    /// let _stores = luigi_app::stores::DatabaseStores::new(Arc::new(|_name: &str| None));
    /// ```
    #[must_use]
    pub fn new(environment: SharedEnvironment) -> Self {
        Self {
            environment,
            handles: OnceCell::new(),
        }
    }

    /// Connects with the settings of the environment.
    async fn open(&self) -> Result<DatabaseHandles, RunError> {
        let config = store_config(&*self.environment).map_err(RunError::Store)?;
        let pool = ready_pool(&config).await?;
        Ok(DatabaseHandles {
            stats: PgStatsRepository::new(pool.clone()),
            runs: PgRunRepository::new(pool.clone()),
            locks: PgRunLocks::new(pool.clone()),
            abort: PgAbortStore::from_pool(pool.clone()),
            audit: PgAuditLog::new(pool.clone()),
            triage: PgFindingTriage::new(pool),
        })
    }
}

impl Stores for DatabaseStores {
    type Stats = PgStatsRepository;
    type Runs = PgRunRepository;
    type Locks = PgRunLocks;
    type Abort = PgAbortStore;
    type Audit = PgAuditLog;
    type Triage = PgFindingTriage;

    async fn connect(&self) -> Result<Connected<'_, Self>, RunError> {
        let handles = self.handles.get_or_try_init(|| self.open()).await?;
        Ok(Connected {
            stats: &handles.stats,
            runs: &handles.runs,
            locks: &handles.locks,
            abort: &handles.abort,
            audit: &handles.audit,
            triage: &handles.triage,
        })
    }
}
