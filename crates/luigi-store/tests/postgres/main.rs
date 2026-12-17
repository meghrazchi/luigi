//! Integration tests against a real PostgreSQL 17 in Docker (ADR-0012, ADR-0047).
//!
//! Every test starts its own container through `testcontainers` and works in a freshly
//! created database, so tests share nothing and run in parallel. The nextest test group
//! `postgres` in `.config/nextest.toml` limits how many containers run at once.
// Test helpers outside `#[test]` functions fail loudly on setup errors, like the tests do.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod abort;
mod append_only;
mod audit;
mod compression;
mod connect;
mod doctor;
mod migrations;
mod partitions;
mod repository;
mod run_lock;
mod stats;
mod stats_load;
mod triage;

// Shared helpers. They are private items of the crate root, so every test module can use them.

use std::sync::atomic::{AtomicU64, Ordering};

use luigi_store::{
    audit::PgAuditLog,
    config::StoreConfig,
    pool::{StorePool, connect},
    repository::PgRunRepository,
    schema::migrate,
};
use secrecy::SecretString;
use sqlx::{AssertSqlSafe, PgPool, Postgres, Transaction};
use testcontainers::{ContainerAsync, ImageExt, runners::AsyncRunner};
use testcontainers_modules::postgres::Postgres as PostgresImage;
use uuid::Uuid;

/// The server version under test (ADR-0012), the same as `compose.yaml`.
const POSTGRES_TAG: &str = "17";

/// When the contract suites' fixture events happened; their month needs partitions.
const FIXTURE_TIME: &str = "2026-12-15T10:00:00Z";

/// The login role the role tests create, a member of `luigi_app`.
const APP_LOGIN: &str = "luigi_app_login";
const APP_PASSWORD: &str = "app-test-only";

static DATABASE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// How often the first connection to one container is tried, 500 ms apart, before that
/// container is replaced.
const READY_ATTEMPTS: u32 = 40;

/// How long one connection attempt may take; a broken port proxy can otherwise hang it.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// How many fresh containers a test starts before it fails. Docker Desktop's port proxy on a
/// loaded macOS host sometimes never forwards to a new container (`unexpected response from
/// SSLRequest: 0x00`); a fresh container gets a fresh forward.
const CONTAINER_ATTEMPTS: u32 = 3;

/// How often the published-port lookup is tried before a test fails.
const PORT_LOOKUP_ATTEMPTS: u32 = 40;

/// Docker Desktop can publish a new container's port a moment after the container reports
/// ready, most often when many containers start at once. The lookup is retried briefly so
/// that race does not fail the test.
async fn published_port(container: &ContainerAsync<PostgresImage>) -> u16 {
    for _attempt in 1..PORT_LOOKUP_ATTEMPTS {
        if let Ok(port) = container.get_host_port_ipv4(5432).await {
            return port;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    container.get_host_port_ipv4(5432).await.unwrap()
}

/// One PostgreSQL server. The container is removed when this is dropped.
struct TestCluster {
    _container: ContainerAsync<PostgresImage>,
    host: String,
    port: u16,
}

impl TestCluster {
    async fn start() -> Self {
        for _attempt in 1..CONTAINER_ATTEMPTS {
            let cluster = Self::start_container().await;
            if cluster.is_accepting().await {
                return cluster;
            }
        }
        let cluster = Self::start_container().await;
        assert!(
            cluster.is_accepting().await,
            "PostgreSQL in {CONTAINER_ATTEMPTS} fresh containers never accepted a connection"
        );
        cluster
    }

    async fn start_container() -> Self {
        let container = PostgresImage::default()
            .with_tag(POSTGRES_TAG)
            .start()
            .await
            .unwrap();
        let host = match container.get_host().await.unwrap().to_string().as_str() {
            // `localhost` can resolve to `::1`, where another local process may listen on the
            // same port number; the published port is on IPv4.
            "localhost" => "127.0.0.1".to_owned(),
            other => other.to_owned(),
        };
        let port = published_port(&container).await;
        Self {
            _container: container,
            host,
            port,
        }
    }

    /// Docker Desktop's port proxy can accept connections a moment before PostgreSQL does, so
    /// the first connection is retried until the server answers, before any test uses it.
    async fn is_accepting(&self) -> bool {
        let config = StoreConfig::from_url(&self.url("postgres", "postgres", "postgres")).unwrap();
        for _attempt in 0..READY_ATTEMPTS {
            if let Ok(Ok(pool)) = tokio::time::timeout(CONNECT_TIMEOUT, connect(&config)).await {
                pool.close().await;
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        false
    }

    fn url(&self, user: &str, password: &str, database: &str) -> SecretString {
        SecretString::from(format!(
            "postgres://{user}:{password}@{}:{}/{database}",
            self.host, self.port
        ))
    }

    const fn port(&self) -> u16 {
        self.port
    }

    /// Creates an empty database with a unique name and connects to it as the superuser.
    async fn create_database(&self) -> TestDatabase {
        let counter = DATABASE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!("luigi_test_{}_{counter}", std::process::id());
        let admin = self.connect_as("postgres", "postgres", "postgres").await;
        sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(admin.as_pg_pool())
            .await
            .unwrap();
        admin.close().await;
        let pool = self.connect_as("postgres", "postgres", &name).await;
        TestDatabase { name, pool }
    }

    /// Creates a fresh database and applies every migration.
    async fn create_migrated_database(&self) -> TestDatabase {
        let database = self.create_database().await;
        migrate(&database.pool).await.unwrap();
        database
    }

    /// A fresh migrated database with partitions for the fixture month, as a run repository
    /// connected as the superuser.
    async fn run_repository(&self) -> (TestDatabase, PgRunRepository) {
        let database = self.create_migrated_database().await;
        let repository = PgRunRepository::new(database.pool.clone());
        repository
            .prepare_partitions(FIXTURE_TIME.parse().unwrap())
            .await
            .unwrap();
        (database, repository)
    }

    /// A fresh migrated database as an audit log connected as the superuser.
    async fn audit_log(&self) -> (TestDatabase, PgAuditLog) {
        let database = self.create_migrated_database().await;
        let audit_log = PgAuditLog::new(database.pool.clone());
        (database, audit_log)
    }

    /// Creates the login role [`APP_LOGIN`] as a member of `luigi_app`. Call once per cluster,
    /// after the first migration created `luigi_app`.
    async fn create_app_login(&self, database: &TestDatabase) {
        sqlx::query(AssertSqlSafe(format!(
            "CREATE ROLE {APP_LOGIN} LOGIN PASSWORD '{APP_PASSWORD}' IN ROLE luigi_app"
        )))
        .execute(database.pool_handle())
        .await
        .unwrap();
    }

    /// Connects to `database` as [`APP_LOGIN`].
    async fn connect_as_app(&self, database: &TestDatabase) -> StorePool {
        self.connect_as(APP_LOGIN, APP_PASSWORD, &database.name)
            .await
    }

    async fn connect_as(&self, user: &str, password: &str, database: &str) -> StorePool {
        let config = StoreConfig::from_url(&self.url(user, password, database)).unwrap();
        connect(&config).await.unwrap()
    }
}

struct TestDatabase {
    name: String,
    pool: StorePool,
}

impl TestDatabase {
    const fn pool_handle(&self) -> &PgPool {
        self.pool.as_pg_pool()
    }

    /// Opens a transaction that runs as one of the Luigi roles (`SET LOCAL ROLE`).
    async fn begin_as(&self, role: &str) -> Transaction<'static, Postgres> {
        let mut transaction = self.pool_handle().begin().await.unwrap();
        sqlx::query(AssertSqlSafe(format!("SET LOCAL ROLE {role}")))
            .execute(&mut *transaction)
            .await
            .unwrap();
        transaction
    }
}

/// One event to append.
struct TestEvent {
    event_id: Uuid,
    run_id: Uuid,
    sequence: i64,
    occurred_at: String,
}

impl TestEvent {
    fn numbered(number: u128, occurred_at: &str) -> Self {
        Self {
            event_id: Uuid::from_u128(number),
            run_id: Uuid::from_u128(0xAAAA),
            sequence: i64::try_from(number).unwrap(),
            occurred_at: occurred_at.to_owned(),
        }
    }
}

/// The idempotent append described in the `events` migration: `event_ids` is the dedupe guard.
/// Returns how many rows were written to `events`.
async fn append_event<'connection>(
    executor: impl sqlx::PgExecutor<'connection>,
    event: &TestEvent,
) -> Result<u64, sqlx::Error> {
    let result = sqlx::query(
        "WITH batch AS ( \
             SELECT $1::uuid AS event_id, $2::uuid AS run_id, $3::bigint AS sequence, \
                    $4::timestamptz AS occurred_at \
         ), fresh AS ( \
             INSERT INTO event_ids (event_id, run_id, sequence, occurred_at) \
             SELECT event_id, run_id, sequence, occurred_at FROM batch \
             ON CONFLICT (event_id) DO NOTHING \
             RETURNING event_id \
         ) \
         INSERT INTO events (event_id, run_id, attempt_id, sequence, occurred_at, kind, payload) \
         SELECT batch.event_id, batch.run_id, NULL, batch.sequence, batch.occurred_at, \
                'run-started', '{\"canary\": \"luigi-canary-0001\"}'::jsonb \
         FROM batch JOIN fresh USING (event_id)",
    )
    .bind(event.event_id)
    .bind(event.run_id)
    .bind(event.sequence)
    .bind(&event.occurred_at)
    .execute(executor)
    .await?;
    Ok(result.rows_affected())
}

/// The SQLSTATE of a database error, if the error came from the server.
fn sqlstate(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .map(Into::into)
}

/// A timestamp inside the current UTC month, which the initial partitions cover.
async fn now_text(database: &TestDatabase) -> String {
    sqlx::query_scalar("SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')")
        .fetch_one(database.pool_handle())
        .await
        .unwrap()
}
