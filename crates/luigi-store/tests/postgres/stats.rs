//! `PgStatsRepository` against a real PostgreSQL: the shared contract suite as the owner and as
//! a `luigi_readonly` login, the backfill of migration 8, error mapping and corrupted rows.

use luigi_core::{
    execution::events::envelope::RunEventEnvelope,
    ports::{
        run_repository::RunRepositoryPort,
        stats_repository::{RunListFilter, StatsRepositoryError, StatsRepositoryPort},
    },
    primitives::ids::RunId,
    stats::{filter::StatsFilter, fold::fold_run_events},
};
use luigi_store::{repository::PgRunRepository, stats::PgStatsRepository};
use luigi_test_support::contracts::stats_repository::{
    StatsRepositoryContract, fixture_attempt_id, fixture_run_id,
};
use sqlx::AssertSqlSafe;
use uuid::Uuid;

use crate::{FIXTURE_TIME, TestCluster, TestDatabase};

/// The login role the read-only tests create, a member of `luigi_readonly`.
const READER_LOGIN: &str = "luigi_reader_login";
const READER_PASSWORD: &str = "reader-test-only";

/// The fixture runs of the contract that these tests corrupt or read.
const LIVE_RUN: u64 = 10;
const BASELINE_RUN: u64 = 11;
const MAIN_RUN: u64 = 14;

/// The migration whose backfill is tested, and where its backfill starts.
const STATS_MIGRATION: &str = include_str!("../../migrations/20261215000008_stats.sql");
const BACKFILL_MARKER: &str =
    "-- Fill the projections of runs that were stored before this migration, from the event log.";

/// The UUID a run ID is stored as.
fn stored_uuid(run_id: RunId) -> Uuid {
    Uuid::from(run_id.as_ulid())
}

/// Creates [`READER_LOGIN`] as a member of `luigi_readonly`. Call once per cluster.
async fn create_reader_login(database: &TestDatabase) {
    sqlx::query(AssertSqlSafe(format!(
        "CREATE ROLE {READER_LOGIN} LOGIN PASSWORD '{READER_PASSWORD}' IN ROLE luigi_readonly"
    )))
    .execute(database.pool_handle())
    .await
    .unwrap();
}

/// A fresh database with the contract's valid runs, written as the owner.
async fn stored_fixture_runs(cluster: &TestCluster) -> (TestDatabase, PgRunRepository) {
    let (database, writer) = cluster.run_repository().await;
    let contract = StatsRepositoryContract::new().unwrap();
    for events in contract.fixture_runs() {
        writer.append_events(events.to_vec()).await.unwrap();
    }
    (database, writer)
}

/// Runs `statements` as the superuser.
async fn run_setup(database: &TestDatabase, statements: &[&str]) {
    for statement in statements {
        sqlx::query(AssertSqlSafe(*statement))
            .execute(database.pool_handle())
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contract_when_connected_as_owner_passes() {
    // Arrange
    let cluster = TestCluster::start().await;
    let contract = StatsRepositoryContract::new().unwrap();

    // Act
    let result = contract
        .verify(|| async {
            let (database, writer) = cluster.run_repository().await;
            (writer, PgStatsRepository::new(database.pool))
        })
        .await;

    // Assert
    assert_eq!(result, Ok(()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contract_when_reading_as_readonly_login_passes() {
    // Arrange
    let cluster = TestCluster::start().await;
    let first = cluster.create_migrated_database().await;
    create_reader_login(&first).await;
    let contract = StatsRepositoryContract::new().unwrap();

    // Act
    let result = contract
        .verify(|| async {
            let (database, writer) = cluster.run_repository().await;
            let reader = cluster
                .connect_as(READER_LOGIN, READER_PASSWORD, &database.name)
                .await;
            (writer, PgStatsRepository::new(reader))
        })
        .await;

    // Assert
    assert_eq!(result, Ok(()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backfill_when_stats_projections_are_emptied_restores_the_same_facts() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, _writer) = stored_fixture_runs(&cluster).await;
    let stats = PgStatsRepository::new(database.pool.clone());
    let main_run = fixture_run_id(MAIN_RUN);
    let before = stats.load_attempt_facts(main_run).await.unwrap();
    let listed_before = stats.list_runs(&RunListFilter::default()).await.unwrap();
    run_setup(
        &database,
        &[
            "DELETE FROM run_scenarios",
            "UPDATE attempts SET plan_id = NULL, category = NULL, severity = NULL, \
             scheduled_at_exact = NULL, duration_ms = NULL, tokens_in = 0, tokens_out = 0, \
             first_token = NULL, superseded = false",
            "UPDATE runs SET scheduled_attempts = 0, finished_attempts = 0",
        ],
    )
    .await;
    let (_, backfill) = STATS_MIGRATION.split_once(BACKFILL_MARKER).unwrap();

    // Act
    sqlx::raw_sql(AssertSqlSafe(backfill))
        .execute(database.pool_handle())
        .await
        .unwrap();

    // Assert
    let after = stats.load_attempt_facts(main_run).await.unwrap();
    let listed_after = stats.list_runs(&RunListFilter::default()).await.unwrap();
    let contract = StatsRepositoryContract::new().unwrap();
    let main_events = contract
        .fixture_runs()
        .find(|events| events.first().map(RunEventEnvelope::run_id) == Some(main_run))
        .unwrap();
    assert_eq!(after, before);
    assert_eq!(Ok(after), fold_run_events(main_events));
    assert_eq!(listed_after, listed_before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calls_when_pool_is_closed_fail_as_retryable_unavailable() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, _writer) = cluster.run_repository().await;
    let stats = PgStatsRepository::new(database.pool.clone());
    database.pool.close().await;

    // Act
    let results = [
        stats.list_runs(&RunListFilter::default()).await.map(|_| ()),
        stats
            .load_attempt_facts(fixture_run_id(MAIN_RUN))
            .await
            .map(|_| ()),
        stats
            .load_facts_matching(&StatsFilter::default())
            .await
            .map(|_| ()),
        stats
            .previous_comparable_run(fixture_run_id(MAIN_RUN))
            .await
            .map(|_| ()),
        stats
            .load_attempt_events(fixture_attempt_id(MAIN_RUN, 1))
            .await
            .map(|_| ()),
    ];

    // Assert
    for result in results {
        let error = result.unwrap_err();
        assert!(error.is_retryable(), "{error}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_when_scenario_facts_are_not_readable_report_the_refusal() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, _writer) = stored_fixture_runs(&cluster).await;
    create_reader_login(&database).await;
    run_setup(
        &database,
        &["REVOKE SELECT ON run_scenarios FROM luigi_readonly"],
    )
    .await;
    let stats = PgStatsRepository::new(
        cluster
            .connect_as(READER_LOGIN, READER_PASSWORD, &database.name)
            .await,
    );

    // Act
    let results = [
        stats
            .load_attempt_facts(fixture_run_id(MAIN_RUN))
            .await
            .map(|_| ()),
        stats
            .load_facts_matching(&StatsFilter::default())
            .await
            .map(|_| ()),
    ];

    // Assert
    for result in results {
        let error = result.unwrap_err();
        assert!(
            matches!(error, StatsRepositoryError::Corrupted { .. }),
            "{error}"
        );
        assert!(error.to_string().contains("42501"), "{error}");
        assert!(!error.is_retryable());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_when_stored_rows_do_not_decode_report_corruption() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, _writer) = stored_fixture_runs(&cluster).await;
    let live_attempt = Uuid::from(fixture_attempt_id(LIVE_RUN, 1).as_ulid());
    let baseline_run = stored_uuid(fixture_run_id(BASELINE_RUN));
    let main_run = stored_uuid(fixture_run_id(MAIN_RUN));
    let unknown_attempt = fixture_attempt_id(MAIN_RUN, 99);
    run_setup(
        &database,
        &[
            &format!(
                "UPDATE attempts SET scheduled_at_exact = 'not a time' \
                 WHERE attempt_id = '{live_attempt}'"
            ),
            &format!(
                "UPDATE run_scenarios SET facts = '{{\"broken\": true}}' \
                 WHERE run_id = '{baseline_run}'"
            ),
            &format!("UPDATE runs SET scheduled_attempts = -1 WHERE run_id = '{baseline_run}'"),
            &format!(
                "WITH guard AS ( \
                     INSERT INTO event_ids (event_id, run_id, sequence, occurred_at) \
                     VALUES (gen_random_uuid(), '{main_run}', 9999, '{FIXTURE_TIME}') \
                     RETURNING event_id \
                 ) \
                 INSERT INTO events (event_id, run_id, attempt_id, sequence, occurred_at, kind, \
                     payload) \
                 SELECT event_id, '{main_run}', '{}', 9999, '{FIXTURE_TIME}', 'attempt-log-line', \
                     '{{\"not\": \"an event\"}}' \
                 FROM guard",
                Uuid::from(unknown_attempt.as_ulid())
            ),
        ],
    )
    .await;
    let stats = PgStatsRepository::new(database.pool.clone());
    let live_only = StatsFilter {
        execution_mode: Some(luigi_core::execution::mode::ExecutionMode::Live),
        ..StatsFilter::default()
    };

    // Act
    let results = [
        stats
            .load_attempt_facts(fixture_run_id(LIVE_RUN))
            .await
            .map(|_| ()),
        stats
            .load_attempt_facts(fixture_run_id(BASELINE_RUN))
            .await
            .map(|_| ()),
        stats.load_facts_matching(&live_only).await.map(|_| ()),
        stats
            .load_facts_matching(&StatsFilter::default())
            .await
            .map(|_| ()),
        stats.list_runs(&RunListFilter::default()).await.map(|_| ()),
        stats.load_attempt_events(unknown_attempt).await.map(|_| ()),
    ];

    // Assert
    for result in results {
        let error = result.unwrap_err();
        assert!(
            matches!(error, StatsRepositoryError::Corrupted { .. }),
            "{error}"
        );
        assert!(error.to_string().contains("not decode"), "{error}");
    }
}
