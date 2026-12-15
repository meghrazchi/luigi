//! `PgRunLocks` against a real PostgreSQL: the shared contract suite, locks seen across
//! sessions and processes, a dropped holder, the application role and error mapping.

use std::time::Duration;

use luigi_core::{
    ports::run_lock::{HeldRunLock, RunLockError, RunLockPort, run_lock_key},
    primitives::ids::RunId,
};
use luigi_store::run_lock::PgRunLocks;
use luigi_test_support::contracts::run_lock::RunLockContract;

use crate::TestCluster;

/// How long a test waits for PostgreSQL to notice a closed session.
const SESSION_END_TIMEOUT: Duration = Duration::from_secs(10);

const fn run(number: u128) -> RunId {
    RunId::from_ulid(ulid::Ulid::from_parts(0x00AB_CDEF, number))
}

/// Polls until the run is free, or fails the test after [`SESSION_END_TIMEOUT`].
async fn wait_until_free(locks: &PgRunLocks, run_id: RunId) {
    let deadline = tokio::time::Instant::now()
        .checked_add(SESSION_END_TIMEOUT)
        .unwrap();
    while locks.is_run_locked(run_id).await.unwrap() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the lock was never freed"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contract_when_run_against_postgres_passes() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    let contract = RunLockContract::new();

    // Act
    let result = contract
        .verify(|| {
            let pool = database.pool.clone();
            async move { PgRunLocks::new(pool) }
        })
        .await;

    // Assert
    assert_eq!(result, Ok(()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn try_lock_run_when_another_pool_holds_the_run_is_refused_until_the_holder_drops() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    let other_process = PgRunLocks::new(
        cluster
            .connect_as("postgres", "postgres", &database.name)
            .await,
    );
    let locks = PgRunLocks::new(database.pool.clone());
    let held = other_process.try_lock_run(run(1)).await.unwrap().unwrap();

    // Act
    let contended = locks.try_lock_run(run(1)).await.unwrap();
    let is_locked = locks.is_run_locked(run(1)).await.unwrap();
    drop(held);
    wait_until_free(&locks, run(1)).await;
    let after_drop = locks.try_lock_run(run(1)).await.unwrap();

    // Assert
    assert!(contended.is_none());
    assert!(is_locked);
    assert_eq!(after_drop.as_ref().map(HeldRunLock::run_id), Some(run(1)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn is_run_locked_when_the_key_is_negative_rebuilds_it_from_pg_locks() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    let locks = PgRunLocks::new(database.pool.clone());
    let negative = RunId::from_ulid(ulid::Ulid::from_bytes([
        0xF0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0,
    ]));
    let held = locks.try_lock_run(negative).await.unwrap().unwrap();

    // Act
    let is_locked = locks.is_run_locked(negative).await.unwrap();
    let is_neighbour_locked = locks.is_run_locked(run(2)).await.unwrap();
    held.release().await.unwrap();

    // Assert
    assert!(run_lock_key(negative) < 0);
    assert!(is_locked);
    assert!(!is_neighbour_locked);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn try_lock_run_when_connected_as_the_application_role_works() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    cluster.create_app_login(&database).await;
    let locks = PgRunLocks::new(cluster.connect_as_app(&database).await);

    // Act
    let held = locks.try_lock_run(run(3)).await.unwrap().unwrap();
    let is_locked = locks.is_run_locked(run(3)).await.unwrap();
    let released = held.release().await;

    // Assert
    assert!(is_locked);
    assert_eq!(released, Ok(()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn try_lock_run_when_the_login_may_not_take_advisory_locks_reports_unavailable() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    cluster.create_app_login(&database).await;
    sqlx::query("REVOKE EXECUTE ON FUNCTION pg_try_advisory_lock(bigint) FROM PUBLIC")
        .execute(database.pool_handle())
        .await
        .unwrap();
    let locks = PgRunLocks::new(cluster.connect_as_app(&database).await);

    // Act
    let result = locks.try_lock_run(run(6)).await.map(|_| ());

    // Assert
    assert!(
        matches!(result, Err(RunLockError::Unavailable { .. })),
        "{result:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_when_the_session_was_terminated_reports_unavailable() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    let locks = PgRunLocks::new(database.pool.clone());
    let held = locks.try_lock_run(run(4)).await.unwrap().unwrap();
    sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_locks \
         WHERE locktype = 'advisory' AND objsubid = 1 AND pid <> pg_backend_pid()",
    )
    .execute(database.pool_handle())
    .await
    .unwrap();

    // Act
    let result = held.release().await;

    // Assert
    assert!(
        matches!(result, Err(RunLockError::Unavailable { .. })),
        "{result:?}"
    );
    wait_until_free(&locks, run(4)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calls_when_pool_is_closed_fail_as_unavailable() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    let locks = PgRunLocks::new(database.pool.clone());
    database.pool.close().await;

    // Act
    let results = [
        locks.try_lock_run(run(5)).await.map(|_| ()),
        locks.is_run_locked(run(5)).await.map(|_| ()),
    ];

    // Assert
    for result in results {
        assert!(
            matches!(result, Err(RunLockError::Unavailable { .. })),
            "{result:?}"
        );
    }
}
