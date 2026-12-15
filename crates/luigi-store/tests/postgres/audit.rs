//! `PgAuditLog` against a real PostgreSQL: the shared contract suite, concurrent appends, error
//! mapping, and both adapters connected as a member of `luigi_app`.

use luigi_core::{
    ports::{
        audit_log::{AuditLogError, AuditLogPort, MAX_AUDIT_RANGE},
        run_repository::RunRepositoryPort,
    },
    primitives::ids::AuditId,
    results::audit_chain::{AuditEntry, AuditSequence, verify_chain},
};
use luigi_store::{audit::PgAuditLog, repository::PgRunRepository};
use luigi_test_support::contracts::{
    audit_log::AuditLogContract,
    run_repository::{RunRepositoryContract, fixture_run_id},
};

use crate::{FIXTURE_TIME, TestCluster};

/// How many tasks append at once in the concurrency test.
const PARALLEL_APPENDS: u64 = 50;

/// A fixture entry with its own audit ID.
fn entry_number(template: &AuditEntry, number: u64) -> AuditEntry {
    AuditEntry {
        audit_id: AuditId::from_ulid(ulid::Ulid::from_parts(99, u128::from(number))),
        target: format!("run/{number}"),
        ..template.clone()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contract_when_connected_as_owner_passes() {
    // Arrange
    let cluster = TestCluster::start().await;
    let contract = AuditLogContract::new().unwrap();

    // Act
    let result = contract
        .verify(|| async { cluster.audit_log().await.1 })
        .await;

    // Assert
    assert_eq!(result, Ok(()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn parallel_appends_build_one_unbroken_chain() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (_database, audit_log) = cluster.audit_log().await;
    let template = AuditLogContract::new()
        .unwrap()
        .entries()
        .first()
        .unwrap()
        .clone();
    let tasks: Vec<_> = (1..=PARALLEL_APPENDS)
        .map(|number| {
            let audit_log = audit_log.clone();
            let entry = entry_number(&template, number);
            tokio::spawn(async move { audit_log.append(entry).await })
        })
        .collect();

    // Act
    let mut sequences = Vec::new();
    for task in tasks {
        sequences.push(task.await.unwrap().unwrap().sequence.get());
    }

    // Assert
    sequences.sort_unstable();
    assert_eq!(sequences, (1..=PARALLEL_APPENDS).collect::<Vec<u64>>());
    let records = audit_log
        .load_range(AuditSequence::FIRST, MAX_AUDIT_RANGE)
        .await
        .unwrap();
    assert_eq!(verify_chain(&records), Ok(()));
    assert_eq!(
        audit_log.latest_head().await.unwrap(),
        records.last().unwrap().head()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calls_when_pool_is_closed_fail_as_retryable_unavailable() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, audit_log) = cluster.audit_log().await;
    let entry = AuditLogContract::new()
        .unwrap()
        .entries()
        .first()
        .unwrap()
        .clone();
    database.pool.close().await;

    // Act
    let results = [
        audit_log.append(entry).await.map(|_| ()),
        audit_log
            .load_range(AuditSequence::FIRST, 10)
            .await
            .map(|_| ()),
        audit_log.latest_head().await.map(|_| ()),
    ];

    // Assert
    for result in results {
        let error = result.unwrap_err();
        assert!(error.is_retryable(), "{error}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn load_range_of_an_entry_that_does_not_decode_reports_a_broken_chain() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, audit_log) = cluster.audit_log().await;
    sqlx::query(
        "INSERT INTO audit_log (sequence, entry_id, occurred_at, actor, action, details, \
                                previous_hash, entry_hash, entry) \
         VALUES (1, gen_random_uuid(), now(), 'tester', 'run.start', '{}'::jsonb, \
                 decode(repeat('00', 32), 'hex'), decode(repeat('11', 32), 'hex'), \
                 '{\"not\": \"an entry\"}'::jsonb)",
    )
    .execute(database.pool_handle())
    .await
    .unwrap();

    // Act
    let result = audit_log.load_range(AuditSequence::FIRST, 10).await;

    // Assert
    assert!(
        matches!(result, Err(AuditLogError::Broken { .. })),
        "{result:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adapters_when_connected_as_luigi_app_pass_both_contracts() {
    // Arrange
    let cluster = TestCluster::start().await;
    let first = cluster.create_migrated_database().await;
    cluster.create_app_login(&first).await;
    let repository_contract = RunRepositoryContract::new().unwrap();
    let audit_contract = AuditLogContract::new().unwrap();

    // Act
    let repository_result = repository_contract
        .verify(|| async {
            let database = cluster.create_migrated_database().await;
            let repository = PgRunRepository::new(cluster.connect_as_app(&database).await);
            repository
                .prepare_partitions(FIXTURE_TIME.parse().unwrap())
                .await
                .unwrap();
            repository
        })
        .await;
    let audit_result = audit_contract
        .verify(|| async {
            let database = cluster.create_migrated_database().await;
            PgAuditLog::new(cluster.connect_as_app(&database).await)
        })
        .await;

    // Assert
    assert_eq!(repository_result, Ok(()));
    assert_eq!(audit_result, Ok(()));
    let app_repository = PgRunRepository::new(cluster.connect_as_app(&first).await);
    assert_eq!(
        app_repository.load_run_events(fixture_run_id(1)).await,
        Ok(Vec::new())
    );
}
