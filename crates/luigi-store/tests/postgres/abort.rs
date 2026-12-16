//! `PgAbortRequests` against a real PostgreSQL: run phases from the event log, appended
//! requests, the append-only rule and error mapping.

use luigi_core::{
    execution::events::envelope::RunEventEnvelope, ports::run_repository::RunRepositoryPort,
    primitives::ids::RunId,
};
use luigi_store::{
    abort::{PgAbortRequests, RunPhase},
    error::StoreError,
};
use luigi_test_support::contracts::run_repository::fixture_run_id;
use serde_json::{Value, json};
use sqlx::AssertSqlSafe;

use crate::{FIXTURE_TIME, TestCluster};

/// One run lifecycle envelope of fixture run `run`.
fn lifecycle_event(run: u64, sequence: u64, payload: &Value) -> RunEventEnvelope {
    serde_json::from_value(json!({
        "event_id": ulid::Ulid::from_parts(run, u128::from(sequence)).to_string(),
        "run_id": fixture_run_id(run).to_string(),
        "attempt_id": null,
        "sequence": sequence,
        "occurred_at": FIXTURE_TIME,
        "payload": payload,
    }))
    .unwrap()
}

/// The `run-started` payload of a sandbox run without attempts.
fn run_started(run: u64) -> Value {
    json!({
        "event": "run-started",
        "run": {
            "run_id": fixture_run_id(run).to_string(),
            "trigger": "cli",
            "execution_mode": "sandbox",
            "profile": "default",
            "shuffle_seed": "00000000000000ff",
            "scope_hash": null,
            "approved_plan_hash": null,
            "authorization_reference": null,
            "engine_version": "0.2.0",
            "scheduled_attempt_count": 0,
            "started_at": FIXTURE_TIME,
            "finished_at": null,
            "status": "running",
        },
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_phase_when_runs_are_unknown_running_or_finished_reads_the_event_log() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, repository) = cluster.run_repository().await;
    repository
        .append_events(vec![
            lifecycle_event(1, 1, &run_started(1)),
            lifecycle_event(2, 1, &run_started(2)),
            lifecycle_event(
                2,
                2,
                &json!({ "event": "run-finished", "status": "completed" }),
            ),
        ])
        .await
        .unwrap();
    let requests = PgAbortRequests::new(database.pool.clone());

    // Act
    let phases = [
        requests.run_phase(fixture_run_id(1)).await.unwrap(),
        requests.run_phase(fixture_run_id(2)).await.unwrap(),
        requests.run_phase(fixture_run_id(3)).await.unwrap(),
    ];

    // Assert
    assert_eq!(
        phases,
        [RunPhase::Running, RunPhase::Finished, RunPhase::NotFound]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_abort_when_stored_is_seen_for_that_run_only_and_may_repeat() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    let requests = PgAbortRequests::new(database.pool.clone());
    let run_id: RunId = fixture_run_id(7);

    // Act
    let before = requests.is_abort_requested(run_id).await.unwrap();
    for _request in 0..2 {
        requests
            .request_abort(run_id, FIXTURE_TIME.parse().unwrap(), "alice")
            .await
            .unwrap();
    }

    // Assert
    assert!(!before);
    assert!(requests.is_abort_requested(run_id).await.unwrap());
    assert!(
        !requests
            .is_abort_requested(fixture_run_id(8))
            .await
            .unwrap()
    );
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM abort_requests")
        .fetch_one(database.pool_handle())
        .await
        .unwrap();
    assert_eq!(stored, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abort_requests_when_changed_or_deleted_are_refused_as_append_only() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    let requests = PgAbortRequests::new(database.pool.clone());
    requests
        .request_abort(fixture_run_id(1), FIXTURE_TIME.parse().unwrap(), "alice")
        .await
        .unwrap();

    // Act
    let mut refused = Vec::new();
    for statement in [
        "UPDATE abort_requests SET requested_by = 'mallory'",
        "DELETE FROM abort_requests",
        "TRUNCATE abort_requests",
    ] {
        let result = sqlx::query(AssertSqlSafe(statement))
            .execute(database.pool_handle())
            .await;
        refused.push(result.is_err());
    }

    // Assert
    assert_eq!(refused, [true, true, true]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_abort_when_requester_is_empty_or_database_is_not_migrated_reports_query_errors() {
    // Arrange
    let cluster = TestCluster::start().await;
    let migrated = cluster.create_migrated_database().await;
    let empty = cluster.create_database().await;
    let migrated_requests = PgAbortRequests::new(migrated.pool.clone());
    let empty_requests = PgAbortRequests::new(empty.pool.clone());
    let run_id = fixture_run_id(1);

    // Act
    let blank_requester = migrated_requests
        .request_abort(run_id, FIXTURE_TIME.parse().unwrap(), "")
        .await;
    let phase = empty_requests.run_phase(run_id).await;
    let check = empty_requests.is_abort_requested(run_id).await;
    let bounded_check = empty_requests
        .is_abort_requested_since(run_id, FIXTURE_TIME.parse().unwrap())
        .await;

    // Assert
    assert!(matches!(
        blank_requester,
        Err(StoreError::Query {
            operation: "storing the abort request",
            ..
        })
    ));
    assert!(matches!(
        phase,
        Err(StoreError::Query {
            operation: "reading the run's lifecycle events",
            ..
        })
    ));
    assert!(matches!(
        check,
        Err(StoreError::Query {
            operation: "checking for abort requests",
            ..
        })
    ));
    assert!(matches!(
        bounded_check,
        Err(StoreError::Query {
            operation: "checking for abort requests",
            ..
        })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn is_abort_requested_since_when_the_request_is_older_ignores_it() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    let requests = PgAbortRequests::new(database.pool.clone());
    let run_id: RunId = fixture_run_id(9);
    let requested_at: luigi_core::primitives::time::UtcTimestamp = FIXTURE_TIME.parse().unwrap();
    let later: luigi_core::primitives::time::UtcTimestamp = "2099-01-01T00:00:00Z".parse().unwrap();
    requests
        .request_abort(run_id, requested_at, "alice")
        .await
        .unwrap();

    // Act
    let since_the_request = requests
        .is_abort_requested_since(run_id, requested_at)
        .await
        .unwrap();
    let since_later = requests
        .is_abort_requested_since(run_id, later)
        .await
        .unwrap();

    // Assert
    assert!(since_the_request);
    assert!(!since_later);
}
