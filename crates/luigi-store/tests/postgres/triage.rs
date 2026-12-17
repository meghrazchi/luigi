//! `PgFindingTriage` against a real PostgreSQL: the shared contract suite, the application role,
//! the column checks and error mapping (ADR-0066 b).

use luigi_core::{
    execution::mode::ExecutionMode,
    ports::finding_triage::{FindingTriageError, FindingTriagePort},
    primitives::{ids::PlanId, time::UtcTimestamp},
    results::triage::{TriageKey, TriageReason, TriageRecord, TriageState},
};
use luigi_store::triage::PgFindingTriage;
use luigi_test_support::contracts::finding_triage::FindingTriageContract;

use crate::{FIXTURE_TIME, TestCluster, sqlstate};

const CHECK_VIOLATION: &str = "23514";

fn record(state: TriageState, reason: Option<&str>) -> TriageRecord {
    TriageRecord::new(
        TriageKey {
            plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection").unwrap(),
            technique_id: None,
            execution_mode: ExecutionMode::Sandbox,
        },
        state,
        "alice",
        FIXTURE_TIME.parse().unwrap(),
        reason.and_then(|text| TriageReason::new(text).unwrap()),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contract_when_run_against_postgres_passes() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    let contract = FindingTriageContract::new().unwrap();

    // Act
    let result = contract
        .verify(|| {
            let pool = database.pool.clone();
            async move { PgFindingTriage::new(pool) }
        })
        .await;

    // Assert
    assert_eq!(result, Ok(()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_when_connected_as_the_app_role_stores_and_reads_back_microseconds() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    cluster.create_app_login(&database).await;
    let triage = PgFindingTriage::new(cluster.connect_as_app(&database).await);
    let precise: UtcTimestamp = "2026-12-15T10:00:00.123456Z".parse().unwrap();
    let stored = TriageRecord::new(
        record(TriageState::Fixed, None).key().clone(),
        TriageState::Fixed,
        "alice",
        precise,
        None,
    )
    .unwrap();

    // Act
    triage.append(&stored).await.unwrap();
    let history = triage.history(stored.key(), 10).await.unwrap();

    // Assert
    assert_eq!(history, vec![stored]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_triage_when_changed_or_deleted_is_refused_as_append_only() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    PgFindingTriage::new(database.pool.clone())
        .append(&record(TriageState::Acknowledged, None))
        .await
        .unwrap();

    // Act
    let mut refused = Vec::new();
    for statement in [
        "UPDATE finding_triage SET state = 'fixed'",
        "DELETE FROM finding_triage",
        "TRUNCATE finding_triage",
    ] {
        let error = sqlx::query(statement)
            .execute(database.pool_handle())
            .await
            .unwrap_err();
        refused.push(error.to_string().contains("finding_triage is append-only"));
    }

    // Assert
    assert_eq!(refused, [true, true, true]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn insert_without_a_required_reason_or_with_an_unknown_state_is_refused_by_checks() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;

    // Act
    let mut states = Vec::new();
    for statement in [
        "INSERT INTO finding_triage (plan_id, execution_mode, state, actor, recorded_at) \
         VALUES ('21-ai-ml-llm/01-a', 'sandbox', 'accepted-risk', 'alice', now())",
        "INSERT INTO finding_triage (plan_id, execution_mode, state, actor, recorded_at) \
         VALUES ('21-ai-ml-llm/01-a', 'sandbox', 'resolved', 'alice', now())",
        "INSERT INTO finding_triage (plan_id, execution_mode, state, actor, recorded_at, reason) \
         VALUES ('21-ai-ml-llm/01-a', 'sandbox', 'fixed', 'alice', now(), '')",
    ] {
        let error = sqlx::query(statement)
            .execute(database.pool_handle())
            .await
            .unwrap_err();
        states.push(sqlstate(&error));
    }

    // Assert
    assert!(
        states
            .iter()
            .all(|state| state.as_deref() == Some(CHECK_VIOLATION))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calls_when_the_database_is_not_migrated_report_the_store_unavailable() {
    // Arrange
    let cluster = TestCluster::start().await;
    let empty = cluster.create_database().await;
    let triage = PgFindingTriage::new(empty.pool.clone());
    let stored = record(TriageState::FalsePositive, Some("Benign reply."));

    // Act
    let results = [
        triage.append(&stored).await.err(),
        triage.history(stored.key(), 1).await.err(),
        triage.current_records(ExecutionMode::Sandbox).await.err(),
    ];

    // Assert
    assert!(
        results.iter().all(|error| matches!(
            error,
            Some(FindingTriageError::Unavailable { reason }) if reason.contains("refused")
        )),
        "{results:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_when_a_stored_row_is_not_a_valid_record_report_it_corrupted() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    sqlx::query(
        "INSERT INTO finding_triage (plan_id, execution_mode, state, actor, recorded_at) \
         VALUES ('Not A Plan', 'sandbox', 'fixed', 'alice', now())",
    )
    .execute(database.pool_handle())
    .await
    .unwrap();
    let triage = PgFindingTriage::new(database.pool.clone());

    // Act
    let current = triage.current_records(ExecutionMode::Sandbox).await;

    // Assert
    assert!(
        matches!(&current, Err(FindingTriageError::Corrupted { reason }) if reason.contains("plan_id")),
        "{current:?}"
    );
}
