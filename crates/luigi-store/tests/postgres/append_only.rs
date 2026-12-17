//! `events`, `event_ids`, `audit_log` and `finding_triage` are append-only: by grants and by
//! trigger.

use crate::{TestCluster, TestDatabase, TestEvent, append_event, now_text, sqlstate};

const PERMISSION_DENIED: &str = "42501";
const RESTRICT_VIOLATION: &str = "23001";
const UNIQUE_VIOLATION: &str = "23505";

async fn database_with_one_row_each(cluster: &TestCluster) -> TestDatabase {
    let database = cluster.create_migrated_database().await;
    let now = now_text(&database).await;
    append_event(database.pool_handle(), &TestEvent::numbered(1, &now))
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO audit_log (sequence, entry_id, occurred_at, actor, action, details, \
                                previous_hash, entry_hash, entry) \
         VALUES (1, gen_random_uuid(), now(), 'tester', 'run.start', '{}'::jsonb, \
                 decode(repeat('00', 32), 'hex'), decode(repeat('11', 32), 'hex'), '{}'::jsonb)",
    )
    .execute(database.pool_handle())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO finding_triage (plan_id, execution_mode, state, actor, recorded_at) \
         VALUES ('21-ai-ml-llm/01-a', 'sandbox', 'acknowledged', 'tester', now())",
    )
    .execute(database.pool_handle())
    .await
    .unwrap();
    database
}

async fn owner_statement_error(statement: &'static str) -> sqlx::Error {
    let cluster = TestCluster::start().await;
    let database = database_with_one_row_each(&cluster).await;
    sqlx::query(statement)
        .execute(database.pool_handle())
        .await
        .unwrap_err()
}

async fn role_statement_error(role: &str, statement: &'static str) -> sqlx::Error {
    let cluster = TestCluster::start().await;
    let database = database_with_one_row_each(&cluster).await;
    let mut transaction = database.begin_as(role).await;
    sqlx::query(statement)
        .execute(&mut *transaction)
        .await
        .unwrap_err()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_of_events_by_owner_is_rejected_by_trigger() {
    // Arrange
    let statement = "UPDATE events SET kind = 'changed'";

    // Act
    let error = owner_statement_error(statement).await;

    // Assert
    assert_eq!(sqlstate(&error).as_deref(), Some(RESTRICT_VIOLATION));
    assert!(
        error.to_string().contains("events is append-only: UPDATE"),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_of_events_by_owner_is_rejected_by_trigger() {
    // Arrange
    let statement = "DELETE FROM events";

    // Act
    let error = owner_statement_error(statement).await;

    // Assert
    assert!(
        error.to_string().contains("events is append-only: DELETE"),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn truncate_of_events_by_owner_is_rejected_by_trigger() {
    // Arrange
    let statement = "TRUNCATE events";

    // Act
    let error = owner_statement_error(statement).await;

    // Assert
    assert!(
        error
            .to_string()
            .contains("events is append-only: TRUNCATE"),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_of_event_ids_by_owner_is_rejected_by_trigger() {
    // Arrange
    let statement = "DELETE FROM event_ids";

    // Act
    let error = owner_statement_error(statement).await;

    // Assert
    assert!(
        error
            .to_string()
            .contains("event_ids is append-only: DELETE"),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_of_audit_log_by_owner_is_rejected_by_trigger() {
    // Arrange
    let statement = "UPDATE audit_log SET actor = 'someone else'";

    // Act
    let error = owner_statement_error(statement).await;

    // Assert
    assert!(
        error
            .to_string()
            .contains("audit_log is append-only: UPDATE"),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_of_audit_log_by_owner_is_rejected_by_trigger() {
    // Arrange
    let statement = "DELETE FROM audit_log";

    // Act
    let error = owner_statement_error(statement).await;

    // Assert
    assert!(
        error
            .to_string()
            .contains("audit_log is append-only: DELETE"),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_of_events_by_app_role_is_denied_by_grants() {
    // Arrange
    let statement = "UPDATE events SET kind = 'changed'";

    // Act
    let error = role_statement_error("luigi_app", statement).await;

    // Assert
    assert_eq!(
        sqlstate(&error).as_deref(),
        Some(PERMISSION_DENIED),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_of_events_by_app_role_is_denied_by_grants() {
    // Arrange
    let statement = "DELETE FROM events";

    // Act
    let error = role_statement_error("luigi_app", statement).await;

    // Assert
    assert_eq!(
        sqlstate(&error).as_deref(),
        Some(PERMISSION_DENIED),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_of_audit_log_by_app_role_is_denied_by_grants() {
    // Arrange
    let statement = "UPDATE audit_log SET actor = 'someone else'";

    // Act
    let error = role_statement_error("luigi_app", statement).await;

    // Assert
    assert_eq!(
        sqlstate(&error).as_deref(),
        Some(PERMISSION_DENIED),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_of_audit_log_by_app_role_is_denied_by_grants() {
    // Arrange
    let statement = "DELETE FROM audit_log";

    // Act
    let error = role_statement_error("luigi_app", statement).await;

    // Assert
    assert_eq!(
        sqlstate(&error).as_deref(),
        Some(PERMISSION_DENIED),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn insert_into_events_by_readonly_role_is_denied_by_grants() {
    // Arrange
    let statement = "INSERT INTO event_ids (event_id, run_id, sequence, occurred_at) \
                     VALUES (gen_random_uuid(), gen_random_uuid(), 0, now())";

    // Act
    let error = role_statement_error("luigi_readonly", statement).await;

    // Assert
    assert_eq!(
        sqlstate(&error).as_deref(),
        Some(PERMISSION_DENIED),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_event_by_app_role_replayed_writes_once() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    let event = TestEvent::numbered(7, &now_text(&database).await);
    let mut transaction = database.begin_as("luigi_app").await;

    // Act
    let first = append_event(&mut *transaction, &event).await.unwrap();
    let replay = append_event(&mut *transaction, &event).await.unwrap();
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&mut *transaction)
        .await
        .unwrap();

    // Assert
    assert_eq!((first, replay, stored), (1, 0, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_event_reusing_a_run_sequence_is_rejected() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    let now = now_text(&database).await;
    append_event(database.pool_handle(), &TestEvent::numbered(1, &now))
        .await
        .unwrap();
    let clash = TestEvent {
        sequence: 1,
        ..TestEvent::numbered(2, &now)
    };

    // Act
    let error = append_event(database.pool_handle(), &clash)
        .await
        .unwrap_err();

    // Assert
    assert_eq!(
        sqlstate(&error).as_deref(),
        Some(UNIQUE_VIOLATION),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_of_finding_triage_by_owner_is_rejected_by_trigger() {
    // Arrange
    let statement = "UPDATE finding_triage SET state = 'fixed'";

    // Act
    let error = owner_statement_error(statement).await;

    // Assert
    assert_eq!(sqlstate(&error).as_deref(), Some(RESTRICT_VIOLATION));
    assert!(
        error
            .to_string()
            .contains("finding_triage is append-only: UPDATE"),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_of_finding_triage_by_app_role_is_denied_by_grants() {
    // Arrange
    let statement = "UPDATE finding_triage SET state = 'fixed'";

    // Act
    let error = role_statement_error("luigi_app", statement).await;

    // Assert
    assert_eq!(
        sqlstate(&error).as_deref(),
        Some(PERMISSION_DENIED),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_of_finding_triage_by_app_role_is_denied_by_grants() {
    // Arrange
    let statement = "DELETE FROM finding_triage";

    // Act
    let error = role_statement_error("luigi_app", statement).await;

    // Assert
    assert_eq!(
        sqlstate(&error).as_deref(),
        Some(PERMISSION_DENIED),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn insert_into_finding_triage_by_readonly_role_is_denied_by_grants() {
    // Arrange
    let statement = "INSERT INTO finding_triage (plan_id, execution_mode, state, actor, \
                     recorded_at) VALUES ('21-ai-ml-llm/01-a', 'sandbox', 'open', 'alice', now())";

    // Act
    let error = role_statement_error("luigi_readonly", statement).await;

    // Assert
    assert_eq!(
        sqlstate(&error).as_deref(),
        Some(PERMISSION_DENIED),
        "{error}"
    );
}
