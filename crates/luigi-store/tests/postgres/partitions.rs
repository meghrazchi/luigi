//! Monthly partitions are created on demand, and rows for uncovered months fail clearly.

use luigi_core::primitives::time::UtcTimestamp;
use luigi_store::{
    error::StoreError,
    schema::{PARTITIONED_TABLES, ensure_partitions},
};

use crate::{TestCluster, TestEvent, append_event, now_text, sqlstate};

const CHECK_VIOLATION: &str = "23514";

fn timestamp(text: &str) -> UtcTimestamp {
    text.parse().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensure_partitions_for_future_months_creates_one_per_table_and_month() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;

    // Act
    let report = ensure_partitions(&database.pool, timestamp("2031-05-20T23:59:59Z"), 1)
        .await
        .unwrap();

    // Assert
    assert_eq!(report.first_month, jiff::civil::date(2031, 5, 1));
    assert_eq!(report.months_ahead, 1);
    assert_eq!(report.created_partition_count, 16);
    let june_events: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('events_y2031m06')::text")
            .fetch_one(database.pool_handle())
            .await
            .unwrap();
    assert_eq!(june_events.as_deref(), Some("events_y2031m06"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensure_partitions_called_again_creates_nothing() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    let now = timestamp("2031-05-20T10:00:00Z");
    ensure_partitions(&database.pool, now, 2).await.unwrap();

    // Act
    let report = ensure_partitions(&database.pool, now, 2).await.unwrap();

    // Assert
    assert_eq!(report.created_partition_count, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensure_partitions_uses_the_utc_month_of_the_instant() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;

    // Act: 2031-06-01 01:00 in Berlin is still May in UTC.
    let report = ensure_partitions(&database.pool, timestamp("2031-06-01T01:00:00+02:00"), 0)
        .await
        .unwrap();

    // Assert
    assert_eq!(report.first_month, jiff::civil::date(2031, 5, 1));
    assert_eq!(
        report.created_partition_count,
        u64::try_from(PARTITIONED_TABLES.len()).unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_event_in_a_newly_covered_month_succeeds() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    ensure_partitions(&database.pool, timestamp("2031-05-01T00:00:00Z"), 0)
        .await
        .unwrap();

    // Act
    let written = append_event(
        database.pool_handle(),
        &TestEvent::numbered(1, "2031-05-31T23:59:59Z"),
    )
    .await
    .unwrap();

    // Assert
    assert_eq!(written, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_event_in_an_uncovered_month_fails_with_no_partition() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;

    // Act
    let error = append_event(
        database.pool_handle(),
        &TestEvent::numbered(1, "2099-01-15T00:00:00Z"),
    )
    .await
    .unwrap_err();

    // Assert
    assert_eq!(
        sqlstate(&error).as_deref(),
        Some(CHECK_VIOLATION),
        "{error}"
    );
    assert!(error.to_string().contains("no partition"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migrate_creates_partitions_for_the_current_month() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    let now = now_text(&database).await;

    // Act
    let written = append_event(database.pool_handle(), &TestEvent::numbered(1, &now))
        .await
        .unwrap();

    // Assert
    assert_eq!(written, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensure_partitions_too_far_ahead_is_rejected() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;

    // Act
    let result = ensure_partitions(&database.pool, timestamp("2031-05-01T00:00:00Z"), 500).await;

    // Assert
    let error = result.unwrap_err();
    assert!(matches!(error, StoreError::Query { .. }));
    assert!(
        error
            .to_string()
            .contains("months_ahead must be between 0 and 120"),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensure_partitions_on_unmigrated_database_fails() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_database().await;

    // Act
    let result = ensure_partitions(&database.pool, timestamp("2031-05-01T00:00:00Z"), 0).await;

    // Assert
    assert!(
        matches!(result, Err(StoreError::Query { .. })),
        "{result:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partition_function_for_unknown_table_is_rejected() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;

    // Act
    let error = sqlx::query("SELECT luigi_ensure_monthly_partitions('runs', '2031-05-01', 0)")
        .execute(database.pool_handle())
        .await
        .unwrap_err();

    // Assert
    assert!(
        error
            .to_string()
            .contains("not a monthly partitioned Luigi table"),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensure_partitions_by_app_role_succeeds_through_security_definer() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    let mut transaction = database.begin_as("luigi_app").await;

    // Act
    let created: i32 =
        sqlx::query_scalar("SELECT luigi_ensure_monthly_partitions('evidence', '2032-01-01', 0)")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();

    // Assert
    assert_eq!(created, 1);
}
