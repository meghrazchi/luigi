//! Migrations apply forward only, once, and in parallel databases on one server.

use luigi_store::{
    error::StoreError,
    schema::{known_migration_versions, latest_known_migration_version, migrate},
};

use crate::TestCluster;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migrate_on_empty_database_applies_every_migration() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_database().await;

    // Act
    let report = migrate(&database.pool).await.unwrap();

    // Assert
    assert_eq!(report.newly_applied, known_migration_versions());
    assert_eq!(
        report.latest_applied,
        Some(latest_known_migration_version())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migrate_applied_twice_is_a_noop() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;

    // Act
    let report = migrate(&database.pool).await.unwrap();

    // Assert
    assert!(report.is_up_to_date_already());
    assert_eq!(
        report.latest_applied,
        Some(latest_known_migration_version())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migrate_on_two_databases_in_parallel_shares_the_cluster_roles() {
    // Arrange
    let cluster = TestCluster::start().await;
    let first = cluster.create_database().await;
    let second = cluster.create_database().await;

    // Act
    let (first_result, second_result) = tokio::join!(migrate(&first.pool), migrate(&second.pool));

    // Assert
    assert!(first_result.is_ok(), "{first_result:?}");
    assert!(second_result.is_ok(), "{second_result:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migrate_as_role_without_rights_fails_with_hint() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_database().await;
    sqlx::query("CREATE ROLE luigi_test_stranger LOGIN PASSWORD 'stranger-secret-1234'")
        .execute(database.pool_handle())
        .await
        .unwrap();
    let stranger = cluster
        .connect_as(
            "luigi_test_stranger",
            "stranger-secret-1234",
            &database.name,
        )
        .await;

    // Act
    let result = migrate(&stranger).await;

    // Assert
    let error = result.unwrap_err();
    assert!(matches!(error, StoreError::Migrate { .. }), "{error:?}");
    assert!(error.to_string().contains("luigi db migrate"));
    assert!(!error.to_string().contains("stranger-secret-1234"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migrate_on_closed_pool_fails_with_query_error() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_database().await;
    database.pool.close().await;

    // Act
    let result = migrate(&database.pool).await;

    // Assert
    assert!(
        matches!(result, Err(StoreError::Query { .. })),
        "{result:?}"
    );
}
