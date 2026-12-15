//! `luigi doctor` reads version, migration level, roles and TLS from a real server.

use luigi_store::{
    doctor::{DoctorProblem, MINIMUM_SERVER_VERSION_NUM, doctor_check},
    error::StoreError,
    schema::latest_known_migration_version,
};

use crate::TestCluster;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doctor_check_on_migrated_database_is_healthy() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;

    // Act
    let report = doctor_check(&database.pool).await.unwrap();

    // Assert
    assert_eq!(report.problems(), []);
    assert!(report.server_version_num >= MINIMUM_SERVER_VERSION_NUM);
    assert_eq!(report.applied_migration, latest_known_migration_version());
    assert!(!report.is_tls_active);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doctor_check_on_new_server_reports_missing_roles_and_migrations() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_database().await;

    // Act
    let report = doctor_check(&database.pool).await.unwrap();

    // Assert
    assert_eq!(
        report.problems(),
        [
            DoctorProblem::MigrationsBehind {
                applied: 0,
                expected: latest_known_migration_version()
            },
            DoctorProblem::MissingRoles {
                missing: vec![
                    "luigi_app".to_owned(),
                    "luigi_migrator".to_owned(),
                    "luigi_readonly".to_owned()
                ]
            },
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doctor_check_as_readonly_role_reads_the_migration_level() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    sqlx::query(
        "CREATE ROLE luigi_test_viewer LOGIN PASSWORD 'viewer-secret-5678' IN ROLE luigi_readonly",
    )
    .execute(database.pool_handle())
    .await
    .unwrap();
    let viewer = cluster
        .connect_as("luigi_test_viewer", "viewer-secret-5678", &database.name)
        .await;

    // Act
    let report = doctor_check(&viewer).await.unwrap();

    // Assert
    assert!(report.is_healthy(), "{:?}", report.problems());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doctor_check_on_closed_pool_fails_with_query_error() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_database().await;
    database.pool.close().await;

    // Act
    let result = doctor_check(&database.pool).await;

    // Assert
    assert!(
        matches!(result, Err(StoreError::Query { .. })),
        "{result:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doctor_check_as_role_without_luigi_rights_fails_on_the_migration_level() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    sqlx::query("CREATE ROLE luigi_test_outsider LOGIN PASSWORD 'outsider-secret-9012'")
        .execute(database.pool_handle())
        .await
        .unwrap();
    let outsider = cluster
        .connect_as(
            "luigi_test_outsider",
            "outsider-secret-9012",
            &database.name,
        )
        .await;

    // Act
    let result = doctor_check(&outsider).await;

    // Assert
    let error = result.unwrap_err();
    assert!(
        matches!(
            error,
            StoreError::Query {
                operation: "reading the applied migrations",
                ..
            }
        ),
        "{error:?}"
    );
}
