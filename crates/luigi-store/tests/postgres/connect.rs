//! Connecting: session settings, pool lifecycle and errors that never leak the password.

use std::time::Duration;

use luigi_store::{
    config::{PoolSettings, StoreConfig},
    error::StoreError,
    pool::connect,
};
use secrecy::SecretString;

use crate::TestCluster;

const PASSWORD: &str = "never-print-this-password-42";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_sets_utc_and_the_configured_statement_timeout() {
    // Arrange
    let cluster = TestCluster::start().await;
    let settings = PoolSettings {
        statement_timeout: Duration::from_millis(4_500),
        ..PoolSettings::default()
    };
    let config = StoreConfig::from_url(&cluster.url("postgres", "postgres", "postgres"))
        .unwrap()
        .with_pool_settings(settings);

    // Act
    let pool = connect(&config).await.unwrap();
    let (time_zone, statement_timeout): (String, String) =
        sqlx::query_as("SELECT current_setting('TimeZone'), current_setting('statement_timeout')")
            .fetch_one(pool.as_pg_pool())
            .await
            .unwrap();

    // Assert
    assert_eq!(
        (time_zone.as_str(), statement_timeout.as_str()),
        ("UTC", "4500ms")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_of_pool_marks_it_closed() {
    // Arrange
    let cluster = TestCluster::start().await;
    let pool = cluster.connect_as("postgres", "postgres", "postgres").await;

    // Act
    pool.close().await;

    // Assert
    assert!(pool.is_closed());
    assert!(format!("{pool:?}").contains("is_closed: true"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_with_wrong_password_fails_without_leaking_it() {
    // Arrange
    let cluster = TestCluster::start().await;
    let config = StoreConfig::from_url(&cluster.url("postgres", PASSWORD, "postgres"))
        .unwrap()
        .with_pool_settings(PoolSettings {
            acquire_timeout: Duration::from_secs(5),
            ..PoolSettings::default()
        });

    // Act
    let error = connect(&config).await.unwrap_err();

    // Assert
    assert!(
        matches!(&error, StoreError::Connect { port, .. } if *port == cluster.port()),
        "{error:?}"
    );
    assert!(!error.to_string().contains(PASSWORD));
    assert!(!format!("{error:?}").contains(PASSWORD));
}

#[tokio::test]
async fn connect_to_closed_port_fails_with_connect_error() {
    // Arrange
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let url = SecretString::from(format!(
        "postgres://luigi:{PASSWORD}@127.0.0.1:{port}/luigi"
    ));
    let config = StoreConfig::from_url(&url)
        .unwrap()
        .with_pool_settings(PoolSettings {
            acquire_timeout: Duration::from_secs(1),
            ..PoolSettings::default()
        });

    // Act
    let error = connect(&config).await.unwrap_err();

    // Assert
    assert!(matches!(error, StoreError::Connect { .. }), "{error:?}");
    assert!(error.to_string().contains("docker compose up -d postgres"));
    assert!(!error.to_string().contains(PASSWORD));
}

#[tokio::test]
async fn connect_with_invalid_pool_settings_fails_before_connecting() {
    // Arrange
    let url = SecretString::from("postgres://luigi@127.0.0.1:1/luigi");
    let config = StoreConfig::from_url(&url)
        .unwrap()
        .with_pool_settings(PoolSettings {
            max_connections: 0,
            min_connections: 0,
            ..PoolSettings::default()
        });

    // Act
    let result = connect(&config).await;

    // Assert
    assert!(
        matches!(result, Err(StoreError::InvalidPoolSettings { .. })),
        "{result:?}"
    );
}
