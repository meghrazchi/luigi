//! Large `jsonb`, `text` and `bytea` columns use `lz4`, and stats filters have indexes.

use crate::TestCluster;

const LZ4_COLUMNS: [(&str, &str); 20] = [
    ("events", "payload"),
    ("conversation_turns", "content"),
    ("sampling_parameters", "stop_sequences"),
    ("sampling_parameters", "extra_parameters"),
    ("tool_calls", "arguments"),
    ("tool_calls", "result"),
    ("retrievals", "content"),
    ("guardrail_decisions", "details"),
    ("attempt_logs", "message"),
    ("attempt_logs", "fields"),
    ("evidence", "content"),
    ("verdicts", "rationale"),
    ("audit_log", "details"),
    ("audit_log", "entry"),
    ("events_PARTITION", "payload"),
    ("conversation_turns_PARTITION", "content"),
    ("tool_calls_PARTITION", "arguments"),
    ("retrievals_PARTITION", "content"),
    ("attempt_logs_PARTITION", "message"),
    ("evidence_PARTITION", "content"),
];

const STATS_INDEXES: [&str; 5] = [
    "attempts_execution_mode",
    "attempts_category",
    "attempts_severity",
    "attempts_outcome",
    "attempts_scheduled_at_brin",
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_columns_on_parents_and_partitions_use_lz4() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;
    let partition_suffix: String =
        sqlx::query_scalar("SELECT to_char(now() AT TIME ZONE 'UTC', '\"y\"YYYY\"m\"MM')")
            .fetch_one(database.pool_handle())
            .await
            .unwrap();

    // Act
    let mut not_lz4 = Vec::new();
    for (table, column) in LZ4_COLUMNS {
        let relation = table.replace("PARTITION", &partition_suffix);
        let compression: String = sqlx::query_scalar(
            "SELECT attcompression::text FROM pg_attribute \
             WHERE attrelid = $1::regclass AND attname = $2",
        )
        .bind(&relation)
        .bind(column)
        .fetch_one(database.pool_handle())
        .await
        .unwrap();
        if compression != "l" {
            not_lz4.push(format!("{relation}.{column}"));
        }
    }

    // Assert
    assert_eq!(not_lz4, Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attempts_have_an_index_for_every_stats_filter() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;

    // Act
    let present: Vec<String> = sqlx::query_scalar(
        "SELECT indexname::text FROM pg_indexes WHERE tablename = 'attempts' ORDER BY indexname",
    )
    .fetch_all(database.pool_handle())
    .await
    .unwrap();

    // Assert
    let missing: Vec<&str> = STATS_INDEXES
        .into_iter()
        .filter(|index| !present.iter().any(|name| name == index))
        .collect();
    assert_eq!(missing, Vec::<&str>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_timestamp_column_is_timestamptz() {
    // Arrange
    let cluster = TestCluster::start().await;
    let database = cluster.create_migrated_database().await;

    // Act
    let naive_columns: Vec<String> = sqlx::query_scalar(
        "SELECT table_name || '.' || column_name FROM information_schema.columns \
         WHERE table_schema = 'public' AND data_type = 'timestamp without time zone' \
         ORDER BY 1",
    )
    .fetch_all(database.pool_handle())
    .await
    .unwrap();

    // Assert
    assert_eq!(naive_columns, Vec::<String>::new());
}
