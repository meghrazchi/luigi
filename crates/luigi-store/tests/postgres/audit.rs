//! `PgAuditLog` against a real PostgreSQL: the shared contract suite, concurrent appends, error
//! mapping, and both adapters connected as a member of `luigi_app`.

use luigi_core::{
    ports::{
        audit_log::{AuditLogError, AuditLogPort, MAX_AUDIT_RANGE},
        run_repository::RunRepositoryPort,
    },
    primitives::ids::AuditId,
    results::audit_chain::{AuditChainError, AuditEntry, AuditSequence, verify_chain},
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

/// How a step of the audit append is made to fail, in a test's own database.
struct RefusedStep {
    /// What the case breaks.
    name: &'static str,
    /// Statements run as the superuser before the append.
    setup: &'static [&'static str],
    /// Whether the append connects as a member of `luigi_app` instead of the superuser.
    as_app: bool,
}

/// A trigger function that refuses every row it sees.
const REFUSE_ROW_FUNCTION: &str = "CREATE FUNCTION luigi_test_refuse_row() RETURNS trigger \
     LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'luigi test refuses this row'; END $$";

/// A row-level security check that refuses the read whose text matches `pattern`.
const REFUSE_READ_FUNCTION: &str = "CREATE FUNCTION luigi_test_refuse_read(pattern text) \
     RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN \
     IF current_query() LIKE pattern THEN RAISE EXCEPTION 'luigi test refuses this read'; END IF; \
     RETURN true; END $$";

/// Row-level security on `audit_log` that refuses reading the head of the chain.
const REFUSE_HEAD_READ: &[&str] = &[
    REFUSE_READ_FUNCTION,
    "GRANT EXECUTE ON FUNCTION luigi_test_refuse_read(text) TO luigi_app",
    "CREATE POLICY audit_log_refuse_head ON audit_log FOR SELECT \
     USING (luigi_test_refuse_read('%ORDER BY sequence DESC%'))",
    "CREATE POLICY audit_log_insert ON audit_log FOR INSERT WITH CHECK (true)",
    "ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY",
];

/// One case per database statement of the append, in the order the append runs them.
const fn refused_steps() -> [RefusedStep; 5] {
    [
        RefusedStep {
            name: "advisory lock",
            setup: &["REVOKE EXECUTE ON FUNCTION pg_advisory_xact_lock(bigint) FROM PUBLIC"],
            as_app: true,
        },
        RefusedStep {
            name: "stored entry lookup",
            setup: &["REVOKE SELECT ON audit_log FROM luigi_app"],
            as_app: true,
        },
        RefusedStep {
            name: "head read",
            setup: REFUSE_HEAD_READ,
            as_app: true,
        },
        RefusedStep {
            name: "insert",
            setup: &[
                REFUSE_ROW_FUNCTION,
                "CREATE TRIGGER audit_log_refuse_insert BEFORE INSERT ON audit_log \
                 FOR EACH ROW EXECUTE FUNCTION luigi_test_refuse_row()",
            ],
            as_app: false,
        },
        RefusedStep {
            name: "commit",
            setup: &[
                REFUSE_ROW_FUNCTION,
                "CREATE CONSTRAINT TRIGGER audit_log_refuse_commit AFTER INSERT ON audit_log \
                 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW \
                 EXECUTE FUNCTION luigi_test_refuse_row()",
            ],
            as_app: false,
        },
    ]
}

/// Runs `statements` as the superuser.
async fn run_setup(database: &crate::TestDatabase, statements: &[&str]) {
    for statement in statements {
        sqlx::query(sqlx::AssertSqlSafe(*statement))
            .execute(database.pool_handle())
            .await
            .unwrap();
    }
}

/// How many audit records are stored, read as the superuser.
async fn stored_count(database: &crate::TestDatabase) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_log")
        .fetch_one(database.pool_handle())
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_when_the_database_refuses_a_step_fails_and_keeps_the_log() {
    // Arrange
    let cluster = TestCluster::start().await;
    let first = cluster.create_migrated_database().await;
    cluster.create_app_login(&first).await;
    let entries = AuditLogContract::new().unwrap().entries().to_vec();
    let (stored_entry, refused_entry) = (entries[0].clone(), entries[1].clone());

    for step in refused_steps() {
        let database = cluster.create_migrated_database().await;
        PgAuditLog::new(database.pool.clone())
            .append(stored_entry.clone())
            .await
            .unwrap();
        run_setup(&database, step.setup).await;
        let audit_log = if step.as_app {
            PgAuditLog::new(cluster.connect_as_app(&database).await)
        } else {
            PgAuditLog::new(database.pool.clone())
        };

        // Act
        let result = audit_log.append(refused_entry.clone()).await;

        // Assert
        assert!(
            matches!(&result, Err(AuditLogError::Unavailable { reason }) if reason.contains("refused")),
            "{}: {result:?}",
            step.name
        );
        assert_eq!(stored_count(&database).await, 1, "{}", step.name);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn latest_head_when_the_head_read_is_refused_fails_as_unavailable() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, owner_log) = cluster.audit_log().await;
    cluster.create_app_login(&database).await;
    let entry = AuditLogContract::new().unwrap().entries()[0].clone();
    owner_log.append(entry).await.unwrap();
    run_setup(&database, REFUSE_HEAD_READ).await;
    let audit_log = PgAuditLog::new(cluster.connect_as_app(&database).await);

    // Act
    let result = audit_log.latest_head().await;

    // Assert
    let error = result.unwrap_err();
    assert!(error.is_retryable(), "{error}");
    assert!(error.to_string().contains("refuses this read"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_after_the_last_storable_sequence_reports_an_exhausted_chain() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, audit_log) = cluster.audit_log().await;
    sqlx::query(
        "INSERT INTO audit_log (sequence, entry_id, occurred_at, actor, action, details, \
                                previous_hash, entry_hash, entry) \
         VALUES (9223372036854775807, gen_random_uuid(), now(), 'tester', 'run.start', \
                 '{}'::jsonb, decode(repeat('00', 32), 'hex'), decode(repeat('11', 32), 'hex'), \
                 '{}'::jsonb)",
    )
    .execute(database.pool_handle())
    .await
    .unwrap();
    let entry = AuditLogContract::new().unwrap().entries()[0].clone();

    // Act
    let result = audit_log.append(entry).await;

    // Assert
    assert_eq!(
        result,
        Err(AuditLogError::from(AuditChainError::SequenceExhausted))
    );
    assert_eq!(stored_count(&database).await, 1);
}
