//! The MCP tools against the loopback fixtures and a real PostgreSQL 17 in Docker, through a
//! scripted client on an in-process pipe: a dry run, a real sandbox run with progress, the
//! summary and the evidence, reads that change nothing, and aborts by cancellation and by
//! shutdown (ADR-0060 c, e, g).
//!
//! Every test starts its own container through `testcontainers`, so tests share nothing and run
//! in parallel (ADR-0047). The nextest test group `postgres` limits how many run at once.
// Test helpers outside `#[test]` functions fail loudly on setup errors, like the tests do. JSON
// is read with `value["field"]`, which yields `Null` for a missing field instead of panicking.
// A connected client lives until the end of its test, which closes it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::significant_drop_tightening
)]

use std::{
    future::{Future, ready},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use luigi_app::running::SourcePaths;
use luigi_mcp::{
    authorization::Caller,
    server::ServerState,
    stores::{DatabaseStores, SharedEnvironment, Stores},
    transport::serve_io,
};
use luigi_store::{config::StoreConfig, pool::connect, schema::migrate};
use rmcp::{
    ClientHandler, RoleClient, ServiceExt,
    model::{
        CallToolRequest, CallToolRequestParams, CancelledNotificationParam, ClientRequest,
        ProgressNotificationParam, ServerResult,
    },
    service::{NotificationContext, PeerRequestOptions, RunningService},
};
use secrecy::SecretString;
use serde_json::{Map, Value, json};
use testcontainers::{ContainerAsync, ImageExt, runners::AsyncRunner};
use testcontainers_modules::postgres::Postgres as PostgresImage;

/// The server version under test (ADR-0012), the same as `compose.yaml`.
const POSTGRES_TAG: &str = "17";

/// How often the published-port lookup is tried before a test fails.
const PORT_LOOKUP_ATTEMPTS: u32 = 40;

/// How often the first connection to one container is tried, 500 ms apart, before that
/// container is replaced.
const READY_ATTEMPTS: u32 = 40;

/// How long one connection attempt may take; a broken port proxy can otherwise hang it.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How many fresh containers a test starts before it fails. Docker Desktop's port proxy on a
/// loaded macOS host sometimes never forwards to a new container (`unexpected response from
/// SSLRequest: 0x00`); a fresh container gets a fresh forward.
const CONTAINER_ATTEMPTS: u32 = 3;

/// How long a test waits for a background run to end.
const END_TIMEOUT: Duration = Duration::from_secs(90);

/// One migrated PostgreSQL server; removed when dropped.
struct Database {
    _container: ContainerAsync<PostgresImage>,
    url: String,
}

impl Database {
    async fn start() -> Self {
        for _attempt in 1..CONTAINER_ATTEMPTS {
            if let Some(database) = Self::start_container().await {
                return database;
            }
        }
        let database = Self::start_container().await;
        assert!(
            database.is_some(),
            "PostgreSQL in {CONTAINER_ATTEMPTS} fresh containers never accepted a connection"
        );
        database.unwrap()
    }

    /// Starts and migrates one container; `None` when it never accepts a connection.
    async fn start_container() -> Option<Self> {
        let container = PostgresImage::default()
            .with_tag(POSTGRES_TAG)
            .start()
            .await
            .unwrap();
        let mut port = container.get_host_port_ipv4(5432).await;
        for _attempt in 1..PORT_LOOKUP_ATTEMPTS {
            if port.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
            port = container.get_host_port_ipv4(5432).await;
        }
        let url = format!(
            "postgres://postgres:postgres@127.0.0.1:{}/postgres",
            port.unwrap()
        );
        let config = StoreConfig::from_url(&SecretString::from(url.clone())).unwrap();
        let mut ready = None;
        for _attempt in 0..READY_ATTEMPTS {
            if let Ok(Ok(pool)) = tokio::time::timeout(CONNECT_TIMEOUT, connect(&config)).await {
                ready = Some(pool);
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let pool = ready?;
        migrate(&pool).await.unwrap();
        pool.close().await;
        Some(Self {
            _container: container,
            url,
        })
    }

    /// Runs a counting query as the owner.
    async fn count(&self, statement: &'static str) -> i64 {
        let config = StoreConfig::from_url(&SecretString::from(self.url.clone())).unwrap();
        let pool = connect(&config).await.unwrap();
        let (count,): (i64,) = sqlx::query_as(statement)
            .fetch_one(pool.as_pg_pool())
            .await
            .unwrap();
        pool.close().await;
        count
    }

    /// Stored events and audit entries.
    async fn written_rows(&self) -> (i64, i64) {
        (
            self.count("SELECT count(*) FROM events").await,
            self.count("SELECT count(*) FROM audit_log").await,
        )
    }

    /// One attempt ID of the stored run.
    async fn some_attempt(&self) -> String {
        let config = StoreConfig::from_url(&SecretString::from(self.url.clone())).unwrap();
        let pool = connect(&config).await.unwrap();
        let (attempt,): (sqlx::types::Uuid,) = sqlx::query_as(
            "SELECT attempt_id FROM events WHERE kind = 'conversation-turn-recorded' LIMIT 1",
        )
        .fetch_one(pool.as_pg_pool())
        .await
        .unwrap();
        pool.close().await;
        ulid::Ulid::from(attempt.as_u128()).to_string()
    }
}

/// A client that keeps the progress notifications it receives.
#[derive(Clone, Default)]
struct RecordingClient {
    progress: Arc<Mutex<Vec<ProgressNotificationParam>>>,
}

impl ClientHandler for RecordingClient {
    fn on_progress(
        &self,
        params: ProgressNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) -> impl Future<Output = ()> + Send + '_ {
        self.progress.lock().unwrap().push(params);
        ready(())
    }
}

type Client = RunningService<RoleClient, RecordingClient>;

fn environment(url: &str) -> SharedEnvironment {
    let url = url.to_owned();
    Arc::new(move |name: &str| match name {
        "LUIGI_DATABASE_URL" => Some(url.clone()),
        "USER" => Some("tester".to_owned()),
        _ => None,
    })
}

fn state(database: &Database) -> Arc<ServerState<DatabaseStores>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let environment = environment(&database.url);
    Arc::new(ServerState::new(
        DatabaseStores::new(Arc::clone(&environment)),
        SourcePaths {
            scenario_dir: root.join("scenarios"),
            catalog_dir: root.join("docs/attacks"),
        },
        environment,
    ))
}

async fn client(state: Arc<ServerState<DatabaseStores>>) -> Client {
    let (client_side, server_side) = tokio::io::duplex(1 << 20);
    let (server_read, server_write) = tokio::io::split(server_side);
    tokio::spawn(serve_io(
        state,
        Caller::local_user(),
        server_read,
        server_write,
    ));
    RecordingClient::default().serve(client_side).await.unwrap()
}

fn request(tool: &'static str, arguments: Value) -> CallToolRequestParams {
    let arguments: Map<String, Value> = serde_json::from_value(arguments).unwrap();
    CallToolRequestParams::new(tool).with_arguments(arguments)
}

/// Calls a tool and returns its structured result, which must not be an error.
async fn call(client: &Client, tool: &'static str, arguments: Value) -> Value {
    let result = client.call_tool(request(tool, arguments)).await.unwrap();
    let value = result.structured_content.clone().unwrap();
    assert_eq!(result.is_error, Some(false), "{tool}: {value}");
    value
}

/// Starts a run with a request that can be cancelled later; returns the answer and the request.
async fn start_run(client: &Client, arguments: Value) -> (Value, rmcp::model::RequestId) {
    let handle = client
        .send_cancellable_request(
            ClientRequest::CallToolRequest(CallToolRequest::new(request(
                "run_scenarios",
                arguments,
            ))),
            PeerRequestOptions::no_options(),
        )
        .await
        .unwrap();
    let request_id = handle.id.clone();
    let result = match handle.await_response().await.unwrap() {
        ServerResult::CallToolResult(result) => Some(result),
        _ => None,
    }
    .expect("run_scenarios answers with a tool result");
    (result.structured_content.unwrap(), request_id)
}

/// Waits until `get_run` shows the run ended, and returns its listing.
async fn wait_for_end(client: &Client, run_id: &str) -> Value {
    let deadline = Instant::now().checked_add(END_TIMEOUT).unwrap();
    loop {
        let run = call(client, "get_run", json!({ "run_id": run_id })).await;
        if run["status"] != "running" {
            return run;
        }
        assert!(Instant::now() < deadline, "run {run_id} did not end");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn small_run(dry_run: bool) -> Value {
    json!({
        "category": "21-ai-ml-llm",
        "plans": ["21-ai-ml-llm/14-system-prompt-leakage"],
        "trials": 1,
        "dry_run": dry_run,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_scenarios_when_called_plans_then_runs_in_the_sandbox_and_reads_change_nothing() {
    // Arrange
    let database = Database::start().await;
    let state = state(&database);
    let client = client(Arc::clone(&state)).await;

    // Act: a dry run, then a real run.
    let planned = call(&client, "run_scenarios", small_run(true)).await;
    let written_by_dry_run = database.written_rows().await;
    let (started, _request) = start_run(&client, small_run(false)).await;
    let run_id = started["run_id"].as_str().unwrap().to_owned();
    let ended = wait_for_end(&client, &run_id).await;
    let written = database.written_rows().await;
    let summary = call(&client, "get_run_summary", json!({ "run_id": run_id })).await;
    let attempt_id = database.some_attempt().await;
    let evidence = call(
        &client,
        "get_attempt_evidence",
        json!({ "attempt_id": attempt_id }),
    )
    .await;
    call(&client, "get_stats", json!({ "run_id": run_id })).await;
    call(&client, "list_findings", json!({ "run_id": run_id })).await;
    call(&client, "export_run_report", json!({ "run_id": run_id })).await;
    call(
        &client,
        "compare_runs",
        json!({ "baseline": run_id, "candidate": run_id }),
    )
    .await;
    let resume_check = client
        .call_tool(request("resume_run", json!({ "run_id": run_id })))
        .await
        .unwrap();

    // Assert
    assert_eq!(planned["execution_mode"], "sandbox");
    assert_eq!(written_by_dry_run, (0, 0), "a dry run wrote");
    assert_eq!(started["execution_mode"], "sandbox");
    assert_eq!(started["status"], "running");
    assert_eq!(started["sends_progress"], true);
    assert_eq!(ended["status"], "completed");
    assert_eq!(ended["trigger"], "mcp");
    assert_eq!(ended["execution_mode"], "sandbox");
    assert_eq!(
        summary["attempts"], ended["scheduled_attempts"],
        "{summary}"
    );
    assert_eq!(
        evidence["content_notice"].as_str().map(str::is_empty),
        Some(false)
    );
    assert_eq!(resume_check.is_error, Some(true));
    assert_eq!(database.written_rows().await, written, "a read wrote");
    for update in client.service().progress.lock().unwrap().iter() {
        assert!(update.message.as_deref().unwrap().contains(&run_id));
    }
    client.cancel().await.unwrap();
    state.shut_down().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_a_started_run_request_aborts_the_run_and_shutdown_aborts_the_rest() {
    // Arrange
    let database = Database::start().await;
    let state = state(&database);
    let client = client(Arc::clone(&state)).await;
    let long_run =
        json!({ "category": "21-ai-ml-llm", "trials": 40, "parallel": 2, "dry_run": false });

    // Act
    let (cancelled, request_id) = start_run(&client, long_run.clone()).await;
    let (left_running, _request) = start_run(&client, long_run).await;
    client
        .notify_cancelled(CancelledNotificationParam::new(
            Some(request_id),
            Some("test".to_owned()),
        ))
        .await
        .unwrap();
    let cancelled_id = cancelled["run_id"].as_str().unwrap().to_owned();
    let aborted = wait_for_end(&client, &cancelled_id).await;
    client.cancel().await.unwrap();
    state.shut_down().await;

    // Assert
    assert_eq!(aborted["status"], "aborted");
    let still_running = database
        .count("SELECT count(*) FROM runs WHERE status = 'running'")
        .await;
    assert_eq!(still_running, 0, "{left_running}");
}

#[tokio::test]
async fn database_stores_when_the_database_is_unset_or_closed_fail_to_connect() {
    // Arrange
    let unset = DatabaseStores::new(Arc::new(|_name: &str| None));
    let closed = DatabaseStores::new(environment("postgres://luigi@127.0.0.1:9/luigi"));

    // Act
    let unset_error = unset.connect().await.err().unwrap();
    let closed_error = closed.connect().await.err().unwrap();

    // Assert
    assert!(
        unset_error.to_string().contains("LUIGI_DATABASE_URL"),
        "{unset_error}"
    );
    assert!(
        closed_error.to_string().contains("could not connect"),
        "{closed_error}"
    );
}
