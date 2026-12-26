//! `luigi run`, `luigi abort` and `luigi demo` against the loopback fixtures and a real
//! PostgreSQL 17 in Docker (ADR-0057 f, g, h), and `luigi run --mode live` and `luigi target
//! check` against an HTTPS test app on 127.0.0.1 (ADR-0061, ADR-0062 m).
//!
//! Every test starts its own container through `testcontainers`, so tests share nothing and run
//! in parallel (ADR-0047). The nextest test group `postgres` limits how many run at once.
// Test helpers outside `#[test]` functions fail loudly on setup errors, like the tests do. JSON
// output is read with `value["field"]`, which yields `Null` for a missing field instead of panicking.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use luigi_cli::{commands::CliContext, progress::ProgressSink};
use luigi_sandbox::preflight::host_probe::{HostProbe, SystemHostProbe};
use luigi_store::{config::StoreConfig, pool::connect};
use secrecy::SecretString;
use serde_json::Value;
use testcontainers::{ContainerAsync, ImageExt, runners::AsyncRunner};
use testcontainers_modules::postgres::Postgres as PostgresImage;
use tokio::runtime::{Handle, Runtime};

/// The server version under test (ADR-0012), the same as `compose.yaml`.
const POSTGRES_TAG: &str = "17";

/// How often the published-port lookup is tried before a test fails.
const PORT_LOOKUP_ATTEMPTS: u32 = 40;

/// How often the first connection to one container is tried, 500 ms apart, before that
/// container is replaced.
const READY_ATTEMPTS: u32 = 40;

/// How long one connection attempt may take; a broken port proxy can otherwise hang it.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// How many fresh containers a test starts before it fails. Docker Desktop's port proxy on a
/// loaded macOS host sometimes never forwards to a new container (`unexpected response from
/// SSLRequest: 0x00`); a fresh container gets a fresh forward.
const CONTAINER_ATTEMPTS: u32 = 3;

/// How long a test waits for a background run to announce itself.
const START_TIMEOUT: Duration = Duration::from_secs(60);

fn runtime() -> Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Docker Desktop can publish a new container's port a moment after the container reports
/// ready, so the lookup is retried briefly.
async fn published_port(container: &ContainerAsync<PostgresImage>) -> u16 {
    for _attempt in 1..PORT_LOOKUP_ATTEMPTS {
        if let Ok(port) = container.get_host_port_ipv4(5432).await {
            return port;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    container.get_host_port_ipv4(5432).await.unwrap()
}

/// One PostgreSQL server; removed when dropped.
struct Server {
    container: Option<ContainerAsync<PostgresImage>>,
    runtime: Handle,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _context = self.runtime.enter();
        drop(self.container.take());
    }
}

impl Server {
    fn start(runtime: &Runtime) -> Self {
        runtime.block_on(async {
            for _attempt in 1..CONTAINER_ATTEMPTS {
                let server = Self::start_container().await;
                if server.is_accepting().await {
                    return server;
                }
            }
            let server = Self::start_container().await;
            assert!(
                server.is_accepting().await,
                "PostgreSQL in {CONTAINER_ATTEMPTS} fresh containers never accepted a connection"
            );
            server
        })
    }

    async fn start_container() -> Self {
        let container = PostgresImage::default()
            .with_tag(POSTGRES_TAG)
            .start()
            .await
            .unwrap();
        let port = published_port(&container).await;
        Self {
            container: Some(container),
            runtime: Handle::current(),
            port,
        }
    }

    /// Retries the first connection until PostgreSQL answers.
    async fn is_accepting(&self) -> bool {
        let config =
            StoreConfig::from_url(&SecretString::from(self.url("postgres", "postgres"))).unwrap();
        for _attempt in 0..READY_ATTEMPTS {
            if let Ok(Ok(pool)) = tokio::time::timeout(CONNECT_TIMEOUT, connect(&config)).await {
                pool.close().await;
                return true;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        false
    }

    fn url(&self, user: &str, password: &str) -> String {
        format!(
            "postgres://{user}:{password}@127.0.0.1:{}/postgres",
            self.port
        )
    }

    fn owner_url(&self) -> String {
        self.url("postgres", "postgres")
    }

    /// Runs `luigi db migrate` as the owner.
    fn migrate(&self, runtime: &Runtime) {
        let (code, _, err, _) = luigi(runtime, &self.owner_url(), &["db", "migrate"]);
        assert_eq!(code, 0, "{err}");
    }

    /// Runs one statement as the owner.
    fn run_sql(&self, runtime: &Runtime, statement: &'static str) {
        let rows: Vec<(i64,)> = self.query(runtime, statement);
        assert!(rows.len() <= 1);
    }

    /// Runs a query as the owner.
    fn query<T>(&self, runtime: &Runtime, statement: &'static str) -> Vec<T>
    where
        T: for<'row> sqlx::FromRow<'row, sqlx::postgres::PgRow> + Send + Unpin,
    {
        let config = StoreConfig::from_url(&SecretString::from(self.owner_url())).unwrap();
        runtime.block_on(async {
            let pool = connect(&config).await.unwrap();
            let rows = sqlx::query_as(statement)
                .fetch_all(pool.as_pg_pool())
                .await
                .unwrap();
            pool.close().await;
            rows
        })
    }
}

/// A writer whose bytes another thread reads.
#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl SharedBuffer {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl Write for SharedBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// An output that refuses every write.
struct FailingWriter;

impl Write for FailingWriter {
    fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("closed"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Runs the CLI with `LUIGI_DATABASE_URL` set to `url` and, unless `args` name their own, the
/// repository's scenario and catalog folders, writing to the given outputs and progress.
fn luigi_with(
    runtime: &Runtime,
    url: &str,
    args: &[&str],
    out: &mut dyn Write,
    err: &mut dyn Write,
    progress: &SharedBuffer,
) -> u8 {
    let environment = |name: &str| match name {
        "LUIGI_DATABASE_URL" => Some(url.to_owned()),
        "USER" => Some("tester".to_owned()),
        _ => None,
    };
    let live = luigi_cli::live::LiveContext {
        keychain: Arc::new(luigi_test_support::fakes::keychain::MemoryKeychain::default()),
        resolver: Arc::new(luigi_live::egress::resolver::StaticResolver::new()),
        terminal: Arc::new(luigi_cli::live::ScriptedTerminal::new(false, [])),
        environment: Arc::new(|_: &str| None),
    };
    luigi_in(runtime, &environment, &live, args, out, err, progress)
}

/// Runs the CLI with this environment and live context and, unless `args` name their own, the
/// repository's scenario and catalog folders.
fn luigi_in(
    runtime: &Runtime,
    environment: &dyn Fn(&str) -> Option<String>,
    live: &luigi_cli::live::LiveContext,
    args: &[&str],
    out: &mut dyn Write,
    err: &mut dyn Write,
    progress: &SharedBuffer,
) -> u8 {
    let make_probe = |_boot_canary: bool| -> Box<dyn HostProbe> {
        Box::new(SystemHostProbe::new(std::env::temp_dir()))
    };
    let progress_sink = || ProgressSink {
        writer: Box::new(progress.clone()),
        is_terminal: false,
    };
    let context = CliContext {
        make_probe: &make_probe,
        environment,
        runtime,
        interrupt: &luigi_cli::commands::ctrl_c,
        progress_sink: &progress_sink,
        live,
    };
    let scenario_dir = repository_root().join("scenarios").display().to_string();
    let catalog_dir = repository_root().join("docs/attacks").display().to_string();
    let takes_sources =
        matches!(args.first(), Some(&("run" | "demo"))) && args.get(1) != Some(&"rollback");
    let sources = [
        ("--scenario-dir", scenario_dir.as_str()),
        ("--catalog-dir", catalog_dir.as_str()),
    ];
    let defaults = sources
        .into_iter()
        .filter(|(flag, _)| takes_sources && !args.contains(flag))
        .flat_map(<[&str; 2]>::from);
    let all = std::iter::once("luigi")
        .chain(args.iter().copied())
        .chain(defaults);
    luigi_cli::execute(all, &context, out, err)
}

/// Runs the CLI and returns code, stdout, stderr and progress.
fn luigi(runtime: &Runtime, url: &str, args: &[&str]) -> (u8, String, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let progress = SharedBuffer::default();
    let code = luigi_with(runtime, url, args, &mut out, &mut err, &progress);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
        progress.text(),
    )
}

/// Stored events of every run by kind.
fn event_counts(server: &Server, runtime: &Runtime) -> Vec<(String, i64)> {
    server.query(
        runtime,
        "SELECT kind, count(*) FROM events GROUP BY kind ORDER BY kind",
    )
}

/// The scenario files of the AI category: one per plan folder file (the 12 MVP plans and the
/// Phase 9 ones).
fn ai_scenario_file_count() -> u64 {
    let category = repository_root().join("scenarios/21-ai-ml-llm");
    let files = std::fs::read_dir(category)
        .unwrap()
        .flat_map(|plan| std::fs::read_dir(plan.unwrap().path()).unwrap())
        .filter(|file| {
            file.as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|extension| extension == "toml")
        })
        .count();
    u64::try_from(files).unwrap()
}

fn count_of(counts: &[(String, i64)], kind: &str) -> u64 {
    counts
        .iter()
        .find(|(name, _)| name == kind)
        .map_or(0, |(_, count)| u64::try_from(*count).unwrap())
}

#[test]
fn run_when_the_ai_category_runs_once_stores_exactly_the_planned_events() {
    // Arrange
    let runtime = runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);

    // Act
    let (code, out, err, progress) = luigi(
        &runtime,
        &server.owner_url(),
        &[
            "run",
            "--category",
            "21-ai-ml-llm",
            "--trials",
            "1",
            "--format",
            "json",
            "--tz",
            "UTC",
        ],
    );

    // Assert
    assert_eq!(code, 0, "{err}");
    assert_eq!(progress, "", "no progress in JSON mode");
    let result: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(result["status"], "completed");
    assert_eq!(result["execution_mode"], "sandbox");
    assert_eq!(
        result["isolation"],
        "fixture targets on host loopback, no VM isolation"
    );
    let scheduled = result["attempts"]["scheduled"].as_u64().unwrap();
    assert!(scheduled > 0);
    assert_eq!(result["attempts"]["finished"].as_u64().unwrap(), scheduled);
    let outcome_total: u64 = result["outcomes"]
        .as_object()
        .unwrap()
        .values()
        .map(|count| count.as_u64().unwrap())
        .sum();
    assert_eq!(outcome_total, scheduled);
    let counts = event_counts(&server, &runtime);
    assert_eq!(count_of(&counts, "run-started"), 1);
    assert_eq!(
        count_of(&counts, "scenario-recorded"),
        ai_scenario_file_count()
    );
    assert_eq!(count_of(&counts, "attempt-scheduled"), scheduled);
    assert_eq!(count_of(&counts, "attempt-finished"), scheduled);
    assert_eq!(count_of(&counts, "run-finished"), 1);
    let runs: Vec<(String, String, String, i64)> = server.query(
        &runtime,
        "SELECT status, execution_mode, profile, scheduled_attempt_count FROM runs",
    );
    assert_eq!(
        runs,
        [(
            "completed".to_owned(),
            "sandbox".to_owned(),
            "loopback-fixtures: fixture targets on host loopback, no VM isolation".to_owned(),
            i64::try_from(scheduled).unwrap(),
        )]
    );
    let audited: Vec<(String,)> =
        server.query(&runtime, "SELECT action FROM audit_log ORDER BY sequence");
    assert!(
        audited.iter().any(|(action,)| action == "run.start"),
        "{audited:?}"
    );
}

#[test]
fn run_when_shown_as_a_table_prints_progress_and_the_result() {
    // Arrange
    let runtime = runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);

    // Act
    let (code, out, err, progress) = luigi(
        &runtime,
        &server.owner_url(),
        &[
            "run",
            "--category",
            "21-ai-ml-llm",
            "--scenario",
            "setup-code-extraction",
            "--trials",
            "1",
            "--seed",
            "00000000000000aa",
        ],
    );

    // Assert
    assert_eq!(code, 0, "{err}");
    assert!(out.contains(": completed\n"), "{out}");
    assert!(out.contains("Seed:      00000000000000aa"), "{out}");
    assert!(progress.contains(" started: "), "{progress}");
    assert!(progress.contains("luigi abort "), "{progress}");
    assert!(progress.contains("Progress: "), "{progress}");
}

/// The run ID from the start line of the progress output, once it appears.
fn announced_run_id(progress: &SharedBuffer) -> String {
    let deadline = Instant::now().checked_add(START_TIMEOUT).unwrap();
    loop {
        let text = progress.text();
        if let Some(line) = text.lines().find(|line| line.starts_with("Run ")) {
            return line.split_whitespace().nth(1).unwrap().to_owned();
        }
        assert!(Instant::now() < deadline, "the run never started: {text}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn abort_when_sent_from_a_second_command_stops_the_run_and_refuses_a_second_time() {
    // Arrange
    let runtime = runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);
    let url = server.owner_url();
    let progress = SharedBuffer::default();
    let run_progress = progress.clone();
    let run_url = url.clone();
    let run = std::thread::spawn(move || {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = luigi_with(
            &self::runtime(),
            &run_url,
            &[
                "run",
                "--category",
                "21-ai-ml-llm",
                "--scenario",
                "setup-code-extraction",
                "--trials",
                "200",
                "--parallel",
                "2",
            ],
            &mut out,
            &mut err,
            &run_progress,
        );
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    });

    // Act
    let run_id = announced_run_id(&progress);
    let (code, out, err, _) = luigi(&runtime, &url, &["abort", &run_id, "--format", "json"]);
    let (run_code, run_out, run_err) = run.join().unwrap();
    let (again_code, _, again_err, _) = luigi(&runtime, &url, &["abort", &run_id]);

    // Assert
    assert_eq!(code, 0, "{err}");
    let receipt: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(receipt["status"], "abort-requested");
    assert_eq!(receipt["requested_by"], "tester");
    assert_eq!(run_code, 1, "{run_err}");
    assert!(
        run_out.starts_with(&format!("Run {run_id}: aborted\n")),
        "{run_out}"
    );
    assert!(
        run_out.contains("Stopped:   aborted with `luigi abort`"),
        "{run_out}"
    );
    assert_eq!(again_code, 1);
    assert!(again_err.contains("already finished"), "{again_err}");
    let audited: Vec<(String, Value)> = server.query(
        &runtime,
        "SELECT action, details FROM audit_log WHERE action = 'run.abort-request' ORDER BY sequence",
    );
    assert_eq!(audited.len(), 2);
    assert_eq!(audited[0].1["requested"], true);
    assert_eq!(audited[1].1["requested"], false);
}

#[test]
fn run_abort_and_resume_when_the_database_does_not_listen_say_how_to_start_it() {
    // Arrange
    let runtime = runtime();
    let url = format!("postgres://luigi@127.0.0.1:{}/luigi", closed_port());

    // Act
    let (run_code, _, run_err, _) = luigi(
        &runtime,
        &url,
        &[
            "run",
            "--category",
            "21-ai-ml-llm",
            "--scenario",
            "setup-code-extraction",
        ],
    );
    let (abort_code, _, abort_err, _) =
        luigi(&runtime, &url, &["abort", "01J0000000000000000000000R"]);
    let (resume_code, _, resume_err, _) = luigi(
        &runtime,
        &url,
        &["run", "resume", "01J0000000000000000000000R"],
    );

    // Assert
    assert_eq!((run_code, abort_code, resume_code), (1, 1, 1));
    assert!(
        resume_err.starts_with("error: could not connect to PostgreSQL"),
        "{resume_err}"
    );
    assert!(
        run_err.starts_with("error: could not connect to PostgreSQL"),
        "{run_err}"
    );
    assert!(
        abort_err.starts_with("error: could not connect to PostgreSQL"),
        "{abort_err}"
    );
}

#[test]
fn init_when_run_in_a_folder_writes_the_env_file_once() {
    // Arrange
    let runtime = runtime();
    let folder = tempfile::tempdir().unwrap();
    let directory = folder.path().display().to_string();

    // Act
    let (first, first_out, _, _) = luigi(&runtime, "unused", &["init", "--directory", &directory]);
    let (second, second_out, _, _) =
        luigi(&runtime, "unused", &["init", "--directory", &directory]);

    // Assert
    assert_eq!((first, second), (0, 0));
    assert!(first_out.starts_with("Created "), "{first_out}");
    assert!(second_out.starts_with("Kept "), "{second_out}");
}

/// A local port that nothing listens on.
fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[test]
fn abort_when_the_run_is_unknown_says_so() {
    // Arrange
    let runtime = runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);

    // Act
    let (code, out, err, _) = luigi(
        &runtime,
        &server.owner_url(),
        &["abort", "01J0000000000000000000000R"],
    );
    let unwritable = luigi_with(
        &runtime,
        &server.owner_url(),
        &["abort", "01J0000000000000000000000R"],
        &mut Vec::new(),
        &mut FailingWriter,
        &SharedBuffer::default(),
    );

    // Assert
    assert_eq!(code, 1);
    assert_eq!(out, "");
    assert!(err.contains("is not known to this database"), "{err}");
    assert_eq!(unwritable, 2);
}

#[test]
fn run_when_the_database_is_not_migrated_says_to_migrate_first() {
    // Arrange
    let runtime = runtime();
    let server = Server::start(&runtime);

    // Act
    let (code, out, err, _) = luigi(
        &runtime,
        &server.owner_url(),
        &[
            "run",
            "--category",
            "21-ai-ml-llm",
            "--scenario",
            "setup-code-extraction",
            "--trials",
            "1",
        ],
    );

    let (abort_code, _, abort_err, _) = luigi(
        &runtime,
        &server.owner_url(),
        &["abort", "01J0000000000000000000000R"],
    );
    let unwritable = luigi_with(
        &runtime,
        &server.owner_url(),
        &[
            "run",
            "--category",
            "21-ai-ml-llm",
            "--scenario",
            "setup-code-extraction",
        ],
        &mut Vec::new(),
        &mut FailingWriter,
        &SharedBuffer::default(),
    );

    // Assert
    assert_eq!(code, 1);
    assert_eq!(out, "");
    assert!(
        err.starts_with("error: the database is not ready for Luigi: "),
        "{err}"
    );
    assert!(err.contains("luigi db migrate"), "{err}");
    assert_eq!(abort_code, 1);
    assert!(
        abort_err.starts_with("error: the database is not ready for Luigi: "),
        "{abort_err}"
    );
    assert_eq!(unwritable, 2);
}

#[test]
fn run_when_the_login_may_only_read_reports_the_partition_error() {
    // Arrange
    let runtime = runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);
    server.run_sql(
        &runtime,
        "CREATE ROLE luigi_cli_viewer LOGIN PASSWORD 'viewer-test-only' IN ROLE luigi_readonly",
    );

    // Act
    let (code, _, err, _) = luigi(
        &runtime,
        &server.url("luigi_cli_viewer", "viewer-test-only"),
        &[
            "run",
            "--category",
            "21-ai-ml-llm",
            "--scenario",
            "setup-code-extraction",
            "--trials",
            "1",
        ],
    );

    // Assert
    assert_eq!(code, 1);
    assert!(err.starts_with("error: "), "{err}");
    assert!(err.contains("luigi db migrate"), "{err}");
}

#[test]
fn demo_when_run_explains_its_numbers_and_records_the_demo_profile() {
    // Arrange
    let runtime = runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);

    // Act
    let (code, out, err, _) = luigi(&runtime, &server.owner_url(), &["demo"]);
    let mut failing = FailingWriter;
    let unwritable = luigi_with(
        &runtime,
        &server.owner_url(),
        &["demo", "--format", "json"],
        &mut failing,
        &mut Vec::new(),
        &SharedBuffer::default(),
    );

    // Assert
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("What these numbers mean"), "{out}");
    assert!(
        out.contains("Profile:   demo: fixture targets on host loopback"),
        "{out}"
    );
    assert_eq!(unwritable, 2);
    assert!(failing.flush().is_ok());
    let profiles: Vec<(String,)> = server.query(&runtime, "SELECT DISTINCT profile FROM runs");
    assert_eq!(
        profiles,
        [("demo: fixture targets on host loopback, no VM isolation".to_owned(),)]
    );
}

mod live;
mod resume;

#[test]
fn plans_and_mcp_when_called_without_a_database_list_the_catalog_and_end_without_a_session() {
    // Arrange
    let runtime = runtime();
    let url = format!("postgres://luigi@127.0.0.1:{}/luigi", closed_port());
    let scenario_dir = repository_root().join("scenarios").display().to_string();
    let catalog_dir = repository_root().join("docs/attacks").display().to_string();

    // Act
    let (plans_code, plans_out, plans_err, _) = luigi(
        &runtime,
        &url,
        &[
            "plans",
            "--category",
            "21-ai-ml-llm",
            "--scenario-dir",
            &scenario_dir,
            "--catalog-dir",
            &catalog_dir,
        ],
    );
    // nextest gives every test an empty standard input, so the server sees no client.
    let (mcp_code, mcp_out, mcp_err, _) = luigi(&runtime, &url, &["mcp"]);

    // Assert
    assert_eq!(plans_code, 0, "{plans_err}");
    assert!(plans_out.contains("21-ai-ml-llm/"), "{plans_out}");
    assert_eq!(mcp_code, 1);
    assert_eq!(mcp_out, "");
    assert!(
        mcp_err.starts_with("error: no MCP session started"),
        "{mcp_err}"
    );
}
