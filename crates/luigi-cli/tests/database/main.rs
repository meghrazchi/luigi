//! `luigi db migrate` and the `database` check of `luigi doctor` against a real PostgreSQL 17
//! in Docker (ADR-0012, ADR-0053).
//!
//! Every test starts its own container through `testcontainers`, so tests share nothing and run
//! in parallel (ADR-0047). The nextest test group `postgres` limits how many run at once.
// Test helpers outside `#[test]` functions fail loudly on setup errors, like the tests do. JSON
// output is read with `value["field"]`, which yields `Null` for a missing field instead of panicking.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::{io::Write, net::TcpListener};

use luigi_cli::commands::CliContext;
use luigi_sandbox::preflight::host_probe::{HostProbe, SystemHostProbe};
use luigi_store::{config::StoreConfig, pool::connect, schema::known_migration_versions};
use secrecy::SecretString;
use serde_json::Value;
use testcontainers::{ContainerAsync, ImageExt, runners::AsyncRunner};
use testcontainers_modules::postgres::Postgres as PostgresImage;
use tokio::runtime::{Handle, Runtime};

/// The server version under test (ADR-0012), the same as `compose.yaml`.
const POSTGRES_TAG: &str = "17";

/// A login role without any grant on Luigi's tables.
const READER_LOGIN: &str = "luigi_cli_reader";
const READER_PASSWORD: &str = "reader-test-only";

fn runtime() -> Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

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

/// Docker Desktop can publish a new container's port a moment after the container reports
/// ready, most often when many containers start at once. The lookup is retried briefly so
/// that race does not fail the test.
async fn published_port(container: &ContainerAsync<PostgresImage>) -> u16 {
    for _attempt in 1..PORT_LOOKUP_ATTEMPTS {
        if let Ok(port) = container.get_host_port_ipv4(5432).await {
            return port;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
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
        // The container removes itself asynchronously, so it needs a runtime context.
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

    /// Docker Desktop's port proxy can accept connections a moment before PostgreSQL does, so
    /// the first connection is retried until the server answers, before any test uses it.
    async fn is_accepting(&self) -> bool {
        let config = StoreConfig::from_url(&SecretString::from(self.superuser_url())).unwrap();
        for _attempt in 0..READY_ATTEMPTS {
            if let Ok(Ok(pool)) = tokio::time::timeout(CONNECT_TIMEOUT, connect(&config)).await {
                pool.close().await;
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        false
    }

    fn url(&self, user: &str, password: &str) -> String {
        format!(
            "postgres://{user}:{password}@127.0.0.1:{}/postgres",
            self.port
        )
    }

    fn superuser_url(&self) -> String {
        self.url("postgres", "postgres")
    }

    fn run_sql(&self, runtime: &Runtime, statement: &'static str) {
        let config = StoreConfig::from_url(&SecretString::from(self.superuser_url())).unwrap();
        runtime.block_on(async {
            let pool = connect(&config).await.unwrap();
            sqlx::query(statement)
                .execute(pool.as_pg_pool())
                .await
                .unwrap();
            pool.close().await;
        });
    }
}

/// Runs the CLI with `LUIGI_DATABASE_URL` set to `url` and returns code, stdout and stderr.
fn luigi(runtime: &Runtime, url: &str, args: &[&str]) -> (u8, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = luigi_with(runtime, Some(url), args, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// Runs the CLI with `LUIGI_DATABASE_URL` set to `url`, or unset, writing to the given outputs.
fn luigi_with(
    runtime: &Runtime,
    url: Option<&str>,
    args: &[&str],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    let data_directory = std::env::temp_dir();
    let make_probe = move |boot_canary: bool| -> Box<dyn HostProbe> {
        Box::new(SystemHostProbe::new(data_directory.clone()).with_boot_canary(boot_canary))
    };
    let environment = |name: &str| {
        (name == "LUIGI_DATABASE_URL")
            .then_some(url)
            .flatten()
            .map(str::to_owned)
    };
    let context = CliContext {
        make_probe: &make_probe,
        environment: &environment,
        runtime,
        interrupt: &luigi_cli::commands::ctrl_c,
        progress_sink: &luigi_cli::progress::ProgressSink::stderr,
        live: &luigi_cli::live::LiveContext {
            keychain: std::sync::Arc::new(
                luigi_test_support::fakes::keychain::MemoryKeychain::default(),
            ),
            resolver: std::sync::Arc::new(luigi_live::egress::resolver::StaticResolver::new()),
            terminal: std::sync::Arc::new(luigi_cli::live::ScriptedTerminal::new(false, [])),
            environment: std::sync::Arc::new(|_: &str| None),
        },
    };
    luigi_cli::execute(args.iter().copied(), &context, out, err)
}

/// An output that refuses every write.
struct FailingWriter;

impl Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("closed"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The `database` check from `luigi doctor --format json`.
fn database_check(runtime: &Runtime, url: &str) -> Value {
    let (_, out, _) = luigi(runtime, url, &["luigi", "doctor", "--format", "json"]);
    let report: Value = serde_json::from_str(&out).unwrap();
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "database")
        .cloned()
        .unwrap()
}

/// A local port that nothing listens on.
fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[test]
fn db_migrate_on_a_fresh_database_applies_everything_once_and_doctor_then_passes() {
    // Arrange
    let runtime = runtime();
    let server = Server::start(&runtime);
    let url = server.superuser_url();
    let known: Vec<Value> = known_migration_versions()
        .into_iter()
        .map(Value::from)
        .collect();

    // Act
    let before = database_check(&runtime, &url);
    let (first_code, first_out, first_err) = luigi(&runtime, &url, &["luigi", "db", "migrate"]);
    let (second_code, second_out, _) = luigi(
        &runtime,
        &url,
        &["luigi", "db", "migrate", "--format", "json"],
    );
    let after = database_check(&runtime, &url);
    let mut unwritable_err = Vec::new();
    let unwritable_code = luigi_with(
        &runtime,
        Some(&url),
        &["luigi", "db", "migrate"],
        &mut FailingWriter,
        &mut unwritable_err,
    );
    assert!(FailingWriter.flush().is_ok());

    // Assert
    assert_eq!(before["status"], "fail");
    assert!(
        before["fix"]
            .as_str()
            .unwrap()
            .contains("run `luigi db migrate`")
    );
    assert_eq!(first_code, 0, "{first_err}");
    assert!(first_out.starts_with(&format!(
        "Luigi database: 127.0.0.1:{}/postgres\n\nApplied {} migrations:\n",
        server.port,
        known.len()
    )));
    assert!(!first_out.contains("postgres:postgres"));
    assert_eq!(second_code, 0);
    let second: Value = serde_json::from_str(&second_out).unwrap();
    assert_eq!(second["is_up_to_date_already"], true);
    assert_eq!(second["newly_applied"], Value::Array(Vec::new()));
    assert_eq!(second["latest_applied"], *known.last().unwrap());
    assert_eq!(after["status"], "pass", "{after}");
    assert_eq!(unwritable_code, 2);
    assert!(
        String::from_utf8(unwritable_err)
            .unwrap()
            .starts_with("error: failed to write output")
    );
    assert!(
        after["summary"]
            .as_str()
            .unwrap()
            .starts_with("PostgreSQL 17.")
    );
}

#[test]
fn doctor_when_the_role_cannot_read_the_schema_fails_with_the_read_error() {
    // Arrange
    let runtime = runtime();
    let server = Server::start(&runtime);
    let (code, _, err) = luigi(
        &runtime,
        &server.superuser_url(),
        &["luigi", "db", "migrate"],
    );
    assert_eq!(code, 0, "{err}");
    server.run_sql(
        &runtime,
        "CREATE ROLE luigi_cli_reader LOGIN PASSWORD 'reader-test-only'",
    );

    // Act
    let check = database_check(&runtime, &server.url(READER_LOGIN, READER_PASSWORD));

    // Assert
    assert_eq!(check["status"], "fail");
    assert_eq!(
        check["summary"],
        format!(
            "cannot read the database state at 127.0.0.1:{}/postgres",
            server.port
        )
    );
    assert!(check["fix"].as_str().unwrap().contains("failed"));
    assert!(!check.to_string().contains(READER_PASSWORD));
}

#[test]
fn doctor_and_db_migrate_when_the_server_is_unreachable_say_how_to_start_it() {
    // Arrange
    let runtime = runtime();
    let port = closed_port();
    let url = format!("postgres://luigi:secret-test-only@127.0.0.1:{port}/luigi");

    // Act
    let check = database_check(&runtime, &url);
    let (code, out, err) = luigi(&runtime, &url, &["luigi", "db", "migrate"]);
    let mut out_of_reach = Vec::new();
    let unwritable_code = luigi_with(
        &runtime,
        Some(&url),
        &["luigi", "db", "migrate"],
        &mut out_of_reach,
        &mut FailingWriter,
    );

    // Assert
    assert_eq!(check["status"], "fail");
    assert_eq!(
        check["summary"],
        format!("cannot connect to PostgreSQL at 127.0.0.1:{port}/luigi")
    );
    assert!(
        check["fix"]
            .as_str()
            .unwrap()
            .contains("docker compose up -d postgres")
    );
    assert_eq!(code, 1);
    assert_eq!(out, "");
    assert!(err.starts_with(&format!(
        "error: could not connect to PostgreSQL at 127.0.0.1:{port}"
    )));
    assert!(!err.contains("secret-test-only"));
    assert!(!check.to_string().contains("secret-test-only"));
    assert_eq!(unwritable_code, 2);
    assert_eq!(out_of_reach, Vec::<u8>::new());
}

#[test]
fn doctor_when_the_database_is_unset_or_invalid_warns_or_fails_without_connecting() {
    // Arrange
    let runtime = runtime();
    let (mut out, mut err) = (Vec::new(), Vec::new());

    // Act
    let code = luigi_with(
        &runtime,
        None,
        &["luigi", "doctor", "--format", "json"],
        &mut out,
        &mut err,
    );
    let invalid = database_check(&runtime, "not a url");

    // Assert
    let report: Value = serde_json::from_slice(&out).unwrap();
    let unset = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["id"] == "database")
        .cloned()
        .unwrap();
    assert!(code <= 1);
    assert_eq!(unset["status"], "warn");
    assert_eq!(invalid["status"], "fail");
    assert_eq!(invalid["summary"], "the database settings are invalid");
}
