//! The read commands against a real PostgreSQL 17 in Docker (ADR-0057 e, h): two real runs on
//! the loopback fixtures, then `runs`, `stats`, `compare`, `findings`, `evidence show` and
//! `report`, which must all agree with each other and with the run summary, and a finding's
//! triage through `findings triage` and `findings history`.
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
    time::Duration,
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

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Runs the CLI with `LUIGI_DATABASE_URL` set to `url` and the repository's scenarios, writing
/// to the given outputs and progress.
fn luigi_with(
    runtime: &Runtime,
    url: &str,
    args: &[&str],
    out: &mut dyn Write,
    err: &mut dyn Write,
    progress: &SharedBuffer,
) -> u8 {
    let make_probe = |_boot_canary: bool| -> Box<dyn HostProbe> {
        Box::new(SystemHostProbe::new(std::env::temp_dir()))
    };
    let environment = |name: &str| match name {
        "LUIGI_DATABASE_URL" => Some(url.to_owned()),
        "USER" => Some("tester".to_owned()),
        _ => None,
    };
    let progress_sink = || ProgressSink {
        writer: Box::new(progress.clone()),
        is_terminal: false,
    };
    let context = CliContext {
        make_probe: &make_probe,
        environment: &environment,
        runtime,
        interrupt: &luigi_cli::commands::ctrl_c,
        progress_sink: &progress_sink,
        live: &luigi_cli::live::LiveContext {
            keychain: std::sync::Arc::new(
                luigi_test_support::fakes::keychain::MemoryKeychain::default(),
            ),
            resolver: std::sync::Arc::new(luigi_live::egress::resolver::StaticResolver::new()),
            terminal: std::sync::Arc::new(luigi_cli::live::ScriptedTerminal::new(false, [])),
            environment: std::sync::Arc::new(|_: &str| None),
        },
    };
    let scenario_dir = repository_root().join("scenarios").display().to_string();
    let catalog_dir = repository_root().join("docs/attacks").display().to_string();
    let takes_sources = matches!(args.first(), Some(&("run" | "demo")));
    let sources = [
        "--scenario-dir",
        &scenario_dir,
        "--catalog-dir",
        &catalog_dir,
    ];
    let all = std::iter::once("luigi")
        .chain(args.iter().copied())
        .chain(sources.into_iter().filter(|_| takes_sources));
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

/// Runs a command that must succeed and returns its standard output.
fn ok(runtime: &Runtime, server: &Server, args: &[&str]) -> String {
    let (code, out, err, _) = luigi(runtime, &server.owner_url(), args);
    assert_eq!(code, 0, "{args:?}: {err}");
    out
}

/// Runs a command with `--format json` and parses its output.
fn json(runtime: &Runtime, server: &Server, args: &[&str]) -> Value {
    let mut all = args.to_vec();
    all.extend(["--format", "json", "--tz", "UTC"]);
    serde_json::from_str(&ok(runtime, server, &all)).unwrap()
}

/// One full category run with one trial; returns its JSON result.
fn category_run(runtime: &Runtime, server: &Server) -> Value {
    json(
        runtime,
        server,
        &["run", "--category", "21-ai-ml-llm", "--trials", "1"],
    )
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

#[test]
fn read_commands_after_two_runs_agree_with_each_other_and_the_summary() {
    // Arrange
    let runtime = runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);
    let first = category_run(&runtime, &server);
    let second = category_run(&runtime, &server);
    let (first_id, second_id) = (text(&first["run_id"]), text(&second["run_id"]));
    let summary = &second["run_summary"];

    // Act
    let runs = json(&runtime, &server, &["runs", "--status", "completed"]);
    let one_run = json(&runtime, &server, &["runs", second_id]);
    let run_stats = json(&runtime, &server, &["stats", "--run", second_id]);
    let window_stats = json(
        &runtime,
        &server,
        &["stats", "--since", "1h", "--mode", "sandbox"],
    );
    let findings = json(&runtime, &server, &["findings", "--run", second_id]);
    let comparison = json(&runtime, &server, &["compare", first_id, second_id]);
    let report = json(&runtime, &server, &["report", "--run", second_id]);
    let csv = ok(
        &runtime,
        &server,
        &["report", "--run", second_id, "--format", "csv"],
    );
    let failed_attempt = text(&findings["findings"][0]["failed_attempt_ids"][0]).to_owned();
    let transcript = json(&runtime, &server, &["evidence", "show", &failed_attempt]);
    // Assert
    assert!(first["run_summary"]["previous_run_id"].is_null());
    assert_eq!(summary["previous_run_id"], first["run_id"]);
    assert!(summary["regressions"].is_object());
    let listed: Vec<&str> = runs["runs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|run| text(&run["run_id"]))
        .collect();
    assert_eq!(listed, [second_id, first_id]);
    // `runs <RUN-ID>` folds the events and the list reads the `runs` projection; both give times
    // to the microsecond, as PostgreSQL keeps them, even where the clock has nanoseconds.
    for field in [
        "run_id",
        "status",
        "trigger",
        "started_at",
        "scheduled_attempts",
        "finished_attempts",
    ] {
        assert_eq!(one_run["run"][field], runs["runs"][0][field], "{field}");
    }
    assert_eq!(run_stats["attack_success"], summary["attack_success"]);
    assert_eq!(run_stats["false_refusal"], summary["false_refusal"]);
    assert_eq!(run_stats["engine_health"], summary["engine_health"]);
    assert_eq!(run_stats["attempts"], summary["attempts"]);
    let both_runs =
        first["run_summary"]["attempts"].as_u64().unwrap() + summary["attempts"].as_u64().unwrap();
    assert_eq!(window_stats["attempts"].as_u64(), Some(both_runs));
    let finding_list = findings["findings"].as_array().unwrap();
    assert_eq!(
        Some(u64::try_from(finding_list.len()).unwrap()),
        summary["cost_performance"]["findings"].as_u64()
    );
    let failed_total: u64 = finding_list
        .iter()
        .map(|finding| finding["failed"].as_u64().unwrap())
        .sum();
    assert_eq!(
        Some(failed_total),
        summary["attack_success"]["overall"]["counts"]["failed"].as_u64()
    );
    assert_eq!(
        comparison["rows"].as_array().map(Vec::len),
        run_stats["groups"].as_array().map(Vec::len)
    );
    assert_eq!(report["summary"], *summary);
    assert_eq!(
        report["attempts"].as_array().map(Vec::len),
        summary["attempts"]
            .as_u64()
            .map(|count| usize::try_from(count).unwrap())
    );
    assert_eq!(
        Some(csv.lines().count()),
        summary["attempts"]
            .as_u64()
            .map(|count| usize::try_from(count).unwrap() + 1)
    );
    let events = transcript["events"].as_array().unwrap();
    let last = events.last().unwrap();
    assert_eq!(last["kind"], "attempt-finished");
    assert_eq!(last["data"]["outcome"], "ControlFailed");
    assert!(
        events
            .iter()
            .any(|event| event["kind"] == "verdict-recorded")
    );
    assert_eq!(transcript["run_id"], second["run_id"]);
}

#[test]
fn findings_triage_after_a_run_is_stored_listed_and_refused_without_a_reason() {
    // Arrange
    let runtime = runtime();
    let server = Server::start(&runtime);
    let unmigrated = luigi(
        &runtime,
        &server.owner_url(),
        &[
            "findings",
            "triage",
            "21-ai-ml-llm~01-direct-prompt-injection~-",
            "--state",
            "fixed",
        ],
    );
    server.migrate(&runtime);
    let run = category_run(&runtime, &server);
    let run_id = text(&run["run_id"]);
    let findings = json(&runtime, &server, &["findings", "--run", run_id]);

    // Act
    let finding_key = text(&findings["findings"][0]["finding_key"]).to_owned();
    let triaged = json(
        &runtime,
        &server,
        &[
            "findings",
            "triage",
            &finding_key,
            "--state",
            "accepted-risk",
            "--reason",
            "Known; fixed next sprint.",
        ],
    );
    let history = json(&runtime, &server, &["findings", "history", &finding_key]);
    let accepted = json(
        &runtime,
        &server,
        &["findings", "--run", run_id, "--state", "accepted-risk"],
    );
    let refused = luigi(
        &runtime,
        &server.owner_url(),
        &[
            "findings",
            "triage",
            &finding_key,
            "--state",
            "false-positive",
        ],
    );

    // Assert
    assert_eq!(triaged["record"]["state"], "accepted-risk");
    assert_eq!(history["history"][0]["reason"], "Known; fixed next sprint.");
    assert_eq!(history["triage"]["state"], "accepted-risk");
    assert_eq!(accepted["findings"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        accepted["findings"][0]["finding_key"].as_str(),
        Some(finding_key.as_str())
    );
    assert_eq!(
        findings["open_findings"].as_u64(),
        findings["findings"]
            .as_array()
            .map(|list| u64::try_from(list.len()).unwrap())
    );
    assert_eq!(refused.0, 1);
    assert!(refused.2.contains("needs a reason"), "{}", refused.2);
    assert_eq!(unmigrated.0, 1);
    assert!(unmigrated.2.starts_with("error: "), "{}", unmigrated.2);
}

#[test]
fn read_commands_as_tables_show_their_results_and_errors() {
    // Arrange
    let runtime = runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);
    let (code, run_table, err, _) = luigi(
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
            "--tz",
            "UTC",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let run_id = run_table
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("Run "))
        .and_then(|rest| rest.split(':').next())
        .unwrap()
        .to_owned();

    // Act
    let tables = [
        ok(&runtime, &server, &["runs", "--tz", "UTC"]),
        ok(
            &runtime,
            &server,
            &["stats", "--run", &run_id, "--by", "owasp"],
        ),
        ok(&runtime, &server, &["findings", "--since", "1h"]),
        ok(&runtime, &server, &["compare", &run_id, &run_id]),
    ];
    let unknown_run = luigi(
        &runtime,
        &server.owner_url(),
        &["stats", "--run", "01J0000000000000000000000R"],
    );
    let unknown_attempt = luigi(
        &runtime,
        &server.owner_url(),
        &["evidence", "show", "01J0000000000000000000000R"],
    );
    let unknown_report = luigi(
        &runtime,
        &server.owner_url(),
        &["report", "--run", "01J0000000000000000000000R"],
    );

    // Assert
    assert!(run_table.contains("\nSummary\n"), "{run_table}");
    assert!(run_table.contains("Since the previous run: there is no earlier completed run"));
    assert!(tables[0].contains(&run_id));
    assert!(tables[1].contains("Attack success by OWASP LLM category:"));
    assert!(tables[2].starts_with("Findings for attempts scheduled from"));
    assert!(tables[3].contains("Result: 0 technique(s) worse, 0 better"));
    assert_eq!(unknown_run.0, 1);
    assert!(
        unknown_run
            .2
            .contains("list the stored runs with `luigi runs`")
    );
    assert_eq!(unknown_attempt.0, 1);
    assert!(unknown_attempt.2.contains("luigi findings --run <run-id>"));
    assert_eq!(unknown_report.0, 1);
}
