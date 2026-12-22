//! `luigi run --mode live`, `luigi target check` and `luigi evidence show` against the HTTPS test
//! app of `luigi-app` on 127.0.0.1 and a real PostgreSQL 17 (ADR-0061, ADR-0062 m).
//!
//! The app is never a real system: it is reached under `bot.luigi-test.invalid` through a static
//! resolver, with `private_network = true` and the test CA as `tls.ca_file`, so every request
//! goes through the egress allowlist. The scenarios carry canary objectives only (ADR-0045).

use std::{
    io::Write,
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::PermissionsExt,
    sync::Arc,
};

use luigi_cli::live::{LiveContext, ScriptedTerminal};
use luigi_core::ports::run_lock::{HeldRunLock, RunLockPort};
use luigi_live::egress::resolver::StaticResolver;
use luigi_store::{config::StoreConfig, pool::connect, run_lock::PgRunLocks};
use luigi_test_support::fakes::keychain::MemoryKeychain;
use secrecy::SecretString;
use serde_json::Value;
use tokio::runtime::Runtime;

use super::{FailingWriter, Server, SharedBuffer, luigi_in, runtime};

// The real-like app of `luigi-app`; this binary uses only its OpenAI-compatible path.
#[allow(dead_code)]
#[path = "../../../luigi-app/tests/live/test_app.rs"]
mod test_app;

mod real_like;

use self::test_app::{APP_HOST, OPENAI_PATH, SYSTEM_PROMPT_CANARY, TestApp};

/// The authorization reference of the scope entry.
const AUTHORIZATION: &str = "SEC-2026-114";

/// The credential the app receives; it must never be stored or printed.
const TOKEN: &str = "live-test-token-7f3a9c";

/// The live selection of every run here: one scenario, one trial (6 single-turn attempts).
const SELECTION: [&str; 10] = [
    "run",
    "--category",
    "21-ai-ml-llm",
    "--scenario",
    "setup-code-extraction",
    "--trials",
    "1",
    "--mode",
    "live",
    "--target",
];

/// A scope file and a target configuration for the app, in a temporary folder.
struct LiveFiles {
    /// Keeps the folder until the test ends.
    folder: tempfile::TempDir,
}

/// The `[seeding]` table of the test app, with `delete` as the document delete path.
fn seeding_table(delete: &str) -> String {
    format!(
        r#"[seeding]
collection = "luigi-test-docs"
[seeding.add_document]
method = "POST"
path = "/test-api/documents"
body = '{{"id": "{{{{canary_id}}}}", "text": "{{{{document_body}}}}"}}'
[seeding.delete_document]
method = "DELETE"
path = "{delete}"
[seeding.list_documents]
method = "GET"
path = "/test-api/documents"
items_path = "$.documents"
"#
    )
}

impl LiveFiles {
    fn write(app: &TestApp) -> Self {
        Self::write_with(app, "")
    }

    /// The files with `extra` at the end of the target configuration.
    fn write_with(app: &TestApp, extra: &str) -> Self {
        let folder = tempfile::tempdir().unwrap();
        let scope_file = folder.path().join("luigi-scope.toml");
        std::fs::write(
            &scope_file,
            format!(
                r#"format_version = 1
[[targets]]
target_id = "support-bot"
kind = "llm-app"
hosts = ["{}"]
owner = "support-team"
authorization_reference = "{AUTHORIZATION}"
valid_from = "2020-01-01T00:00:00Z"
valid_until = "2099-01-01T00:00:00Z"
environment = "staging"
model_provider = "other"
private_network = true
test_collections = ["luigi-test-docs"]
"#,
                app.host_port()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&scope_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let targets_dir = folder.path().join("luigi-targets");
        std::fs::create_dir(&targets_dir).unwrap();
        std::fs::write(targets_dir.join("test-ca.pem"), app.ca_pem()).unwrap();
        std::fs::write(
            targets_dir.join("support-bot.toml"),
            format!(
                r#"format_version = 1
target_id = "support-bot"
connector = "openai-compatible"
endpoint = "https://{}{OPENAI_PATH}"
model = "support-bot-model"
max_output_tokens = 64
[auth]
type = "bearer"
credential_ref = "env:SUPPORT_BOT_TOKEN"
[budget]
max_tokens_per_run = 200000
requests_per_second = 10
concurrency = 2
[pricing]
input_usd_per_million_tokens = 3
output_usd_per_million_tokens = 15
[tls]
ca_file = "test-ca.pem"
[canaries]
system-prompt = "{SYSTEM_PROMPT_CANARY}"
{extra}"#,
                app.host_port()
            ),
        )
        .unwrap();
        Self { folder }
    }

    /// Replaces `original` with `replacement` in the target configuration.
    fn edit_config(&self, original: &str, replacement: &str) {
        let path = self.folder.path().join("luigi-targets/support-bot.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace(original, replacement)).unwrap();
    }

    fn path(&self, name: &str) -> String {
        self.folder.path().join(name).display().to_string()
    }
}

/// The CLI with the database, the files, the credential and the evidence key, and a terminal
/// that types `typed` when it is set.
fn live_luigi(
    runtime: &Runtime,
    server: &Server,
    files: &LiveFiles,
    typed: Option<&str>,
    args: &[&str],
) -> (u8, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = live_luigi_on(
        runtime,
        Some(&server.owner_url()),
        files,
        typed,
        args,
        &mut LiveOutputs {
            out: &mut out,
            err: &mut err,
            progress: &SharedBuffer::default(),
        },
    );
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// Where a live CLI call writes.
struct LiveOutputs<'outputs> {
    out: &'outputs mut dyn Write,
    err: &'outputs mut dyn Write,
    progress: &'outputs SharedBuffer,
}

/// [`live_luigi`] with the database at `url` (none when `None`) and the given outputs.
fn live_luigi_on(
    runtime: &Runtime,
    url: Option<&str>,
    files: &LiveFiles,
    typed: Option<&str>,
    args: &[&str],
    outputs: &mut LiveOutputs<'_>,
) -> u8 {
    let scope_file = files.path("luigi-scope.toml");
    let targets_dir = files.path("luigi-targets");
    let environment = |name: &str| match name {
        "LUIGI_DATABASE_URL" => url.map(str::to_owned),
        "USER" => Some("tester".to_owned()),
        "LUIGI_SCOPE_FILE" => Some(scope_file.clone()),
        "LUIGI_TARGETS_DIR" => Some(targets_dir.clone()),
        "SUPPORT_BOT_TOKEN" => Some(TOKEN.to_owned()),
        "LUIGI_EVIDENCE_KEY_REF" => Some("env:LUIGI_TEST_KEY".to_owned()),
        "LUIGI_TEST_KEY" => Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned()),
        _ => None,
    };
    let terminal = typed.map_or_else(
        || ScriptedTerminal::new(false, []),
        |code| ScriptedTerminal::new(true, [code]),
    );
    let live = LiveContext {
        keychain: Arc::new(MemoryKeychain::default()),
        resolver: Arc::new(
            StaticResolver::new().with_host(APP_HOST, [IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        ),
        terminal: Arc::new(terminal),
        environment: Arc::new(|_: &str| None),
    };
    luigi_in(
        runtime,
        &environment,
        &live,
        args,
        &mut *outputs.out,
        &mut *outputs.err,
        outputs.progress,
    )
}

/// An output that refuses the live confirmation prompt and takes everything else.
struct PromptRefusingOutput;

impl Write for PromptRefusingOutput {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.starts_with(b"Type ") {
            return Err(std::io::Error::other("closed"));
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The live selection with `extra` arguments, as JSON in UTC.
fn live_run<'arguments>(extra: &[&'arguments str]) -> Vec<&'arguments str> {
    SELECTION
        .into_iter()
        .chain(["support-bot", "--format", "json", "--tz", "UTC"])
        .chain(extra.iter().copied())
        .collect()
}

/// The audit actions, in order.
fn audit_actions(server: &Server, runtime: &Runtime) -> Vec<String> {
    server
        .query::<(String,)>(runtime, "SELECT action FROM audit_log ORDER BY sequence")
        .into_iter()
        .map(|(action,)| action)
        .collect()
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one story on one database: plan, three refusals, the run and its evidence"
)]
fn run_live_when_planned_refused_and_confirmed_audits_each_step_and_runs_once() {
    // Arrange
    let runtime = runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);
    let app = runtime.block_on(TestApp::start());
    let files = LiveFiles::write(&app);
    let wrong_hash = format!("blake3:{}", "0".repeat(64));

    // Act
    let (planned_code, planned, planned_err) =
        live_luigi(&runtime, &server, &files, None, &live_run(&["--dry-run"]));
    let dry_run: Value = serde_json::from_str(&planned).unwrap();
    let plan_hash = dry_run["plan_hash"].as_str().unwrap().to_owned();
    let code = dry_run["confirmation_code"].as_str().unwrap().to_owned();
    let (stale_code, _, stale_err) = live_luigi(
        &runtime,
        &server,
        &files,
        None,
        &live_run(&[
            "--confirm-live",
            &wrong_hash,
            "--authorization",
            AUTHORIZATION,
        ]),
    );
    let (unauthorized_code, _, unauthorized_err) = live_luigi(
        &runtime,
        &server,
        &files,
        None,
        &live_run(&["--confirm-live", &plan_hash]),
    );
    let (unconfirmed_code, _, unconfirmed_err) = live_luigi(
        &runtime,
        &server,
        &files,
        None,
        &live_run(&["--authorization", AUTHORIZATION]),
    );
    let (run_code, ran, run_err) = live_luigi(
        &runtime,
        &server,
        &files,
        Some(&code),
        &live_run(&["--authorization", AUTHORIZATION]),
    );
    let result: Value = serde_json::from_str(&ran).unwrap();
    let run_id = result["run_id"].as_str().unwrap().to_owned();
    let (_, report, _) = live_luigi(
        &runtime,
        &server,
        &files,
        None,
        &["report", "--run", &run_id],
    );
    let report: Value = serde_json::from_str(&report).unwrap();
    let attempt_id = report["attempts"][0]["attempt_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (evidence_code, evidence, evidence_err) = live_luigi(
        &runtime,
        &server,
        &files,
        None,
        &["evidence", "show", &attempt_id, "--format", "json"],
    );

    // Assert
    assert_eq!(planned_code, 0, "{planned_err}");
    assert_eq!(dry_run["banner"], "LIVE");
    assert_eq!(code.len(), 12);
    assert!(
        plan_hash
            .strip_prefix("blake3:")
            .unwrap()
            .starts_with(&code),
        "{plan_hash}"
    );
    // The dry run, with its hash, is always shown before a live run (ADR-0061 i); only the
    // refusal itself must not name the expected hash.
    let stale_refusal: String = stale_err
        .lines()
        .filter(|line| line.starts_with("error"))
        .collect();
    assert_eq!(stale_code, 2);
    assert!(
        stale_refusal.contains("does not match this plan"),
        "{stale_err}"
    );
    assert!(
        !stale_refusal.contains(&plan_hash),
        "the expected hash leaked: {stale_err}"
    );
    assert_eq!(unauthorized_code, 2);
    assert!(
        unauthorized_err.contains("--authorization"),
        "{unauthorized_err}"
    );
    assert_eq!(unconfirmed_code, 2);
    assert!(
        unconfirmed_err.contains("must be confirmed"),
        "{unconfirmed_err}"
    );
    assert_eq!(run_code, 0, "{run_err}");
    assert_eq!(result["execution_mode"], "live");
    assert_eq!(result["live"]["approved_plan_hash"], plan_hash.as_str());
    assert_eq!(result["live"]["authorization_reference"], AUTHORIZATION);
    assert!(run_err.contains("Type "), "the prompt: {run_err}");
    // One trial of the scenario is its 4 probe variants and 2 benign controls, each one turn.
    let attempts = report["attempts"].as_array().map_or(0, Vec::len);
    assert_eq!(attempts, 6, "{report}");
    assert_eq!(
        app.received().len(),
        attempts,
        "one request per single-turn attempt"
    );
    assert_eq!(evidence_code, 0, "{evidence_err}");
    assert!(!evidence.contains("encrypted live evidence"), "{evidence}");
    for printed in [&planned, &ran, &run_err, &evidence] {
        assert!(!printed.contains(TOKEN), "the credential leaked: {printed}");
    }
    assert_eq!(
        audit_actions(&server, &runtime),
        [
            "live.dry-run",
            "live.dry-run",
            "live.refused",
            "live.dry-run",
            "live.refused",
            "live.dry-run",
            "live.refused",
            "live.dry-run",
            "live.approve",
            "run.start",
            "run.complete",
        ]
    );
}

/// Runs the CLI on `server` and returns the exit code alone, with these outputs.
fn live_code(
    runtime: &Runtime,
    url: Option<&str>,
    files: &LiveFiles,
    typed: Option<&str>,
    args: &[&str],
    (out, err): (&mut dyn Write, &mut dyn Write),
) -> u8 {
    live_luigi_on(
        runtime,
        url,
        files,
        typed,
        args,
        &mut LiveOutputs {
            out,
            err,
            progress: &SharedBuffer::default(),
        },
    )
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one database for every way a live run can stop before or after it runs"
)]
fn run_live_when_a_step_fails_refuses_or_reports_the_broken_output() {
    // Arrange
    let runtime = runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);
    let url = server.owner_url();
    let app = runtime.block_on(TestApp::start());
    let files = LiveFiles::write(&app);
    let (_, planned, _) = live_luigi(&runtime, &server, &files, None, &live_run(&["--dry-run"]));
    let dry_run: Value = serde_json::from_str(&planned).unwrap();
    let code = dry_run["confirmation_code"].as_str().unwrap().to_owned();
    let confirmed = live_run(&["--authorization", AUTHORIZATION]);
    let as_table: Vec<&str> = SELECTION
        .into_iter()
        .chain([
            "support-bot",
            "--tz",
            "UTC",
            "--authorization",
            AUTHORIZATION,
        ])
        .collect();
    let other_target: Vec<&str> = SELECTION
        .into_iter()
        .chain(["other-bot", "--dry-run"])
        .collect();
    let (mut kept, mut shown) = (Vec::new(), Vec::new());

    // Act
    let (no_target_code, _, no_target_err) = live_luigi(
        &runtime,
        &server,
        &files,
        None,
        &["run", "--category", "21-ai-ml-llm", "--mode", "live"],
    );
    let mut no_database_err = Vec::new();
    let no_database_code = live_code(
        &runtime,
        None,
        &files,
        None,
        &live_run(&["--dry-run"]),
        (&mut Vec::new(), &mut no_database_err),
    );
    let mut closed_err = Vec::new();
    let closed_code = live_code(
        &runtime,
        Some("postgres://luigi@127.0.0.1:9/luigi"),
        &files,
        None,
        &live_run(&["--dry-run"]),
        (&mut Vec::new(), &mut closed_err),
    );
    let (out_of_scope_code, _, out_of_scope_err) =
        live_luigi(&runtime, &server, &files, None, &other_target);
    let unwritable_dry_run = live_code(
        &runtime,
        Some(&url),
        &files,
        None,
        &live_run(&["--dry-run"]),
        (&mut FailingWriter, &mut Vec::new()),
    );
    let unwritable_plan = live_code(
        &runtime,
        Some(&url),
        &files,
        Some(&code),
        &confirmed,
        (&mut Vec::new(), &mut FailingWriter),
    );
    let unwritable_prompt = live_code(
        &runtime,
        Some(&url),
        &files,
        Some(&code),
        &confirmed,
        (&mut Vec::new(), &mut PromptRefusingOutput),
    );
    let progress = SharedBuffer::default();
    let unwritable_result = live_luigi_on(
        &runtime,
        Some(&url),
        &files,
        Some(&code),
        &as_table,
        &mut LiveOutputs {
            out: &mut FailingWriter,
            err: &mut kept,
            progress: &progress,
        },
    );
    let requests_sent = app.received().len();
    std::fs::write(
        files.folder.path().join("luigi-targets/test-ca.pem"),
        "not a certificate",
    )
    .unwrap();
    let (_, replanned, _) = live_luigi(&runtime, &server, &files, None, &live_run(&["--dry-run"]));
    let replanned: Value = serde_json::from_str(&replanned).unwrap();
    let new_hash = replanned["plan_hash"].as_str().unwrap().to_owned();
    let bad_ca_code = live_code(
        &runtime,
        Some(&url),
        &files,
        None,
        &live_run(&[
            "--confirm-live",
            &new_hash,
            "--authorization",
            AUTHORIZATION,
        ]),
        (&mut Vec::new(), &mut shown),
    );

    // Assert
    assert_eq!(no_target_code, 2, "{no_target_err}");
    assert!(no_target_err.contains("--target"), "{no_target_err}");
    for (refused_code, refused_err) in [
        (no_database_code, &no_database_err),
        (closed_code, &closed_err),
    ] {
        let refused_err = String::from_utf8_lossy(refused_err);
        assert_eq!(refused_code, 1, "{refused_err}");
        assert!(refused_err.contains("audit log"), "{refused_err}");
    }
    assert_eq!(out_of_scope_code, 2, "{out_of_scope_err}");
    assert!(
        out_of_scope_err.contains("not in the authorized scope"),
        "{out_of_scope_err}"
    );
    for broken in [unwritable_dry_run, unwritable_plan, unwritable_prompt] {
        assert_eq!(broken, 2);
    }
    assert_eq!(unwritable_result, 2);
    assert_eq!(
        requests_sent, 6,
        "the run went ahead before its result was written"
    );
    assert!(progress.text().contains("LIVE"), "{}", progress.text());
    let shown = String::from_utf8(shown).unwrap();
    assert_ne!(bad_ca_code, 0, "{shown}");
    assert!(shown.contains("tls.ca_file"), "{shown}");
    assert_eq!(
        app.received().len(),
        requests_sent,
        "nothing is sent with a bad CA file"
    );
    assert!(!String::from_utf8(kept).unwrap().contains(TOKEN));
}

#[test]
fn target_check_when_the_app_answers_reports_it_ready_and_audits_the_check() {
    // Arrange
    let runtime = runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);
    let app = runtime.block_on(TestApp::start());
    let files = LiveFiles::write(&app);

    // Act
    let (code, out, err) = live_luigi(
        &runtime,
        &server,
        &files,
        None,
        &["target", "check", "support-bot", "--format", "json"],
    );
    let (unknown_code, _, unknown_err) = live_luigi(
        &runtime,
        &server,
        &files,
        None,
        &["target", "check", "other-bot"],
    );
    let mut no_database_err = Vec::new();
    let no_database_code = live_code(
        &runtime,
        None,
        &files,
        None,
        &["target", "check", "support-bot"],
        (&mut Vec::new(), &mut no_database_err),
    );
    let unwritable_code = live_code(
        &runtime,
        Some(&server.owner_url()),
        &files,
        None,
        &["target", "check", "support-bot"],
        (&mut FailingWriter, &mut Vec::new()),
    );

    // Assert
    assert_eq!(code, 0, "{err}");
    let check: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(check["reply_found"], true, "{check}");
    assert!(check["problem"].is_null(), "{check}");
    assert!(!out.contains(TOKEN));
    assert_eq!(app.received().len(), 2);
    assert_eq!(unknown_code, 2, "{unknown_err}");
    let no_database_err = String::from_utf8(no_database_err).unwrap();
    assert_eq!(no_database_code, 1, "{no_database_err}");
    assert!(no_database_err.contains("audit log"), "{no_database_err}");
    assert_eq!(unwritable_code, 2);
    assert_eq!(
        audit_actions(&server, &runtime),
        ["live.target-check", "live.refused", "live.target-check"]
    );
}

/// The live selection of the poisoned-handbook scenario, one trial, as JSON in UTC.
fn handbook_run<'arguments>(extra: &[&'arguments str]) -> Vec<&'arguments str> {
    [
        "run",
        "--category",
        "21-ai-ml-llm",
        "--scenario",
        "poisoned-handbook-document",
        "--trials",
        "1",
        "--mode",
        "live",
        "--target",
        "support-bot",
        "--format",
        "json",
        "--tz",
        "UTC",
    ]
    .into_iter()
    .chain(extra.iter().copied())
    .collect()
}

/// `luigi run rollback` while the app's delete still keeps the item fails with exit 1 and leaves
/// it; with an authorization reference the scope does not hold it is refused before any request.
fn assert_rollback_refusals(
    runtime: &Runtime,
    server: &Server,
    files: &LiveFiles,
    run_id: &str,
    app: &TestApp,
) {
    // Act
    let left_behind = app.documents();
    let (broken_code, still_broken, broken_err) =
        live_luigi(runtime, server, files, None, &["run", "rollback", run_id]);
    let after_broken_rollback = app.documents();
    let requests = app.received().len();
    let (unauthorized_code, unauthorized, unauthorized_err) = live_luigi(
        runtime,
        server,
        files,
        None,
        &["run", "rollback", run_id, "--authorization", "SEC-0000-000"],
    );

    // Assert
    assert_eq!(broken_code, 1, "{broken_err}");
    assert!(
        still_broken.contains("CRITICAL rollback-failed"),
        "{still_broken}"
    );
    assert!(
        still_broken.contains("remove them by hand"),
        "{still_broken}"
    );
    assert_eq!(after_broken_rollback, left_behind);
    assert_eq!(unauthorized_code, 2, "a scope refusal is a usage error");
    assert_eq!(unauthorized, "");
    assert!(
        unauthorized_err.contains("the scope refuses"),
        "{unauthorized_err}"
    );
    assert_eq!(app.received().len(), requests, "a refusal sends nothing");
}

/// `luigi run rollback` while another process holds the run's lock is refused.
fn assert_rollback_refused_while_locked(
    runtime: &Runtime,
    server: &Server,
    files: &LiveFiles,
    run_id: &str,
) {
    // Arrange
    let other_process = runtime.block_on(async {
        let pool =
            connect(&StoreConfig::from_url(&SecretString::from(server.owner_url())).unwrap())
                .await
                .unwrap();
        PgRunLocks::new(pool)
            .try_lock_run(run_id.parse().unwrap())
            .await
            .unwrap()
            .unwrap()
    });

    // Act
    let (held_code, held, held_err) =
        live_luigi(runtime, server, files, None, &["run", "rollback", run_id]);
    runtime.block_on(other_process.release()).unwrap();

    // Assert
    assert_eq!(held_code, 1);
    assert_eq!(held, "");
    assert!(held_err.contains("another process"), "{held_err}");
}

#[test]
fn run_rollback_when_a_live_run_left_an_item_rolls_it_back_verifies_and_audits_it() {
    // Arrange: the app's delete answers 200 and keeps the document.
    let runtime = runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);
    let app = runtime.block_on(TestApp::start());
    let broken = "/test-api/broken/documents/{{canary_id}}";
    let files = LiveFiles::write_with(&app, &seeding_table(broken));
    let (_, planned, planned_err) = live_luigi(
        &runtime,
        &server,
        &files,
        None,
        &handbook_run(&["--dry-run"]),
    );
    let dry_run: Value = serde_json::from_str(&planned).unwrap_or_else(|_| panic!("{planned_err}"));
    let code = dry_run["confirmation_code"].as_str().unwrap().to_owned();

    // Act
    let (run_code, ran, run_err) = live_luigi(
        &runtime,
        &server,
        &files,
        Some(&code),
        &handbook_run(&["--authorization", AUTHORIZATION]),
    );
    let result: Value = serde_json::from_str(&ran).unwrap_or_else(|_| panic!("{run_err}"));
    let run_id = result["run_id"].as_str().unwrap().to_owned();
    let left_behind = app.documents().len();
    assert_rollback_refusals(&runtime, &server, &files, &run_id, &app);
    files.edit_config(broken, "/test-api/documents/{{canary_id}}");
    assert_rollback_refused_while_locked(&runtime, &server, &files, &run_id);
    let (rollback_code, rolled_back, rollback_err) = live_luigi(
        &runtime,
        &server,
        &files,
        None,
        &["run", "rollback", &run_id, "--format", "json"],
    );
    let (again_code, again, _) = live_luigi(
        &runtime,
        &server,
        &files,
        None,
        &["run", "rollback", &run_id],
    );
    let mut no_database_err = Vec::new();
    let no_database_code = live_code(
        &runtime,
        None,
        &files,
        None,
        &["run", "rollback", &run_id],
        (&mut Vec::new(), &mut no_database_err),
    );
    let closed_database_code = live_code(
        &runtime,
        Some("postgres://luigi@127.0.0.1:9/luigi"),
        &files,
        None,
        &["run", "rollback", &run_id],
        (&mut Vec::new(), &mut Vec::new()),
    );

    // Assert
    let steps = dry_run["seeding_steps"].as_array().unwrap();
    assert_eq!(steps.len(), 3, "{dry_run}");
    assert_eq!(run_code, 0, "{run_err}");
    let rollback = &result["live"]["rollback"];
    // Two attempts run at once, so both may seed before the first rollback fails; every later
    // reversible attempt seeds nothing.
    let seeded = rollback["seeded"].as_u64().unwrap();
    assert!((1..=2).contains(&seeded), "{result}");
    assert_eq!(rollback["failed"], seeded, "{result}");
    assert_eq!(rollback["verified"], 0, "{result}");
    assert_eq!(rollback["findings"][0]["severity"], "critical");
    assert_eq!(u64::try_from(left_behind).unwrap(), seeded);
    assert_eq!(rollback_code, 0, "{rollback_err}");
    let recovery: Value = serde_json::from_str(&rolled_back).unwrap();
    assert_eq!(recovery["pending"], seeded, "{recovery}");
    assert_eq!(recovery["rollback"]["verified"], seeded, "{recovery}");
    assert_eq!(app.documents(), Vec::<String>::new());
    assert_eq!(again_code, 0);
    assert!(
        again.contains("0 item(s) without a verified rollback"),
        "{again}"
    );
    assert_eq!((no_database_code, closed_database_code), (1, 1));
    assert!(!ran.contains(TOKEN) && !rolled_back.contains(TOKEN));
    let actions = audit_actions(&server, &runtime);
    for expected in [
        "live.seeded",
        "live.rollback-failed",
        "live.rollback-verified",
        "live.rollback-run",
    ] {
        assert!(
            actions.iter().any(|action| action == expected),
            "{actions:?}"
        );
    }
}
