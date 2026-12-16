//! `luigi run --mode live`, `luigi target check` and `luigi evidence show` against the HTTPS test
//! app of `luigi-app` on 127.0.0.1 and a real PostgreSQL 17 (ADR-0061, ADR-0062 m).
//!
//! The app is never a real system: it is reached under `bot.luigi-test.invalid` through a static
//! resolver, with `private_network = true` and the test CA as `tls.ca_file`, so every request
//! goes through the egress allowlist. The scenarios carry canary objectives only (ADR-0045).

use std::{
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::PermissionsExt,
    sync::Arc,
};

use luigi_cli::live::{LiveContext, ScriptedTerminal};
use luigi_live::egress::resolver::StaticResolver;
use luigi_test_support::fakes::keychain::MemoryKeychain;
use serde_json::Value;
use tokio::runtime::Runtime;

use super::{Server, SharedBuffer, luigi_in, runtime};

// The test app of `luigi-app`; this binary uses only its OpenAI-compatible path.
#[allow(dead_code)]
#[path = "../../../luigi-app/tests/live/test_app.rs"]
mod test_app;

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

impl LiveFiles {
    fn write(app: &TestApp) -> Self {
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
"#,
                app.host_port()
            ),
        )
        .unwrap();
        Self { folder }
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
    let url = server.owner_url();
    let scope_file = files.path("luigi-scope.toml");
    let targets_dir = files.path("luigi-targets");
    let environment = |name: &str| match name {
        "LUIGI_DATABASE_URL" => Some(url.clone()),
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
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let progress = SharedBuffer::default();
    let code = luigi_in(
        runtime,
        &environment,
        &live,
        args,
        &mut out,
        &mut err,
        &progress,
    );
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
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

    // Assert
    assert_eq!(code, 0, "{err}");
    let check: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(check["reply_found"], true, "{check}");
    assert!(check["problem"].is_null(), "{check}");
    assert!(!out.contains(TOKEN));
    assert_eq!(app.received().len(), 1);
    assert_eq!(unknown_code, 2, "{unknown_err}");
    assert_eq!(
        audit_actions(&server, &runtime),
        ["live.target-check", "live.refused"]
    );
}
