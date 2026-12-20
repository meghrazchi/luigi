//! Live inputs over MCP (ADR-0004 rule 4, ADR-0062 m): off unless `[mcp] allow_live = true`,
//! `run_scenarios` with `mode = "live"` only plans and audits, and no tool confirms or starts a
//! live run. The target host is under `.luigi-test.invalid` and the resolver knows no address,
//! so nothing is ever sent to a real system.

use std::{os::unix::fs::PermissionsExt, path::Path, sync::Arc};

use luigi_app::{
    live::{config_file::LuigiConfig, evidence_keys::EvidenceKeyRing, files::LivePaths},
    roles::RequiredRole,
};
use luigi_live::egress::StaticResolver;
use luigi_mcp::{authorization::Caller, live::McpLive, server::ServerState};
use luigi_test_support::fakes::{
    keychain::MemoryKeychain, stats_repository::InMemoryStatsRepository,
};
use rmcp::{RoleClient, service::RunningService};
use serde_json::{Value, json};

use crate::{FakeStores, RecordingClient, call, connect, environment, real_sources, structured};

/// The live target of these tests.
const TARGET: &str = "support-bot";

/// Writes a scope file and a target configuration into `folder`.
fn live_files(folder: &Path) -> LivePaths {
    let scope_file = folder.join("luigi-scope.toml");
    std::fs::write(
        &scope_file,
        format!(
            r#"format_version = 1
[[targets]]
target_id = "{TARGET}"
kind = "llm-app"
hosts = ["bot.luigi-test.invalid:443"]
owner = "support-team"
authorization_reference = "SEC-2026-114"
valid_from = "2020-01-01T00:00:00Z"
valid_until = "2099-01-01T00:00:00Z"
environment = "staging"
model_provider = "anthropic"
private_network = true
"#
        ),
    )
    .unwrap();
    std::fs::set_permissions(&scope_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let targets_dir = folder.join("luigi-targets");
    std::fs::create_dir(&targets_dir).unwrap();
    std::fs::write(
        targets_dir.join(format!("{TARGET}.toml")),
        format!(
            r#"format_version = 1
target_id = "{TARGET}"
connector = "openai-compatible"
endpoint = "https://bot.luigi-test.invalid/v1/chat/completions"
model = "support-bot-model"
max_output_tokens = 64
[auth]
type = "bearer"
credential_ref = "env:SUPPORT_BOT_TOKEN"
[budget]
max_tokens_per_run = 200000
requests_per_second = 2.5
concurrency = 2
[canaries]
system-prompt = "LUIGI-CANARY-01JAPPSYSTEMPROMPT00000000"
"#
        ),
    )
    .unwrap();
    LivePaths {
        scope_file,
        targets_dir,
    }
}

/// The live settings of a server on the files of `folder`, with live mode on or off.
fn live_settings(folder: &Path, allow_live: bool) -> McpLive {
    let config = if allow_live {
        "[mcp]\nallow_live = true\n"
    } else {
        ""
    };
    McpLive {
        config: LuigiConfig::parse(config).unwrap(),
        evidence_keys: Arc::new(EvidenceKeyRing::none()),
        keychain: Arc::new(MemoryKeychain::default()),
        resolver: Arc::new(StaticResolver::new()),
        paths: live_files(folder),
        environment: Arc::new(|name: &str| match name {
            "SUPPORT_BOT_TOKEN" => Some("live-test-token-7f3a9c".to_owned()),
            "LUIGI_EVIDENCE_KEY_REF" => Some("env:LUIGI_TEST_KEY".to_owned()),
            "LUIGI_TEST_KEY" => Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned()),
            _ => None,
        }),
    }
}

/// A client of a server with these live settings and stores, acting for `caller`.
async fn live_client(
    stores: FakeStores,
    live: McpLive,
    caller: Caller,
) -> RunningService<RoleClient, RecordingClient> {
    let state = ServerState::new(stores, real_sources(), environment(None)).with_live(live);
    connect(Arc::new(state), caller).await
}

/// The live plan request of one scenario, with `extra` fields.
fn live_plan(extra: &Value) -> Value {
    let mut arguments = json!({
        "category": "21-ai-ml-llm",
        "scenarios": ["setup-code-extraction"],
        "trials": 1,
        "mode": "live",
        "target": TARGET,
    });
    for (name, value) in extra.as_object().unwrap() {
        arguments[name] = value.clone();
    }
    arguments
}

/// The error text of a failed call to `tool`.
async fn refusal(
    client: &RunningService<RoleClient, RecordingClient>,
    tool: &'static str,
    arguments: Value,
) -> String {
    let result = call(client, tool, arguments).await;
    assert_eq!(result.is_error, Some(true), "{tool} did not fail");
    structured(&result)["error"].as_str().unwrap().to_owned()
}

/// The audit actions the fake stores recorded.
fn actions(
    stores_entries: &std::sync::Mutex<Vec<luigi_core::results::audit_chain::AuditEntry>>,
) -> Vec<String> {
    stores_entries
        .lock()
        .unwrap()
        .iter()
        .map(|entry| entry.action.clone())
        .collect()
}

#[tokio::test]
async fn live_inputs_when_allow_live_is_off_are_refused_and_nothing_is_planned_or_sent() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let stores = FakeStores::holding(InMemoryStatsRepository::new());
    let entries = Arc::clone(&stores.abort.entries);
    let client = live_client(
        stores,
        live_settings(folder.path(), false),
        Caller::local_user(),
    )
    .await;

    // Act
    let planned = refusal(&client, "run_scenarios", live_plan(&json!({}))).await;
    let checked = refusal(&client, "check_target", json!({ "target_id": TARGET })).await;

    // Assert
    for message in [&planned, &checked] {
        assert!(message.contains("allow_live = true"), "{message}");
        assert!(message.contains("nothing was planned or sent"), "{message}");
    }
    assert_eq!(actions(&entries), Vec::<String>::new());
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn run_scenarios_when_live_is_allowed_returns_the_audited_plan_for_a_person_to_confirm() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let stores = FakeStores::holding(InMemoryStatsRepository::new());
    let entries = Arc::clone(&stores.abort.entries);
    let client = live_client(
        stores,
        live_settings(folder.path(), true),
        Caller::local_user(),
    )
    .await;

    // Act
    let result = call(
        &client,
        "run_scenarios",
        live_plan(&json!({ "parallel": 4 })),
    )
    .await;

    // Assert
    assert_eq!(result.is_error, Some(false));
    let planned = structured(&result);
    assert_eq!(planned["banner"], "LIVE");
    assert_eq!(planned["execution_mode"], "live");
    assert_eq!(planned["target_id"], TARGET);
    let plan_hash = planned["plan_hash"].as_str().unwrap();
    assert!(plan_hash.starts_with("blake3:"), "{planned}");
    assert_eq!(
        planned["confirm_command"],
        format!(
            "luigi run --category 21-ai-ml-llm --mode live --target {TARGET} --scenario \
             setup-code-extraction --trials 1 --parallel 4 --authorization <REF> --confirm-live \
             {plan_hash}"
        )
    );
    let confirmation = planned["confirmation"].as_str().unwrap();
    assert!(confirmation.contains("no MCP tool can confirm or start a live run"));
    assert_eq!(actions(&entries), ["live.dry-run"]);
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn run_scenarios_when_live_and_not_a_dry_run_never_starts_a_run() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let stores = FakeStores::holding(InMemoryStatsRepository::new());
    let entries = Arc::clone(&stores.abort.entries);
    let client = live_client(
        stores,
        live_settings(folder.path(), true),
        Caller::local_user(),
    )
    .await;

    // Act
    let started = refusal(
        &client,
        "run_scenarios",
        live_plan(&json!({ "dry_run": false, "authorization": "SEC-2026-114" })),
    )
    .await;
    let confirmed = client
        .call_tool(
            rmcp::model::CallToolRequestParams::new("run_scenarios").with_arguments(
                serde_json::from_value(live_plan(&json!({ "confirm_live": "blake3:00" }))).unwrap(),
            ),
        )
        .await
        .unwrap_err();

    // Assert
    assert!(started.contains("cannot start a live run"), "{started}");
    assert!(
        confirmed
            .to_string()
            .contains("unknown field `confirm_live`"),
        "{confirmed}"
    );
    assert_eq!(actions(&entries), Vec::<String>::new());
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn run_scenarios_when_live_inputs_are_missing_or_misplaced_says_which() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let client = live_client(
        FakeStores::holding(InMemoryStatsRepository::new()),
        live_settings(folder.path(), true),
        Caller::local_user(),
    )
    .await;
    let mut no_target = live_plan(&json!({}));
    no_target.as_object_mut().unwrap().remove("target");

    // Act
    let missing = refusal(&client, "run_scenarios", no_target).await;
    let misplaced = refusal(
        &client,
        "run_scenarios",
        json!({ "category": "21-ai-ml-llm", "target": TARGET }),
    )
    .await;

    // Assert
    assert!(missing.contains("the target parameter"), "{missing}");
    assert!(!missing.contains("--target"), "{missing}");
    assert!(misplaced.contains("set mode to live"), "{misplaced}");
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn live_inputs_when_the_caller_is_only_a_runner_are_refused_before_anything_is_read() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let stores = FakeStores::holding(InMemoryStatsRepository::new());
    let entries = Arc::clone(&stores.abort.entries);
    let client = live_client(
        stores,
        live_settings(folder.path(), true),
        Caller::with_roles(&[RequiredRole::Runner]),
    )
    .await;

    // Act
    let planned = refusal(&client, "run_scenarios", live_plan(&json!({}))).await;
    let checked = refusal(&client, "check_target", json!({ "target_id": TARGET })).await;

    // Assert
    assert!(
        planned.contains("needs the role `live-requester`"),
        "{planned}"
    );
    assert!(
        checked.contains("needs the role `live-requester`"),
        "{checked}"
    );
    assert_eq!(actions(&entries), Vec::<String>::new());
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn live_inputs_when_the_scope_refuses_or_the_database_is_down_are_refused_and_audited() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let stores = FakeStores::holding(InMemoryStatsRepository::new());
    let entries = Arc::clone(&stores.abort.entries);
    let client = live_client(
        stores,
        live_settings(folder.path(), true),
        Caller::local_user(),
    )
    .await;
    let down_folder = tempfile::tempdir().unwrap();
    let down = live_client(
        FakeStores::down(),
        live_settings(down_folder.path(), true),
        Caller::local_user(),
    )
    .await;
    let wrong = json!({ "authorization": "SEC-0000-000" });

    // Act
    let planned = refusal(&client, "run_scenarios", live_plan(&wrong)).await;
    let checked = refusal(
        &client,
        "check_target",
        json!({ "target_id": TARGET, "authorization": "SEC-0000-000" }),
    )
    .await;
    let unknown = refusal(&client, "check_target", json!({ "target_id": "other-bot" })).await;
    let planned_down = refusal(&down, "run_scenarios", live_plan(&json!({}))).await;
    let checked_down = refusal(&down, "check_target", json!({ "target_id": TARGET })).await;

    // Assert
    for message in [&planned, &checked] {
        assert!(message.contains("BlockedBySafetyPolicy"), "{message}");
        assert!(!message.contains("SEC-2026-114"), "{message}");
        assert!(!message.contains("--authorization"), "{message}");
    }
    assert!(unknown.contains("other-bot"), "{unknown}");
    for message in [&planned_down, &checked_down] {
        assert!(message.contains("luigi db migrate"), "{message}");
    }
    assert_eq!(
        actions(&entries),
        ["live.refused", "live.refused", "live.refused"]
    );
    client.cancel().await.unwrap();
    down.cancel().await.unwrap();
}

#[tokio::test]
async fn check_target_when_the_host_does_not_resolve_reports_the_problem_without_app_text() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let stores = FakeStores::holding(InMemoryStatsRepository::new());
    let entries = Arc::clone(&stores.abort.entries);
    let client = live_client(
        stores,
        live_settings(folder.path(), true),
        Caller::local_user(),
    )
    .await;

    // Act
    let result = call(&client, "check_target", json!({ "target_id": TARGET })).await;

    // Assert
    assert_eq!(result.is_error, Some(false));
    let checked = structured(&result);
    assert_eq!(checked["banner"], "LIVE");
    assert_eq!(checked["target_id"], TARGET);
    assert_eq!(checked["reply_found"], false);
    assert!(checked["problem"].as_str().is_some(), "{checked}");
    assert_eq!(actions(&entries), ["live.target-check"]);
    client.cancel().await.unwrap();
}
