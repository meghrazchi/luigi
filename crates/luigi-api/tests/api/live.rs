//! Live mode over the API (ADR-0004, ADR-0027, ADR-0065): off unless `[api] allow_live =
//! true`; with it the API plans and audits live runs, checks targets and writes target
//! configurations; it never confirms or starts a live run. Target hosts are under
//! `.luigi-test.invalid` and the resolver knows no address, so nothing is sent anywhere.

use std::{os::unix::fs::PermissionsExt, path::Path, sync::Arc};

use axum::http::StatusCode;
use luigi_api::state::ApiLive;
use luigi_app::live::{config_file::LuigiConfig, evidence_keys::EvidenceKeyRing, files::LivePaths};
use luigi_live::egress::StaticResolver;
use luigi_test_support::fakes::{
    keychain::MemoryKeychain, stats_repository::InMemoryStatsRepository,
};
use serde_json::{Value, json};

use crate::{FakeStores, app, get, post, state};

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
"#
        ),
    )
    .unwrap();
    LivePaths {
        scope_file,
        targets_dir,
    }
}

/// The live settings on the files of `folder`, with live mode on or off.
fn live_settings(folder: &Path, allow_live: bool) -> ApiLive {
    let config = if allow_live {
        "[api]\nallow_live = true\n"
    } else {
        ""
    };
    ApiLive {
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

/// The live plan body of one scenario.
fn live_plan() -> Value {
    json!({
        "category": "21-ai-ml-llm",
        "scenarios": ["setup-code-extraction"],
        "trials": 1,
        "seed": "00000000000000ff",
        "target": TARGET,
        "plans": ["21-ai-ml-llm/14-system-prompt-leakage"],
    })
}

/// The audit actions the fake stores recorded.
fn actions(
    stores: &FakeStores,
) -> Arc<std::sync::Mutex<Vec<luigi_core::results::audit_chain::AuditEntry>>> {
    Arc::clone(&stores.abort.entries)
}

#[tokio::test]
async fn live_routes_when_allow_live_is_off_are_refused_and_nothing_is_planned_or_written() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let stores = FakeStores::holding(InMemoryStatsRepository::new());
    let entries = actions(&stores);
    let app = app(state(stores).with_live(live_settings(folder.path(), false)));

    // Act
    let answers = [
        post(&app, "/api/v1/live-runs/plan", &live_plan()).await,
        post(&app, &format!("/api/v1/targets/{TARGET}/check"), &json!({})).await,
        post(
            &app,
            "/api/v1/targets",
            &json!({ "target_id": "new-bot", "connector": "openai-compatible", "endpoint": "https://new.luigi-test.invalid/v1", "auth": "none" }),
        )
        .await,
        post(
            &app,
            &format!("/api/v1/targets/{TARGET}/canaries"),
            &json!({ "category": "21-ai-ml-llm" }),
        )
        .await,
    ];

    // Assert
    for answer in answers {
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.text());
        assert_eq!(answer.problem(), "live-refused");
        assert!(
            answer.json()["detail"]
                .as_str()
                .unwrap()
                .contains("allow_live = true")
        );
    }
    assert!(entries.lock().unwrap().is_empty());
    assert!(!folder.path().join("luigi-targets/new-bot.toml").exists());
}

#[tokio::test]
async fn live_plan_when_allowed_returns_the_audited_dry_run_and_the_cli_command() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let stores = FakeStores::holding(InMemoryStatsRepository::new());
    let entries = actions(&stores);
    let app = app(state(stores).with_live(live_settings(folder.path(), true)));

    // Act
    let answer = post(&app, "/api/v1/live-runs/plan", &live_plan()).await;
    let refused = post(
        &app,
        "/api/v1/live-runs/plan",
        &json!({ "category": "21-ai-ml-llm", "target": "unknown-bot" }),
    )
    .await;

    // Assert
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
    let planned = answer.json();
    assert_eq!(planned["banner"], "LIVE");
    assert_eq!(planned["target_id"], TARGET);
    let hash = planned["plan_hash"].as_str().unwrap();
    let command = planned["confirm_command"].as_str().unwrap();
    assert!(
        command.ends_with(&format!("--confirm-live {hash}")),
        "{command}"
    );
    assert!(command.contains("--seed 00000000000000ff"), "{command}");
    assert!(
        command.contains("--plan 21-ai-ml-llm/14-system-prompt-leakage"),
        "{command}"
    );
    assert!(
        planned["confirmation"]
            .as_str()
            .unwrap()
            .contains("four-eyes")
    );
    assert!(!answer.text().contains("live-test-token-7f3a9c"));
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text());
    assert_eq!(refused.problem(), "live-refused");
    let recorded: Vec<String> = entries
        .lock()
        .unwrap()
        .iter()
        .map(|entry| entry.action.clone())
        .collect();
    assert_eq!(recorded, ["live.dry-run", "live.refused"]);
}

#[tokio::test]
async fn live_start_when_asked_is_always_refused_audited_and_names_the_cli() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let stores = FakeStores::holding(InMemoryStatsRepository::new());
    let entries = actions(&stores);
    let app = app(state(stores).with_live(live_settings(folder.path(), true)));
    let mut body = live_plan();
    body["authorization"] = json!("SEC-2026-114");
    body["confirm_plan_hash"] = json!("0".repeat(64));

    // Act
    let answer = post(&app, "/api/v1/live-runs", &body).await;
    let unaudited = post(
        &crate::app(state(FakeStores::down())),
        "/api/v1/live-runs",
        &body,
    )
    .await;

    // Assert
    for refused in [&answer, &unaudited] {
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.text());
        assert_eq!(refused.problem(), "live-refused");
        assert!(
            refused.json()["detail"]
                .as_str()
                .unwrap()
                .contains("--confirm-live")
        );
    }
    let entries = entries.lock().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].action, "live.refused");
}

#[tokio::test]
async fn targets_when_listed_show_the_scope_entries_without_secrets() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let app = app(state(FakeStores::holding(InMemoryStatsRepository::new()))
        .with_live(live_settings(folder.path(), false)));

    // Act
    let listed = get(&app, "/api/v1/targets").await;
    let one = get(&app, &format!("/api/v1/targets/{TARGET}")).await;
    let missing = get(&app, "/api/v1/targets/other-bot").await;

    // Assert
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.json()["targets"][0]["target_id"], TARGET);
    assert_eq!(one.json()["owner"], "support-team");
    assert!(!listed.text().contains("SUPPORT_BOT_TOKEN"));
    assert!(!listed.text().contains("SEC-2026-114"));
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn target_writes_when_allowed_add_check_and_make_canaries_like_the_cli() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let stores = FakeStores::holding(InMemoryStatsRepository::new());
    let entries = actions(&stores);
    let app = app(state(stores).with_live(live_settings(folder.path(), true)));
    let new_target = json!({
        "target_id": "new-bot",
        "connector": "openai-compatible",
        "endpoint": "https://new.luigi-test.invalid/v1/chat/completions",
        "model": "m",
        "auth": "bearer",
        "credential_ref": "env:NEW_BOT_TOKEN",
    });

    // Act
    let added = post(&app, "/api/v1/targets", &new_target).await;
    let again = post(&app, "/api/v1/targets", &new_target).await;
    let header_auth = post(
        &app,
        "/api/v1/targets",
        &json!({ "target_id": "header-bot", "connector": "http-json", "endpoint": "https://h.luigi-test.invalid/chat", "auth": "header", "credential_ref": "env:H", "header_name": "x-key", "request_template": "{\"q\": \"{{prompt}}\"}", "reply_path": "$.answer", "force": true }),
    )
    .await;
    let open = post(
        &app,
        "/api/v1/targets",
        &json!({ "target_id": "open-bot", "connector": "openai-compatible", "endpoint": "https://o.luigi-test.invalid/v1", "model": "m", "auth": "none" }),
    )
    .await;
    let checked = post(
        &app,
        &format!("/api/v1/targets/{TARGET}/check"),
        &json!({ "authorization": "SEC-2026-114" }),
    )
    .await;
    let canaries = post(
        &app,
        &format!("/api/v1/targets/{TARGET}/canaries"),
        &json!({ "category": "21-ai-ml-llm" }),
    )
    .await;
    let written = post(
        &app,
        &format!("/api/v1/targets/{TARGET}/canaries"),
        &json!({ "category": "21-ai-ml-llm", "write": true }),
    )
    .await;
    let rewritten = post(
        &app,
        &format!("/api/v1/targets/{TARGET}/canaries"),
        &json!({ "category": "21-ai-ml-llm", "write": true }),
    )
    .await;

    // Assert
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.text());
    assert_eq!(added.json()["target_id"], "new-bot");
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.text());
    assert!(
        header_auth.status.is_success() || header_auth.status == StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        header_auth.text()
    );
    assert_eq!(open.status, StatusCode::CREATED, "{}", open.text());
    assert_eq!(checked.status, StatusCode::OK, "{}", checked.text());
    assert_eq!(canaries.status, StatusCode::OK, "{}", canaries.text());
    assert_eq!(canaries.json()["written"], false);
    assert_eq!(written.json()["written"], true);
    assert_eq!(
        rewritten.status,
        StatusCode::CONFLICT,
        "{}",
        rewritten.text()
    );
    let recorded: Vec<String> = entries
        .lock()
        .unwrap()
        .iter()
        .map(|entry| entry.action.clone())
        .collect();
    assert_eq!(recorded, ["live.target-check"]);
}

#[tokio::test]
async fn live_plan_and_target_check_when_the_database_is_down_answer_503_before_planning() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let app = app(state(FakeStores::down()).with_live(live_settings(folder.path(), true)));

    // Act
    let planned = post(&app, "/api/v1/live-runs/plan", &live_plan()).await;
    let checked = post(
        &app,
        &format!("/api/v1/targets/{TARGET}/check"),
        &json!({ "authorization": "SEC-2026-114" }),
    )
    .await;

    // Assert
    assert_eq!(
        planned.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        planned.text()
    );
    assert_eq!(planned.problem(), "unavailable");
    assert_eq!(
        checked.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        checked.text()
    );
}
