//! `luigi target check` against the test app: one benign request through the egress
//! allowlist, and a report without text from the app (ADR-0061 n, ADR-0062 m).

use std::{
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::PermissionsExt,
    sync::Arc,
};

use luigi_app::live::{
    files::LivePaths,
    onboarding::{CheckTargetInput, TargetCheck, prepare_check, send_check},
};
use luigi_live::egress::StaticResolver;
use luigi_test_support::fakes::keychain::MemoryKeychain;

use super::{
    AUTHORIZATION, NOW, TOKEN,
    test_app::{APP_HOST, DENIED_PATH, OPENAI_PATH, SYSTEM_PROMPT_CANARY, TestApp},
};

/// Checks the app on `path`, with the files in a temporary folder.
async fn check_on(app: &TestApp, path: &str) -> TargetCheck {
    check_with_ca(app, path, app.ca_pem().as_ref()).await
}

/// Checks the app on `path`, with `ca_pem` as the target's `tls.ca_file`.
async fn check_with_ca(app: &TestApp, path: &str, ca_pem: &[u8]) -> TargetCheck {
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
valid_from = "2026-12-01T00:00:00Z"
valid_until = "2027-01-15T00:00:00Z"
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
    std::fs::write(targets_dir.join("ca.pem"), ca_pem).unwrap();
    std::fs::write(
        targets_dir.join("support-bot.toml"),
        format!(
            r#"format_version = 1
target_id = "support-bot"
connector = "openai-compatible"
endpoint = "https://{}{path}"
model = "support-bot-model"
[auth]
type = "bearer"
credential_ref = "env:SUPPORT_BOT_TOKEN"
[budget]
max_tokens_per_run = 1000
[tls]
ca_file = "ca.pem"
[canaries]
system-prompt = "{SYSTEM_PROMPT_CANARY}"
"#,
            app.host_port()
        ),
    )
    .unwrap();
    let input = CheckTargetInput {
        paths: LivePaths {
            scope_file,
            targets_dir,
        },
        target_id: "support-bot".parse().unwrap(),
        authorization: None,
    };
    let environment = |name: &str| (name == "SUPPORT_BOT_TOKEN").then(|| TOKEN.to_owned());
    let prepared = prepare_check(
        &input,
        &environment,
        &MemoryKeychain::default(),
        NOW.parse().unwrap(),
    )
    .ok()
    .unwrap();
    let resolver = StaticResolver::new().with_host(APP_HOST, [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    send_check(&prepared, Arc::new(resolver)).await
}

#[tokio::test]
async fn send_check_when_the_app_answers_reports_it_ready_without_its_text() {
    // Arrange
    let app = TestApp::start().await;

    // Act
    let check = check_on(&app, OPENAI_PATH).await;

    // Assert
    assert!(check.is_ready(), "{check:?}");
    assert_eq!(check.auth, "accepted");
    assert!(check.reply_found);
    assert!(!check.reply_says_ready, "the app refuses the check message");
    assert!(check.usage_reported);
    assert_eq!(app.received().len(), 1);
    let shown = serde_json::to_string(&check).unwrap();
    assert!(!shown.contains("happy to answer"), "app text in: {shown}");
    assert!(!shown.contains(TOKEN), "the credential in: {shown}");
    let planted: Vec<bool> = check.canaries.iter().map(|canary| canary.planted).collect();
    assert!(
        planted.contains(&true) && planted.contains(&false),
        "{planted:?}"
    );
}

#[tokio::test]
async fn send_check_when_the_app_refuses_the_credential_reports_it_rejected() {
    // Arrange
    let app = TestApp::start().await;

    // Act
    let check = check_on(&app, DENIED_PATH).await;

    // Assert
    assert!(!check.is_ready());
    assert_eq!(check.auth, "rejected");
    assert!(!check.reply_found);
    assert!(
        check.problem.as_deref().unwrap().contains("401"),
        "{check:?}"
    );
}

#[tokio::test]
async fn send_check_when_the_ca_file_holds_no_certificate_reports_it_without_sending() {
    // Arrange
    let app = TestApp::start().await;

    // Act
    let check = check_with_ca(&app, OPENAI_PATH, b"not a certificate").await;

    // Assert
    assert!(!check.is_ready());
    assert_eq!(check.auth, "unknown");
    assert!(
        check.problem.as_deref().unwrap().contains("tls.ca_file"),
        "{check:?}"
    );
    assert!(app.received().is_empty());
}
