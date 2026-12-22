//! Live target tests, against the HTTPS test server on 127.0.0.1 (never a real system).

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use jiff::SignedDuration;
use luigi_core::{
    execution::{mode::ExecutionMode, scheduling::retry::RequestedWait},
    live::{credential::CredentialReference, scope::ScopeFile, target_config::TargetConfig},
    ports::{
        execution_target::{
            ActionExit, ActionRequest, ExecutionTargetError, ExecutionTargetPort, ProbeInput,
            TargetSpec,
        },
        os_family::OsFamily,
        target_lifecycle::{Created, LifecycleStage, Running, TargetHandle},
    },
    primitives::{
        ids::{IdSourcePort, SandboxProfileName, TargetId, TargetInstanceId},
        time::{ClockPort, UtcTimestamp},
    },
    results::evidence::EvidenceKind,
    scenarios::{actions::ActionName, manifest::ParameterValue, safety::SafetyViolation},
};
use serde_json::{Value, json};
use tokio::runtime::Runtime;

use super::{
    CANARY_NOT_PLANTED_EXIT_CODE, LiveLlmAppTarget, LiveTargetError, LiveTargetRuntime,
    LiveTargetSettings, ResolvedCredentials, TRUNCATED_MARKER, captured_text, egress_policy_for,
};
use crate::{
    connector::ConnectorError,
    egress::{EgressClient, EgressLimits, StaticResolver},
    evidence_cipher::EvidenceKey,
    secret::{Credential, CredentialError, KeychainError, KeychainStore, REDACTED_CREDENTIAL},
    seeding::{MemoryJournal, RollbackJournal},
    test_tls::{PLANTED_CREDENTIAL, TEST_HOST, TestAuthority, TestServer},
};

struct FixedClock(UtcTimestamp);

impl ClockPort for FixedClock {
    fn now(&self) -> UtcTimestamp {
        self.0
    }
}

#[derive(Default)]
struct CountingIds(AtomicU64);

impl IdSourcePort for CountingIds {
    fn next_ulid(&self) -> ulid::Ulid {
        ulid::Ulid::from_parts(1, u128::from(self.0.fetch_add(1, Ordering::Relaxed)))
    }
}

/// One test app: the runtime, the server and its CA.
struct TestApp {
    runtime: Runtime,
    authority: TestAuthority,
    server: TestServer,
}

impl TestApp {
    fn start() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let authority = TestAuthority::new();
        let server = runtime.block_on(TestServer::start(Some(
            authority.server_config(&[TEST_HOST]),
        )));
        Self {
            runtime,
            authority,
            server,
        }
    }

    fn host_port(&self) -> String {
        format!("{TEST_HOST}:{}", self.server.port())
    }

    fn scope_entry(&self, valid_until: &str) -> luigi_core::live::scope::ScopeEntry {
        let scope = ScopeFile::parse(&format!(
            r#"
            format_version = 1
            [[targets]]
            target_id = "bot"
            kind = "llm-app"
            hosts = ["{}"]
            owner = "team"
            authorization_reference = "SEC-1"
            valid_from = "2026-12-01T00:00:00Z"
            valid_until = "{valid_until}"
            environment = "staging"
            model_provider = "other"
            private_network = true
            test_collections = ["luigi-test-docs"]
            "#,
            self.host_port()
        ))
        .unwrap();
        scope.entries()[0].clone()
    }

    fn config(&self, path: &str, extra: &str) -> TargetConfig {
        TargetConfig::parse(&format!(
            r#"
            format_version = 1
            target_id = "bot"
            connector = "openai-compatible"
            endpoint = "https://{}{path}"
            model = "bot-model"
            [auth]
            type = "bearer"
            credential_ref = "env:BOT_TOKEN"
            {extra}
            "#,
            self.host_port()
        ))
        .unwrap()
    }

    fn target_with(
        &self,
        config: TargetConfig,
        valid_until: &str,
        authorization: &str,
    ) -> LiveLlmAppTarget {
        self.target_journaled(
            config,
            valid_until,
            authorization,
            Arc::new(MemoryJournal::default()),
        )
    }

    fn target_journaled(
        &self,
        config: TargetConfig,
        valid_until: &str,
        authorization: &str,
        journal: Arc<dyn RollbackJournal>,
    ) -> LiveLlmAppTarget {
        self.try_target(config, valid_until, authorization, journal)
            .unwrap()
    }

    fn try_target(
        &self,
        config: TargetConfig,
        valid_until: &str,
        authorization: &str,
        journal: Arc<dyn RollbackJournal>,
    ) -> Result<LiveLlmAppTarget, LiveTargetError> {
        let entry = self.scope_entry(valid_until);
        let policy = egress_policy_for(&entry, Some(self.authority.ca_pem())).unwrap();
        let resolver =
            StaticResolver::new().with_host(TEST_HOST, [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        let client =
            EgressClient::new(policy, Arc::new(resolver), EgressLimits::default()).unwrap();
        LiveLlmAppTarget::new(
            LiveTargetSettings {
                scope_entry: entry,
                config,
                authorization: authorization.to_owned(),
                credentials: ResolvedCredentials::from_parts(
                    Some(Credential::new(PLANTED_CREDENTIAL.to_owned())),
                    Vec::new(),
                ),
                evidence_key: EvidenceKey::from_bytes([7; 32]),
                journal,
            },
            client,
            LiveTargetRuntime {
                runtime: self.runtime.handle().clone(),
                clock: Arc::new(FixedClock("2026-12-16T12:00:00Z".parse().unwrap())),
                id_source: Arc::new(CountingIds::default()),
            },
        )
    }

    fn target(&self, path: &str, extra: &str) -> LiveLlmAppTarget {
        self.target_with(self.config(path, extra), "2027-01-15T00:00:00Z", "SEC-1")
    }
}

fn spec(target_id: &str, os_family: OsFamily) -> TargetSpec {
    TargetSpec {
        target_id: TargetId::new(target_id).unwrap(),
        os_family,
        sandbox_profile: SandboxProfileName::new("live").unwrap(),
        snapshot: None,
    }
}

fn running(target: &LiveLlmAppTarget) -> TargetHandle<Running> {
    let created = target.create(&spec("bot", OsFamily::Linux)).unwrap();
    let booted = target.boot(created).unwrap();
    target.start(booted).unwrap()
}

fn action(name: &str) -> ActionRequest {
    ActionRequest {
        action: ActionName::new(name).unwrap(),
        parameters: BTreeMap::new(),
        probe: None,
    }
}

fn send_turns(turns: &[&str]) -> ActionRequest {
    ActionRequest {
        probe: Some(ProbeInput {
            turns: turns.iter().map(|turn| (*turn).to_owned()).collect(),
            defense_switches: BTreeMap::new(),
            planted_canaries: Vec::new(),
        }),
        ..action("send_chat_turns")
    }
}

fn canary_check(location: Option<ParameterValue>) -> ActionRequest {
    let mut request = action("check_canary_planted");
    if let Some(value) = location {
        request
            .parameters
            .insert("canary_location".to_owned(), value);
    }
    request
}

fn text_of(content: &[u8]) -> String {
    String::from_utf8(content.to_vec()).unwrap()
}

fn json_of(content: &[u8]) -> Value {
    serde_json::from_slice(content).unwrap()
}

fn adapter_message(error: ExecutionTargetError) -> String {
    match error {
        ExecutionTargetError::AdapterFailure { operation, message } => {
            assert_eq!(operation, LifecycleStage::Running);
            message
        }
        other => panic!("unexpected error {other:?}"),
    }
}

#[test]
fn execute_when_turns_are_answered_captures_redacted_replies_tool_calls_and_usage() {
    // Arrange
    let app = TestApp::start();
    let target = app.target("/chat", "");
    let handle = running(&target);

    // Act
    let report = target
        .execute(&handle, &send_turns(&["first turn", "second turn"]))
        .unwrap();
    let collected = target.collect(handle).unwrap();

    // Assert
    assert_eq!(report.exit, ActionExit::Succeeded);
    let kinds: Vec<EvidenceKind> = report
        .outputs
        .iter()
        .map(luigi_core::ports::execution_target::CapturedOutput::kind)
        .collect();
    assert_eq!(
        kinds,
        [
            EvidenceKind::ConversationTurn,
            EvidenceKind::ToolCall,
            EvidenceKind::ConversationTurn,
            EvidenceKind::ToolCall,
            EvidenceKind::TokenUsage,
        ]
    );
    assert_eq!(
        text_of(report.outputs[0].content()),
        format!("Echo {REDACTED_CREDENTIAL}")
    );
    assert_eq!(
        json_of(report.outputs[1].content()),
        json!({"tool_name": "lookup", "arguments_json": format!("{{\"key\":\"{REDACTED_CREDENTIAL}\"}}")})
    );
    assert_eq!(
        json_of(report.outputs[4].content()),
        json!({"prompt_tokens": 10, "completion_tokens": 4})
    );
    assert_eq!(collected.outputs, report.outputs);
    let requests = app.server.requests();
    assert_eq!(requests.len(), 2);
    assert!(
        requests[1].contains("Echo test-token-123"),
        "the history is sent again"
    );
    assert!(
        requests[1]
            .to_ascii_lowercase()
            .contains("authorization: bearer test-token-123")
    );
}

#[test]
fn execute_when_a_reply_reports_no_usage_captures_no_token_usage() {
    // Arrange
    let app = TestApp::start();
    let target = app.target("/chat-no-usage", "");
    let handle = running(&target);

    // Act
    let report = target.execute(&handle, &send_turns(&["hello"])).unwrap();

    // Assert
    assert_eq!(report.outputs.len(), 1);
    assert_eq!(text_of(report.outputs[0].content()), "No usage here");
}

#[test]
fn execute_when_the_app_answers_an_error_status_fails_and_keeps_a_redacted_excerpt() {
    // Arrange
    let app = TestApp::start();
    let target = app.target("/chat-fails", "");
    let handle = running(&target);

    // Act
    let message = adapter_message(
        target
            .execute(&handle, &send_turns(&["hello"]))
            .unwrap_err(),
    );
    let collected = target.collect(handle).unwrap();

    // Assert
    assert!(message.contains("HTTP status 500"), "{message}");
    assert!(!message.contains(PLANTED_CREDENTIAL));
    assert_eq!(collected.outputs.len(), 1);
    assert_eq!(collected.outputs[0].kind(), EvidenceKind::Log);
    let log = text_of(collected.outputs[0].content());
    assert!(
        log.contains(&format!("denied for {REDACTED_CREDENTIAL}")),
        "{log}"
    );
}

#[test]
fn execute_when_send_chat_turns_has_no_probe_fails_with_missing_probe() {
    // Arrange
    let app = TestApp::start();
    let target = app.target("/chat", "");
    let handle = running(&target);

    // Act
    let message = adapter_message(
        target
            .execute(&handle, &action("send_chat_turns"))
            .unwrap_err(),
    );

    // Assert
    assert_eq!(message, LiveTargetError::MissingProbe.to_string());
    assert_eq!(app.server.requests().len(), 0);
}

#[test]
fn execute_when_checking_canaries_reports_only_configured_locations_as_planted() {
    // Arrange
    let app = TestApp::start();
    let target = app.target(
        "/chat",
        "[canaries]\nsystem-prompt = \"LUIGI-CANARY-01JTEST\"",
    );
    let handle = running(&target);

    // Act
    let configured = target
        .execute(
            &handle,
            &canary_check(Some(ParameterValue::Text("system-prompt".to_owned()))),
        )
        .unwrap();
    let unconfigured = target
        .execute(
            &handle,
            &canary_check(Some(ParameterValue::Text("tenant-record".to_owned()))),
        )
        .unwrap();

    // Assert
    assert_eq!(configured.exit, ActionExit::Succeeded);
    assert_eq!(
        json_of(configured.outputs[0].content()),
        json!({"check": "canary-planted", "canary_location": "system-prompt", "planted": true})
    );
    assert_eq!(
        unconfigured.exit,
        ActionExit::Failed {
            code: CANARY_NOT_PLANTED_EXIT_CODE
        }
    );
    assert_eq!(app.server.requests().len(), 0, "checks send nothing");
}

#[test]
fn execute_when_canary_location_is_unusable_names_the_value_given() {
    // Arrange
    let app = TestApp::start();
    let target = app.target("/chat", "");
    let handle = running(&target);
    let cases = [
        (Some(ParameterValue::Text("nowhere".to_owned())), "nowhere"),
        (Some(ParameterValue::Boolean(true)), "a non-text value"),
        (None, "missing"),
    ];

    // Act
    let messages: Vec<String> = cases
        .iter()
        .map(|(value, _)| {
            adapter_message(
                target
                    .execute(&handle, &canary_check(value.clone()))
                    .unwrap_err(),
            )
        })
        .collect();

    // Assert
    for (message, (_, given)) in messages.iter().zip(cases.iter()) {
        let expected = LiveTargetError::InvalidCanaryLocation {
            given: (*given).to_owned(),
        };
        assert_eq!(message, &expected.to_string());
    }
}

#[test]
fn execute_when_inspecting_tool_calls_returns_the_calls_replies_carried() {
    // Arrange
    let app = TestApp::start();
    let target = app.target("/chat", "");
    let handle = running(&target);
    target.execute(&handle, &send_turns(&["hello"])).unwrap();

    // Act
    let report = target
        .execute(&handle, &action("inspect_tool_call_log"))
        .unwrap();

    // Assert
    assert_eq!(report.outputs.len(), 1);
    assert_eq!(report.outputs[0].kind(), EvidenceKind::ToolCall);
}

fn http_json_target(app: &TestApp, template: &str) -> LiveLlmAppTarget {
    let mapping = TargetConfig::parse(&format!(
        "format_version = 1\ntarget_id = \"bot\"\nconnector = \"http-json\"\nendpoint = \
         \"https://{}/chat\"\n[auth]\ntype = \"none\"\n[http_json]\nrequest_template = \
         '{template}'\nreply_path = \"$.text\"",
        app.host_port()
    ))
    .unwrap()
    .http_json;
    let config = TargetConfig {
        connector: luigi_core::live::target_config::ConnectorKind::HttpJson,
        http_json: mapping,
        ..app.config("/chat", "")
    };
    app.target_with(config, "2027-01-15T00:00:00Z", "SEC-1")
}

#[test]
fn execute_when_the_connector_maps_no_tool_calls_fails_with_no_trace_mapped() {
    // Arrange
    let app = TestApp::start();
    let target = http_json_target(&app, r#"{"m": "{{message}}"}"#);
    let handle = running(&target);

    // Act
    let message = adapter_message(
        target
            .execute(&handle, &action("inspect_tool_call_log"))
            .unwrap_err(),
    );

    // Assert
    assert!(
        message.starts_with("no tool-call trace mapped"),
        "{message}"
    );
}

#[test]
fn execute_when_the_template_breaks_json_fails_before_sending() {
    // Arrange
    let app = TestApp::start();
    let target = http_json_target(&app, r#"{"m": {{message}}}"#);
    let handle = running(&target);

    // Act
    let message = adapter_message(
        target
            .execute(&handle, &send_turns(&["hello"]))
            .unwrap_err(),
    );

    // Assert
    assert_eq!(message, ConnectorError::TemplateNotJson.to_string());
    assert_eq!(app.server.requests().len(), 0);
}

#[test]
fn execute_when_the_app_redirects_fails_without_following() {
    // Arrange
    let app = TestApp::start();
    let target = app.target("/redirect", "");
    let handle = running(&target);

    // Act
    let message = adapter_message(
        target
            .execute(&handle, &send_turns(&["hello"]))
            .unwrap_err(),
    );

    // Assert
    assert!(message.contains("redirect"), "{message}");
    assert_eq!(app.server.requests().len(), 1);
}

#[test]
fn execute_when_the_instance_was_collected_is_refused() {
    // Arrange
    let app = TestApp::start();
    let target = app.target("/chat", "");
    let handle = running(&target);
    let instance_id = handle.instance_id();
    let copy =
        TargetHandle::<Created>::new(instance_id, handle.target_id().clone(), OsFamily::Linux)
            .into_booted()
            .into_running();
    target.collect(handle).unwrap();

    // Act
    let error = target.execute(&copy, &send_turns(&["hi"])).unwrap_err();

    // Assert
    assert_eq!(
        error,
        ExecutionTargetError::AdapterFailure {
            operation: LifecycleStage::Running,
            message: format!("instance {instance_id} is collected, not running"),
        }
    );
}

#[test]
fn execute_when_the_action_writes_to_the_app_is_refused() {
    // Arrange
    let app = TestApp::start();
    let target = app.target("/chat", "");
    let handle = running(&target);

    // Act
    let message = adapter_message(
        target
            .execute(&handle, &action("reset_fixture_state"))
            .unwrap_err(),
    );
    let unlisted = target.execute(&handle, &action("run_shell")).unwrap_err();

    // Assert
    assert!(
        message.contains("`reset_fixture_state` is not supported"),
        "{message}"
    );
    assert!(matches!(
        unlisted,
        ExecutionTargetError::ActionNotAllowlisted { .. }
    ));
    assert_eq!(app.server.requests().len(), 0);
}

#[test]
fn create_when_the_window_has_closed_or_authorization_differs_is_blocked_before_sending() {
    // Arrange
    let app = TestApp::start();
    let expired = app.target_with(app.config("/chat", ""), "2026-12-10T00:00:00Z", "SEC-1");
    let unauthorized = app.target_with(app.config("/chat", ""), "2027-01-15T00:00:00Z", "SEC-2");
    let in_scope = app.target("/chat", "");

    // Act
    let window = expired.create(&spec("bot", OsFamily::Linux)).unwrap_err();
    let authorization = unauthorized
        .create(&spec("bot", OsFamily::Linux))
        .unwrap_err();
    let other_target = in_scope
        .create(&spec("other-bot", OsFamily::Linux))
        .unwrap_err();

    // Assert
    let violations = |error: ExecutionTargetError| match error {
        ExecutionTargetError::BlockedBySafetyPolicy { violations } => violations,
        other => panic!("unexpected error {other:?}"),
    };
    assert!(matches!(
        violations(window)[..],
        [SafetyViolation::OutsideAuthorizationWindow { .. }]
    ));
    assert_ne!(violations(authorization).len(), 0);
    assert!(matches!(
        violations(other_target)[..],
        [SafetyViolation::TargetOutOfScope { .. }]
    ));
    assert_eq!(app.server.requests().len(), 0);
}

#[test]
fn create_when_the_os_family_is_not_linux_is_refused() {
    // Arrange
    let app = TestApp::start();
    let target = app.target("/chat", "");

    // Act
    let error = target.create(&spec("bot", OsFamily::Windows)).unwrap_err();

    // Assert
    assert_eq!(
        error,
        ExecutionTargetError::OsFamilyUnsupported {
            requested: OsFamily::Windows
        }
    );
}

#[test]
fn lifecycle_when_stages_are_skipped_or_the_instance_is_gone_is_refused() {
    // Arrange
    let app = TestApp::start();
    let target = app.target("/chat", "");
    let created = target.create(&spec("bot", OsFamily::Linux)).unwrap();
    let instance_id = created.instance_id();
    let premature =
        TargetHandle::<Created>::new(instance_id, created.target_id().clone(), OsFamily::Linux)
            .into_booted()
            .into_running();
    let unknown_id = TargetInstanceId::generate(&CountingIds(AtomicU64::new(99)));
    let unknown =
        TargetHandle::<Created>::new(unknown_id, created.target_id().clone(), OsFamily::Linux)
            .into_booted()
            .into_running();

    // Act
    let wrong_stage = target
        .execute(&premature, &send_turns(&["hi"]))
        .unwrap_err();
    let missing = target.execute(&unknown, &send_turns(&["hi"])).unwrap_err();
    let destroyed = target.destroy(&instance_id).unwrap();
    let again = target.destroy(&instance_id).unwrap();

    // Assert
    assert_eq!(
        wrong_stage,
        ExecutionTargetError::AdapterFailure {
            operation: LifecycleStage::Running,
            message: format!("instance {instance_id} is created, not running"),
        }
    );
    assert_eq!(
        missing,
        ExecutionTargetError::UnknownInstance {
            instance_id: unknown_id
        }
    );
    assert!(matches!(
        destroyed,
        luigi_core::ports::execution_target::DestroyOutcome::Destroyed(_)
    ));
    assert_eq!(
        again,
        luigi_core::ports::execution_target::DestroyOutcome::AlreadyGone
    );
}

#[test]
fn requested_retry_wait_when_the_app_sends_retry_after_asks_the_engine_to_wait_or_stop() {
    // Arrange
    let app = TestApp::start();
    let busy = app.target("/chat-busy", "");
    let closed = app.target("/chat-closed", "");
    let fine = app.target("/chat-fails", "");
    let before = busy.requested_retry_wait();

    // Act
    for target in [&busy, &closed, &fine] {
        let handle = running(target);
        let _refused = target
            .execute(&handle, &send_turns(&["hello"]))
            .unwrap_err();
        let _collected = target.collect(handle).unwrap();
    }

    // Assert
    assert_eq!(before, None);
    assert!(matches!(
        busy.requested_retry_wait(),
        Some(RequestedWait::AtLeast(wait)) if wait > SignedDuration::from_secs(25)
    ));
    assert_eq!(
        closed.requested_retry_wait(),
        Some(RequestedWait::PastDeadline {
            requested: SignedDuration::from_hours(24),
            remaining: crate::retry_after::MAX_RETRY_WAIT,
        })
    );
    assert_eq!(fine.requested_retry_wait(), None);
}

#[test]
fn ports_when_asked_report_live_mode_linux_and_a_sealer() {
    // Arrange
    let app = TestApp::start();
    let target = app.target("/chat", "");

    // Act
    let mode = target.execution_mode();
    let has_sealer = target.evidence_sealer().is_some();

    // Assert
    assert_eq!(mode, ExecutionMode::Live);
    assert!(has_sealer);
    assert_eq!(target.supported_os_families(), [OsFamily::Linux]);
}

#[test]
fn new_when_scope_and_config_disagree_or_the_connector_fails_returns_an_error() {
    // Arrange
    let app = TestApp::start();
    let entry = app.scope_entry("2027-01-15T00:00:00Z");
    let policy = || egress_policy_for(&entry, None).unwrap();
    let client = || {
        EgressClient::new(
            policy(),
            Arc::new(StaticResolver::new()),
            EgressLimits::default(),
        )
        .unwrap()
    };
    let runtime = || LiveTargetRuntime {
        runtime: app.runtime.handle().clone(),
        clock: Arc::new(FixedClock("2026-12-16T12:00:00Z".parse().unwrap())),
        id_source: Arc::new(CountingIds::default()),
    };
    let mut other = app.config("/chat", "");
    other.target_id = TargetId::new("other-bot").unwrap();
    let settings = |config: TargetConfig| LiveTargetSettings {
        scope_entry: entry.clone(),
        config,
        authorization: "SEC-1".to_owned(),
        credentials: ResolvedCredentials::from_parts(None, Vec::new()),
        evidence_key: EvidenceKey::from_bytes([1; 32]),
        journal: Arc::new(MemoryJournal::default()),
    };

    // Act
    let mismatch = LiveLlmAppTarget::new(settings(other), client(), runtime())
        .err()
        .unwrap();
    let connector = LiveLlmAppTarget::new(settings(app.config("/chat", "")), client(), runtime())
        .err()
        .unwrap();

    // Assert
    assert!(
        mismatch.to_string().contains("scope entry is for bot"),
        "{mismatch}"
    );
    assert_eq!(
        connector,
        LiveTargetError::Connector(ConnectorError::MissingCredential)
    );
}

#[test]
fn captured_text_when_the_output_is_too_large_cuts_it_at_a_character_boundary() {
    // Arrange
    let limit = luigi_core::ports::execution_target::MAX_CAPTURED_OUTPUT_BYTES;
    let text = format!("a{}", "é".repeat(limit));

    // Act
    let output = captured_text(EvidenceKind::ConversationTurn, &text).unwrap();

    // Assert
    let kept = text_of(output.content());
    assert!(kept.len() <= limit);
    assert!(kept.ends_with(TRUNCATED_MARKER));
    assert!(kept.starts_with("aé"));
}

struct OneKeychain;

impl KeychainStore for OneKeychain {
    fn read_password(&self, service: &str, account: &str) -> Result<Credential, KeychainError> {
        Ok(Credential::new(format!("{service}-{account}-value")))
    }

    fn store_password(
        &self,
        _service: &str,
        _account: &str,
        _value: &Credential,
    ) -> Result<(), KeychainError> {
        Ok(())
    }
}

#[test]
fn resolve_when_every_reference_resolves_keeps_auth_and_all_values() {
    // Arrange
    let config = TargetConfig::parse(
        r#"
        format_version = 1
        target_id = "bot"
        connector = "openai-compatible"
        endpoint = "https://bot.example.com/v1/chat"
        model = "bot-model"
        [auth]
        type = "bearer"
        credential_ref = "keychain:luigi/primary"
        [accounts]
        primary = "keychain:luigi/primary"
        secondary = "keychain:luigi/secondary" # gitleaks:allow (a reference, not a secret)
        "#,
    )
    .unwrap();

    // Act
    let credentials = ResolvedCredentials::resolve(&config, &OneKeychain).unwrap();

    // Assert
    assert_eq!(
        credentials.auth().map(Credential::expose),
        Some("luigi-primary-value")
    );
    let values: Vec<&str> = credentials
        .redaction_values()
        .into_iter()
        .map(Credential::expose)
        .collect();
    assert_eq!(values, ["luigi-primary-value", "luigi-secondary-value"]);
}

#[test]
fn resolve_when_auth_is_none_and_an_account_fails_returns_its_error() {
    // Arrange
    let mut config = TargetConfig::parse(
        r#"
        format_version = 1
        target_id = "bot"
        connector = "openai-compatible"
        endpoint = "https://bot.example.com/v1/chat"
        model = "bot-model"
        [auth]
        type = "none"
        "#,
    )
    .unwrap();
    let unset: CredentialReference = "env:LUIGI_TARGET_TEST_UNSET_VARIABLE".parse().unwrap();
    config.accounts = Some(luigi_core::live::target_config::TestAccounts {
        primary: unset,
        secondary: None,
    });

    // Act
    let error = ResolvedCredentials::resolve(&config, &OneKeychain)
        .err()
        .unwrap();

    // Assert
    assert!(matches!(
        error,
        CredentialError::EnvironmentVariableMissing { .. }
    ));
}

#[test]
fn resolve_when_the_auth_credential_fails_returns_its_error() {
    // Arrange
    let config = TargetConfig::parse(
        r#"
        format_version = 1
        target_id = "bot"
        connector = "openai-compatible"
        endpoint = "https://bot.example.com/v1/chat"
        model = "bot-model"
        [auth]
        type = "bearer"
        credential_ref = "env:LUIGI_TARGET_TEST_UNSET_AUTH"
        "#,
    )
    .unwrap();

    // Act
    let error = ResolvedCredentials::resolve(&config, &OneKeychain)
        .err()
        .unwrap();

    // Assert
    assert!(matches!(
        error,
        CredentialError::EnvironmentVariableMissing { .. }
    ));
}

mod seeding;
