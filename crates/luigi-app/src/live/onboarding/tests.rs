//! Tests of `luigi target add`, the check's refusals and `luigi target canary`. The benign
//! request itself is tested against the loopback HTTPS app in `tests/live`.

use luigi_core::primitives::untrusted_text::UntrustedText;
use luigi_test_support::{
    fakes::keychain::MemoryKeychain, sequential_id_source::SequentialIdSource,
};

use super::*;
use crate::test_harness::{LIVE_NOW, LIVE_TARGET, LiveFixture, live_environment, real_sources};

fn add_input(fixture: &LiveFixture, target_id: &str) -> AddTargetInput {
    AddTargetInput {
        paths: fixture.paths.clone(),
        target_id: target_id.parse().unwrap(),
        connector: "http-json".to_owned(),
        endpoint: "https://bot.luigi-test.invalid/chat".to_owned(),
        model: None,
        auth: AuthChoice::Header,
        credential_ref: Some("keychain:luigi/new-bot".to_owned()),
        header_name: Some("x-api-key".to_owned()),
        request_template: Some(r#"{"input": "{{message}}"}"#.to_owned()),
        reply_path: Some("$.output".to_owned()),
        force: false,
    }
}

fn canary_input(fixture: &LiveFixture) -> CreateCanariesInput {
    CreateCanariesInput {
        paths: fixture.paths.clone(),
        target_id: LIVE_TARGET.parse().unwrap(),
        category: CategoryId::new("21-ai-ml-llm").unwrap(),
        sources: real_sources(),
    }
}

#[test]
fn add_target_when_the_values_are_valid_writes_references_and_refuses_to_overwrite() {
    // Arrange
    let fixture = LiveFixture::standard();
    let input = add_input(&fixture, "new-bot");
    let bearer = AddTargetInput {
        connector: "openai-compatible".to_owned(),
        model: Some("bot-model".to_owned()),
        auth: AuthChoice::Bearer,
        credential_ref: Some("env:NEW_BOT_TOKEN".to_owned()),
        header_name: None,
        request_template: None,
        reply_path: None,
        force: true,
        ..add_input(&fixture, "new-bot")
    };
    let open = AddTargetInput {
        auth: AuthChoice::None,
        credential_ref: None,
        header_name: None,
        ..add_input(&fixture, "open-bot")
    };

    // Act
    let added = add_target(&input).unwrap();
    let again = add_target(&input);
    let replaced = add_target(&bearer).unwrap();
    let opened = add_target(&open).unwrap();

    // Assert
    let text = std::fs::read_to_string(&replaced.path).unwrap();
    assert!(text.starts_with(ADDED_HEADER));
    assert!(text.contains("credential_ref = \"env:NEW_BOT_TOKEN\""));
    assert_eq!(added.path, replaced.path);
    assert_eq!(added.next_steps.len(), 3);
    assert!(matches!(again, Err(LiveError::TargetExists { .. })));
    assert!(
        std::fs::read_to_string(&opened.path)
            .unwrap()
            .contains("type = \"none\"")
    );
}

#[test]
fn add_target_when_a_value_is_refused_or_the_folder_is_unwritable_writes_nothing() {
    // Arrange
    let fixture = LiveFixture::standard();
    let value = AddTargetInput {
        credential_ref: Some("the-token-itself".to_owned()),
        ..add_input(&fixture, "bad-bot")
    };
    let blocked = fixture.folder.path().join("a-file");
    std::fs::write(&blocked, "not a folder").unwrap();
    let unwritable = AddTargetInput {
        paths: LivePaths {
            targets_dir: blocked.join("targets"),
            ..fixture.paths.clone()
        },
        ..add_input(&fixture, "new-bot")
    };

    // Act
    let refused = add_target(&value);
    let failed = add_target(&unwritable);

    // Assert
    assert!(matches!(refused, Err(LiveError::TargetConfig { .. })));
    assert!(
        !fixture
            .paths
            .target_config(&"bad-bot".parse().unwrap())
            .exists()
    );
    assert!(failed.unwrap_err().to_string().starts_with("cannot write "));
}

#[test]
fn prepare_check_when_scope_or_credentials_fail_refuses_before_anything_is_sent() {
    // Arrange
    let fixture = LiveFixture::standard();
    let keychain = MemoryKeychain::default();
    let input = CheckTargetInput {
        paths: fixture.paths,
        target_id: LIVE_TARGET.parse().unwrap(),
        authorization: None,
    };
    let unknown = CheckTargetInput {
        target_id: "other-bot".parse().unwrap(),
        ..input.clone()
    };
    let wrong_reference = CheckTargetInput {
        authorization: Some("SEC-0000".to_owned()),
        ..input.clone()
    };
    let now: UtcTimestamp = LIVE_NOW.parse().unwrap();

    // Act
    let ready = prepare_check(&input, &live_environment, &keychain, now);
    let out_of_scope = prepare_check(&unknown, &live_environment, &keychain, now);
    let mismatched = prepare_check(&wrong_reference, &live_environment, &keychain, now);
    let expired = prepare_check(
        &input,
        &live_environment,
        &keychain,
        "2027-02-01T00:00:00Z".parse().unwrap(),
    );
    let no_token = prepare_check(&input, &|_| None, &keychain, now);

    // Assert
    assert!(ready.is_ok());
    for refused in [out_of_scope, mismatched, expired] {
        assert!(matches!(refused, Err(LiveError::Scope { .. })));
    }
    assert!(matches!(no_token, Err(LiveError::Credentials(_))));
}

#[test]
fn prepare_check_when_the_scope_file_or_the_configuration_is_missing_refuses() {
    // Arrange
    let without_scope = LiveFixture::standard();
    std::fs::remove_file(&without_scope.paths.scope_file).unwrap();
    let without_config = LiveFixture::standard();
    std::fs::remove_file(
        without_config
            .paths
            .targets_dir
            .join(format!("{LIVE_TARGET}.toml")),
    )
    .unwrap();
    let keychain = MemoryKeychain::default();
    let now: UtcTimestamp = LIVE_NOW.parse().unwrap();
    let input = |fixture: &LiveFixture| CheckTargetInput {
        paths: fixture.paths.clone(),
        target_id: LIVE_TARGET.parse().unwrap(),
        authorization: None,
    };

    // Act
    let no_scope = prepare_check(&input(&without_scope), &live_environment, &keychain, now);
    let no_config = prepare_check(&input(&without_config), &live_environment, &keychain, now);

    // Assert
    assert!(matches!(
        no_scope,
        Err(LiveError::ScopeFileUnreadable { .. })
    ));
    assert!(matches!(
        no_config,
        Err(LiveError::TargetConfigUnreadable { .. })
    ));
}

#[test]
fn check_failure_auth_when_the_app_refuses_the_credential_is_rejected() {
    // Arrange
    let status = |status| {
        CheckFailure::Request(ConnectorError::Status {
            status,
            excerpt: UntrustedText::new("reply", ""),
            retry_after: None,
        })
    };

    // Act / Assert
    assert_eq!(status(401).auth(), "rejected");
    assert_eq!(status(403).auth(), "rejected");
    assert_eq!(status(500).auth(), "unknown");
    assert_eq!(
        CheckFailure::Request(ConnectorError::ReplyNotJson).auth(),
        "unknown"
    );
}

#[test]
fn check_entry_when_written_records_the_findings_without_app_text() {
    // Arrange
    let check = TargetCheck {
        banner: LIVE_BANNER,
        target_id: LIVE_TARGET.parse().unwrap(),
        environment: "staging",
        endpoint: "bot.luigi-test.invalid:443".to_owned(),
        connector: "openai-compatible",
        scope: "allowed",
        auth: "accepted",
        reply_found: true,
        reply_says_ready: true,
        tool_call_trace: true,
        usage_reported: true,
        canaries: Vec::new(),
        problem: None,
    };
    let actor = AuditActor::CliUser {
        user: "alice".to_owned(),
    };

    // Act
    let entry = check_entry(
        &check,
        actor,
        LIVE_NOW.parse().unwrap(),
        &SequentialIdSource::new(5),
    );

    // Assert
    assert!(check.is_ready());
    assert_eq!(entry.action, TARGET_CHECK_ACTION);
    assert_eq!(entry.target, "target:support-bot");
    assert_eq!(entry.details["auth"], "accepted");
    assert_eq!(
        (
            AddTarget::REQUIRED_ROLE,
            CheckTarget::REQUIRED_ROLE,
            CreateCanaries::REQUIRED_ROLE
        ),
        (
            RequiredRole::LiveRequester,
            RequiredRole::LiveRequester,
            RequiredRole::Analyst
        )
    );
    assert_eq!(
        [AddTarget::NAME, CheckTarget::NAME, CreateCanaries::NAME],
        ["add_target", "check_target", "create_canaries"]
    );
}

#[test]
fn create_and_write_canaries_when_locations_are_missing_add_a_canaries_table_once() {
    // Arrange
    let planted = LiveFixture::standard();
    let empty = LiveFixture::with_config("");
    let ids = SequentialIdSource::new(40);

    // Act
    let partly = create_canaries(&canary_input(&planted), &ids).unwrap();
    let missing = create_canaries(&canary_input(&empty), &ids).unwrap();
    let written = write_canaries(&canary_input(&empty), missing.clone()).unwrap();
    let after = create_canaries(&canary_input(&empty), &ids).unwrap();
    let twice = write_canaries(&canary_input(&empty), missing.clone());

    // Assert
    assert_eq!(partly.already_planted, [CanaryLocation::SystemPrompt]);
    assert!(
        partly
            .canaries
            .iter()
            .all(|canary| canary.canary.starts_with("LUIGI-CANARY-"))
    );
    assert!(missing.canaries.len() > partly.canaries.len());
    assert!(!missing.written && written.written);
    assert_eq!(after.canaries.len(), 0);
    assert!(matches!(twice, Err(LiveError::CanariesTableExists { .. })));
    for location in CanaryLocation::ALL {
        assert_ne!(planting_instruction(location), "");
    }
}

#[test]
fn create_canaries_when_the_configuration_or_scenarios_are_missing_says_so() {
    // Arrange
    let fixture = LiveFixture::standard();
    let ids = SequentialIdSource::new(40);
    let unknown = CreateCanariesInput {
        target_id: "other-bot".parse().unwrap(),
        ..canary_input(&fixture)
    };
    let no_sources = CreateCanariesInput {
        sources: SourcePaths {
            catalog_dir: fixture.folder.path().join("no-catalog"),
            ..real_sources()
        },
        ..canary_input(&fixture)
    };
    let read_only = LiveFixture::with_config("");
    let config_path = read_only.paths.target_config(&LIVE_TARGET.parse().unwrap());
    let created = create_canaries(&canary_input(&read_only), &ids).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o400)).unwrap();
    }

    // Act
    let missing = create_canaries(&unknown, &ids);
    let unloaded = create_canaries(&no_sources, &ids);
    let unwritable = write_canaries(&canary_input(&read_only), created);
    let unread = write_canaries(&unknown, partly_empty());

    // Assert
    assert!(matches!(
        missing,
        Err(LiveError::TargetConfigUnreadable { .. })
    ));
    assert!(matches!(unloaded, Err(LiveError::Run(_))));
    assert!(matches!(unwritable, Err(LiveError::TargetWrite { .. })));
    assert!(matches!(
        unread,
        Err(LiveError::TargetConfigUnreadable { .. })
    ));
}

fn partly_empty() -> CreatedCanaries {
    CreatedCanaries {
        target_id: "other-bot".parse().unwrap(),
        path: String::new(),
        already_planted: Vec::new(),
        canaries: Vec::new(),
        written: false,
    }
}
