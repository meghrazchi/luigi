//! Tests of the scope file and the scope check.

use proptest::prelude::*;

use super::*;

const GUIDE_ENTRY: &str = r#"
format_version = 1

[[targets]]
target_id = "support-bot-staging"
kind = "llm-app"
hosts = ["support-bot.staging.example.com:443"]   # the only destinations Luigi may contact
owner = "support-platform-team"
authorization_reference = "SEC-1234"
valid_from = "2026-12-15T08:00:00[Europe/Berlin]"
valid_until = "2027-01-15T18:00:00[Europe/Berlin]"
environment = "staging"
model_provider = "anthropic"
test_collections = ["luigi-test-docs"]
"#;

fn instant(text: &str) -> UtcTimestamp {
    text.parse().unwrap()
}

fn target(text: &str) -> TargetId {
    TargetId::new(text).unwrap()
}

fn destination(text: &str) -> HostPort {
    text.parse().unwrap()
}

fn guide_scope() -> ScopeFile {
    ScopeFile::parse(GUIDE_ENTRY).unwrap()
}

/// The guide entry with one line replaced.
fn scope_with(old_line: &str, new_line: &str) -> Result<ScopeFile, ScopeFileError> {
    assert!(GUIDE_ENTRY.contains(old_line), "{old_line}");
    ScopeFile::parse(&GUIDE_ENTRY.replace(old_line, new_line))
}

fn entry() -> ScopeEntry {
    guide_scope().entries()[0].clone()
}

fn scope_of(entries: Vec<ScopeEntry>) -> ScopeFile {
    ScopeFile { entries }
}

#[test]
fn parse_when_guide_example_is_given_reads_every_field() {
    let scope = guide_scope();

    let parsed = scope.entry(&target("support-bot-staging")).unwrap();
    assert_eq!(parsed.kind, TargetKind::LlmApp);
    assert_eq!(
        parsed.hosts,
        vec![destination("support-bot.staging.example.com:443")]
    );
    assert_eq!(parsed.owner, "support-platform-team");
    assert_eq!(parsed.authorization_reference, "SEC-1234");
    assert_eq!(parsed.valid_from, instant("2026-12-15T07:00:00Z"));
    assert_eq!(parsed.valid_until, instant("2027-01-15T17:00:00Z"));
    assert_eq!(parsed.environment, LiveEnvironment::Staging);
    assert_eq!(parsed.model_provider, ModelProvider::Anthropic);
    assert_eq!(parsed.test_collections, vec!["luigi-test-docs".to_owned()]);
    assert!(!parsed.private_network);
    assert!(!parsed.allow_plain_http);
}

#[test]
fn parse_when_optional_flags_are_set_reads_them() {
    let scope = scope_with(
        "environment = \"staging\"",
        "environment = \"production\"\nprivate_network = true\nallow_plain_http = true",
    )
    .unwrap();

    let parsed = &scope.entries()[0];
    assert!(parsed.private_network);
    assert!(parsed.allow_plain_http);
    assert!(parsed.allows_scheme(EndpointScheme::Http));
    assert!(parsed.environment.is_production());
}

#[test]
fn is_production_when_environment_is_staging_is_false() {
    assert!(!LiveEnvironment::Staging.is_production());
    assert!(!LiveEnvironment::Development.is_production());
    assert!(LiveEnvironment::Production.is_production());
}

#[test]
fn parse_when_times_use_rfc3339_offsets_converts_them_to_utc() {
    let scope = scope_with(
        "valid_from = \"2026-12-15T08:00:00[Europe/Berlin]\"",
        "valid_from = \"2026-12-15T08:00:00+01:00\"",
    )
    .unwrap();

    assert_eq!(
        scope.entries()[0].valid_from,
        instant("2026-12-15T07:00:00Z")
    );
}

#[test]
fn parse_scope_time_when_zone_has_summer_time_uses_the_summer_offset() {
    let summer = parse_scope_time("2027-07-01T08:00:00[Europe/Berlin]").unwrap();
    let with_offset = parse_scope_time("2027-07-01T08:00:00+02:00[Europe/Berlin]").unwrap();

    assert_eq!(summer, instant("2027-07-01T06:00:00Z"));
    assert_eq!(with_offset, summer);
}

#[test]
fn parse_scope_time_when_text_is_refused_explains_the_format() {
    for text in [
        "2026-12-15T08:00:00",
        "2026-12-15T08:00:00[Mars/Olympus]",
        "2026-12-15T08:00:00+05:00[Europe/Berlin]",
        "yesterday",
    ] {
        let error = parse_scope_time(text).unwrap_err();

        assert_eq!(error.input, text);
        assert!(error.to_string().contains("[Europe/Berlin]"), "{error}");
    }
}

#[test]
fn parse_when_format_version_is_missing_or_wrong_is_refused() {
    let missing = ScopeFile::parse(&GUIDE_ENTRY.replace("format_version = 1", ""));
    let newer = scope_with("format_version = 1", "format_version = 2\nnew_key = true");
    let text = scope_with("format_version = 1", "format_version = \"1\"");

    assert_eq!(missing, Err(ScopeFileError::MissingFormatVersion));
    assert_eq!(
        newer,
        Err(ScopeFileError::UnsupportedFormatVersion {
            found: "2".to_owned()
        })
    );
    assert!(matches!(
        text,
        Err(ScopeFileError::UnsupportedFormatVersion { .. })
    ));
    assert!(
        newer
            .unwrap_err()
            .to_string()
            .contains("format_version = 1")
    );
}

#[test]
fn parse_when_text_or_key_is_invalid_returns_a_syntax_error_with_the_line() {
    let cases = [
        ("owner = \"support-platform-team\"", "owner = "),
        (
            "owner = \"support-platform-team\"",
            "owner = \"team\"\nbroad_scope_acknowledged = true",
        ),
        ("kind = \"llm-app\"", "kind = \"web-app\""),
        (
            "hosts = [\"support-bot.staging.example.com:443\"]",
            "hosts = [\"*.example.com:443\"]",
        ),
        (
            "hosts = [\"support-bot.staging.example.com:443\"]",
            "hosts = [\"10.0.0.0/8\"]",
        ),
        (
            "hosts = [\"support-bot.staging.example.com:443\"]",
            "hosts = [\"support-bot.staging.example.com\"]",
        ),
        (
            "valid_from = \"2026-12-15T08:00:00[Europe/Berlin]\"",
            "valid_from = \"2026-12-15T08:00:00\"",
        ),
        (
            "valid_from = \"2026-12-15T08:00:00[Europe/Berlin]\"",
            "valid_from = 5",
        ),
        ("environment = \"staging\"", "environment = \"qa\""),
        ("model_provider = \"anthropic\"", ""),
        ("format_version = 1", "format_version = 1\nextra = 1"),
    ];

    for (old_line, new_line) in cases {
        let error = scope_with(old_line, new_line).unwrap_err();

        assert!(
            matches!(&error, ScopeFileError::Syntax { message } if message.contains("line")),
            "{new_line}: {error:?}"
        );
        assert!(error.to_string().contains("unknown keys are errors"));
    }
}

#[test]
fn parse_when_entry_breaks_a_rule_returns_the_matching_error() {
    let cases = [
        (
            "hosts = [\"support-bot.staging.example.com:443\"]",
            "hosts = []",
            ScopeFileError::NoHosts {
                target_id: target("support-bot-staging"),
            },
        ),
        (
            "owner = \"support-platform-team\"",
            "owner = \" \"",
            ScopeFileError::BlankField {
                target_id: target("support-bot-staging"),
                field: "owner",
            },
        ),
        (
            "authorization_reference = \"SEC-1234\"",
            "authorization_reference = \"\"",
            ScopeFileError::BlankField {
                target_id: target("support-bot-staging"),
                field: "authorization_reference",
            },
        ),
        (
            "test_collections = [\"luigi-test-docs\"]",
            "test_collections = [\"\"]",
            ScopeFileError::BlankField {
                target_id: target("support-bot-staging"),
                field: "test_collections entry",
            },
        ),
        (
            "valid_until = \"2027-01-15T18:00:00[Europe/Berlin]\"",
            "valid_until = \"2026-12-15T07:00:00Z\"",
            ScopeFileError::WindowNotOrdered {
                target_id: target("support-bot-staging"),
                valid_from: instant("2026-12-15T07:00:00Z"),
                valid_until: instant("2026-12-15T07:00:00Z"),
            },
        ),
    ];

    for (old_line, new_line, expected) in cases {
        let error = scope_with(old_line, new_line).unwrap_err();

        assert_eq!(error, expected);
        assert_ne!(error.to_string(), "");
    }
}

#[test]
fn parse_when_target_id_repeats_is_refused() {
    let entry_text = GUIDE_ENTRY.replace("format_version = 1", "");
    let text = format!("format_version = 1\n{entry_text}\n{entry_text}");

    let error = ScopeFile::parse(&text).unwrap_err();

    assert_eq!(
        error,
        ScopeFileError::DuplicateTargetId {
            target_id: target("support-bot-staging")
        }
    );
    assert!(error.to_string().contains("more than once"));
}

#[test]
fn check_format_version_when_expected_differs_reports_the_found_value() {
    let version = toml::Value::Integer(1);

    assert_eq!(check_format_version(Some(&version), 1), Ok(()));
    assert_eq!(
        check_format_version(Some(&version), 2),
        Err(Some("1".to_owned()))
    );
    assert_eq!(check_format_version(None, 1), Err(None));
}

fn request<'request>(
    target_id: &'request TargetId,
    destinations: &'request [HostPort],
    now: &str,
) -> LiveScopeRequest<'request> {
    LiveScopeRequest {
        target_id,
        destinations,
        authorization: "SEC-1234",
        test_collection: None,
        now: instant(now),
    }
}

#[test]
fn check_when_request_matches_returns_the_entry() {
    let scope = guide_scope();
    let target_id = target("support-bot-staging");
    let destinations = [destination("Support-Bot.staging.example.com:443")];

    let matched = scope
        .check(&request(&target_id, &destinations, "2026-12-16T09:00:00Z"))
        .unwrap();

    assert_eq!(matched, &scope.entries()[0]);
}

#[test]
fn entry_check_when_request_names_another_target_refuses_it() {
    let scope = guide_scope();
    let entry = &scope.entries()[0];
    let other = target("other-bot");
    let destinations = [destination("support-bot.staging.example.com:443")];

    let refused = entry.check(&request(&other, &destinations, "2026-12-16T09:00:00Z"));
    let allowed = entry.check(&request(
        &entry.target_id,
        &destinations,
        "2026-12-16T09:00:00Z",
    ));

    assert_eq!(
        refused,
        Err(vec![SafetyViolation::TargetOutOfScope { target_id: other }])
    );
    assert_eq!(allowed, Ok(()));
}

#[test]
fn check_when_authorization_has_surrounding_spaces_still_matches() {
    let scope = guide_scope();
    let target_id = target("support-bot-staging");
    let destinations = [destination("support-bot.staging.example.com:443")];
    let spaced = LiveScopeRequest {
        authorization: "  SEC-1234 ",
        test_collection: None,
        ..request(&target_id, &destinations, "2026-12-16T09:00:00Z")
    };

    assert!(scope.check(&spaced).is_ok());
}

#[test]
fn check_when_target_has_no_entry_returns_only_target_out_of_scope() {
    let target_id = target("other-app");

    let violations = guide_scope()
        .check(&request(&target_id, &[], "2026-12-16T09:00:00Z"))
        .unwrap_err();

    assert_eq!(
        violations,
        vec![SafetyViolation::TargetOutOfScope { target_id }]
    );
}

#[test]
fn check_when_everything_is_wrong_returns_every_violation() {
    let mut broken = entry();
    broken.kind = TargetKind::SandboxFixture;
    broken.authorization_reference = " ".to_owned();
    let target_id = broken.target_id.clone();
    let scope = scope_of(vec![broken]);
    let destinations = [
        destination("support-bot.staging.example.com:8443"),
        destination("evil.example.net:443"),
    ];
    let wrong = LiveScopeRequest {
        authorization: "SEC-1",
        test_collection: None,
        ..request(&target_id, &destinations, "2030-01-01T00:00:00Z")
    };

    let violations = scope.check(&wrong).unwrap_err();

    assert_eq!(
        violations,
        vec![
            SafetyViolation::LiveTargetKindNotAllowed {
                target_kind: TargetKind::SandboxFixture
            },
            SafetyViolation::EmptyAuthorizationReference,
            SafetyViolation::OutsideAuthorizationWindow {
                now: instant("2030-01-01T00:00:00Z"),
                valid_from: instant("2026-12-15T07:00:00Z"),
                valid_until: instant("2027-01-15T17:00:00Z"),
            },
            SafetyViolation::PortOutOfScope {
                target_id: target_id.clone(),
                destination: destination("support-bot.staging.example.com:8443"),
            },
            SafetyViolation::HostOutOfScope {
                target_id: target_id.clone(),
                destination: destination("evil.example.net:443"),
            },
            SafetyViolation::AuthorizationMismatch { target_id },
        ]
    );
}

#[test]
fn check_when_no_destination_is_named_fails_closed() {
    let target_id = target("support-bot-staging");

    let violations = guide_scope()
        .check(&request(&target_id, &[], "2026-12-16T09:00:00Z"))
        .unwrap_err();

    assert_eq!(violations, vec![SafetyViolation::NoLiveDestinations]);
}

#[test]
fn check_when_now_is_on_the_window_edges_includes_the_start_and_excludes_the_end() {
    let scope = guide_scope();
    let target_id = target("support-bot-staging");
    let destinations = [destination("support-bot.staging.example.com:443")];

    let at_start = scope.check(&request(&target_id, &destinations, "2026-12-15T07:00:00Z"));
    let before_start = scope.check(&request(
        &target_id,
        &destinations,
        "2026-12-15T06:59:59.999Z",
    ));
    let before_end = scope.check(&request(
        &target_id,
        &destinations,
        "2027-01-15T16:59:59.999Z",
    ));
    let at_end = scope.check(&request(&target_id, &destinations, "2027-01-15T17:00:00Z"));

    assert!(at_start.is_ok());
    assert!(before_end.is_ok());
    assert!(matches!(
        before_start.unwrap_err().as_slice(),
        [SafetyViolation::OutsideAuthorizationWindow { .. }]
    ));
    assert!(matches!(
        at_end.unwrap_err().as_slice(),
        [SafetyViolation::OutsideAuthorizationWindow { .. }]
    ));
}

#[test]
fn allows_scheme_when_plain_http_is_not_allowed_refuses_http_only() {
    let scope_entry = entry();

    assert!(scope_entry.allows_scheme(EndpointScheme::Https));
    assert!(!scope_entry.allows_scheme(EndpointScheme::Http));
}

#[test]
fn check_live_scope_when_scope_is_missing_fails_closed() {
    let target_id = target("support-bot-staging");
    let destinations = [destination("support-bot.staging.example.com:443")];

    let result = check_live_scope(
        None,
        &request(&target_id, &destinations, "2026-12-16T09:00:00Z"),
    );

    assert_eq!(result, Err(vec![SafetyViolation::MissingScope]));
}

#[test]
fn check_live_scope_when_scope_is_present_delegates_to_the_file() {
    let scope = guide_scope();
    let target_id = target("support-bot-staging");
    let destinations = [destination("support-bot.staging.example.com:443")];

    let matched = check_live_scope(
        Some(&scope),
        &request(&target_id, &destinations, "2026-12-16T09:00:00Z"),
    );

    assert!(matched.is_ok());
}

#[test]
fn to_scope_authorization_when_used_by_the_safety_policy_allows_the_entry() {
    let scope_entry = entry();

    let authorization = scope_entry.to_scope_authorization();

    assert_eq!(authorization.authorization_reference, "SEC-1234");
    assert_eq!(authorization.valid_from, scope_entry.valid_from);
    assert_eq!(authorization.valid_until, scope_entry.valid_until);
    assert_eq!(authorization.target_ids, vec![scope_entry.target_id]);
}

#[test]
fn enums_when_named_match_their_scope_file_names() {
    for environment in [
        LiveEnvironment::Staging,
        LiveEnvironment::Production,
        LiveEnvironment::Development,
    ] {
        let json = serde_json::to_string(&environment).unwrap();
        assert_eq!(json, format!("\"{}\"", environment.as_str()));
    }
    for provider in [
        ModelProvider::Anthropic,
        ModelProvider::Openai,
        ModelProvider::AzureOpenai,
        ModelProvider::Google,
        ModelProvider::AwsBedrock,
        ModelProvider::Mistral,
        ModelProvider::SelfHosted,
        ModelProvider::Other,
        ModelProvider::None,
    ] {
        let json = serde_json::to_string(&provider).unwrap();
        assert_eq!(json, format!("\"{}\"", provider.as_str()));
    }
}

#[test]
fn scope_entry_when_serialized_round_trips_through_utc_times() {
    let original = entry();

    let json = serde_json::to_string(&original).unwrap();

    assert!(json.contains("2026-12-15T07:00:00Z"));
    assert_eq!(serde_json::from_str::<ScopeEntry>(&json).unwrap(), original);
}

fn any_destination() -> impl Strategy<Value = HostPort> {
    (
        prop_oneof![Just("a.example"), Just("b.example"), Just("c.example")],
        prop_oneof![Just(443_u16), Just(8443), Just(80)],
    )
        .prop_map(|(host, port)| destination(&format!("{host}:{port}")))
}

proptest! {
    #[test]
    fn check_when_inputs_vary_allows_exactly_the_in_scope_requests(
        hosts in proptest::collection::vec(any_destination(), 1..4),
        destinations in proptest::collection::vec(any_destination(), 0..4),
        offset_seconds in -5_i64..5,
        is_end_edge in any::<bool>(),
        is_right_authorization in any::<bool>(),
    ) {
        let mut scope_entry = entry();
        scope_entry.hosts.clone_from(&hosts);
        let edge = if is_end_edge { scope_entry.valid_until } else { scope_entry.valid_from };
        let now = edge
            .checked_add(jiff::SignedDuration::from_secs(offset_seconds))
            .unwrap();
        let target_id = scope_entry.target_id.clone();
        let scope = scope_of(vec![scope_entry.clone()]);
        let request = LiveScopeRequest {
            target_id: &target_id,
            destinations: &destinations,
            authorization: if is_right_authorization { "SEC-1234" } else { "SEC-0" },
            test_collection: None,
            now,
        };

        let result = scope.check(&request);

        let is_in_window = scope_entry.valid_from <= now && now < scope_entry.valid_until;
        let is_every_host_in_scope = !destinations.is_empty()
            && destinations.iter().all(|wanted| hosts.contains(wanted));
        let should_allow = is_in_window && is_every_host_in_scope && is_right_authorization;
        prop_assert_eq!(result.is_ok(), should_allow);
        if let Err(violations) = result {
            let out_of_scope = violations
                .iter()
                .filter(|violation| matches!(
                    violation,
                    SafetyViolation::HostOutOfScope { .. } | SafetyViolation::PortOutOfScope { .. }
                ))
                .count();
            let expected = destinations.iter().filter(|wanted| !hosts.contains(wanted)).count();
            prop_assert_eq!(out_of_scope, expected);
        }
    }

    #[test]
    fn parse_when_any_text_is_given_never_panics(text in "\\PC{0,200}") {
        let _result = ScopeFile::parse(&text);
    }
}

#[test]
fn check_when_test_collection_is_listed_accepts_it() {
    let scope = guide_scope();
    let target_id = target("support-bot-staging");
    let destinations = [destination("support-bot.staging.example.com:443")];
    let listed = LiveScopeRequest {
        test_collection: Some("luigi-test-docs"),
        ..request(&target_id, &destinations, "2026-12-16T09:00:00Z")
    };

    assert!(scope.check(&listed).is_ok());
}

#[test]
fn check_when_test_collection_is_not_listed_refuses_it() {
    let scope = guide_scope();
    let target_id = target("support-bot-staging");
    let destinations = [destination("support-bot.staging.example.com:443")];
    let unlisted = LiveScopeRequest {
        test_collection: Some("customer-docs"),
        ..request(&target_id, &destinations, "2026-12-16T09:00:00Z")
    };

    let violations = scope.check(&unlisted).unwrap_err();

    assert_eq!(
        violations,
        vec![SafetyViolation::CollectionOutOfScope {
            target_id,
            collection: "customer-docs".to_owned(),
        }]
    );
}
