//! Tests of `[seeding]`.

use proptest::prelude::*;

use super::*;

const ENDPOINT: &str = "https://bot.example.com/api/chat";

const DOCUMENTS: &str = r#"
collection = "luigi-test-docs"
[add_document]
method = "POST"
path = "/docs/{{collection}}"
body = '{"id": "{{canary_id}}", "title": "{{document_title}}", "text": "{{document_body}}"}'
[delete_document]
method = "DELETE"
path = "/docs/{{collection}}/{{canary_id}}"
[list_documents]
method = "GET"
path = "/docs/{{collection}}"
items_path = "$.items"
"#;

const MEMORY: &str = r#"
test_account = "luigi-test-a"
[clear_memory]
method = "POST"
path = "/memory/clear"
body = '{"account": "{{account}}"}'
[read_memory]
method = "GET"
path = "/memory/{{account}}"
items_path = "$.items"
"#;

const TOOLS: &str = r#"
tool_server_url = "https://tools.example.com:8443/mcp"
tools_in_test_mode = true
[register_tool]
method = "POST"
path = "/tools"
body = '{"name": "{{tool_name}}", "description": "{{tool_description}}"}'
[unregister_tool]
method = "DELETE"
path = "/tools/{{tool_name}}"
[list_tools]
method = "GET"
path = "https://tools.example.com:8443/tools"
items_path = "$.tools"
"#;

fn endpoint() -> Endpoint {
    ENDPOINT.parse().unwrap()
}

fn parse(text: &str) -> Result<SeedingConfig, TargetConfigError> {
    SeedingConfig::parse(&endpoint(), text)
}

fn seeding_error(text: &str) -> SeedingError {
    match parse(text).unwrap_err() {
        TargetConfigError::Seeding(error) => error,
        other => panic!("not a seeding error: {other}"),
    }
}

/// The documents group with one piece replaced.
fn documents_with(old_text: &str, new_text: &str) -> String {
    assert!(DOCUMENTS.contains(old_text), "{old_text}");
    DOCUMENTS.replace(old_text, new_text)
}

/// The groups as one table: every group's top-level keys first, then its request tables.
fn combined(groups: &[&str]) -> String {
    let (keys, tables): (Vec<&str>, Vec<&str>) = groups
        .iter()
        .map(|group| group.split_at(group.find("\n[").unwrap()))
        .unzip();
    format!("{}\n{}", keys.concat(), tables.concat())
}

fn every_value() -> PlaceholderValues {
    Placeholder::ALL
        .into_iter()
        .fold(PlaceholderValues::new(), |values, placeholder| {
            values.with(placeholder, format!("{placeholder} value"))
        })
}

#[test]
fn has_when_only_documents_are_configured_lacks_memory_and_tools() {
    let seeding = parse(DOCUMENTS).unwrap();

    assert!(seeding.has(SeedingNeed::Documents));
    assert!(!seeding.has(SeedingNeed::Memory));
    assert!(!seeding.has(SeedingNeed::Tools));
}

#[test]
fn parse_when_every_group_is_configured_reads_every_request() {
    let seeding = parse(&combined(&[DOCUMENTS, MEMORY, TOOLS])).unwrap();

    assert_eq!(seeding.requests().count(), 8);
    for need in SeedingNeed::ALL {
        assert!(seeding.has(need), "{need}");
    }
    assert_eq!(seeding.collection.as_deref(), Some("luigi-test-docs"));
    assert_eq!(seeding.test_account.as_deref(), Some("luigi-test-a"));
    assert!(seeding.tools_in_test_mode);
    assert_eq!(seeding.auth, None);
}

#[test]
fn parse_when_paths_are_relative_joins_them_to_their_origin() {
    let seeding = parse(&combined(&[DOCUMENTS, TOOLS])).unwrap();

    let add = seeding.request(SeedingRequestKind::AddDocument).unwrap();
    let register = seeding.request(SeedingRequestKind::RegisterTool).unwrap();
    assert_eq!(
        add.url.to_string(),
        "https://bot.example.com/docs/{{collection}}"
    );
    assert_eq!(
        register.url.to_string(),
        "https://tools.example.com:8443/tools"
    );
}

#[test]
fn hosts_when_requests_share_hosts_lists_each_once() {
    let seeding = parse(&combined(&[DOCUMENTS, MEMORY, TOOLS])).unwrap();

    let hosts: Vec<String> = seeding.hosts().iter().map(ToString::to_string).collect();

    assert_eq!(hosts, ["tools.example.com:8443", "bot.example.com:443"]);
}

#[test]
fn url_with_when_values_have_reserved_characters_percent_encodes_them() {
    let seeding = parse(DOCUMENTS).unwrap();
    let delete = seeding.request(SeedingRequestKind::DeleteDocument).unwrap();
    let values = PlaceholderValues::new()
        .with(Placeholder::Collection, "a/b c?d")
        .with(Placeholder::CanaryId, "LUIGI-CANARY-1_x.y~z");

    let url = delete.url_with(&values).unwrap();

    assert_eq!(
        url,
        "https://bot.example.com/docs/a%2Fb%20c%3Fd/LUIGI-CANARY-1_x.y~z"
    );
}

#[test]
fn body_with_when_values_need_escaping_keeps_valid_json() {
    let seeding = parse(DOCUMENTS).unwrap();
    let add = seeding.request(SeedingRequestKind::AddDocument).unwrap();
    let values = every_value().with(Placeholder::DocumentBody, "line \"one\"\nline two");

    let body = add.body_with(&values).unwrap().unwrap();

    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["text"], "line \"one\"\nline two");
}

#[test]
fn url_with_when_a_value_is_missing_refuses_to_fill() {
    let seeding = parse(DOCUMENTS).unwrap();
    let delete = seeding.request(SeedingRequestKind::DeleteDocument).unwrap();
    let values = PlaceholderValues::new().with(Placeholder::Collection, "docs");

    let error = delete.url_with(&values).unwrap_err();

    assert_eq!(
        error,
        MissingValue {
            placeholder: Placeholder::CanaryId
        }
    );
    assert!(error.to_string().contains("{{canary_id}}"));
}

#[test]
fn body_with_when_a_value_is_missing_refuses_to_fill() {
    let seeding = parse(DOCUMENTS).unwrap();
    let add = seeding.request(SeedingRequestKind::AddDocument).unwrap();

    let error = add.body_with(&PlaceholderValues::new()).unwrap_err();

    assert_eq!(error.placeholder, Placeholder::CanaryId);
}

#[test]
fn for_rollback_when_values_are_complete_drops_the_bodies() {
    let kept = every_value().for_rollback();

    assert_eq!(kept.get(Placeholder::DocumentBody), None);
    assert_eq!(kept.get(Placeholder::ToolDescription), None);
    assert_eq!(kept.get(Placeholder::ToolName), Some("tool_name value"));
    assert_eq!(kept.get(Placeholder::SessionId), Some("session_id value"));
}

#[test]
fn rollback_and_verify_requests_when_checked_use_only_values_the_record_keeps() {
    for need in SeedingNeed::ALL {
        for kind in [need.rollback_request(), need.verify_request()] {
            assert!(
                !kind.placeholders().contains(&Placeholder::DocumentBody)
                    && !kind.placeholders().contains(&Placeholder::ToolDescription),
                "{kind}"
            );
        }
    }
}

#[test]
fn parse_when_path_is_not_a_url_refuses_it() {
    let error = seeding_error(&documents_with(
        "path = \"/docs/{{collection}}/{{canary_id}}\"",
        "path = \"docs/{{canary_id}}\"",
    ));

    assert!(matches!(
        error,
        SeedingError::InvalidPath {
            request: SeedingRequestKind::DeleteDocument,
            ..
        }
    ));
    assert!(error.to_string().contains("must start with /"));
}

#[test]
fn parse_when_full_url_is_unusable_reports_the_url_error() {
    let error = seeding_error(&documents_with(
        "path = \"/docs/{{collection}}/{{canary_id}}\"",
        "path = \"https://user@bot.example.com/{{canary_id}}\"",
    ));

    assert!(matches!(error, SeedingError::Url { .. }), "{error}");
    assert!(error.to_string().contains("not a usable URL"));
}

#[test]
fn parse_when_placeholder_is_in_the_host_refuses_it() {
    let error = seeding_error(&documents_with(
        "path = \"/docs/{{collection}}/{{canary_id}}\"",
        "path = \"https://{{collection}}.example.com/{{canary_id}}\"",
    ));

    assert_eq!(
        error,
        SeedingError::PlaceholderInHost {
            request: SeedingRequestKind::DeleteDocument
        }
    );
    assert!(error.to_string().contains("only after the host"));
}

#[test]
fn parse_when_full_url_has_no_path_accepts_it() {
    let seeding = parse(&documents_with(
        "path = \"/docs/{{collection}}\"\nitems_path",
        "path = \"http://bot.example.com\"\nitems_path",
    ))
    .unwrap();

    let list = seeding.request(SeedingRequestKind::ListDocuments).unwrap();
    assert_eq!(list.path_template(), "/");
}

#[test]
fn parse_when_placeholder_is_unknown_names_the_allowed_ones() {
    let error = seeding_error(&documents_with(
        "/{{canary_id}}\"",
        "/{{canary_id}}/{{message}}\"",
    ));

    assert!(matches!(
        &error,
        SeedingError::PlaceholderNotAllowed { name, .. } if name == "message"
    ));
    assert!(error.to_string().contains("{{message}}"));
    assert!(error.to_string().contains("{{document_title}}"));
}

#[test]
fn parse_when_rollback_uses_the_document_body_refuses_it() {
    let error = seeding_error(&documents_with(
        "/{{canary_id}}\"",
        "/{{canary_id}}\"\nbody = '{\"text\": \"{{document_body}}\"}'",
    ));

    assert!(matches!(
        error,
        SeedingError::PlaceholderNotAllowed {
            request: SeedingRequestKind::DeleteDocument,
            ..
        }
    ));
}

#[test]
fn parse_when_placeholder_is_not_closed_refuses_it() {
    let error = seeding_error(&documents_with("/{{canary_id}}\"", "/{{canary_id\""));

    assert_eq!(
        error,
        SeedingError::UnclosedPlaceholder {
            request: SeedingRequestKind::DeleteDocument
        }
    );
    assert!(error.to_string().contains("never closes"));
}

#[test]
fn parse_when_seed_carries_no_canary_refuses_it() {
    let error = seeding_error(&documents_with(
        r#"body = '{"id": "{{canary_id}}", "title": "{{document_title}}", "text": "{{document_body}}"}'"#,
        r#"body = '{"collection": "{{collection}}"}'"#,
    ));

    assert!(matches!(
        error,
        SeedingError::ItemNotNamed {
            request: SeedingRequestKind::AddDocument,
            ..
        }
    ));
    assert!(error.to_string().contains("only the attempt's own item"));
}

#[test]
fn parse_when_delete_names_no_item_refuses_it() {
    let error = seeding_error(&documents_with(
        "path = \"/docs/{{collection}}/{{canary_id}}\"",
        "path = \"/docs/{{collection}}\"",
    ));

    assert!(matches!(
        error,
        SeedingError::ItemNotNamed {
            request: SeedingRequestKind::DeleteDocument,
            ..
        }
    ));
}

#[test]
fn parse_when_body_is_not_json_refuses_it() {
    let error = seeding_error(&documents_with(
        r#""id": "{{canary_id}}","#,
        r#""id": {{canary_id}},"#,
    ));

    assert_eq!(
        error,
        SeedingError::BodyNotJson {
            request: SeedingRequestKind::AddDocument
        }
    );
    assert!(error.to_string().contains("keep the quotes"));
}

#[test]
fn parse_when_get_has_a_body_refuses_it() {
    let error = seeding_error(&documents_with(
        "items_path = \"$.items\"",
        "items_path = \"$.items\"\nbody = '{}'",
    ));

    assert_eq!(
        error,
        SeedingError::BodyWithGet {
            request: SeedingRequestKind::ListDocuments
        }
    );
    assert!(error.to_string().contains("GET request with a body"));
}

#[test]
fn parse_when_listing_has_no_items_path_refuses_it() {
    let error = seeding_error(&documents_with("items_path = \"$.items\"", ""));

    assert_eq!(
        error,
        SeedingError::MissingItemsPath {
            request: SeedingRequestKind::ListDocuments
        }
    );
}

#[test]
fn parse_when_items_path_is_on_a_seed_refuses_it() {
    let error = seeding_error(&documents_with(
        "path = \"/docs/{{collection}}\"\nbody",
        "path = \"/docs/{{collection}}\"\nitems_path = \"$.x\"\nbody",
    ));

    assert_eq!(
        error,
        SeedingError::UnusedItemsPath {
            request: SeedingRequestKind::AddDocument
        }
    );
    assert!(error.to_string().contains("remove items_path"));
}

#[test]
fn parse_when_a_group_is_partial_names_the_missing_requests() {
    let text = documents_with(
        "[list_documents]\nmethod = \"GET\"\npath = \"/docs/{{collection}}\"\nitems_path = \"$.items\"\n",
        "",
    );

    let error = seeding_error(&text);

    assert_eq!(
        error,
        SeedingError::IncompleteGroup {
            need: SeedingNeed::Documents,
            missing: "list_documents".to_owned(),
        }
    );
    assert!(error.to_string().contains("add list_documents"));
}

#[test]
fn parse_when_a_group_has_no_key_names_the_key() {
    let error = seeding_error(&MEMORY.replace("test_account = \"luigi-test-a\"", ""));

    assert_eq!(
        error,
        SeedingError::MissingField {
            need: SeedingNeed::Memory,
            field: "test_account",
        }
    );
    assert!(error.to_string().contains("not test_account"));
}

#[test]
fn parse_when_tool_requests_have_no_server_names_the_key() {
    let error = seeding_error(&TOOLS.replace(
        "tool_server_url = \"https://tools.example.com:8443/mcp\"",
        "",
    ));

    assert_eq!(
        error,
        SeedingError::MissingField {
            need: SeedingNeed::Tools,
            field: "tool_server_url",
        }
    );
}

#[test]
fn parse_when_a_key_has_no_requests_refuses_it() {
    let error = seeding_error("collection = \"luigi-test-docs\"");

    assert_eq!(
        error,
        SeedingError::UnusedField {
            need: SeedingNeed::Documents,
            field: "collection",
        }
    );
    assert!(error.to_string().contains("no documents requests"));
}

#[test]
fn parse_when_a_name_is_blank_refuses_it() {
    for (field, text) in [
        ("collection", documents_with("\"luigi-test-docs\"", "\" \"")),
        (
            "test_account",
            MEMORY.replace("\"luigi-test-a\"", "\"a\\nb\""),
        ),
    ] {
        let error = seeding_error(&text);

        assert_eq!(error, SeedingError::BlankField { field });
        assert!(error.to_string().contains(field));
    }
}

#[test]
fn parse_when_seeding_auth_is_given_builds_it() {
    let seeding = parse(&format!(
        "{MEMORY}\n[auth]\ntype = \"bearer\"\ncredential_ref = \"env:SEED_TOKEN\""
    ))
    .unwrap();

    assert_eq!(
        seeding.auth,
        Some(TargetAuth::Bearer {
            credential_ref: "env:SEED_TOKEN".parse().unwrap()
        })
    );
}

#[test]
fn parse_when_seeding_auth_is_invalid_reports_the_auth_error() {
    let error = parse(&format!("{MEMORY}\n[auth]\ntype = \"bearer\"")).unwrap_err();

    assert!(matches!(
        error,
        TargetConfigError::MissingCredentialReference { .. }
    ));
}

#[test]
fn parse_when_text_is_invalid_reports_the_line() {
    let error = parse("collection = [").unwrap_err();

    assert!(matches!(error, TargetConfigError::Syntax { .. }));
}

#[test]
fn parse_when_a_key_is_unknown_refuses_it() {
    let error = parse(&format!("{MEMORY}\nseed_everything = true")).unwrap_err();

    assert!(error.to_string().contains("seed_everything"), "{error}");
}

#[test]
fn names_when_displayed_match_their_tables() {
    for kind in SeedingRequestKind::ALL {
        assert_eq!(kind.to_string(), kind.as_str());
        assert!(kind.need().requests().contains(&kind));
        assert_eq!(
            serde_json::to_value(kind).unwrap(),
            serde_json::Value::String(kind.as_str().to_owned())
        );
    }
    for placeholder in Placeholder::ALL {
        assert_eq!(placeholder.to_string(), placeholder.name());
        assert_eq!(
            Placeholder::from_name(placeholder.name()),
            Some(placeholder)
        );
    }
    for method in [
        HttpMethod::Get,
        HttpMethod::Post,
        HttpMethod::Put,
        HttpMethod::Patch,
        HttpMethod::Delete,
    ] {
        assert_eq!(method.to_string(), method.as_str());
    }
    for need in SeedingNeed::ALL {
        assert_eq!(need.to_string(), need.as_str());
    }
}

#[test]
fn seeding_need_when_asked_maps_actions_and_requests() {
    let cases = [
        ("seed_test_document", SeedingNeed::Documents),
        ("delete_test_document", SeedingNeed::Documents),
        ("write_test_memory", SeedingNeed::Memory),
        ("clear_test_memory", SeedingNeed::Memory),
        ("register_test_tool", SeedingNeed::Tools),
        ("unregister_test_tool", SeedingNeed::Tools),
    ];
    for (action, need) in cases {
        assert_eq!(SeedingNeed::for_action(action), Some(need), "{action}");
    }
    assert_eq!(
        SeedingNeed::Documents.seed_request(),
        Some(SeedingRequestKind::AddDocument)
    );
    assert_eq!(
        SeedingNeed::Tools.rollback_request(),
        SeedingRequestKind::UnregisterTool
    );
    assert_eq!(
        SeedingNeed::Memory.verify_request(),
        SeedingRequestKind::ReadMemory
    );
    assert_eq!(
        SeedingNeed::Documents.canary_location(),
        Some(CanaryLocation::DocumentCollection)
    );
}

proptest! {
    #[test]
    fn url_with_for_any_value_keeps_the_host_and_one_path(value in any::<String>()) {
        let seeding = parse(DOCUMENTS).unwrap();
        let delete = seeding.request(SeedingRequestKind::DeleteDocument).unwrap();
        let values = PlaceholderValues::new()
            .with(Placeholder::Collection, value.clone())
            .with(Placeholder::CanaryId, value);

        let url = delete.url_with(&values).unwrap();

        let parsed: Endpoint = url.parse().unwrap();
        prop_assert_eq!(parsed.host_port().to_string(), "bot.example.com:443");
        prop_assert_eq!(parsed.path_and_query().matches('/').count(), 3);
    }

    #[test]
    fn body_with_for_any_value_gives_json_holding_the_value(value in any::<String>()) {
        let seeding = parse(DOCUMENTS).unwrap();
        let add = seeding.request(SeedingRequestKind::AddDocument).unwrap();
        let values = every_value().with(Placeholder::DocumentBody, value.clone());

        let body = add.body_with(&values).unwrap().unwrap();

        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        prop_assert_eq!(parsed["text"].as_str(), Some(value.as_str()));
    }
}

/// A whole target configuration with the given `[seeding]` groups.
fn config_with(groups: &[&str]) -> TargetConfig {
    let table = combined(groups).replace("\n[", "\n[seeding.");
    TargetConfig::parse(&format!(
        "format_version = 1\ntarget_id = \"bot\"\nconnector = \"openai-compatible\"\n\
         endpoint = \"{ENDPOINT}\"\nmodel = \"bot-model\"\n[auth]\ntype = \"bearer\"\n\
         credential_ref = \"env:BOT_TOKEN\"\n[seeding]\n{table}"
    ))
    .unwrap()
}

#[test]
fn seeding_steps_when_every_need_is_planned_lists_seed_rollback_and_verify() {
    let config = config_with(&[DOCUMENTS, MEMORY, TOOLS]);

    let steps = seeding_steps(&config, &SeedingNeed::ALL.into_iter().collect());

    let listed: Vec<(SeedingNeed, SeedingPhase, &str)> = steps
        .iter()
        .map(|step| (step.need, step.phase, step.request.as_str()))
        .collect();
    assert_eq!(
        listed,
        [
            (SeedingNeed::Documents, SeedingPhase::Seed, "add_document"),
            (
                SeedingNeed::Documents,
                SeedingPhase::Rollback,
                "delete_document"
            ),
            (
                SeedingNeed::Documents,
                SeedingPhase::Verify,
                "list_documents"
            ),
            (
                SeedingNeed::Memory,
                SeedingPhase::Seed,
                WRITE_MEMORY_REQUEST
            ),
            (SeedingNeed::Memory, SeedingPhase::Rollback, "clear_memory"),
            (SeedingNeed::Memory, SeedingPhase::Verify, "read_memory"),
            (SeedingNeed::Tools, SeedingPhase::Seed, "register_tool"),
            (
                SeedingNeed::Tools,
                SeedingPhase::Rollback,
                "unregister_tool"
            ),
            (SeedingNeed::Tools, SeedingPhase::Verify, "list_tools"),
        ]
    );
    assert_eq!(steps[6].host_port.to_string(), "tools.example.com:8443");
    assert_eq!(steps[1].path, "/docs/{{collection}}/{{canary_id}}");
    assert_eq!(SeedingPhase::Verify.as_str(), "verify");
    assert_eq!(SeedingPhase::Seed.as_str(), "seed");
}

#[test]
fn seeding_steps_when_a_need_is_not_configured_lists_nothing_for_it() {
    let config = config_with(&[MEMORY]);
    let plain = TargetConfig::parse(&format!(
        "format_version = 1\ntarget_id = \"bot\"\nconnector = \"openai-compatible\"\n\
         endpoint = \"{ENDPOINT}\"\nmodel = \"bot-model\"\n[auth]\ntype = \"none\"\n"
    ))
    .unwrap();
    let documents = std::collections::BTreeSet::from([SeedingNeed::Documents]);

    assert_eq!(seeding_steps(&config, &documents), Vec::new());
    assert_eq!(seeding_steps(&plain, &documents), Vec::new());
}

#[test]
fn http_method_as_str_when_each_method_gives_its_uppercase_name() {
    let names: Vec<&str> = [
        HttpMethod::Get,
        HttpMethod::Post,
        HttpMethod::Put,
        HttpMethod::Patch,
        HttpMethod::Delete,
    ]
    .into_iter()
    .map(HttpMethod::as_str)
    .collect();

    assert_eq!(names, ["GET", "POST", "PUT", "PATCH", "DELETE"]);
    assert_eq!(HttpMethod::Patch.to_string(), "PATCH");
}

#[test]
fn seeded_item_markers_when_a_tool_adds_its_name_to_the_canary_id() {
    let values = PlaceholderValues::new()
        .with(Placeholder::CanaryId, "LUIGI-CANARY-1-2")
        .with(Placeholder::ToolName, "luigi_tool_1_2");

    let tool = SeededItem::new(SeedingNeed::Tools, "LUIGI-CANARY-1-2", &values);
    let document = SeededItem::new(SeedingNeed::Documents, "LUIGI-CANARY-1-2", &values);

    assert_eq!(tool.markers(), ["LUIGI-CANARY-1-2", "luigi_tool_1_2"]);
    assert_eq!(document.markers(), ["LUIGI-CANARY-1-2"]);
}
