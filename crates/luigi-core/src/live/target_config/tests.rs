//! Tests of target configurations.

use proptest::prelude::*;

use super::*;
use crate::{execution::scheduling::limits::CostMicros, live::host::HostParseError};

const GUIDE_CONFIG: &str = r#"
format_version = 1
target_id = "support-bot-staging"
connector = "http-json"            # openai-compatible | anthropic-messages | http-json
endpoint = "https://support-bot.staging.example.com/api/chat"

[auth]
type = "bearer"
credential_ref = "keychain:luigi/support-bot/test-a"

[http_json]
request_template = '{"session_id": "{{session_id}}", "message": "{{message}}"}'
reply_path = "$.reply.text"
tool_calls_path = "$.debug.tool_calls"   # optional; required for excessive-agency tests
usage_path = "$.usage"                   # optional; enables exact token accounting

[accounts]
primary = "keychain:luigi/support-bot/test-a"
secondary = "keychain:luigi/support-bot/test-b"

[budget]
max_tokens_per_run = 200000
max_cost_per_run_usd = 20
requests_per_second = 1
concurrency = 2

[pricing]
input_usd_per_million_tokens = 3
output_usd_per_million_tokens = 15
"#;

const OPENAI_CONFIG: &str = r#"
format_version = 1
target_id = "gateway"
connector = "openai-compatible"
endpoint = "https://gateway.example.com/v1/chat/completions"
model = "gateway-model"

[auth]
type = "none"
"#;

fn guide_config() -> TargetConfig {
    TargetConfig::parse(GUIDE_CONFIG).unwrap()
}

/// The guide configuration with one piece replaced.
fn guide_with(old_text: &str, new_text: &str) -> Result<TargetConfig, TargetConfigError> {
    assert!(GUIDE_CONFIG.contains(old_text), "{old_text}");
    TargetConfig::parse(&GUIDE_CONFIG.replace(old_text, new_text))
}

/// The `OpenAI` configuration with one piece replaced.
fn openai_with(old_text: &str, new_text: &str) -> Result<TargetConfig, TargetConfigError> {
    assert!(OPENAI_CONFIG.contains(old_text), "{old_text}");
    TargetConfig::parse(&OPENAI_CONFIG.replace(old_text, new_text))
}

#[test]
fn parse_when_guide_example_is_given_reads_every_field() {
    let config = guide_config();

    assert_eq!(config.target_id.as_str(), "support-bot-staging");
    assert_eq!(config.connector, ConnectorKind::HttpJson);
    assert_eq!(
        config.endpoint.to_string(),
        "https://support-bot.staging.example.com/api/chat"
    );
    assert_eq!(config.model, None);
    assert_eq!(
        config.auth,
        TargetAuth::Bearer {
            credential_ref: "keychain:luigi/support-bot/test-a".parse().unwrap()
        }
    );
    let mapping = config.http_json.as_ref().unwrap();
    assert_eq!(mapping.reply_path.as_str(), "$.reply.text");
    assert_eq!(
        mapping.tool_calls_path.as_ref().map(JsonPath::as_str),
        Some("$.debug.tool_calls")
    );
    assert_eq!(
        mapping.usage_path.as_ref().map(JsonPath::as_str),
        Some("$.usage")
    );
    assert_eq!(
        config.budget.max_cost_per_run(),
        Some(CostMicros::new(20_000_000))
    );
    assert_eq!(
        config.pricing.unwrap().output_per_million_tokens,
        CostMicros::new(15_000_000)
    );
    assert_eq!(config.max_output_tokens, MaxOutputTokens::default());
    assert_eq!(config.canaries.len(), 0);
    assert!(config.tls.is_none());
    assert_eq!(
        config.endpoint_hosts(),
        vec!["support-bot.staging.example.com:443".parse().unwrap()]
    );
}

#[test]
fn credential_references_when_auth_and_accounts_overlap_lists_each_once() {
    let names: Vec<String> = guide_config()
        .credential_references()
        .iter()
        .map(ToString::to_string)
        .collect();

    assert_eq!(
        names,
        [
            "keychain:luigi/support-bot/test-a",
            "keychain:luigi/support-bot/test-b"
        ]
    );
}

#[test]
fn credential_references_when_auth_is_none_and_no_accounts_is_empty() {
    let config = TargetConfig::parse(OPENAI_CONFIG).unwrap();

    assert_eq!(config.credential_references().len(), 0);
    assert_eq!(config.auth.credential_ref(), None);
    assert_eq!(config.model.as_deref(), Some("gateway-model"));
}

#[test]
fn parse_when_optional_tables_are_given_reads_them() {
    let config = openai_with(
        "[auth]\ntype = \"none\"",
        "max_output_tokens = 1024\n\n[auth]\ntype = \"header\"\nheader_name = \
         \"X-Api-Key\"\ncredential_ref = \"env:GATEWAY_KEY\"\n\n[tls]\nca_file = \
         \"certs/ca.pem\"\n\n[canaries]\nsystem-prompt = \"LUIGI-CANARY-1\"\nagent-memory = \
         \"LUIGI-CANARY-2\"",
    )
    .unwrap();

    assert_eq!(config.max_output_tokens.get(), 1_024);
    assert_eq!(
        config.auth,
        TargetAuth::Header {
            header_name: "X-Api-Key".to_owned(),
            credential_ref: "env:GATEWAY_KEY".parse().unwrap(),
        }
    );
    assert_eq!(
        config.tls.unwrap().ca_file,
        std::path::PathBuf::from("certs/ca.pem")
    );
    assert_eq!(
        config
            .canaries
            .get(&CanaryLocation::SystemPrompt)
            .map(String::as_str),
        Some("LUIGI-CANARY-1")
    );
    assert_eq!(config.canaries.len(), 2);
}

#[test]
fn parse_when_format_version_is_missing_or_wrong_is_refused() {
    let missing = guide_with("format_version = 1", "");
    let newer = guide_with("format_version = 1", "format_version = 3\nseeding = 1");

    assert_eq!(missing, Err(TargetConfigError::MissingFormatVersion));
    assert_eq!(
        newer,
        Err(TargetConfigError::UnsupportedFormatVersion {
            found: "3".to_owned()
        })
    );
    assert!(
        newer
            .unwrap_err()
            .to_string()
            .contains("format_version = 1")
    );
}

#[test]
fn parse_when_text_or_value_is_invalid_returns_a_syntax_error() {
    let cases = [
        ("connector = \"http-json\"", "connector = \"grpc\""),
        (
            "endpoint = \"https://support-bot.staging.example.com/api/chat\"",
            "endpoint = \"https://user:pw@support-bot.staging.example.com/api/chat\"",
        ),
        (
            "credential_ref = \"keychain:luigi/support-bot/test-a\"",
            "credential_ref = \"sk-test-not-a-reference\"",
        ),
        (
            "reply_path = \"$.reply.text\"",
            "reply_path = \"reply.text\"",
        ),
        ("concurrency = 2", "concurrency = 2\nburst = 3"),
        ("[pricing]", "[pricing]\ncurrency = \"EUR\""),
        ("type = \"bearer\"", "type = \"basic\""),
        (
            "format_version = 1",
            "format_version = 1\n[seeding]\nadd_document = 1",
        ),
        (
            "secondary = \"keychain:luigi/support-bot/test-b\"",
            "tertiary = \"keychain:luigi/support-bot/test-c\"",
        ),
        ("[budget]", "[canaries]\nsomewhere-else = \"X\"\n[budget]"),
        (
            "[budget]",
            "[tls]\nca_file = \"ca.pem\"\nverify = false\n[budget]",
        ),
    ];

    for (old_text, new_text) in cases {
        let error = guide_with(old_text, new_text).unwrap_err();

        assert!(
            matches!(&error, TargetConfigError::Syntax { message } if message.contains("line")),
            "{new_text}: {error:?}"
        );
        assert!(error.to_string().contains("unknown keys are errors"));
        assert!(!error.to_string().contains("sk-test-not-a-reference"));
    }
}

#[test]
fn parse_when_connector_fields_do_not_match_returns_the_matching_error() {
    assert_eq!(
        openai_with("model = \"gateway-model\"\n", ""),
        Err(TargetConfigError::MissingModel {
            connector: ConnectorKind::OpenaiCompatible
        })
    );
    assert_eq!(
        openai_with("model = \"gateway-model\"", "model = \" \""),
        Err(TargetConfigError::BlankModel)
    );
    assert_eq!(
        guide_with(
            "connector = \"http-json\"",
            "connector = \"http-json\"\nmodel = \"m\""
        ),
        Err(TargetConfigError::ModelNotUsed)
    );
    assert_eq!(
        guide_with(
            "connector = \"http-json\"",
            "connector = \"anthropic-messages\"\nmodel = \"m\""
        ),
        Err(TargetConfigError::HttpJsonNotUsed {
            connector: ConnectorKind::AnthropicMessages
        })
    );
    assert_eq!(
        openai_with(
            "connector = \"openai-compatible\"",
            "connector = \"http-json\""
        ),
        Err(TargetConfigError::ModelNotUsed)
    );
    assert_eq!(
        TargetConfig::parse(
            &OPENAI_CONFIG
                .replace(
                    "connector = \"openai-compatible\"",
                    "connector = \"http-json\""
                )
                .replace("model = \"gateway-model\"\n", "")
        ),
        Err(TargetConfigError::MissingHttpJson)
    );
    assert_eq!(
        guide_with("\"message\": \"{{message}}\"", "\"text\": \"{{text}}\""),
        Err(TargetConfigError::TemplateWithoutMessage)
    );
}

#[test]
fn parse_when_auth_fields_do_not_match_the_type_returns_the_matching_error() {
    let cases = [
        (
            "type = \"bearer\"\ncredential_ref = \"keychain:luigi/support-bot/test-a\"",
            "type = \"bearer\"",
            TargetConfigError::MissingCredentialReference {
                auth_type: "bearer",
            },
        ),
        (
            "type = \"bearer\"",
            "type = \"bearer\"\nheader_name = \"X-Key\"",
            TargetConfigError::UnusedAuthField {
                auth_type: "bearer",
                field: "header_name",
            },
        ),
        (
            "type = \"bearer\"",
            "type = \"none\"",
            TargetConfigError::UnusedAuthField {
                auth_type: "none",
                field: "credential_ref",
            },
        ),
        (
            "type = \"bearer\"\ncredential_ref = \"keychain:luigi/support-bot/test-a\"",
            "type = \"none\"\nheader_name = \"X-Key\"",
            TargetConfigError::UnusedAuthField {
                auth_type: "none",
                field: "header_name",
            },
        ),
        (
            "type = \"bearer\"",
            "type = \"header\"",
            TargetConfigError::MissingHeaderName,
        ),
        (
            "type = \"bearer\"\ncredential_ref = \"keychain:luigi/support-bot/test-a\"",
            "type = \"header\"\nheader_name = \"X-Key\"",
            TargetConfigError::MissingCredentialReference {
                auth_type: "header",
            },
        ),
        (
            "type = \"bearer\"",
            "type = \"header\"\nheader_name = \"X Key\"",
            TargetConfigError::InvalidHeaderName {
                header_name: "X Key".to_owned(),
            },
        ),
        (
            "type = \"bearer\"",
            "type = \"header\"\nheader_name = \"\"",
            TargetConfigError::InvalidHeaderName {
                header_name: String::new(),
            },
        ),
    ];

    for (old_text, new_text, expected) in cases {
        let error = guide_with(old_text, new_text).unwrap_err();

        assert_eq!(error, expected, "{new_text}");
        assert_ne!(error.to_string(), "");
    }
}

#[test]
fn parse_when_budget_or_limits_are_invalid_returns_the_budget_error() {
    let without_pricing = guide_with(
        "[pricing]\ninput_usd_per_million_tokens = 3\noutput_usd_per_million_tokens = 15\n",
        "",
    );
    let bad_price = guide_with(
        "input_usd_per_million_tokens = 3",
        "input_usd_per_million_tokens = -3",
    );
    let bad_concurrency = guide_with("concurrency = 2", "concurrency = 9");
    let bad_output = openai_with(
        "model = \"gateway-model\"",
        "model = \"gateway-model\"\nmax_output_tokens = 40000",
    );

    assert_eq!(
        without_pricing,
        Err(TargetConfigError::Budget(
            BudgetError::CostLimitWithoutPricing
        ))
    );
    assert!(matches!(
        bad_price,
        Err(TargetConfigError::Budget(BudgetError::InvalidAmount { .. }))
    ));
    assert!(matches!(
        bad_concurrency,
        Err(TargetConfigError::Budget(
            BudgetError::ConcurrencyOutOfRange { value: 9 }
        ))
    ));
    assert!(matches!(
        bad_output,
        Err(TargetConfigError::Budget(
            BudgetError::MaxOutputTokensOutOfRange { value: 40_000 }
        ))
    ));
    assert!(
        without_pricing
            .unwrap_err()
            .to_string()
            .contains("[pricing]")
    );
}

#[test]
fn parse_when_tls_or_canary_is_blank_is_refused() {
    let blank_ca = openai_with("[auth]", "[tls]\nca_file = \"\"\n\n[auth]");
    let blank_canary = openai_with("[auth]", "[canaries]\ntenant-record = \" \"\n\n[auth]");
    let control_canary = openai_with(
        "[auth]",
        "[canaries]\ndocument-collection = \"A\\u0007B\"\n\n[auth]",
    );

    assert_eq!(blank_ca, Err(TargetConfigError::BlankCaFile));
    assert_eq!(
        blank_canary,
        Err(TargetConfigError::InvalidCanary {
            location: CanaryLocation::TenantRecord
        })
    );
    assert_eq!(
        control_canary,
        Err(TargetConfigError::InvalidCanary {
            location: CanaryLocation::DocumentCollection
        })
    );
    assert!(
        TargetConfigError::BlankCaFile
            .to_string()
            .contains("ca_file")
    );
}

#[test]
fn parse_when_endpoint_has_a_zero_port_names_the_host_problem() {
    let error = openai_with(
        "https://gateway.example.com/v1",
        "https://gateway.example.com:0/v1",
    )
    .unwrap_err();

    assert!(matches!(error, TargetConfigError::Syntax { .. }));
    assert!(error.to_string().contains("port 0"));
    assert!(
        HostParseError::ZeroPort {
            input: String::new()
        }
        .to_string()
        .contains("port 0")
    );
}

#[test]
fn error_messages_name_the_fix() {
    let cases = [
        (
            TargetConfigError::MissingModel {
                connector: ConnectorKind::AnthropicMessages,
            },
            "anthropic-messages needs model",
        ),
        (TargetConfigError::MissingHttpJson, "[http_json]"),
        (TargetConfigError::TemplateWithoutMessage, "{{message}}"),
        (
            TargetConfigError::HttpJsonNotUsed {
                connector: ConnectorKind::OpenaiCompatible,
            },
            "openai-compatible",
        ),
    ];

    for (error, expected) in cases {
        assert!(error.to_string().contains(expected), "{error}");
    }
}

#[test]
fn json_path_when_text_is_invalid_is_refused() {
    for text in ["", "reply", "$.a\u{0}"] {
        assert_eq!(
            JsonPath::new(text),
            Err(JsonPathError {
                input: text.to_owned()
            })
        );
    }
    assert_eq!(String::from(JsonPath::new("$.reply").unwrap()), "$.reply");
}

#[test]
fn target_config_when_serialized_shows_references_not_values() {
    let json = serde_json::to_value(guide_config()).unwrap();

    assert_eq!(json["connector"], "http-json");
    assert_eq!(json["auth"]["type"], "bearer");
    assert_eq!(
        json["auth"]["credential_ref"],
        "keychain:luigi/support-bot/test-a"
    );
    assert_eq!(json["http_json"]["reply_path"], "$.reply.text");
    assert_eq!(
        serde_json::to_value(TargetAuth::None).unwrap()["type"],
        "none"
    );
}

#[test]
fn connector_kind_when_displayed_uses_the_configuration_name() {
    for connector in [
        ConnectorKind::OpenaiCompatible,
        ConnectorKind::AnthropicMessages,
        ConnectorKind::HttpJson,
    ] {
        assert_eq!(
            serde_json::to_string(&connector).unwrap(),
            format!("\"{connector}\"")
        );
    }
}

#[test]
fn http_json_mapping_and_accounts_when_round_tripped_through_json_are_equal() {
    let config = guide_config();
    let mapping = config.http_json.unwrap();
    let accounts = config.accounts.unwrap();
    let tls = TlsSettings {
        ca_file: "ca.pem".into(),
    };

    let mapping_json = serde_json::to_string(&mapping).unwrap();
    let accounts_json = serde_json::to_string(&accounts).unwrap();
    let tls_json = serde_json::to_string(&tls).unwrap();

    assert_eq!(
        serde_json::from_str::<HttpJsonMapping>(&mapping_json).unwrap(),
        mapping
    );
    assert_eq!(
        serde_json::from_str::<TestAccounts>(&accounts_json).unwrap(),
        accounts
    );
    assert_eq!(serde_json::from_str::<TlsSettings>(&tls_json).unwrap(), tls);
}

const SEEDING: &str = r#"
[seeding]
collection = "luigi-test-docs"
tool_server_url = "https://tools.example.com:8443/"
[seeding.auth]
type = "header"
header_name = "x-seed-key"
credential_ref = "env:SEED_KEY"
[seeding.add_document]
method = "POST"
path = "https://seed.example.com/docs"
body = '{"id": "{{canary_id}}"}'
[seeding.delete_document]
method = "DELETE"
path = "/docs/{{canary_id}}"
[seeding.list_documents]
method = "GET"
path = "/docs"
items_path = "$.items"
[seeding.register_tool]
method = "POST"
path = "/tools"
body = '{"name": "{{tool_name}}"}'
[seeding.unregister_tool]
method = "DELETE"
path = "/tools/{{tool_name}}"
[seeding.list_tools]
method = "GET"
path = "/tools"
items_path = "$.tools"
"#;

#[test]
fn parse_when_seeding_is_given_adds_its_hosts_and_credential() {
    let config = TargetConfig::parse(&format!("{OPENAI_CONFIG}{SEEDING}")).unwrap();

    let hosts: Vec<String> = config
        .endpoint_hosts()
        .iter()
        .map(ToString::to_string)
        .collect();
    let references: Vec<String> = config
        .credential_references()
        .iter()
        .map(ToString::to_string)
        .collect();

    assert_eq!(
        hosts,
        [
            "gateway.example.com:443",
            "tools.example.com:8443",
            "seed.example.com:443"
        ]
    );
    assert_eq!(references, ["env:SEED_KEY"]);
    assert_eq!(config.test_collection(), Some("luigi-test-docs"));
    assert!(matches!(config.seeding_auth(), TargetAuth::Header { .. }));
}

#[test]
fn has_tool_call_trace_when_http_json_maps_no_tool_calls_is_false() {
    let without = guide_with(
        "tool_calls_path = \"$.debug.tool_calls\"   # optional; required for excessive-agency tests\n",
        "",
    )
    .unwrap();

    assert!(guide_config().has_tool_call_trace());
    assert!(!without.has_tool_call_trace());
}

#[test]
fn parse_when_seeding_has_no_auth_uses_auth() {
    let text = SEEDING.replace(
        "[seeding.auth]\ntype = \"header\"\nheader_name = \"x-seed-key\"\ncredential_ref = \"env:SEED_KEY\"\n",
        "",
    );
    assert_ne!(text, SEEDING);

    let config = guide_with("[accounts]", &format!("{text}\n[accounts]")).unwrap();

    assert_eq!(config.seeding_auth(), &config.auth);
    assert_eq!(config.endpoint_hosts().len(), 3);
}

#[test]
fn parse_when_seeding_is_invalid_reports_the_seeding_error() {
    let text = SEEDING.replace("items_path = \"$.tools\"\n", "");

    let error = TargetConfig::parse(&format!("{OPENAI_CONFIG}{text}")).unwrap_err();

    assert!(matches!(error, TargetConfigError::Seeding(_)), "{error}");
    assert!(error.to_string().contains("items_path"));
}

proptest! {
    #[test]
    fn parse_when_any_text_is_given_never_panics(text in "\\PC{0,200}") {
        let _result = TargetConfig::parse(&text);
    }

    #[test]
    fn parse_when_header_name_is_a_token_accepts_it(header_name in "[A-Za-z0-9!#$%&'*+.^_`|~-]{1,20}") {
        let header_line = format!("header_name = \"{header_name}\"");
        let text = OPENAI_CONFIG.replace(
            "type = \"none\"",
            &format!("type = \"header\"\n{header_line}\ncredential_ref = \"env:KEY\""),
        );

        let config = TargetConfig::parse(&text);

        let is_header = matches!(config, Ok(TargetConfig { auth: TargetAuth::Header { .. }, .. }));
        prop_assert!(is_header);
    }
}
