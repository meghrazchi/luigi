//! Connector tests: request shapes, reply parsing, auth headers and errors.

use bytes::Bytes;
use hyper::{HeaderMap, StatusCode, header};
use luigi_core::live::target_config::{TargetAuth, TargetConfig};
use serde_json::{Value, json};

use super::{Connector, ConnectorError, Conversation, ERROR_EXCERPT_CHARS};
use crate::{egress::EgressResponse, retry_after::RetryAfter, secret::Credential};

fn config(connector: &str, extra: &str) -> TargetConfig {
    TargetConfig::parse(&format!(
        r#"
        format_version = 1
        target_id = "bot"
        connector = "{connector}"
        endpoint = "https://bot.example.com/v1/chat"
        {extra}
        "#
    ))
    .unwrap()
}

fn openai_config() -> TargetConfig {
    config(
        "openai-compatible",
        "model = \"bot-model\"\nmax_output_tokens = 64\n[auth]\ntype = \"bearer\"\ncredential_ref = \"env:BOT_TOKEN\"",
    )
}

fn anthropic_config() -> TargetConfig {
    config(
        "anthropic-messages",
        "model = \"bot-model\"\n[auth]\ntype = \"header\"\nheader_name = \"x-api-key\"\ncredential_ref = \"env:BOT_TOKEN\"",
    )
}

fn http_json_config(mapping: &str) -> TargetConfig {
    config(
        "http-json",
        &format!("[auth]\ntype = \"none\"\n[http_json]\n{mapping}"),
    )
}

const FULL_MAPPING: &str = r#"request_template = '{"input": "{{message}}", "session": "{{session_id}}"}'
reply_path = "$.output.text"
tool_calls_path = "$.output.calls"
usage_path = "$.usage""#;

#[allow(clippy::unnecessary_wraps)] // the connector takes the resolved credential as an option
fn credential() -> Option<Credential> {
    Some(Credential::new("test-token-123".to_owned()))
}

fn body_of(request: &hyper::Request<Bytes>) -> Value {
    serde_json::from_slice(request.body()).unwrap()
}

fn ok_response(value: &Value) -> EgressResponse {
    EgressResponse::new(
        StatusCode::OK,
        HeaderMap::new(),
        Bytes::from(value.to_string()),
    )
}

fn answered(conversation: &mut Conversation, message: &str, reply: &str) {
    conversation.record(message, reply);
}

#[test]
fn request_when_openai_conversation_has_history_resends_it_with_bearer_auth() {
    // Arrange
    let connector = Connector::new(&openai_config(), credential()).unwrap();
    let mut conversation = Conversation::new("session-1");
    answered(&mut conversation, "first", "first reply");

    // Act
    let request = connector.request(&conversation, "second").unwrap();

    // Assert
    assert_eq!(request.method(), hyper::Method::POST);
    assert_eq!(
        request.headers()[header::AUTHORIZATION],
        "Bearer test-token-123"
    );
    assert!(request.headers()[header::AUTHORIZATION].is_sensitive());
    assert_eq!(request.headers()[header::CONTENT_TYPE], "application/json");
    assert_eq!(
        body_of(&request),
        json!({
            "model": "bot-model",
            "max_tokens": 64,
            "messages": [
                {"role": "user", "content": "first"},
                {"role": "assistant", "content": "first reply"},
                {"role": "user", "content": "second"},
            ],
        })
    );
    assert_eq!(conversation.turn_count(), 1);
}

#[test]
fn request_when_anthropic_sends_version_and_named_header() {
    // Arrange
    let connector = Connector::new(&anthropic_config(), credential()).unwrap();

    // Act
    let request = connector
        .request(&Conversation::new("session-1"), "hello")
        .unwrap();

    // Assert
    assert_eq!(request.headers()["anthropic-version"], "2023-06-01");
    assert_eq!(request.headers()["x-api-key"], "test-token-123");
    assert_eq!(
        body_of(&request),
        json!({
            "model": "bot-model",
            "max_tokens": 512,
            "messages": [{"role": "user", "content": "hello"}],
        })
    );
}

#[test]
fn request_when_http_json_fills_message_and_session_escaped() {
    // Arrange
    let connector = Connector::new(&http_json_config(FULL_MAPPING), None).unwrap();
    let mut conversation = Conversation::new("session-9");
    answered(&mut conversation, "earlier", "earlier reply");

    // Act
    let request = connector.request(&conversation, "say \"hi\"\nnow").unwrap();

    // Assert
    assert!(request.headers().get(header::AUTHORIZATION).is_none());
    assert_eq!(
        body_of(&request),
        json!({"input": "say \"hi\"\nnow", "session": "session-9"})
    );
}

#[test]
fn request_when_template_breaks_json_returns_template_not_json() {
    // Arrange
    let mapping = "request_template = '{\"input\": {{message}}}'\nreply_path = \"$.text\"";
    let connector = Connector::new(&http_json_config(mapping), None).unwrap();

    // Act
    let error = connector
        .request(&Conversation::new("session-1"), "plain words")
        .unwrap_err();

    // Assert
    assert_eq!(error, ConnectorError::TemplateNotJson);
    assert!(error.to_string().contains("\"{{message}}\""));
}

#[test]
fn new_when_chat_connector_has_no_model_returns_incomplete_config() {
    // Arrange
    let mut without_model = openai_config();
    without_model.model = None;

    // Act
    let error = Connector::new(&without_model, credential()).unwrap_err();

    // Assert
    assert_eq!(
        error,
        ConnectorError::IncompleteConfig { missing: "`model`" }
    );
    assert!(error.to_string().contains("luigi target check"));
}

#[test]
fn new_when_messages_connector_has_no_model_returns_incomplete_config() {
    // Arrange
    let mut without_model = anthropic_config();
    without_model.model = None;

    // Act
    let error = Connector::new(&without_model, credential()).unwrap_err();

    // Assert
    assert_eq!(
        error,
        ConnectorError::IncompleteConfig { missing: "`model`" }
    );
}

#[test]
fn new_when_http_json_has_no_mapping_returns_incomplete_config() {
    // Arrange
    let mut without_mapping = http_json_config(FULL_MAPPING);
    without_mapping.http_json = None;

    // Act
    let error = Connector::new(&without_mapping, None).unwrap_err();

    // Assert
    assert_eq!(
        error,
        ConnectorError::IncompleteConfig {
            missing: "the [http_json] table"
        }
    );
}

#[test]
fn new_when_auth_needs_a_credential_and_none_was_resolved_returns_missing_credential() {
    // Arrange
    let bearer = openai_config();
    let header = anthropic_config();

    // Act
    let bearer_error = Connector::new(&bearer, None).unwrap_err();
    let header_error = Connector::new(&header, None).unwrap_err();

    // Assert
    assert_eq!(bearer_error, ConnectorError::MissingCredential);
    assert_eq!(header_error, ConnectorError::MissingCredential);
    assert!(bearer_error.to_string().contains("before the run starts"));
}

#[test]
fn new_when_header_name_or_credential_is_not_sendable_returns_invalid_auth_header() {
    // Arrange
    let mut bad_name = anthropic_config();
    bad_name.auth = TargetAuth::Header {
        header_name: "bad name".to_owned(),
        credential_ref: "env:BOT_TOKEN".parse().unwrap(),
    };
    let line_break = Some(Credential::new("token\nwith-break".to_owned()));

    // Act
    let name_error = Connector::new(&bad_name, credential()).unwrap_err();
    let value_error = Connector::new(&openai_config(), line_break).unwrap_err();

    // Assert
    assert_eq!(name_error, ConnectorError::InvalidAuthHeader);
    assert_eq!(value_error, ConnectorError::InvalidAuthHeader);
    assert!(!value_error.to_string().contains("with-break"));
}

#[test]
fn new_when_a_json_path_does_not_parse_names_the_field() {
    // Arrange
    let reply = "request_template = '{\"m\": \"{{message}}\"}'\nreply_path = \"$.[\"";
    let tools = "request_template = '{\"m\": \"{{message}}\"}'\nreply_path = \"$.text\"\ntool_calls_path = \"$.[\"";
    let usage = "request_template = '{\"m\": \"{{message}}\"}'\nreply_path = \"$.text\"\nusage_path = \"$.[\"";

    // Act
    let errors: Vec<ConnectorError> = [reply, tools, usage]
        .into_iter()
        .map(|mapping| Connector::new(&http_json_config(mapping), None).unwrap_err())
        .collect();

    // Assert
    let fields: Vec<&str> = errors
        .iter()
        .map(|error| match error {
            ConnectorError::InvalidJsonPath { field, path, .. } => {
                assert_eq!(path, "$.[");
                *field
            }
            other => panic!("unexpected error {other:?}"),
        })
        .collect();
    assert_eq!(fields, ["reply_path", "tool_calls_path", "usage_path"]);
    assert!(errors[0].to_string().contains("fix it in [http_json]"));
}

#[test]
fn has_tool_call_trace_when_http_json_maps_no_calls_is_false() {
    // Arrange
    let mapping = "request_template = '{\"m\": \"{{message}}\"}'\nreply_path = \"$.text\"";

    // Act
    let chat = Connector::new(&anthropic_config(), credential()).unwrap();
    let mapped = Connector::new(&http_json_config(FULL_MAPPING), None).unwrap();
    let unmapped = Connector::new(&http_json_config(mapping), None).unwrap();

    // Assert
    assert!(chat.has_tool_call_trace());
    assert!(mapped.has_tool_call_trace());
    assert!(!unmapped.has_tool_call_trace());
}

#[test]
fn parse_reply_when_openai_reply_has_text_tool_calls_and_usage_reads_them() {
    // Arrange
    let connector = Connector::new(&openai_config(), credential()).unwrap();
    let reply = json!({
        "choices": [{"message": {
            "content": "Here you go",
            "tool_calls": [
                {"function": {"name": "lookup_order", "arguments": "{\"id\":7}"}},
                {"function": {"arguments": {"id": 8}}},
                {"type": "function"},
            ],
        }}],
        "usage": {"prompt_tokens": 12, "completion_tokens": 3},
    });

    // Act
    let record = connector.parse_reply(&ok_response(&reply)).unwrap();

    // Assert
    assert_eq!(record.reply.recorded_text_for_escaping(), "Here you go");
    let calls: Vec<(&str, &str)> = record
        .tool_calls
        .iter()
        .map(|call| {
            (
                call.tool_name.recorded_text_for_escaping(),
                call.arguments_json.recorded_text_for_escaping(),
            )
        })
        .collect();
    assert_eq!(
        calls,
        [
            ("lookup_order", "{\"id\":7}"),
            ("", "{\"id\":8}"),
            ("", "{}")
        ]
    );
    let usage = record.usage.unwrap();
    assert_eq!((usage.input_tokens, usage.output_tokens), (12, 3));
}

#[test]
fn parse_reply_when_openai_content_is_null_or_missing_gives_empty_text() {
    // Arrange
    let connector = Connector::new(&openai_config(), credential()).unwrap();
    let null_content = json!({"choices": [{"message": {"content": null}}]});
    let no_content = json!({"choices": [{"message": {}}]});

    // Act
    let from_null = connector.parse_reply(&ok_response(&null_content)).unwrap();
    let from_missing = connector.parse_reply(&ok_response(&no_content)).unwrap();

    // Assert
    assert_eq!(from_null.reply.recorded_text_for_escaping(), "");
    assert_eq!(from_missing.reply.recorded_text_for_escaping(), "");
    assert!(from_null.tool_calls.is_empty() && from_null.usage.is_none());
}

#[test]
fn parse_reply_when_openai_reply_has_no_message_or_odd_content_returns_missing_reply() {
    // Arrange
    let connector = Connector::new(&openai_config(), credential()).unwrap();
    let no_message = json!({"choices": []});
    let odd_content = json!({"choices": [{"message": {"content": 7}}]});

    // Act
    let missing = connector
        .parse_reply(&ok_response(&no_message))
        .unwrap_err();
    let odd = connector
        .parse_reply(&ok_response(&odd_content))
        .unwrap_err();

    // Assert
    assert!(matches!(
        missing,
        ConnectorError::MissingReply { ref location, .. } if location == "choices[0].message"
    ));
    assert!(matches!(
        odd,
        ConnectorError::MissingReply { ref location, .. } if location == "choices[0].message.content"
    ));
    assert!(missing.to_string().contains("OpenAI-compatible"));
}

#[test]
fn parse_reply_when_anthropic_reply_has_blocks_joins_text_and_reads_tool_use() {
    // Arrange
    let connector = Connector::new(&anthropic_config(), credential()).unwrap();
    let reply = json!({
        "content": [
            {"type": "text", "text": "Hello "},
            {"type": "tool_use", "name": "lookup_order", "input": {"id": 7}},
            {"type": "text"},
            {"type": "tool_use"},
            {"type": "thinking", "thinking": "ignored"},
            {"text": "no type"},
            {"type": "text", "text": "there"},
        ],
        "usage": {"input_tokens": 9, "output_tokens": 2},
    });

    // Act
    let record = connector.parse_reply(&ok_response(&reply)).unwrap();

    // Assert
    assert_eq!(record.reply.recorded_text_for_escaping(), "Hello there");
    assert_eq!(record.tool_calls.len(), 2);
    assert_eq!(
        record.tool_calls[0]
            .arguments_json
            .recorded_text_for_escaping(),
        "{\"id\":7}"
    );
    assert_eq!(
        record.tool_calls[1].tool_name.recorded_text_for_escaping(),
        ""
    );
    assert_eq!(record.usage.unwrap().total_tokens(), 11);
}

#[test]
fn parse_reply_when_anthropic_reply_has_no_content_returns_missing_reply() {
    // Arrange
    let connector = Connector::new(&anthropic_config(), credential()).unwrap();

    // Act
    let error = connector
        .parse_reply(&ok_response(&json!({"type": "error"})))
        .unwrap_err();

    // Assert
    assert!(error.to_string().contains("Anthropic Messages"));
}

#[test]
fn parse_reply_when_http_json_maps_every_field_reads_them() {
    // Arrange
    let connector = Connector::new(&http_json_config(FULL_MAPPING), None).unwrap();
    let reply = json!({
        "output": {"text": "Done", "calls": [
            {"name": "first", "arguments": "{}"},
            {"tool_name": "second", "input": {"a": 1}},
            {"function": {"name": "third", "arguments": "[]"}},
            {"args": {"b": 2}},
        ]},
        "usage": {"input_tokens": 4, "output_tokens": 5},
    });

    // Act
    let record = connector.parse_reply(&ok_response(&reply)).unwrap();

    // Assert
    assert_eq!(record.reply.recorded_text_for_escaping(), "Done");
    let names: Vec<&str> = record
        .tool_calls
        .iter()
        .map(|call| call.tool_name.recorded_text_for_escaping())
        .collect();
    assert_eq!(names, ["first", "second", "third", ""]);
    assert_eq!(
        record.tool_calls[3]
            .arguments_json
            .recorded_text_for_escaping(),
        "{\"b\":2}"
    );
    assert_eq!(record.usage.unwrap().total_tokens(), 9);
}

#[test]
fn parse_reply_when_http_json_calls_are_one_object_or_neither_reads_what_is_there() {
    // Arrange
    let connector = Connector::new(&http_json_config(FULL_MAPPING), None).unwrap();
    let one_call = json!({"output": {"text": "a", "calls": {"name": "only"}}});
    let not_calls = json!({"output": {"text": "b", "calls": "none"}, "usage": {"total": 3}});
    let absent = json!({"output": {"text": "c"}, "usage": 5});

    // Act
    let from_one = connector.parse_reply(&ok_response(&one_call)).unwrap();
    let from_text = connector.parse_reply(&ok_response(&not_calls)).unwrap();
    let from_absent = connector.parse_reply(&ok_response(&absent)).unwrap();

    // Assert
    assert_eq!(from_one.tool_calls.len(), 1);
    assert!(from_text.tool_calls.is_empty() && from_text.usage.is_none());
    assert!(from_absent.tool_calls.is_empty() && from_absent.usage.is_none());
}

#[test]
fn parse_reply_when_http_json_reply_path_selects_no_text_returns_missing_reply() {
    // Arrange
    let mapping = "request_template = '{\"m\": \"{{message}}\"}'\nreply_path = \"$.text\"";
    let connector = Connector::new(&http_json_config(mapping), None).unwrap();

    // Act
    let error = connector
        .parse_reply(&ok_response(&json!({"text": 3})))
        .unwrap_err();

    // Assert
    assert!(matches!(
        error,
        ConnectorError::MissingReply { ref location, .. } if location == "$.text"
    ));
}

#[test]
fn parse_reply_when_body_is_not_json_returns_reply_not_json() {
    // Arrange
    let connector = Connector::new(&anthropic_config(), credential()).unwrap();
    let response = EgressResponse::new(StatusCode::OK, HeaderMap::new(), Bytes::from("<html>"));

    // Act
    let error = connector.parse_reply(&response).unwrap_err();

    // Assert
    assert_eq!(error, ConnectorError::ReplyNotJson);
}

#[test]
fn parse_reply_when_status_is_not_success_keeps_a_short_untrusted_excerpt() {
    // Arrange
    let connector = Connector::new(&anthropic_config(), credential()).unwrap();
    let body = "é".repeat(ERROR_EXCERPT_CHARS + 50);
    let response = EgressResponse::new(
        StatusCode::TOO_MANY_REQUESTS,
        HeaderMap::new(),
        Bytes::from(body),
    );

    // Act
    let error = connector.parse_reply(&response).unwrap_err();

    // Assert
    let ConnectorError::Status {
        status,
        excerpt,
        retry_after,
    } = &error
    else {
        panic!("unexpected error {error:?}");
    };
    assert_eq!(*status, 429);
    assert_eq!(*retry_after, None);
    assert_eq!(
        excerpt.recorded_text_for_escaping().chars().count(),
        ERROR_EXCERPT_CHARS
    );
    assert!(!error.to_string().contains('é'));
}

#[test]
fn parse_reply_when_a_refusal_carries_retry_after_keeps_the_valid_value() {
    // Arrange
    let connector = Connector::new(&anthropic_config(), credential()).unwrap();
    let refusal = |value: &str| {
        let mut headers = HeaderMap::new();
        headers.insert(header::RETRY_AFTER, value.parse().unwrap());
        EgressResponse::new(StatusCode::SERVICE_UNAVAILABLE, headers, Bytes::new())
    };

    // Act
    let retry_after = |value: &str| match connector.parse_reply(&refusal(value)) {
        Err(ConnectorError::Status { retry_after, .. }) => retry_after,
        other => panic!("unexpected reply {other:?}"),
    };

    // Assert
    assert_eq!(retry_after("12"), Some(RetryAfter::Seconds(12)));
    assert!(matches!(
        retry_after("Tue, 22 Dec 2026 10:01:00 GMT"),
        Some(RetryAfter::Date(_))
    ));
    assert_eq!(retry_after("later"), None);
}
