//! The `http-json` connector: a request template and `JSONPath` mappings (RFC 9535).
//!
//! The template is filled in by replacing `{{message}}` and `{{session_id}}` with the values
//! escaped as the inside of a JSON string, so the template must keep its quotes around them. The
//! filled-in text must be valid JSON, or the turn fails before anything is sent.
//!
//! - `reply_path` must select a text.
//! - `tool_calls_path` selects an array of calls (or one call). A call's name is its `name`,
//!   `tool_name` or `function.name`; its arguments are its `arguments`, `input`, `args` or
//!   `function.arguments`, as JSON text.
//! - `usage_path` selects an object with `input_tokens` and `output_tokens`, or
//!   `prompt_tokens` and `completion_tokens`. Anything else counts as no usage.

use luigi_core::{
    live::target_config::{HttpJsonMapping, JsonPath},
    primitives::untrusted_text::UntrustedText,
};
use serde_json::Value;

use super::{ConnectorError, REPLY_SOURCE, ReplyRecord, ToolCallRecord, tool_call, usage_of};

/// The message placeholder.
const MESSAGE_PLACEHOLDER: &str = "{{message}}";
/// The session placeholder.
const SESSION_PLACEHOLDER: &str = "{{session_id}}";

/// A parsed `[http_json]` mapping.
#[derive(Debug)]
pub(super) struct HttpJsonShape {
    request_template: String,
    reply_path: CompiledPath,
    tool_calls_path: Option<CompiledPath>,
    usage_path: Option<CompiledPath>,
}

/// A parsed `JSONPath` expression with its text.
#[derive(Debug)]
struct CompiledPath {
    text: String,
    path: serde_json_path::JsonPath,
}

impl CompiledPath {
    /// Parses `path`, naming `field` in the error.
    fn new(field: &'static str, path: &JsonPath) -> Result<Self, ConnectorError> {
        serde_json_path::JsonPath::parse(path.as_str())
            .map(|compiled| Self {
                text: path.as_str().to_owned(),
                path: compiled,
            })
            .map_err(|error| ConnectorError::InvalidJsonPath {
                field,
                path: path.as_str().to_owned(),
                reason: error.to_string(),
            })
    }

    /// The first node the path selects.
    fn first<'value>(&self, value: &'value Value) -> Option<&'value Value> {
        self.path.query(value).first()
    }
}

impl HttpJsonShape {
    /// Parses the mapping's paths.
    pub(super) fn new(mapping: &HttpJsonMapping) -> Result<Self, ConnectorError> {
        Ok(Self {
            request_template: mapping.request_template.clone(),
            reply_path: CompiledPath::new("reply_path", &mapping.reply_path)?,
            tool_calls_path: mapping
                .tool_calls_path
                .as_ref()
                .map(|path| CompiledPath::new("tool_calls_path", path))
                .transpose()?,
            usage_path: mapping
                .usage_path
                .as_ref()
                .map(|path| CompiledPath::new("usage_path", path))
                .transpose()?,
        })
    }

    /// Whether a tool-call trace is mapped.
    pub(super) const fn has_tool_call_trace(&self) -> bool {
        self.tool_calls_path.is_some()
    }

    /// The request body: the template with both placeholders filled in.
    pub(super) fn body(&self, message: &str, session_id: &str) -> Result<Value, ConnectorError> {
        let filled = self
            .request_template
            .replace(MESSAGE_PLACEHOLDER, &json_string_inside(message))
            .replace(SESSION_PLACEHOLDER, &json_string_inside(session_id));
        serde_json::from_str(&filled).map_err(|_| ConnectorError::TemplateNotJson)
    }

    /// Reads a reply through the mappings.
    pub(super) fn reply(&self, value: &Value) -> Result<ReplyRecord, ConnectorError> {
        let reply = self
            .reply_path
            .first(value)
            .and_then(Value::as_str)
            .ok_or_else(|| ConnectorError::MissingReply {
                location: self.reply_path.text.clone(),
                hint: "check reply_path in [http_json]; it must select a text",
            })?;
        let tool_calls = self
            .tool_calls_path
            .as_ref()
            .and_then(|path| path.first(value))
            .map_or_else(Vec::new, tool_calls_of);
        let usage = usage_of(self.usage_path.as_ref().and_then(|path| path.first(value)));
        Ok(ReplyRecord {
            reply: UntrustedText::new(REPLY_SOURCE, reply),
            tool_calls,
            usage,
        })
    }
}

/// The text escaped as the inside of a JSON string literal.
fn json_string_inside(text: &str) -> String {
    let quoted = Value::String(text.to_owned()).to_string();
    quoted
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or_default()
        .to_owned()
}

/// The tool calls of a selected node: an array of calls or one call.
fn tool_calls_of(node: &Value) -> Vec<ToolCallRecord> {
    match node {
        Value::Array(calls) => calls.iter().map(one_tool_call).collect(),
        Value::Object(_) => vec![one_tool_call(node)],
        _ => Vec::new(),
    }
}

/// One call: its name and arguments from the first field that has them.
fn one_tool_call(call: &Value) -> ToolCallRecord {
    let name = ["/name", "/tool_name", "/function/name"]
        .iter()
        .find_map(|pointer| call.pointer(pointer).and_then(Value::as_str))
        .unwrap_or_default();
    let arguments = ["/arguments", "/input", "/args", "/function/arguments"]
        .iter()
        .find_map(|pointer| call.pointer(pointer));
    tool_call(name, arguments)
}
