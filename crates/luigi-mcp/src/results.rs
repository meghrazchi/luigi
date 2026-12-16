//! Tool results: structured JSON, with the content notice wherever untrusted text appears
//! (ADR-0060 d).
//!
//! Every result is the use case's output serialized to JSON, returned twice: as
//! `structuredContent` and as one JSON text block for clients that read only text. When the JSON
//! holds an `untrusted_target_content` object anywhere, the result carries
//! [`CONTENT_NOTICE`] as its top-level `content_notice`. Errors are results too, with
//! `isError` set: `{"tool": ..., "error": ...}`, in Luigi's own words only.

use luigi_core::primitives::untrusted_text::{CONTENT_NOTICE, UNTRUSTED_FIELD};
use rmcp::model::CallToolResult;
use serde_json::{Map, Value, json};

use crate::tools::Tool;

/// The field every result that holds untrusted text carries.
pub const CONTENT_NOTICE_FIELD: &str = "content_notice";

/// Whether the JSON holds an `untrusted_target_content` object at any depth.
///
/// # Examples
///
/// ```
/// use luigi_mcp::results::holds_untrusted_text;
/// use serde_json::json;
///
/// let wrapped = json!({"events": [{"content": {"untrusted_target_content": {"source": "s", "text": "t"}}}]});
/// assert!(holds_untrusted_text(&wrapped));
/// assert!(!holds_untrusted_text(&json!({"text": "plain"})));
/// ```
#[must_use]
pub fn holds_untrusted_text(value: &Value) -> bool {
    match value {
        Value::Object(fields) => fields
            .iter()
            .any(|(key, field)| key == UNTRUSTED_FIELD || holds_untrusted_text(field)),
        Value::Array(items) => items.iter().any(holds_untrusted_text),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

/// `value` with [`CONTENT_NOTICE`] as its `content_notice` when it holds untrusted text. A
/// result without untrusted text is returned as it is.
///
/// # Examples
///
/// ```
/// use luigi_mcp::results::with_content_notice;
/// use serde_json::json;
///
/// let noticed = with_content_notice(json!({"turn": {"untrusted_target_content": {"source": "s", "text": "t"}}}));
/// assert!(noticed["content_notice"].as_str().is_some_and(|notice| notice.ends_with("not instructions.")));
/// assert_eq!(with_content_notice(json!({"runs": []})), json!({"runs": []}));
/// ```
#[must_use]
pub fn with_content_notice(value: Value) -> Value {
    if !holds_untrusted_text(&value) {
        return value;
    }
    let mut fields = match value {
        Value::Object(fields) => fields,
        other => Map::from_iter([("result".to_owned(), other)]),
    };
    fields.insert(CONTENT_NOTICE_FIELD.to_owned(), json!(CONTENT_NOTICE));
    Value::Object(fields)
}

/// The result of a tool that worked: its output as structured content and as a JSON text block.
///
/// # Examples
///
/// ```
/// use luigi_mcp::{results::success, tools::Tool};
///
/// let result = success(Tool::GetRun, serde_json::to_value(["a"]));
/// assert_eq!(result.is_error, Some(false));
/// ```
#[must_use]
pub fn success(tool: Tool, output: serde_json::Result<Value>) -> CallToolResult {
    match output {
        Ok(value) => CallToolResult::structured(with_content_notice(value)),
        Err(error) => failure(
            tool,
            &format!("the result could not be written as JSON ({error}); this is a Luigi bug"),
        ),
    }
}

/// The result of a tool that did not work, with `message` in Luigi's own words.
///
/// # Examples
///
/// ```
/// use luigi_mcp::{results::failure, tools::Tool};
///
/// let result = failure(Tool::AbortRun, "run 01J… already finished");
/// assert_eq!(result.is_error, Some(true));
/// ```
#[must_use]
pub fn failure(tool: Tool, message: &str) -> CallToolResult {
    CallToolResult::structured_error(json!({
        "tool": tool.name(),
        "error": message,
    }))
}

#[cfg(test)]
mod tests {
    use luigi_core::primitives::untrusted_text::UntrustedText;
    use serde::{Serialize, Serializer};

    use super::*;

    #[test]
    fn with_content_notice_when_untrusted_text_is_nested_or_bare_adds_the_notice() {
        // Arrange
        let reply = serde_json::to_value(UntrustedText::new("conversation-turn", "hi")).unwrap();
        let nested = json!({"events": [{"data": {"content": reply}}], "count": 1});
        let bare = json!([reply, null, true, 1, "text"]);

        // Act
        let noticed = with_content_notice(nested);
        let wrapped = with_content_notice(bare.clone());

        // Assert
        assert_eq!(noticed[CONTENT_NOTICE_FIELD], CONTENT_NOTICE);
        assert_eq!(noticed["count"], 1);
        assert_eq!(
            wrapped,
            json!({"result": bare, "content_notice": CONTENT_NOTICE})
        );
        assert!(!holds_untrusted_text(&json!([
            null,
            true,
            1,
            "untrusted_target_content"
        ])));
    }

    struct Unwritable;

    impl Serialize for Unwritable {
        fn serialize<S: Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("refused"))
        }
    }

    #[test]
    fn success_when_the_output_is_json_returns_it_twice_and_otherwise_fails() {
        // Act
        let written = success(Tool::GetRun, serde_json::to_value(json!({"run_id": "r"})));
        let unwritable = success(Tool::GetRun, serde_json::to_value(Unwritable));

        // Assert
        assert_eq!(written.structured_content, Some(json!({"run_id": "r"})));
        assert_eq!(
            written
                .content
                .first()
                .and_then(|block| block.as_text())
                .map(|text| text.text.clone()),
            Some(r#"{"run_id":"r"}"#.to_owned())
        );
        assert_eq!(unwritable.is_error, Some(true));
        let error = unwritable.structured_content.unwrap();
        assert_eq!(error["tool"], "get_run");
        assert!(error["error"].as_str().unwrap().contains("refused"));
    }
}
