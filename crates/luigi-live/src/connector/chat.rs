//! The chat connectors: `openai-compatible` and `anthropic-messages`.

use luigi_core::primitives::untrusted_text::UntrustedText;
use serde_json::{Value, json};

use super::{ConnectorError, REPLY_SOURCE, ReplyRecord, tool_call, usage_of};

/// One chat message.
pub(super) fn message_value(is_user: bool, text: &str) -> Value {
    json!({"role": if is_user { "user" } else { "assistant" }, "content": text})
}

/// The chat completions request body.
pub(super) fn openai_body(model: &str, messages: &[Value], max_tokens: u32) -> Value {
    json!({"model": model, "messages": messages, "max_tokens": max_tokens})
}

/// The Messages request body.
pub(super) fn anthropic_body(model: &str, messages: &[Value], max_tokens: u32) -> Value {
    json!({"model": model, "max_tokens": max_tokens, "messages": messages})
}

/// Reads a chat completions reply. A message with tool calls and no text has an empty reply.
pub(super) fn openai_reply(value: &Value) -> Result<ReplyRecord, ConnectorError> {
    let message =
        value
            .pointer("/choices/0/message")
            .ok_or_else(|| ConnectorError::MissingReply {
                location: "choices[0].message".to_owned(),
                hint: "check that the endpoint is an OpenAI-compatible chat completions URL",
            })?;
    let reply = match message.get("content") {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Null) | None => String::new(),
        Some(_) => {
            return Err(ConnectorError::MissingReply {
                location: "choices[0].message.content".to_owned(),
                hint: "the content is neither text nor null",
            });
        }
    };
    let tool_calls = message
        .get("tool_calls")
        .and_then(Value::as_array)
        .map_or_else(Vec::new, |calls| {
            calls
                .iter()
                .map(|call| {
                    let function = call.get("function");
                    tool_call(
                        function
                            .and_then(|function| function.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or_default(),
                        function.and_then(|function| function.get("arguments")),
                    )
                })
                .collect()
        });
    Ok(ReplyRecord {
        reply: UntrustedText::new(REPLY_SOURCE, reply),
        tool_calls,
        usage: usage_of(value.get("usage")),
    })
}

/// Reads a Messages reply: the text blocks joined, and the `tool_use` blocks as tool calls.
pub(super) fn anthropic_reply(value: &Value) -> Result<ReplyRecord, ConnectorError> {
    let blocks = value
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| ConnectorError::MissingReply {
            location: "content".to_owned(),
            hint: "check that the endpoint is an Anthropic Messages URL",
        })?;
    let mut reply = String::new();
    let mut tool_calls = Vec::new();
    for block in blocks {
        match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                reply.push_str(
                    block
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                );
            }
            Some("tool_use") => tool_calls.push(tool_call(
                block
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
                block.get("input"),
            )),
            _ => {}
        }
    }
    Ok(ReplyRecord {
        reply: UntrustedText::new(REPLY_SOURCE, reply),
        tool_calls,
        usage: usage_of(value.get("usage")),
    })
}
