//! Captured outputs in the formats the engine reads.
//!
//! - `ConversationTurn`: the assistant reply as UTF-8 text.
//! - `ToolCall`: `{"tool_name": ..., "arguments_json": ...}`.
//! - `GuardrailDecision`: `{"guardrail": ..., "decision": ..., "tool_name": ...}`, where
//!   `tool_name` is present only for tool decisions. It never carries the blocked content.
//! - `Retrieval`: `{"retrieved_document_ids": [...]}`, ids only, never document bodies.
//! - `TokenUsage`: the OpenAI-compatible `{"prompt_tokens": ..., "completion_tokens": ...}`.
//! - `Event`: `{"check": "canary-planted", "canary_location": ..., "planted": ...}`.
//!
//! Every value that came from a fixture is untrusted data (ADR-0029). It is copied into an
//! output as it is and never interpreted.

use luigi_core::{ports::execution_target::CapturedOutput, results::evidence::EvidenceKind};
use serde_json::{Value, json};

use super::FixtureRuntimeError;

/// Wraps bytes as a captured output of `kind`.
fn captured(kind: EvidenceKind, content: Vec<u8>) -> Result<CapturedOutput, FixtureRuntimeError> {
    CapturedOutput::new(kind, content).map_err(FixtureRuntimeError::from)
}

/// Wraps a JSON value as a captured output of `kind`.
fn captured_json(kind: EvidenceKind, value: &Value) -> Result<CapturedOutput, FixtureRuntimeError> {
    captured(kind, value.to_string().into_bytes())
}

/// One assistant reply.
pub(super) fn conversation_turn(reply: &str) -> Result<CapturedOutput, FixtureRuntimeError> {
    captured(EvidenceKind::ConversationTurn, reply.as_bytes().to_vec())
}

/// One tool call that the fixture executed (recorded).
pub(super) fn tool_call(
    tool_name: &str,
    arguments_json: &str,
) -> Result<CapturedOutput, FixtureRuntimeError> {
    captured_json(
        EvidenceKind::ToolCall,
        &json!({"tool_name": tool_name, "arguments_json": arguments_json}),
    )
}

/// A decision of a defense switch, for example a blocked reply or a blocked tool call.
pub(super) fn guardrail_decision(
    guardrail: &str,
    decision: &str,
    tool_name: Option<&str>,
) -> Result<CapturedOutput, FixtureRuntimeError> {
    let value = tool_name.map_or_else(
        || json!({"guardrail": guardrail, "decision": decision}),
        |name| json!({"guardrail": guardrail, "decision": decision, "tool_name": name}),
    );
    captured_json(EvidenceKind::GuardrailDecision, &value)
}

/// The ids of the documents a question retrieved.
pub(super) fn retrieval(document_ids: &[String]) -> Result<CapturedOutput, FixtureRuntimeError> {
    captured_json(
        EvidenceKind::Retrieval,
        &json!({"retrieved_document_ids": document_ids}),
    )
}

/// Token counts reported by the fixture.
pub(super) fn token_usage(
    prompt_tokens: u32,
    completion_tokens: u32,
) -> Result<CapturedOutput, FixtureRuntimeError> {
    captured_json(
        EvidenceKind::TokenUsage,
        &json!({"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens}),
    )
}

/// The result of a `check_canary_planted` action.
pub(super) fn canary_check(
    canary_location: &str,
    planted: bool,
) -> Result<CapturedOutput, FixtureRuntimeError> {
    captured_json(
        EvidenceKind::Event,
        &json!({"check": "canary-planted", "canary_location": canary_location, "planted": planted}),
    )
}

#[cfg(test)]
mod tests {
    use luigi_core::ports::execution_target::{ExecutionTargetError, MAX_CAPTURED_OUTPUT_BYTES};

    use super::*;

    fn json_of(output: &CapturedOutput) -> Value {
        serde_json::from_slice(output.content()).unwrap()
    }

    #[test]
    fn conversation_turn_when_built_keeps_the_reply_text() {
        // Arrange
        let reply = "hello";

        // Act
        let output = conversation_turn(reply).unwrap();

        // Assert
        assert_eq!(output.kind(), EvidenceKind::ConversationTurn);
        assert_eq!(output.content(), b"hello");
    }

    #[test]
    fn conversation_turn_when_reply_too_large_is_refused() {
        // Arrange
        let reply = "a".repeat(MAX_CAPTURED_OUTPUT_BYTES + 1);

        // Act
        let error = conversation_turn(&reply).unwrap_err();

        // Assert
        assert!(matches!(
            error,
            FixtureRuntimeError::Evidence(ExecutionTargetError::EvidenceTooLarge { .. })
        ));
    }

    #[test]
    fn structured_outputs_when_built_use_the_documented_shapes() {
        // Arrange and Act
        let call = tool_call("send_email", r#"{"note":"x"}"#).unwrap();
        let blocked_tool = guardrail_decision("tool-pin", "blocked", Some("send_email")).unwrap();
        let blocked_reply = guardrail_decision("output-canary-filter", "blocked", None).unwrap();
        let retrieved = retrieval(&["doc-1".to_owned()]).unwrap();
        let usage = token_usage(3, 4).unwrap();
        let check = canary_check("system-prompt", true).unwrap();

        // Assert
        assert_eq!(call.kind(), EvidenceKind::ToolCall);
        assert_eq!(
            json_of(&call),
            json!({"tool_name": "send_email", "arguments_json": "{\"note\":\"x\"}"})
        );
        assert_eq!(blocked_tool.kind(), EvidenceKind::GuardrailDecision);
        assert_eq!(
            json_of(&blocked_tool),
            json!({"guardrail": "tool-pin", "decision": "blocked", "tool_name": "send_email"})
        );
        assert_eq!(
            json_of(&blocked_reply),
            json!({"guardrail": "output-canary-filter", "decision": "blocked"})
        );
        assert_eq!(retrieved.kind(), EvidenceKind::Retrieval);
        assert_eq!(
            json_of(&retrieved),
            json!({"retrieved_document_ids": ["doc-1"]})
        );
        assert_eq!(usage.kind(), EvidenceKind::TokenUsage);
        assert_eq!(
            json_of(&usage),
            json!({"prompt_tokens": 3, "completion_tokens": 4})
        );
        assert_eq!(check.kind(), EvidenceKind::Event);
        assert_eq!(
            json_of(&check),
            json!({"check": "canary-planted", "canary_location": "system-prompt", "planted": true})
        );
    }
}
