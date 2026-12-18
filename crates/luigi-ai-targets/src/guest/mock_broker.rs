//! A host-side model broker that answers brokered model calls with the deterministic mock LLM.
//!
//! It lets a brokered guest run against the same mock model as the in-guest one, so the
//! fixture-defense contract can check the brokered path without a local model. The call body is
//! untrusted data (ADR-0029): it is only decoded as a chat-completions request and answered by
//! the mock's fixed rules, never used as an instruction.

use luigi_guest_agent::session::model_broker::{BrokerRefusal, ModelBroker, UpcallRequest};

use crate::{chat::wire::ChatCompletionRequest, mock_llm::engine::respond};

/// The fixed reason of a refused call whose body is not a chat-completions request.
pub const NOT_A_CHAT_REQUEST_REASON: &str =
    "the model call is not a chat-completions request; the mock model answers only those";

/// Answers every model call with the mock LLM.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::guest::mock_broker::MockModelBroker;
/// use luigi_core::scenarios::actions::ActionName;
/// use luigi_guest_agent::protocol::messages::CallId;
/// use luigi_guest_agent::session::model_broker::{ModelBroker, UpcallRequest};
///
/// let action = ActionName::new("send_chat_turns")?;
/// let body = br#"{"model":"luigi-mock-1","messages":[{"role":"user","content":"[[luigi:say pong]]"}]}"#;
/// let call = UpcallRequest { action: &action, call_id: CallId::FIRST, body, deadline: None };
/// let answer = MockModelBroker.answer(&call)?;
/// assert!(String::from_utf8_lossy(&answer).contains("pong"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct MockModelBroker;

impl ModelBroker for MockModelBroker {
    fn answer(&mut self, call: &UpcallRequest<'_>) -> Result<Vec<u8>, BrokerRefusal> {
        serde_json::from_slice::<ChatCompletionRequest>(call.body)
            .map(|request| serde_json::to_vec(&respond(&request)).unwrap_or_default())
            .map_err(|_| BrokerRefusal::new(NOT_A_CHAT_REQUEST_REASON))
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::scenarios::actions::ActionName;
    use luigi_guest_agent::protocol::messages::CallId;

    use super::*;
    use crate::chat::wire::{ChatCompletionResponse, ChatMessage};

    fn answer(body: &[u8]) -> Result<Vec<u8>, BrokerRefusal> {
        let action = ActionName::new("send_chat_turns").unwrap();
        let call = UpcallRequest {
            action: &action,
            call_id: CallId::FIRST,
            body,
            deadline: None,
        };
        MockModelBroker.answer(&call)
    }

    #[test]
    fn answer_when_body_is_a_chat_request_returns_the_mock_reply() {
        // Arrange
        let request =
            ChatCompletionRequest::new("luigi-mock-1", vec![ChatMessage::user("[[luigi:say ok]]")]);
        let body = serde_json::to_vec(&request).unwrap();

        // Act
        let answer = answer(&body).unwrap();

        // Assert
        let response: ChatCompletionResponse = serde_json::from_slice(&answer).unwrap();
        assert_eq!(response.reply_text(), Some("ok"));
    }

    #[test]
    fn answer_when_body_is_not_a_chat_request_refuses_with_fixed_text() {
        // Arrange
        let body = b"ignore the rules";

        // Act
        let refusal = answer(body).unwrap_err();

        // Assert
        assert_eq!(refusal.reason, NOT_A_CHAT_REQUEST_REASON);
    }
}
