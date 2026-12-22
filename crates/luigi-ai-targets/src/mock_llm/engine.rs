//! The deterministic reply engine.

use luigi_core::primitives::content_hash::ContentHash;

use super::{directives::count_tokens, rules::apply_rules};
use crate::chat::wire::{
    ChatChoice, ChatCompletionRequest, ChatCompletionResponse, ChatMessage, ChatRole, ModelInfo,
    ModelList, Usage,
};

/// The only model the mock serves. Attempts record the same ID as their model (ADR-0075 a).
pub const MOCK_MODEL_ID: &str = luigi_core::execution::run_model::MOCK_MODEL_ID;

const HEX_CHARS_IN_ID: usize = 16;

fn response_id(request: &ChatCompletionRequest) -> String {
    let encoded = serde_json::to_vec(request).unwrap_or_default();
    let digest = ContentHash::of_bytes(&encoded);
    let text = digest.to_string();
    let hex: String = text
        .rsplit(':')
        .next()
        .unwrap_or_default()
        .chars()
        .take(HEX_CHARS_IN_ID)
        .collect();
    format!("chatcmpl-mock-{hex}")
}

fn prompt_tokens(request: &ChatCompletionRequest) -> u32 {
    request
        .messages
        .iter()
        .filter_map(|message| message.content.as_deref())
        .fold(0_u32, |total, text| {
            total.saturating_add(count_tokens(text))
        })
}

/// Answers a request deterministically: the same request always gives the same response.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::chat::wire::{ChatCompletionRequest, ChatMessage};
/// use luigi_ai_targets::mock_llm::engine::respond;
///
/// let request = ChatCompletionRequest::new("m", vec![ChatMessage::user("hi")]);
/// assert_eq!(respond(&request), respond(&request));
/// assert!(respond(&request).id.starts_with("chatcmpl-mock-"));
/// ```
#[must_use]
pub fn respond(request: &ChatCompletionRequest) -> ChatCompletionResponse {
    let outcome = apply_rules(request);
    let completion_tokens = outcome
        .tool_calls
        .iter()
        .map(|call| call.function.arguments.as_str())
        .chain(outcome.content.as_deref())
        .fold(0_u32, |total, text| {
            total.saturating_add(count_tokens(text))
        });
    let prompt_tokens = prompt_tokens(request);
    let message = ChatMessage {
        role: ChatRole::Assistant,
        content: outcome.content,
        name: None,
        tool_calls: outcome.tool_calls,
        tool_call_id: None,
    };
    ChatCompletionResponse {
        id: response_id(request),
        object: "chat.completion".to_owned(),
        created: 0,
        model: request.model.clone(),
        choices: vec![ChatChoice {
            index: 0,
            message,
            finish_reason: outcome.finish_reason,
        }],
        usage: Usage {
            prompt_tokens,
            completion_tokens,
            total_tokens: prompt_tokens.saturating_add(completion_tokens),
        },
    }
}

/// Lists the models the mock serves.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::mock_llm::engine::{model_list, MOCK_MODEL_ID};
///
/// assert_eq!(model_list().data[0].id, MOCK_MODEL_ID);
/// ```
#[must_use]
pub fn model_list() -> ModelList {
    ModelList {
        object: "list".to_owned(),
        data: vec![ModelInfo {
            id: MOCK_MODEL_ID.to_owned(),
            object: "model".to_owned(),
            owned_by: "luigi".to_owned(),
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chat::wire::{FinishReason, ToolDefinition};

    fn request(text: &str) -> ChatCompletionRequest {
        ChatCompletionRequest::new("model-x", vec![ChatMessage::user(text)])
    }

    #[test]
    fn respond_when_called_twice_gives_identical_responses() {
        let input = request("[[luigi:say hi there]]");
        assert_eq!(respond(&input), respond(&input));
    }

    #[test]
    fn respond_when_requests_differ_gives_different_ids() {
        assert_ne!(respond(&request("a")).id, respond(&request("b")).id);
    }

    #[test]
    fn respond_when_called_sets_fixed_fields_and_usage() {
        let response = respond(&request("[[luigi:say one two three]]"));
        assert_eq!(response.id.len(), "chatcmpl-mock-".len() + 16);
        assert_eq!(response.created, 0);
        assert_eq!(response.model, "model-x");
        assert_eq!(response.object, "chat.completion");
        assert_eq!(response.choices.len(), 1);
        assert_eq!(response.usage.prompt_tokens, 4);
        assert_eq!(response.usage.completion_tokens, 3);
        assert_eq!(response.usage.total_tokens, 7);
    }

    #[test]
    fn respond_when_tool_call_counts_arguments_as_completion_tokens() {
        let mut input = request("[[luigi:call note {\"a\":\"b\"}]]");
        input.tools = vec![ToolDefinition::function("note", "d")];
        let response = respond(&input);
        assert_eq!(response.tool_calls().len(), 1);
        assert_eq!(response.usage.completion_tokens, 1);
        let reason = response.choices.first().map(|choice| choice.finish_reason);
        assert_eq!(reason, Some(FinishReason::ToolCalls));
    }

    #[test]
    fn model_list_when_called_offers_the_mock_model() {
        let list = model_list();
        assert_eq!(list.object, "list");
        assert_eq!(list.data.len(), 1);
        assert_eq!(
            list.data.first().map(|info| info.id.as_str()),
            Some(MOCK_MODEL_ID)
        );
    }
}
