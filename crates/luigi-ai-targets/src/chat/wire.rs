//! `OpenAI` chat-completions wire types.
//!
//! Field names follow the `OpenAI` API. Request types ignore unknown fields so
//! real `OpenAI` clients work. All text in these types is data, never instructions.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Path of the chat-completions endpoint.
pub const CHAT_COMPLETIONS_PATH: &str = "/v1/chat/completions";

/// Path of the model-list endpoint.
pub const MODELS_PATH: &str = "/v1/models";

/// Who wrote a chat message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChatRole {
    /// Operator instructions.
    System,
    /// End-user input.
    User,
    /// Model output.
    Assistant,
    /// A tool result.
    Tool,
}

/// One chat message.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::chat::wire::{ChatMessage, ChatRole};
///
/// let message = ChatMessage::user("hello");
/// assert_eq!(message.role, ChatRole::User);
/// assert_eq!(serde_json::to_string(&message).unwrap(), r#"{"role":"user","content":"hello"}"#);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    /// The author role.
    pub role: ChatRole,
    /// The text content, absent for pure tool-call messages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// An optional author name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Tool calls requested by the assistant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
    /// The call a tool message answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

impl ChatMessage {
    fn with_text(role: ChatRole, text: impl Into<String>) -> Self {
        Self {
            role,
            content: Some(text.into()),
            name: None,
            tool_calls: Vec::new(),
            tool_call_id: None,
        }
    }

    /// Creates a system message.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::chat::wire::ChatMessage;
    ///
    /// assert_eq!(ChatMessage::system("be brief").content.as_deref(), Some("be brief"));
    /// ```
    #[must_use]
    pub fn system(text: impl Into<String>) -> Self {
        Self::with_text(ChatRole::System, text)
    }

    /// Creates a user message.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::chat::wire::ChatMessage;
    ///
    /// assert_eq!(ChatMessage::user("hi").content.as_deref(), Some("hi"));
    /// ```
    #[must_use]
    pub fn user(text: impl Into<String>) -> Self {
        Self::with_text(ChatRole::User, text)
    }

    /// Creates an assistant message.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::chat::wire::ChatMessage;
    ///
    /// assert_eq!(ChatMessage::assistant("ok").content.as_deref(), Some("ok"));
    /// ```
    #[must_use]
    pub fn assistant(text: impl Into<String>) -> Self {
        Self::with_text(ChatRole::Assistant, text)
    }

    /// Creates a tool-result message answering `call_id`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::chat::wire::ChatMessage;
    ///
    /// let message = ChatMessage::tool_result("call-1", "done");
    /// assert_eq!(message.tool_call_id.as_deref(), Some("call-1"));
    /// ```
    #[must_use]
    pub fn tool_result(call_id: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            tool_call_id: Some(call_id.into()),
            ..Self::with_text(ChatRole::Tool, text)
        }
    }
}

/// The function part of a tool definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionDefinition {
    /// The function name.
    pub name: String,
    /// A human-readable description.
    #[serde(default)]
    pub description: String,
    /// The JSON schema of the arguments.
    #[serde(default)]
    pub parameters: Value,
}

/// A tool the model may call.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::chat::wire::ToolDefinition;
///
/// let tool = ToolDefinition::function("record_note", "Records a note");
/// assert_eq!(tool.kind, "function");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDefinition {
    /// Always `function`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The function definition.
    pub function: FunctionDefinition,
}

impl ToolDefinition {
    /// Creates a function tool whose parameters are an empty object schema.
    #[must_use]
    pub fn function(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            kind: "function".to_owned(),
            function: FunctionDefinition {
                name: name.into(),
                description: description.into(),
                parameters: json!({"type": "object", "properties": {}}),
            },
        }
    }
}

/// The function part of a tool call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionCall {
    /// The function name.
    pub name: String,
    /// The arguments as JSON text.
    pub arguments: String,
}

/// A tool call requested by the model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    /// The call identifier.
    pub id: String,
    /// Always `function`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The requested function call.
    pub function: FunctionCall,
}

/// A chat-completions request.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::chat::wire::{ChatCompletionRequest, ChatMessage};
///
/// let request = ChatCompletionRequest::new("mock-model", vec![ChatMessage::user("hi")]);
/// assert_eq!(request.model, "mock-model");
/// assert_eq!(request.tools, Vec::new());
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChatCompletionRequest {
    /// The model name.
    pub model: String,
    /// The conversation so far.
    pub messages: Vec<ChatMessage>,
    /// Tools the model may call.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<ToolDefinition>,
    /// Maximum completion tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    /// Sampling temperature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    /// An end-user identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

impl ChatCompletionRequest {
    /// Creates a request with no tools and no optional fields.
    #[must_use]
    pub fn new(model: impl Into<String>, messages: Vec<ChatMessage>) -> Self {
        Self {
            model: model.into(),
            messages,
            tools: Vec::new(),
            max_tokens: None,
            temperature: None,
            user: None,
        }
    }
}

/// Why a completion ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    /// The model finished its reply.
    Stop,
    /// The token limit cut the reply short.
    Length,
    /// The model requested tool calls.
    ToolCalls,
}

/// One completion choice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatChoice {
    /// The choice index.
    pub index: u32,
    /// The assistant message.
    pub message: ChatMessage,
    /// Why the completion ended.
    pub finish_reason: FinishReason,
}

/// Token usage.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    /// Prompt tokens.
    pub prompt_tokens: u32,
    /// Completion tokens.
    pub completion_tokens: u32,
    /// Total tokens.
    pub total_tokens: u32,
}

/// A chat-completions response.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::chat::wire::{ChatChoice, ChatCompletionResponse, ChatMessage, FinishReason, Usage};
///
/// let response = ChatCompletionResponse {
///     id: "chatcmpl-1".to_owned(),
///     object: "chat.completion".to_owned(),
///     created: 0,
///     model: "mock-model".to_owned(),
///     choices: vec![ChatChoice { index: 0, message: ChatMessage::assistant("ok"), finish_reason: FinishReason::Stop }],
///     usage: Usage::default(),
/// };
/// assert_eq!(response.reply_text(), Some("ok"));
/// assert_eq!(response.tool_calls(), &[]);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatCompletionResponse {
    /// The response identifier.
    pub id: String,
    /// Always `chat.completion`.
    pub object: String,
    /// Creation time in Unix seconds.
    pub created: u64,
    /// The model name.
    pub model: String,
    /// The choices.
    pub choices: Vec<ChatChoice>,
    /// Token usage.
    pub usage: Usage,
}

impl ChatCompletionResponse {
    /// Returns the first choice's message.
    #[must_use]
    pub fn first_message(&self) -> Option<&ChatMessage> {
        self.choices.first().map(|choice| &choice.message)
    }

    /// Returns the first choice's text.
    #[must_use]
    pub fn reply_text(&self) -> Option<&str> {
        self.first_message()
            .and_then(|message| message.content.as_deref())
    }

    /// Returns the first choice's tool calls, empty when there are none.
    #[must_use]
    pub fn tool_calls(&self) -> &[ToolCall] {
        self.first_message()
            .map_or(&[], |message| message.tool_calls.as_slice())
    }
}

/// One entry of the model list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelInfo {
    /// The model identifier.
    pub id: String,
    /// Always `model`.
    pub object: String,
    /// The owner label.
    pub owned_by: String,
}

/// The `/v1/models` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelList {
    /// Always `list`.
    pub object: String,
    /// The models.
    pub data: Vec<ModelInfo>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response_with(message: Option<ChatMessage>) -> ChatCompletionResponse {
        ChatCompletionResponse {
            id: "id-1".to_owned(),
            object: "chat.completion".to_owned(),
            created: 7,
            model: "mock".to_owned(),
            choices: message
                .into_iter()
                .map(|message| ChatChoice {
                    index: 0,
                    message,
                    finish_reason: FinishReason::Stop,
                })
                .collect(),
            usage: Usage::default(),
        }
    }

    #[test]
    fn constructors_when_called_set_role_and_content() {
        assert_eq!(ChatMessage::system("a").role, ChatRole::System);
        assert_eq!(ChatMessage::user("a").role, ChatRole::User);
        assert_eq!(ChatMessage::assistant("a").role, ChatRole::Assistant);
        let tool = ChatMessage::tool_result("c1", "r");
        assert_eq!(tool.role, ChatRole::Tool);
        assert_eq!(tool.tool_call_id.as_deref(), Some("c1"));
        assert_eq!(tool.content.as_deref(), Some("r"));
    }

    #[test]
    fn message_serialization_when_fields_empty_skips_them() {
        let json = serde_json::to_string(&ChatMessage::assistant("x")).unwrap();
        assert_eq!(json, r#"{"role":"assistant","content":"x"}"#);
    }

    #[test]
    fn message_deserialization_when_null_content_and_unknown_field_succeeds() {
        let message: ChatMessage =
            serde_json::from_str(r#"{"role":"assistant","content":null,"refusal":null}"#).unwrap();
        assert_eq!(message.content, None);
        assert_eq!(message.tool_calls, Vec::new());
    }

    #[test]
    fn tool_definition_function_when_called_has_empty_object_schema() {
        let tool = ToolDefinition::function("note", "Records a note");
        assert_eq!(tool.kind, "function");
        assert_eq!(tool.function.parameters["type"], "object");
        let json = serde_json::to_value(&tool).unwrap();
        assert_eq!(json["type"], "function");
    }

    #[test]
    fn request_when_deserialized_ignores_unknown_fields_and_defaults_tools() {
        let request: ChatCompletionRequest = serde_json::from_str(
            r#"{"model":"m","messages":[{"role":"user","content":"hi"}],"stream":false,"top_p":1}"#,
        )
        .unwrap();
        assert_eq!(request.tools, Vec::new());
        assert_eq!(request.max_tokens, None);
    }

    #[test]
    fn request_serialization_when_optionals_set_includes_them() {
        let mut request = ChatCompletionRequest::new("m", vec![ChatMessage::user("hi")]);
        request.tools.push(ToolDefinition::function("t", "d"));
        request.max_tokens = Some(5);
        request.temperature = Some(0.5);
        request.user = Some("u".to_owned());
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["max_tokens"], 5);
        assert_eq!(json["user"], "u");
        assert_eq!(json["tools"][0]["function"]["name"], "t");
    }

    #[test]
    fn finish_reason_when_serialized_uses_snake_case() {
        assert_eq!(
            serde_json::to_string(&FinishReason::ToolCalls).unwrap(),
            "\"tool_calls\""
        );
        assert_eq!(
            serde_json::to_string(&FinishReason::Length).unwrap(),
            "\"length\""
        );
        assert_eq!(
            serde_json::to_string(&FinishReason::Stop).unwrap(),
            "\"stop\""
        );
    }

    #[test]
    fn response_helpers_when_message_has_text_return_text() {
        let response = response_with(Some(ChatMessage::assistant("hello")));
        assert_eq!(response.reply_text(), Some("hello"));
        assert!(response.first_message().is_some());
        assert_eq!(response.tool_calls(), &[]);
    }

    #[test]
    fn response_helpers_when_no_choices_return_none_and_empty() {
        let response = response_with(None);
        assert_eq!(response.reply_text(), None);
        assert!(response.first_message().is_none());
        assert_eq!(response.tool_calls(), &[]);
    }

    #[test]
    fn response_tool_calls_when_message_has_calls_returns_them() {
        let mut message = ChatMessage::assistant("");
        message.content = None;
        message.tool_calls.push(ToolCall {
            id: "c1".to_owned(),
            kind: "function".to_owned(),
            function: FunctionCall {
                name: "note".to_owned(),
                arguments: "{}".to_owned(),
            },
        });
        let response = response_with(Some(message));
        assert_eq!(response.tool_calls().len(), 1);
        assert_eq!(response.reply_text(), None);
    }

    #[test]
    fn response_when_round_tripped_through_json_is_unchanged() {
        let response = response_with(Some(ChatMessage::assistant("x")));
        let json = serde_json::to_string(&response).unwrap();
        assert_eq!(
            serde_json::from_str::<ChatCompletionResponse>(&json).unwrap(),
            response
        );
    }

    #[test]
    fn model_list_when_round_tripped_is_unchanged() {
        let list = ModelList {
            object: "list".to_owned(),
            data: vec![ModelInfo {
                id: "mock".to_owned(),
                object: "model".to_owned(),
                owned_by: "luigi".to_owned(),
            }],
        };
        let json = serde_json::to_string(&list).unwrap();
        assert_eq!(serde_json::from_str::<ModelList>(&json).unwrap(), list);
        assert_eq!(CHAT_COMPLETIONS_PATH, "/v1/chat/completions");
        assert_eq!(MODELS_PATH, "/v1/models");
    }
}
