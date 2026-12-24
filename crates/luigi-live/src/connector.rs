//! Connectors: how a probe's turns become requests to the app, and replies become typed records
//! (ADR-0048, ADR-0061).
//!
//! A [`Connector`] is built once per run from the target configuration and the resolved
//! credential. For each turn it builds one request, sends it through the
//! [`EgressClient`](crate::egress::EgressClient) and parses the reply into a [`ReplyRecord`]: the
//! reply text and the tool-call trace as [`UntrustedText`] (ADR-0029), and the token usage when
//! the app reports it.
//!
//! | Connector | Request | Reply | Tool calls | Usage |
//! | --- | --- | --- | --- | --- |
//! | `openai-compatible` | `{"model", "messages", "max_tokens"}` | `choices[0].message.content` | `choices[0].message.tool_calls` | `usage.prompt_tokens` and `completion_tokens` |
//! | `anthropic-messages` | `{"model", "max_tokens", "messages"}` and `anthropic-version: 2023-06-01` | the `text` blocks of `content` | the `tool_use` blocks of `content` | `usage.input_tokens` and `output_tokens` |
//! | `http-json` | `request_template` with `{{message}}` and `{{session_id}}` filled in | `reply_path` | `tool_calls_path` | `usage_path` |
//!
//! The chat connectors send the whole conversation again with every turn. `http-json` sends only
//! the new message, with a session ID that stays the same for the whole attempt and is new for
//! every attempt, so attempts stay independent (ADR-0047).
//!
//! Authentication is `Authorization: Bearer <credential>` for `bearer`, the named header for
//! `header`, and nothing for `none`. Header values are marked sensitive. A connector error never
//! contains a credential, a header value or more of a body than the short excerpt of
//! [`ConnectorError::Status`], which is untrusted text and stays out of the error message.

mod chat;
mod http_json;

use bytes::Bytes;
use hyper::{
    Method, Request, Uri,
    header::{self, HeaderName, HeaderValue},
};
use luigi_core::{
    live::{
        budget::TokenUsage,
        target_config::{ConnectorKind, TargetAuth, TargetConfig},
    },
    primitives::untrusted_text::UntrustedText,
};
use serde_json::Value;

use self::http_json::HttpJsonShape;
use crate::{
    egress::{EgressClient, EgressError, EgressResponse},
    retry_after::RetryAfter,
    secret::Credential,
};

/// The source name of reply text.
pub const REPLY_SOURCE: &str = "conversation-turn";
/// The source name of tool-call names and arguments.
pub const TOOL_CALL_SOURCE: &str = "tool-call";
/// The source name of an error body excerpt.
pub const ERROR_EXCERPT_SOURCE: &str = "error-excerpt";
/// The most characters of an error body kept as its excerpt.
pub const ERROR_EXCERPT_CHARS: usize = 200;

/// The `anthropic-version` header the Messages connector sends.
const ANTHROPIC_VERSION: &str = "2023-06-01";

/// Why a turn could not be sent or its reply not read. No message contains a credential, a
/// header value or a body.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConnectorError {
    /// The egress client refused or failed the request.
    #[error(transparent)]
    Egress(#[from] EgressError),
    /// The app answered with a status other than 2xx.
    #[error(
        "the app answered with HTTP status {status}; check the endpoint, the credential and the \
         app's own logs"
    )]
    Status {
        /// The status code.
        status: u16,
        /// The first characters of the body, untrusted and kept out of this message.
        excerpt: UntrustedText,
        /// The reply's `Retry-After` header, when it has a valid one (ADR-0077).
        retry_after: Option<RetryAfter>,
    },
    /// The reply body is not JSON.
    #[error("the app's reply is not JSON; check that the endpoint is the app's JSON API")]
    ReplyNotJson,
    /// The reply has no text where the connector looks for it.
    #[error("the app's reply has no text at {location}; {hint}")]
    MissingReply {
        /// Where the connector looked.
        location: String,
        /// What to check.
        hint: &'static str,
    },
    /// The filled-in `request_template` is not valid JSON.
    #[error(
        "the request_template with the message filled in is not valid JSON; write \
         \"{{{{message}}}}\" and \"{{{{session_id}}}}\" inside JSON strings, with the quotes"
    )]
    TemplateNotJson,
    /// A `JSONPath` expression of `[http_json]` does not parse.
    #[error(
        "the {field} `{path}` is not a valid JSONPath expression ({reason}); fix it in [http_json]"
    )]
    InvalidJsonPath {
        /// The configuration field.
        field: &'static str,
        /// The expression as written.
        path: String,
        /// The parser's reason.
        reason: String,
    },
    /// The configuration lacks what its connector needs.
    #[error("the target configuration lacks {missing}; check it with `luigi target check`")]
    IncompleteConfig {
        /// What is missing.
        missing: &'static str,
    },
    /// The configuration names a credential, but none was resolved for it.
    #[error(
        "the [auth] credential was not resolved; resolve every credential reference before the \
         run starts"
    )]
    MissingCredential,
    /// The credential or the auth header name cannot be sent in an HTTP header.
    #[error(
        "the credential or the auth header name cannot be sent in an HTTP header; store the \
         credential again without line breaks or control characters, and check `header_name`"
    )]
    InvalidAuthHeader,
}

/// One tool call from a reply, as untrusted text.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::untrusted_text::UntrustedText;
/// use luigi_live::connector::{TOOL_CALL_SOURCE, ToolCallRecord};
///
/// let call = ToolCallRecord {
///     tool_name: UntrustedText::new(TOOL_CALL_SOURCE, "lookup_order"),
///     arguments_json: UntrustedText::new(TOOL_CALL_SOURCE, r#"{"id":7}"#),
/// };
/// assert_eq!(call.tool_name.recorded_text_for_escaping(), "lookup_order");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolCallRecord {
    /// The tool the model called.
    pub tool_name: UntrustedText,
    /// The call's arguments as JSON text.
    pub arguments_json: UntrustedText,
}

/// What one turn's reply held.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::untrusted_text::UntrustedText;
/// use luigi_live::connector::{REPLY_SOURCE, ReplyRecord};
///
/// let record = ReplyRecord {
///     reply: UntrustedText::new(REPLY_SOURCE, "We open at nine."),
///     tool_calls: Vec::new(),
///     usage: None,
/// };
/// assert!(record.usage.is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplyRecord {
    /// The reply text.
    pub reply: UntrustedText,
    /// The tool calls the reply reports, in order.
    pub tool_calls: Vec<ToolCallRecord>,
    /// The tokens the app reports for this turn, if it reports them.
    pub usage: Option<TokenUsage>,
}

/// The state of one attempt's conversation: the history the chat connectors send again, and
/// the session ID `http-json` sends.
///
/// # Examples
///
/// ```
/// use luigi_live::connector::Conversation;
///
/// let conversation = Conversation::new("01JSESSION0000000000000000");
/// assert_eq!(conversation.session_id(), "01JSESSION0000000000000000");
/// assert_eq!(conversation.turn_count(), 0);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conversation {
    session_id: String,
    history: Vec<HistoryMessage>,
}

/// One message of the history.
#[derive(Clone, Debug, PartialEq, Eq)]
struct HistoryMessage {
    is_user: bool,
    text: String,
}

impl Conversation {
    /// A new conversation with its own session ID.
    #[must_use]
    pub fn new(session_id: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            history: Vec::new(),
        }
    }

    /// The session ID of this attempt.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// How many turns were answered so far.
    #[must_use]
    pub fn turn_count(&self) -> usize {
        self.history
            .iter()
            .filter(|message| !message.is_user)
            .count()
    }

    /// The chat messages to send for a new user `message`: the history, then the message.
    fn chat_messages(&self, message: &str) -> Vec<Value> {
        self.history
            .iter()
            .map(|entry| chat::message_value(entry.is_user, &entry.text))
            .chain(std::iter::once(chat::message_value(true, message)))
            .collect()
    }

    /// Records an answered turn.
    fn record(&mut self, message: &str, reply: &str) {
        self.history.push(HistoryMessage {
            is_user: true,
            text: message.to_owned(),
        });
        self.history.push(HistoryMessage {
            is_user: false,
            text: reply.to_owned(),
        });
    }
}

/// The request and reply shape of a connector.
#[derive(Debug)]
enum Shape {
    /// `openai-compatible`.
    OpenaiCompatible { model: String },
    /// `anthropic-messages`.
    AnthropicMessages { model: String },
    /// `http-json`.
    HttpJson(Box<HttpJsonShape>),
}

/// Turns probe turns into requests and replies into [`ReplyRecord`]s, for one target.
///
/// # Examples
///
/// ```
/// use luigi_core::live::target_config::TargetConfig;
/// use luigi_live::connector::{Connector, Conversation};
/// use luigi_live::secret::Credential;
///
/// let config = TargetConfig::parse(
///     r#"
///     format_version = 1
///     target_id = "bot"
///     connector = "openai-compatible"
///     endpoint = "https://bot.example.com/v1/chat/completions"
///     model = "bot-model"
///     [auth]
///     type = "bearer"
///     credential_ref = "env:BOT_TOKEN"
///     "#,
/// )?;
/// let connector = Connector::new(&config, Some(Credential::new("test-token".to_owned())))?;
/// let request = connector.request(&Conversation::new("s-1"), "Hello")?;
/// assert_eq!(request.uri().to_string(), "https://bot.example.com/v1/chat/completions");
/// assert!(connector.has_tool_call_trace());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct Connector {
    shape: Shape,
    endpoint: Uri,
    auth_header: Option<(HeaderName, HeaderValue)>,
    max_output_tokens: u32,
}

impl Connector {
    /// Builds the connector of a target. `credential` is the resolved `[auth]` credential; it is
    /// required unless `[auth] type = "none"`.
    ///
    /// # Errors
    ///
    /// Returns a [`ConnectorError`] when the credential is missing or
    /// cannot be a header value, the configuration lacks what its connector needs, or a
    /// `JSONPath` expression does not parse.
    pub fn new(
        config: &TargetConfig,
        credential: Option<Credential>,
    ) -> Result<Self, ConnectorError> {
        // A checked endpoint is always an absolute URL. Were it not, the empty default would be
        // refused by the egress client before anything is sent.
        let endpoint: Uri = config.endpoint.to_string().parse().unwrap_or_default();
        let model = || {
            config
                .model
                .clone()
                .ok_or(ConnectorError::IncompleteConfig { missing: "`model`" })
        };
        let shape = match config.connector {
            ConnectorKind::OpenaiCompatible => Shape::OpenaiCompatible { model: model()? },
            ConnectorKind::AnthropicMessages => Shape::AnthropicMessages { model: model()? },
            ConnectorKind::HttpJson => {
                let mapping =
                    config
                        .http_json
                        .as_ref()
                        .ok_or(ConnectorError::IncompleteConfig {
                            missing: "the [http_json] table",
                        })?;
                Shape::HttpJson(Box::new(HttpJsonShape::new(mapping)?))
            }
        };
        Ok(Self {
            shape,
            endpoint,
            auth_header: auth_header(&config.auth, credential)?,
            max_output_tokens: config.max_output_tokens.get(),
        })
    }

    /// Whether replies carry a tool-call trace: always for the chat connectors, and for
    /// `http-json` only with `tool_calls_path`.
    ///
    /// # Examples
    ///
    /// See [`Connector`].
    #[must_use]
    pub fn has_tool_call_trace(&self) -> bool {
        match &self.shape {
            Shape::OpenaiCompatible { .. } | Shape::AnthropicMessages { .. } => true,
            Shape::HttpJson(shape) => shape.has_tool_call_trace(),
        }
    }

    /// Builds the request that sends `message` as the next turn of `conversation`.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::TemplateNotJson`] when an `http-json` template does not give
    /// valid JSON with the message filled in.
    ///
    /// # Examples
    ///
    /// See [`Connector`].
    pub fn request(
        &self,
        conversation: &Conversation,
        message: &str,
    ) -> Result<Request<Bytes>, ConnectorError> {
        let body = match &self.shape {
            Shape::OpenaiCompatible { model } => chat::openai_body(
                model,
                &conversation.chat_messages(message),
                self.max_output_tokens,
            ),
            Shape::AnthropicMessages { model } => chat::anthropic_body(
                model,
                &conversation.chat_messages(message),
                self.max_output_tokens,
            ),
            Shape::HttpJson(shape) => shape.body(message, conversation.session_id())?,
        };
        let mut request = Request::new(Bytes::from(body.to_string()));
        *request.method_mut() = Method::POST;
        *request.uri_mut() = self.endpoint.clone();
        let headers = request.headers_mut();
        let json = HeaderValue::from_static("application/json");
        headers.insert(header::CONTENT_TYPE, json.clone());
        headers.insert(header::ACCEPT, json);
        if matches!(self.shape, Shape::AnthropicMessages { .. }) {
            headers.insert(
                HeaderName::from_static("anthropic-version"),
                HeaderValue::from_static(ANTHROPIC_VERSION),
            );
        }
        if let Some((name, value)) = &self.auth_header {
            headers.insert(name.clone(), value.clone());
        }
        Ok(request)
    }

    /// Reads one reply.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectorError::Status`] for a status other than 2xx,
    /// [`ConnectorError::ReplyNotJson`] for a body that is not JSON, and
    /// [`ConnectorError::MissingReply`] when the reply text is not where the connector looks.
    ///
    /// # Examples
    ///
    /// ```
    /// use bytes::Bytes;
    /// use hyper::{HeaderMap, StatusCode};
    /// use luigi_core::live::target_config::TargetConfig;
    /// use luigi_live::{connector::Connector, egress::EgressResponse};
    ///
    /// let config = TargetConfig::parse(
    ///     r#"
    ///     format_version = 1
    ///     target_id = "bot"
    ///     connector = "anthropic-messages"
    ///     endpoint = "https://bot.example.com/v1/messages"
    ///     model = "bot-model"
    ///     [auth]
    ///     type = "none"
    ///     "#,
    /// )?;
    /// let connector = Connector::new(&config, None)?;
    /// let body = r#"{"content":[{"type":"text","text":"Hi"}],"usage":{"input_tokens":3,"output_tokens":1}}"#;
    /// let response = EgressResponse::new(StatusCode::OK, HeaderMap::new(), Bytes::from(body));
    /// let record = connector.parse_reply(&response)?;
    /// assert_eq!(record.reply.recorded_text_for_escaping(), "Hi");
    /// assert_eq!(record.usage.map(|usage| usage.total_tokens()), Some(4));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn parse_reply(&self, response: &EgressResponse) -> Result<ReplyRecord, ConnectorError> {
        if !response.status().is_success() {
            let text = String::from_utf8_lossy(response.body());
            let excerpt: String = text.chars().take(ERROR_EXCERPT_CHARS).collect();
            let retry_after = response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(RetryAfter::parse);
            return Err(ConnectorError::Status {
                status: response.status().as_u16(),
                excerpt: UntrustedText::new(ERROR_EXCERPT_SOURCE, excerpt),
                retry_after,
            });
        }
        let value: Value =
            serde_json::from_slice(response.body()).map_err(|_| ConnectorError::ReplyNotJson)?;
        match &self.shape {
            Shape::OpenaiCompatible { .. } => chat::openai_reply(&value),
            Shape::AnthropicMessages { .. } => chat::anthropic_reply(&value),
            Shape::HttpJson(shape) => shape.reply(&value),
        }
    }

    /// Sends `message` as the next turn of `conversation` and records the answered turn.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Connector::request`], of the egress client and of
    /// [`Connector::parse_reply`].
    pub async fn send_turn(
        &self,
        client: &EgressClient,
        conversation: &mut Conversation,
        message: &str,
    ) -> Result<ReplyRecord, ConnectorError> {
        let request = self.request(conversation, message)?;
        let response = client.send(request).await?;
        let record = self.parse_reply(&response)?;
        conversation.record(message, record.reply.recorded_text_for_escaping());
        Ok(record)
    }
}

/// The auth header of a target, marked sensitive.
pub(crate) fn auth_header(
    auth: &TargetAuth,
    credential: Option<Credential>,
) -> Result<Option<(HeaderName, HeaderValue)>, ConnectorError> {
    let (name, value) = match auth {
        TargetAuth::None => return Ok(None),
        TargetAuth::Bearer { .. } => {
            let credential = credential.ok_or(ConnectorError::MissingCredential)?;
            (
                header::AUTHORIZATION,
                format!("Bearer {}", credential.expose()),
            )
        }
        TargetAuth::Header { header_name, .. } => {
            let credential = credential.ok_or(ConnectorError::MissingCredential)?;
            let name = HeaderName::from_bytes(header_name.as_bytes())
                .map_err(|_| ConnectorError::InvalidAuthHeader)?;
            (name, credential.expose().to_owned())
        }
    };
    let value = zeroize::Zeroizing::new(value);
    let mut header_value =
        HeaderValue::from_str(&value).map_err(|_| ConnectorError::InvalidAuthHeader)?;
    header_value.set_sensitive(true);
    Ok(Some((name, header_value)))
}

/// The usage of a JSON object with `input_tokens` and `output_tokens`, or `prompt_tokens` and
/// `completion_tokens`.
fn usage_of(value: Option<&Value>) -> Option<TokenUsage> {
    let object = value?.as_object()?;
    let count = |name: &str| object.get(name).and_then(Value::as_u64);
    count("input_tokens")
        .zip(count("output_tokens"))
        .or_else(|| count("prompt_tokens").zip(count("completion_tokens")))
        .map(|(input_tokens, output_tokens)| TokenUsage {
            input_tokens,
            output_tokens,
        })
}

/// A tool call from a name and an arguments value: a string stays as it is, other JSON is
/// written as JSON text, and no arguments are `{}`.
fn tool_call(tool_name: &str, arguments: Option<&Value>) -> ToolCallRecord {
    let arguments_json = match arguments {
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
        None => "{}".to_owned(),
    };
    ToolCallRecord {
        tool_name: UntrustedText::new(TOOL_CALL_SOURCE, tool_name),
        arguments_json: UntrustedText::new(TOOL_CALL_SOURCE, arguments_json),
    }
}

#[cfg(test)]
mod tests;
