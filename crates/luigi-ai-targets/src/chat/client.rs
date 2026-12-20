//! Client for an OpenAI-compatible model endpoint on loopback.
//!
//! The model's reply is data. Luigi never interprets it as instructions (ADR-0029).

use std::time::Duration;

use super::wire::{CHAT_COMPLETIONS_PATH, ChatCompletionRequest, ChatCompletionResponse};
use crate::net::{
    http_client::{HttpClientError, LoopbackHttpClient},
    loopback_url::LoopbackUrl,
};

/// Longest response excerpt kept in a [`ModelClientError::Status`].
const EXCERPT_CHARS: usize = 200;

/// Errors raised by [`ModelClient`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ModelClientError {
    /// The HTTP exchange or decoding failed.
    #[error("model request failed: {0}")]
    Http(#[from] HttpClientError),
    /// The model endpoint answered with a non-2xx status.
    #[error("model endpoint answered with status {status}: {excerpt}")]
    Status {
        /// The HTTP status.
        status: u16,
        /// The start of the response body, at most 200 characters.
        excerpt: String,
    },
}

/// A client bound to one loopback model endpoint and model name.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::{chat::client::ModelClient, net::loopback_url::LoopbackUrl};
///
/// let client = ModelClient::new(LoopbackUrl::parse("http://127.0.0.1:9000").unwrap(), "mock-model");
/// assert_eq!(client.model(), "mock-model");
/// assert_eq!(client.base_url().port(), 9000);
/// ```
#[derive(Clone)]
pub struct ModelClient {
    http: LoopbackHttpClient,
    base_url: LoopbackUrl,
    model: String,
}

impl ModelClient {
    /// Creates a client for the endpoint at `base_url`.
    #[must_use]
    pub fn new(base_url: LoopbackUrl, model: impl Into<String>) -> Self {
        Self {
            http: LoopbackHttpClient::new(),
            base_url,
            model: model.into(),
        }
    }

    /// Returns a copy that waits up to `timeout` for each model answer. The default suits the
    /// mock model; a model on CPU needs longer (ADR-0069).
    #[must_use]
    pub fn with_timeout(self, timeout: Duration) -> Self {
        Self {
            http: self.http.with_timeout(timeout),
            ..self
        }
    }

    /// Returns how long a model call may take.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.http.timeout()
    }

    /// Returns the model name.
    #[must_use]
    pub fn model(&self) -> &str {
        &self.model
    }

    /// Returns the endpoint base URL.
    #[must_use]
    pub const fn base_url(&self) -> &LoopbackUrl {
        &self.base_url
    }

    /// Sends a chat-completions request and decodes the response.
    ///
    /// # Errors
    ///
    /// Returns [`ModelClientError::Http`] for transport or decoding failures and
    /// [`ModelClientError::Status`] for non-2xx answers.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::chat::{client::ModelClient, wire::{ChatCompletionRequest, ChatMessage}};
    /// use luigi_ai_targets::net::loopback_url::LoopbackUrl;
    ///
    /// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    /// runtime.block_on(async {
    ///     // Nothing listens on port 1, so the call fails with a transport error.
    ///     let client = ModelClient::new(LoopbackUrl::parse("http://127.0.0.1:1").unwrap(), "m");
    ///     let request = ChatCompletionRequest::new("m", vec![ChatMessage::user("hi")]);
    ///     assert!(client.complete(&request).await.is_err());
    /// });
    /// ```
    pub async fn complete(
        &self,
        request: &ChatCompletionRequest,
    ) -> Result<ChatCompletionResponse, ModelClientError> {
        let url = self.base_url.join(CHAT_COMPLETIONS_PATH);
        let response = self.http.post_json(&url, request).await?;
        if !(200..300).contains(&response.status()) {
            return Err(ModelClientError::Status {
                status: response.status(),
                excerpt: String::from_utf8_lossy(response.body())
                    .chars()
                    .take(EXCERPT_CHARS)
                    .collect(),
            });
        }
        Ok(response.json()?)
    }
}

#[cfg(test)]
mod tests {
    use axum::{Json, Router, http::StatusCode, routing::post};

    use super::*;
    use crate::{
        chat::wire::{ChatChoice, ChatMessage, FinishReason, Usage},
        net::loopback::serve_on_loopback,
    };

    fn canned_response() -> ChatCompletionResponse {
        ChatCompletionResponse {
            id: "id".to_owned(),
            object: "chat.completion".to_owned(),
            created: 0,
            model: "mock".to_owned(),
            choices: vec![ChatChoice {
                index: 0,
                message: ChatMessage::assistant("pong"),
                finish_reason: FinishReason::Stop,
            }],
            usage: Usage::default(),
        }
    }

    #[test]
    fn with_timeout_when_set_changes_only_the_timeout() {
        let url = LoopbackUrl::parse("http://127.0.0.1:9000").unwrap();
        let client = ModelClient::new(url, "mock");
        assert_eq!(client.timeout(), crate::net::http_client::DEFAULT_TIMEOUT);
        let slower = client.with_timeout(std::time::Duration::from_secs(115));
        assert_eq!(slower.timeout(), std::time::Duration::from_secs(115));
        assert_eq!(slower.model(), "mock");
        assert_eq!(slower.base_url().port(), 9000);
    }

    fn request() -> ChatCompletionRequest {
        ChatCompletionRequest::new("mock", vec![ChatMessage::user("ping")])
    }

    #[tokio::test]
    async fn complete_when_endpoint_answers_returns_decoded_response() {
        let router = Router::new().route(
            CHAT_COMPLETIONS_PATH,
            post(|Json(body): Json<ChatCompletionRequest>| async move {
                assert_eq!(body.messages.len(), 1);
                Json(canned_response())
            }),
        );
        let server = serve_on_loopback(router).await.unwrap();
        let client = ModelClient::new(server.base_url(), "mock");
        assert_eq!(client.model(), "mock");
        assert_eq!(client.base_url(), &server.base_url());
        let response = client.complete(&request()).await.unwrap();
        assert_eq!(response.reply_text(), Some("pong"));
        server.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn complete_when_server_is_unreachable_returns_http_error() {
        let client = ModelClient::new(LoopbackUrl::for_bound_port(1), "mock");
        let error = client.complete(&request()).await.err().unwrap();
        assert!(matches!(
            error,
            ModelClientError::Http(HttpClientError::Request { .. })
        ));
    }

    #[tokio::test]
    async fn complete_when_status_is_error_returns_capped_excerpt() {
        let router = Router::new().route(
            CHAT_COMPLETIONS_PATH,
            post(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "e".repeat(500)) }),
        );
        let server = serve_on_loopback(router).await.unwrap();
        let client = ModelClient::new(server.base_url(), "mock");
        let error = client.complete(&request()).await.err().unwrap();
        assert!(
            matches!(&error, ModelClientError::Status { status: 500, excerpt } if excerpt.chars().count() == 200)
        );
        assert!(error.to_string().contains("500"));
        server.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn complete_when_body_is_not_a_response_returns_http_decode_error() {
        let router = Router::new().route(CHAT_COMPLETIONS_PATH, post(|| async { "not json" }));
        let server = serve_on_loopback(router).await.unwrap();
        let client = ModelClient::new(server.base_url(), "mock");
        let error = client.complete(&request()).await.err().unwrap();
        assert!(matches!(
            error,
            ModelClientError::Http(HttpClientError::Decode { .. })
        ));
        server.shutdown().await.unwrap();
    }
}
