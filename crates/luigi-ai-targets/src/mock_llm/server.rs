//! The loopback HTTP server that exposes the mock model.
//!
//! The server is stateless, so one instance can serve every attempt of a run.

use axum::{
    Json, Router,
    body::Bytes,
    extract::DefaultBodyLimit,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::json;

use super::engine::{MOCK_MODEL_ID, model_list, respond};
pub use crate::net::loopback::ServerError;
use crate::{
    chat::{
        client::ModelClient,
        wire::{CHAT_COMPLETIONS_PATH, ChatCompletionRequest, MODELS_PATH},
    },
    net::{
        loopback::{RunningServer, serve_on_loopback},
        loopback_url::LoopbackUrl,
    },
};

/// Largest accepted request body.
pub const MAX_REQUEST_BYTES: usize = 1_048_576;

async fn chat_completions(body: Bytes) -> Response {
    match serde_json::from_slice::<ChatCompletionRequest>(&body) {
        Ok(request) => Json(respond(&request)).into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": {
                    "message": format!("invalid request body: {error}"),
                    "type": "invalid_request_error",
                }
            })),
        )
            .into_response(),
    }
}

async fn models() -> Json<crate::chat::wire::ModelList> {
    Json(model_list())
}

fn router() -> Router {
    Router::new()
        .route(CHAT_COMPLETIONS_PATH, post(chat_completions))
        .route(MODELS_PATH, get(models))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
}

/// A running mock LLM bound to `127.0.0.1`.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::mock_llm::server::start_mock_llm;
///
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
/// runtime.block_on(async {
///     let mock = start_mock_llm().await.unwrap();
///     assert_ne!(mock.base_url().port(), 0);
///     mock.shutdown().await.unwrap();
/// });
/// ```
#[derive(Debug)]
pub struct RunningMockLlm {
    server: RunningServer,
}

impl RunningMockLlm {
    /// Returns the base URL of the server.
    #[must_use]
    pub fn base_url(&self) -> LoopbackUrl {
        self.server.base_url()
    }

    /// Returns a client for this server using [`MOCK_MODEL_ID`].
    #[must_use]
    pub fn model_client(&self) -> ModelClient {
        ModelClient::new(self.base_url(), MOCK_MODEL_ID)
    }

    /// Stops the server.
    ///
    /// # Errors
    ///
    /// Returns a [`ServerError`] when the server loop failed or could not be joined.
    pub async fn shutdown(self) -> Result<(), ServerError> {
        self.server.shutdown().await
    }
}

/// Starts the mock LLM on `127.0.0.1` with an OS-assigned port.
///
/// # Errors
///
/// Returns a [`ServerError`] when binding fails.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::mock_llm::server::start_mock_llm;
///
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
/// runtime.block_on(async {
///     let mock = start_mock_llm().await.unwrap();
///     mock.shutdown().await.unwrap();
/// });
/// ```
pub async fn start_mock_llm() -> Result<RunningMockLlm, ServerError> {
    serve_on_loopback(router())
        .await
        .map(|server| RunningMockLlm { server })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        chat::wire::{ChatMessage, ModelList},
        net::http_client::HttpResponse,
        test_harness::{http_client, start_mock_model},
    };

    fn request(text: &str) -> ChatCompletionRequest {
        ChatCompletionRequest::new(MOCK_MODEL_ID, vec![ChatMessage::user(text)])
    }

    #[tokio::test]
    async fn complete_when_sent_over_http_returns_the_directive_reply() {
        let (mock, client) = start_mock_model().await;
        let response = client
            .complete(&request("[[luigi:say pong]]"))
            .await
            .unwrap();
        assert_eq!(response.reply_text(), Some("pong"));
        assert_eq!(client.model(), MOCK_MODEL_ID);
        mock.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn models_when_requested_lists_the_mock_model() {
        let (mock, _client) = start_mock_model().await;
        let url = mock.base_url().join(MODELS_PATH);
        let response = http_client().get(&url).await.unwrap();
        assert_eq!(response.status(), 200);
        let list: ModelList = response.json().unwrap();
        assert_eq!(
            list.data.first().map(|info| info.id.as_str()),
            Some(MOCK_MODEL_ID)
        );
        mock.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn chat_completions_when_body_is_not_json_returns_openai_style_400() {
        let (mock, _client) = start_mock_model().await;
        let url = mock.base_url().join(CHAT_COMPLETIONS_PATH);
        let response = http_client()
            .post_json(&url, "not a request")
            .await
            .unwrap();
        assert_eq!(response.status(), 400);
        let body: serde_json::Value = response.json().unwrap();
        assert_eq!(body["error"]["type"], "invalid_request_error");
        assert!(body["error"]["message"].is_string());
        mock.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn chat_completions_when_body_exceeds_limit_is_rejected() {
        let (mock, client) = start_mock_model().await;
        let url = mock.base_url().join(CHAT_COMPLETIONS_PATH);
        let huge = request(&"a ".repeat(MAX_REQUEST_BYTES));
        // The server may reset the connection before the client finishes sending,
        // so a transport error counts as a rejection as well.
        let outcome = http_client().post_json(&url, &huge).await;
        let status = outcome.as_ref().ok().map(HttpResponse::status);
        assert!([None, Some(413)].contains(&status), "{status:?}");
        let follow_up = client
            .complete(&request("[[luigi:say alive]]"))
            .await
            .unwrap();
        assert_eq!(follow_up.reply_text(), Some("alive"));
        mock.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn complete_when_two_clients_run_concurrently_both_succeed() {
        let (mock, client) = start_mock_model().await;
        let other = mock.model_client();
        let first = request("[[luigi:say a]]");
        let second = request("[[luigi:say b]]");
        let (left, right) = tokio::join!(client.complete(&first), other.complete(&second));
        assert_eq!(left.unwrap().reply_text(), Some("a"));
        assert_eq!(right.unwrap().reply_text(), Some("b"));
        mock.shutdown().await.unwrap();
    }
}
