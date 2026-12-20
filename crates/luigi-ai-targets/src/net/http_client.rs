//! Loopback-only HTTP client with a response size cap and a timeout.
//!
//! The client only accepts [`LoopbackUrl`], so it cannot reach anything off-host
//! (ADR-0003, ADR-0019). Response bodies are data and are never interpreted.

use std::{fmt::Display, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, header};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use serde::{Serialize, de::DeserializeOwned};

use super::loopback_url::LoopbackUrl;

/// Largest response body the client reads.
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Default request timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Errors raised by [`LoopbackHttpClient`] and [`HttpResponse`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HttpClientError {
    /// The request body could not be encoded as JSON.
    #[error("failed to encode the request body: {message}")]
    Encode {
        /// The encoder message.
        message: String,
    },
    /// The request could not be built, sent or read.
    #[error("request to {url} failed: {message}")]
    Request {
        /// The target URL.
        url: String,
        /// The failure description.
        message: String,
    },
    /// The request did not finish within the timeout.
    #[error("request to {url} timed out")]
    TimedOut {
        /// The target URL.
        url: String,
    },
    /// The response body exceeded the size cap.
    #[error("response body exceeded the limit of {limit} bytes")]
    ResponseTooLarge {
        /// The cap in bytes.
        limit: usize,
    },
    /// The response body is not valid JSON of the expected shape.
    #[error("failed to decode the response body: {message}")]
    Decode {
        /// The decoder message.
        message: String,
    },
    /// The response body is not valid UTF-8.
    #[error("the response body is not valid UTF-8")]
    NotUtf8,
}

/// A fully read HTTP response. A non-2xx status is not an error: check [`Self::status`].
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::net::{http_client::LoopbackHttpClient, loopback::serve_on_loopback};
///
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
/// runtime.block_on(async {
///     let router = axum::Router::new().route("/", axum::routing::get(|| async { "hi" }));
///     let server = serve_on_loopback(router).await.unwrap();
///     let response = LoopbackHttpClient::new().get(&server.base_url()).await.unwrap();
///     assert_eq!(response.status(), 200);
///     assert_eq!(response.text().unwrap(), "hi");
///     assert!(response.content_type().is_some());
/// });
/// ```
#[derive(Debug, Clone)]
pub struct HttpResponse {
    status: u16,
    content_type: Option<String>,
    body: Bytes,
}

impl HttpResponse {
    /// Returns the HTTP status code.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// Returns the `content-type` header when present and valid text.
    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    /// Returns the raw body.
    #[must_use]
    pub const fn body(&self) -> &Bytes {
        &self.body
    }

    /// Returns the body as UTF-8 text.
    ///
    /// # Errors
    ///
    /// Returns [`HttpClientError::NotUtf8`] for invalid UTF-8.
    pub fn text(&self) -> Result<&str, HttpClientError> {
        std::str::from_utf8(&self.body).map_err(|_| HttpClientError::NotUtf8)
    }

    /// Decodes the body as JSON.
    ///
    /// # Errors
    ///
    /// Returns [`HttpClientError::Decode`] when the body is not valid JSON of type `T`.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, HttpClientError> {
        serde_json::from_slice(&self.body).map_err(|error| HttpClientError::Decode {
            message: error.to_string(),
        })
    }
}

/// The connector of every loopback client: `SO_LINGER` zero and no Nagle delay.
///
/// Each attempt talks to its own fixture on a fresh port, so a run opens one connection per
/// attempt. Closed normally, each would wait in `TIME_WAIT` for up to a minute, and a run of
/// thousands of attempts per second used up the host's ephemeral ports (requests then failed with
/// "Can't assign requested address"). A zero linger closes with a reset instead. That is safe here:
/// the client only closes a connection after it read the whole response, and the peer is always a
/// loopback fixture or the mock model of the same process.
fn loopback_connector() -> HttpConnector {
    let mut connector = HttpConnector::new();
    connector.set_linger(Some(Duration::ZERO));
    connector.set_nodelay(true);
    connector
}

/// An HTTP client that can only reach `127.0.0.1`.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use luigi_ai_targets::net::http_client::LoopbackHttpClient;
///
/// let _client = LoopbackHttpClient::new().with_timeout(Duration::from_secs(2));
/// ```
#[derive(Clone)]
pub struct LoopbackHttpClient {
    client: Client<HttpConnector, Full<Bytes>>,
    timeout: Duration,
    max_response_bytes: usize,
}

impl Default for LoopbackHttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl LoopbackHttpClient {
    /// Creates a client with the default timeout and size cap.
    #[must_use]
    pub fn new() -> Self {
        Self {
            client: Client::builder(TokioExecutor::new()).build(loopback_connector()),
            timeout: DEFAULT_TIMEOUT,
            max_response_bytes: MAX_RESPONSE_BYTES,
        }
    }

    /// Returns a copy with a different request timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Returns the request timeout.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Returns a copy with a smaller response cap, for tests.
    #[cfg(test)]
    const fn with_max_response_bytes(mut self, limit: usize) -> Self {
        self.max_response_bytes = limit;
        self
    }

    /// Sends `body` as JSON with POST.
    ///
    /// # Errors
    ///
    /// Returns an [`HttpClientError`] when encoding, sending, reading or the timeout fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::net::{http_client::LoopbackHttpClient, loopback::serve_on_loopback};
    ///
    /// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    /// runtime.block_on(async {
    ///     let router = axum::Router::new()
    ///         .route("/", axum::routing::post(|body: String| async move { body }));
    ///     let server = serve_on_loopback(router).await.unwrap();
    ///     let response = LoopbackHttpClient::new()
    ///         .post_json(&server.base_url(), &serde_json::json!({"a": 1}))
    ///         .await
    ///         .unwrap();
    ///     assert_eq!(response.text().unwrap(), "{\"a\":1}");
    /// });
    /// ```
    pub async fn post_json<T: Serialize + Sync + ?Sized>(
        &self,
        url: &LoopbackUrl,
        body: &T,
    ) -> Result<HttpResponse, HttpClientError> {
        self.post_encoded(url, serde_json::to_vec(body)).await
    }

    /// Non-generic tail of [`Self::post_json`], so the branches are not duplicated per body type.
    async fn post_encoded(
        &self,
        url: &LoopbackUrl,
        encoded: Result<Vec<u8>, serde_json::Error>,
    ) -> Result<HttpResponse, HttpClientError> {
        let encoded = encoded.map_err(|error| HttpClientError::Encode {
            message: error.to_string(),
        })?;
        self.send(url, Method::POST, Bytes::from(encoded)).await
    }

    /// Sends a GET request.
    ///
    /// # Errors
    ///
    /// Returns an [`HttpClientError`] when sending, reading or the timeout fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::net::{http_client::LoopbackHttpClient, loopback::serve_on_loopback};
    ///
    /// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    /// runtime.block_on(async {
    ///     let server = serve_on_loopback(axum::Router::new()).await.unwrap();
    ///     let response = LoopbackHttpClient::new().get(&server.base_url()).await.unwrap();
    ///     assert_eq!(response.status(), 404);
    /// });
    /// ```
    pub async fn get(&self, url: &LoopbackUrl) -> Result<HttpResponse, HttpClientError> {
        self.send(url, Method::GET, Bytes::new()).await
    }

    async fn send(
        &self,
        url: &LoopbackUrl,
        method: Method,
        body: Bytes,
    ) -> Result<HttpResponse, HttpClientError> {
        let request = Request::builder()
            .method(method)
            .uri(url.to_string())
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(body))
            .map_err(|error| request_failure(url, &error))?;
        tokio::time::timeout(self.timeout, self.exchange(url, request))
            .await
            .map_err(|_| HttpClientError::TimedOut {
                url: url.to_string(),
            })?
    }

    async fn exchange(
        &self,
        url: &LoopbackUrl,
        request: Request<Full<Bytes>>,
    ) -> Result<HttpResponse, HttpClientError> {
        let response = self
            .client
            .request(request)
            .await
            .map_err(|error| request_failure(url, &error))?;
        let (parts, body) = response.into_parts();
        let collected = Limited::new(body, self.max_response_bytes)
            .collect()
            .await
            .map_err(|error| body_failure(url, self.max_response_bytes, error.as_ref()))?;
        Ok(HttpResponse {
            status: parts.status.as_u16(),
            content_type: parts
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned),
            body: collected.to_bytes(),
        })
    }
}

/// Classifies a failure while reading a response body.
fn body_failure(
    url: &LoopbackUrl,
    limit: usize,
    error: &(dyn std::error::Error + Send + Sync + 'static),
) -> HttpClientError {
    if error.is::<http_body_util::LengthLimitError>() {
        HttpClientError::ResponseTooLarge { limit }
    } else {
        request_failure(url, &error)
    }
}

/// Builds a request failure error for `url`.
fn request_failure(url: &LoopbackUrl, error: &dyn Display) -> HttpClientError {
    HttpClientError::Request {
        url: url.to_string(),
        message: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use axum::{
        Router,
        http::StatusCode,
        routing::{get, post},
    };
    use serde_json::{Value, json};

    use super::*;
    use crate::net::loopback::{RunningServer, serve_on_loopback};

    #[test]
    fn timeout_when_set_is_the_new_value_and_defaults_to_the_default() {
        assert_eq!(LoopbackHttpClient::new().timeout(), DEFAULT_TIMEOUT);
        let longer = LoopbackHttpClient::new().with_timeout(Duration::from_secs(90));
        assert_eq!(longer.timeout(), Duration::from_secs(90));
    }

    async fn test_server() -> RunningServer {
        let router = Router::new()
            .route("/echo", post(|body: String| async move { body }))
            .route(
                "/teapot",
                get(|| async { (StatusCode::IM_A_TEAPOT, "short") }),
            )
            .route("/big", get(|| async { "x".repeat(64) }))
            .route("/slow", get(std::future::pending::<&'static str>))
            .route("/binary", get(|| async { vec![0xff_u8, 0xfe, 0xfd] }))
            .route("/not-json", get(|| async { "plain text" }))
            .route("/json", get(|| async { axum::Json(json!({"k": "v"})) }));
        serve_on_loopback(router).await.unwrap()
    }

    #[tokio::test]
    async fn post_json_when_server_echoes_returns_body() {
        let server = test_server().await;
        let url = server.base_url().join("/echo");
        let response = LoopbackHttpClient::default()
            .post_json(&url, &json!({"hello": "world"}))
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.json::<Value>().unwrap(), json!({"hello": "world"}));
        assert_eq!(response.body().len(), response.text().unwrap().len());
        server.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn get_when_status_is_not_success_returns_response_with_status() {
        let server = test_server().await;
        let response = LoopbackHttpClient::new()
            .get(&server.base_url().join("/teapot"))
            .await
            .unwrap();
        assert_eq!(response.status(), 418);
        assert_eq!(response.text().unwrap(), "short");
        server.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn get_when_json_response_exposes_content_type() {
        let server = test_server().await;
        let response = LoopbackHttpClient::new()
            .get(&server.base_url().join("/json"))
            .await
            .unwrap();
        assert_eq!(response.content_type(), Some("application/json"));
        server.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn get_when_body_exceeds_limit_returns_response_too_large() {
        let server = test_server().await;
        let client = LoopbackHttpClient::new().with_max_response_bytes(10);
        let result = client.get(&server.base_url().join("/big")).await;
        assert_eq!(
            result.err(),
            Some(HttpClientError::ResponseTooLarge { limit: 10 })
        );
        server.shutdown().await.unwrap();
    }

    #[test]
    fn body_failure_when_error_is_not_a_limit_returns_request_error() {
        let url = LoopbackUrl::for_bound_port(1);
        let error = std::io::Error::other("stream broke");
        let failure = body_failure(&url, 5, &error);
        assert!(matches!(failure, HttpClientError::Request { .. }));
        assert!(failure.to_string().contains("stream broke"));
    }

    #[tokio::test]
    async fn get_when_handler_is_slow_returns_timed_out() {
        let server = test_server().await;
        let client = LoopbackHttpClient::new().with_timeout(Duration::from_millis(50));
        let result = client.get(&server.base_url().join("/slow")).await;
        assert!(matches!(result, Err(HttpClientError::TimedOut { .. })));
        assert!(result.err().unwrap().to_string().contains("timed out"));
        server.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn get_when_server_is_gone_returns_request_error() {
        let server = test_server().await;
        let url = server.base_url();
        server.shutdown().await.unwrap();
        let result = LoopbackHttpClient::new().get(&url).await;
        assert!(matches!(result, Err(HttpClientError::Request { .. })));
    }

    #[tokio::test]
    async fn get_when_path_is_not_a_valid_uri_returns_request_error() {
        let server = test_server().await;
        let url = server.base_url().join("/bad\u{7f}path");
        let result = LoopbackHttpClient::new().get(&url).await;
        assert!(matches!(result, Err(HttpClientError::Request { .. })));
        server.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn text_when_body_is_not_utf8_returns_not_utf8() {
        let server = test_server().await;
        let response = LoopbackHttpClient::new()
            .get(&server.base_url().join("/binary"))
            .await
            .unwrap();
        assert_eq!(response.text(), Err(HttpClientError::NotUtf8));
        assert!(response.text().err().unwrap().to_string().contains("UTF-8"));
        server.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn json_when_body_is_not_json_returns_decode_error() {
        let server = test_server().await;
        let response = LoopbackHttpClient::new()
            .get(&server.base_url().join("/not-json"))
            .await
            .unwrap();
        let result = response.json::<Value>();
        assert!(matches!(result, Err(HttpClientError::Decode { .. })));
        server.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn post_json_when_body_cannot_be_encoded_returns_encode_error() {
        let server = test_server().await;
        let unencodable = BTreeMap::from([((1_u8, 2_u8), 3_u8)]);
        let result = LoopbackHttpClient::new()
            .post_json(&server.base_url().join("/echo"), &unencodable)
            .await;
        assert!(matches!(result, Err(HttpClientError::Encode { .. })));
        assert!(result.err().unwrap().to_string().contains("encode"));
        server.shutdown().await.unwrap();
    }
}
