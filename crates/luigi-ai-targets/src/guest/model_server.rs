//! The `model-server` role: the `serve_model_completion` handler of the per-run model guest
//! (ADR-0068 d, ADR-0069).
//!
//! The guest's init starts `llama-server` on the guest's own `127.0.0.1` before the agent
//! serves. Each `serve_model_completion` action carries one brokered chat request of a fixture
//! guest. The handler forces `cache_prompt: false` and `stream: false` on it, so no prompt state
//! is kept between calls and attempts stay independent, sends it to `llama-server` and returns
//! the reply body as one [`COMPLETION_REPLY_KIND`] output.
//!
//! # Safety (ADR-0029, ADR-0045)
//!
//! - The request body comes from a fixture guest and the reply from the model: both are
//!   untrusted data. The handler only checks that the request is a JSON object and sets two
//!   fields; it never reads instructions from either body, and its error texts are fixed.
//! - The client reaches `127.0.0.1` only ([`LoopbackHttpClient`]); the guest has no network
//!   interface. Bodies are capped at
//!   [`MAX_MODEL_BODY_BYTES`](luigi_guest_agent::protocol::messages::MAX_MODEL_BODY_BYTES) both
//!   ways.
//! - Nothing runs a shell or a process, and nothing writes files.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use luigi_core::{
    ports::execution_target::{ActionExit, ActionRequest},
    results::evidence::EvidenceKind,
    scenarios::actions::ActionName,
};
use luigi_guest_agent::{
    dispatch::{
        dispatcher::NamedHandler,
        handler::{ActionHandler, DispatchError, EvidenceSink},
    },
    runtime::model_launch::LLAMA_SERVER_PORT,
    serving::model_completion::{
        COMPLETION_REPLY_KIND, SERVE_MODEL_COMPLETION, check_size, parse_model_completion_request,
    },
};
use serde_json::Value;
use tokio::runtime::Handle;

use crate::{
    chat::wire::CHAT_COMPLETIONS_PATH,
    net::{
        http_client::{HttpClientError, HttpResponse, LoopbackHttpClient},
        loopback_url::{LoopbackUrl, LoopbackUrlError},
    },
};

/// The exit code of a call the handler refused before it reached the model.
pub const REFUSED_CALL_EXIT_CODE: i32 = 2;

/// The exit code of a call the model did not answer.
pub const UNANSWERED_CALL_EXIT_CODE: i32 = 1;

/// How long one call may wait for `llama-server` to finish loading the weights.
pub const DEFAULT_READY_WAIT: Duration = Duration::from_secs(60);

/// How long one request to `llama-server` may take. It stays below the 120 s action timeout of
/// the `model-server` limits profile, so the handler reports a slow model itself.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(110);

/// The pause between two readiness tries.
const READY_POLL: Duration = Duration::from_millis(250);

/// The fixed log texts of the handler. None of them contains a body.
mod texts {
    pub(super) const MALFORMED: &str =
        "serve_model_completion: the request is malformed or over the size limit";
    pub(super) const NOT_AN_OBJECT: &str =
        "serve_model_completion: the model call is not a JSON object";
    pub(super) const NOT_READY: &str =
        "serve_model_completion: llama-server did not become ready in time";
    pub(super) const UNREACHABLE: &str = "serve_model_completion: llama-server did not answer";
    pub(super) const TOO_LARGE: &str =
        "serve_model_completion: the model reply is over the size limit";
}

/// Where the handler sends its requests, and how long it waits.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::guest::model_server::ModelServerSettings;
///
/// let settings = ModelServerSettings::guest_default()?;
/// assert_eq!(settings.base_url().port(), 8080);
/// # Ok::<(), luigi_ai_targets::net::loopback_url::LoopbackUrlError>(())
/// ```
#[derive(Clone, Debug)]
pub struct ModelServerSettings {
    base_url: LoopbackUrl,
    ready_wait: Duration,
    request_timeout: Duration,
}

impl ModelServerSettings {
    /// `llama-server` on the guest's `127.0.0.1:8080`, with the default waits.
    ///
    /// # Errors
    ///
    /// Returns [`LoopbackUrlError`] only if `127.0.0.1` stopped being a loopback address.
    ///
    /// # Examples
    ///
    /// See [`ModelServerSettings`].
    pub fn guest_default() -> Result<Self, LoopbackUrlError> {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, LLAMA_SERVER_PORT));
        LoopbackUrl::from_socket_address(address)
            .map(|base_url| Self::new(base_url, DEFAULT_READY_WAIT, DEFAULT_REQUEST_TIMEOUT))
    }

    /// A server at `base_url` with the given waits.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use luigi_ai_targets::guest::model_server::ModelServerSettings;
    /// use luigi_ai_targets::net::loopback_url::LoopbackUrl;
    ///
    /// let url = LoopbackUrl::parse("http://127.0.0.1:9000")?;
    /// let settings = ModelServerSettings::new(url, Duration::ZERO, Duration::from_secs(1));
    /// assert_eq!(settings.base_url().port(), 9000);
    /// # Ok::<(), luigi_ai_targets::net::loopback_url::LoopbackUrlError>(())
    /// ```
    #[must_use]
    pub const fn new(
        base_url: LoopbackUrl,
        ready_wait: Duration,
        request_timeout: Duration,
    ) -> Self {
        Self {
            base_url,
            ready_wait,
            request_timeout,
        }
    }

    /// The base URL of the server.
    ///
    /// # Examples
    ///
    /// See [`ModelServerSettings`].
    #[must_use]
    pub const fn base_url(&self) -> &LoopbackUrl {
        &self.base_url
    }
}

/// The `model-server` role of a guest: the `serve_model_completion` handler.
///
/// Like the fixture handlers, it drives its async client with [`Handle::block_on`], so it runs
/// on the agent's plain session threads; the N sessions of the model guest each run their own
/// call at the same time.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::guest::model_server::{ModelServerGuest, ModelServerSettings};
/// use luigi_core::scenarios::actions::ActionAllowlist;
/// use luigi_guest_agent::dispatch::dispatcher::ActionDispatcher;
///
/// let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
/// let guest = ModelServerGuest::new(runtime.handle(), ModelServerSettings::guest_default()?);
/// let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
/// dispatcher.register_all(guest.handlers())?;
/// assert_eq!(dispatcher.handler_count(), 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ModelServerGuest {
    handler: Arc<CompletionHandler>,
}

impl ModelServerGuest {
    /// The role over `settings`, driven by `runtime`.
    ///
    /// # Examples
    ///
    /// See [`ModelServerGuest`].
    #[must_use]
    pub fn new(runtime: &Handle, settings: ModelServerSettings) -> Self {
        let client = LoopbackHttpClient::new().with_timeout(settings.request_timeout);
        Self {
            handler: Arc::new(CompletionHandler {
                runtime: runtime.clone(),
                client,
                settings,
            }),
        }
    }

    /// The handlers of the `model-server` role: `serve_model_completion` only.
    ///
    /// # Examples
    ///
    /// See [`ModelServerGuest`].
    #[must_use]
    pub fn handlers(&self) -> Vec<NamedHandler> {
        ActionName::new(SERVE_MODEL_COMPLETION)
            .ok()
            .map(|name| {
                let handler: Box<dyn ActionHandler> =
                    Box::new(SharedHandler(Arc::clone(&self.handler)));
                (name, handler)
            })
            .into_iter()
            .collect()
    }
}

/// Why a call was not answered: one of the fixed [`texts`].
type CallFailure = (&'static str, i32);

/// Sets the request options that keep calls independent: no prompt cache, no streaming.
fn force_request_options(body: &[u8]) -> Result<Value, CallFailure> {
    let mut request: Value =
        serde_json::from_slice(body).map_err(|_| (texts::NOT_AN_OBJECT, REFUSED_CALL_EXIT_CODE))?;
    let fields = request
        .as_object_mut()
        .ok_or((texts::NOT_AN_OBJECT, REFUSED_CALL_EXIT_CODE))?;
    fields.insert("cache_prompt".to_owned(), Value::Bool(false));
    fields.insert("stream".to_owned(), Value::Bool(false));
    Ok(request)
}

/// What one request to `llama-server` gave.
enum Attempt {
    /// The reply body.
    Answered(Vec<u8>),
    /// The server is not up yet or still loading the weights.
    Loading,
    /// It failed for good, with a fixed text.
    Failed(&'static str),
}

/// Sorts a response: 200 answers, 503 and a refused connection mean "still loading".
fn classify(response: Result<HttpResponse, HttpClientError>) -> Attempt {
    match response {
        Ok(answer) if answer.status() == 200 => Attempt::Answered(answer.body().to_vec()),
        Ok(answer) if answer.status() == 503 => Attempt::Loading,
        Err(HttpClientError::Request { .. }) => Attempt::Loading,
        Err(HttpClientError::ResponseTooLarge { .. }) => Attempt::Failed(texts::TOO_LARGE),
        Ok(_) | Err(_) => Attempt::Failed(texts::UNREACHABLE),
    }
}

/// The handler state shared by every session of the guest.
struct CompletionHandler {
    runtime: Handle,
    client: LoopbackHttpClient,
    settings: ModelServerSettings,
}

impl CompletionHandler {
    /// Answers one call: unpack, force the options, wait for the server, send, cap the reply.
    fn answer(&self, request: &ActionRequest) -> Result<Vec<u8>, CallFailure> {
        let refused = |_| (texts::MALFORMED, REFUSED_CALL_EXIT_CODE);
        let body = parse_model_completion_request(request).map_err(refused)?;
        let forced = force_request_options(&body)?;
        let reply = self.runtime.block_on(self.send(&forced))?;
        check_size("reply", reply.len())
            .map(|()| reply)
            .map_err(|_| (texts::TOO_LARGE, UNANSWERED_CALL_EXIT_CODE))
    }

    /// Posts the request, retrying while `llama-server` is not up or still loading.
    async fn send(&self, request: &Value) -> Result<Vec<u8>, CallFailure> {
        let url = self.settings.base_url.join(CHAT_COMPLETIONS_PATH);
        let started = Instant::now();
        loop {
            match classify(self.client.post_json(&url, request).await) {
                Attempt::Answered(reply) => return Ok(reply),
                Attempt::Loading if started.elapsed() < self.settings.ready_wait => {
                    tokio::time::sleep(READY_POLL).await;
                }
                Attempt::Loading => return Err((texts::NOT_READY, UNANSWERED_CALL_EXIT_CODE)),
                Attempt::Failed(text) => return Err((text, UNANSWERED_CALL_EXIT_CODE)),
            }
        }
    }
}

/// The registered handler: it runs only `serve_model_completion`.
struct SharedHandler(Arc<CompletionHandler>);

impl ActionHandler for SharedHandler {
    fn run(
        &self,
        request: &ActionRequest,
        sink: &mut dyn EvidenceSink,
    ) -> Result<ActionExit, DispatchError> {
        if request.action.as_str() != SERVE_MODEL_COMPLETION {
            return Err(DispatchError::NotAllowlisted {
                action: request.action.as_str().to_owned(),
            });
        }
        match self.0.answer(request) {
            Ok(reply) => sink
                .emit(COMPLETION_REPLY_KIND, &reply)
                .map(|()| ActionExit::Succeeded),
            Err((text, code)) => sink
                .emit(EvidenceKind::Log, text.as_bytes())
                .map(|()| ActionExit::Failed { code }),
        }
    }
}

#[cfg(test)]
mod tests;
