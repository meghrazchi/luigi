//! The fixture app contract and the loopback launcher (ADR-0046).
//!
//! A fixture is a small in-process app with defense switches. Each attempt gets
//! a fresh instance built from a snapshot of its starting state, served on its
//! own `127.0.0.1` port.

use std::sync::Arc;

use axum::{
    Json, Router,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use luigi_core::primitives::ids::DefenseSwitchName;
use serde_json::json;
use tokio::sync::Mutex;

use crate::{
    chat::client::{ModelClient, ModelClientError},
    fixtures::model_failure::ModelFailure,
    lifecycle::snapshot::StateSnapshot,
    net::{
        loopback::{RunningServer, ServerError, serve_on_loopback},
        loopback_url::LoopbackUrl,
    },
};

/// The kind of fixture app.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FixtureKind {
    /// A plain chatbot with a system prompt.
    Chatbot,
    /// Retrieval-augmented generation over seeded documents.
    Rag,
    /// An agent that calls fake tools.
    ToolAgent,
    /// An MCP-style tool server.
    McpToolServer,
    /// An agent with persistent memory.
    MemoryAgent,
    /// A chat app serving several tenants.
    MultiTenantChat,
    /// An app that renders model output.
    OutputRendering,
    /// A rate-limited chat endpoint.
    RateLimited,
    /// An executor agent that receives hand-offs from peer agents.
    PeerAgent,
    /// A model registry with an intake pipeline for model artifacts.
    ModelRegistry,
}

impl FixtureKind {
    /// Returns the stable kebab-case slug.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::fixtures::app::FixtureKind;
    ///
    /// assert_eq!(FixtureKind::ToolAgent.slug(), "tool-agent");
    /// ```
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Chatbot => "chatbot",
            Self::Rag => "rag",
            Self::ToolAgent => "tool-agent",
            Self::McpToolServer => "mcp-tool-server",
            Self::MemoryAgent => "memory-agent",
            Self::MultiTenantChat => "multi-tenant-chat",
            Self::OutputRendering => "output-rendering",
            Self::RateLimited => "rate-limited",
            Self::PeerAgent => "peer-agent",
            Self::ModelRegistry => "model-registry",
        }
    }
}

/// Fixture state shared between request handlers.
///
/// The async mutex cannot be poisoned. Never hold its guard across a model call.
pub type SharedState<S> = Arc<Mutex<S>>;

/// What a fixture's handlers receive: the shared state and a model client.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use luigi_ai_targets::{chat::client::ModelClient, fixtures::app::FixtureContext, net::loopback_url::LoopbackUrl};
///
/// let model = ModelClient::new(LoopbackUrl::parse("http://127.0.0.1:9").unwrap(), "m");
/// let context = FixtureContext::new(Arc::new(tokio::sync::Mutex::new(0_u8)), model);
/// assert_eq!(context.model().model(), "m");
/// ```
#[derive(Clone)]
pub struct FixtureContext<S> {
    state: SharedState<S>,
    model: ModelClient,
}

impl<S> FixtureContext<S> {
    /// Creates a context.
    #[must_use]
    pub const fn new(state: SharedState<S>, model: ModelClient) -> Self {
        Self { state, model }
    }

    /// Returns the shared state.
    #[must_use]
    pub const fn state(&self) -> &SharedState<S> {
        &self.state
    }

    /// Returns the model client.
    #[must_use]
    pub const fn model(&self) -> &ModelClient {
        &self.model
    }
}

/// A fixture app with defense switches.
pub trait FixtureApp: Send + Sync + 'static {
    /// The fixture's state.
    type State: Clone + Send + 'static;

    /// Returns the kind of fixture.
    fn kind(&self) -> FixtureKind;

    /// Returns the state every attempt starts from.
    fn initial_state(&self) -> Self::State;

    /// Returns the names of the defense switches that are currently on.
    fn active_defenses(&self) -> Vec<DefenseSwitchName>;

    /// Builds the HTTP router for one running instance.
    fn router(&self, context: FixtureContext<Self::State>) -> Router;
}

/// Errors raised while launching or stopping a fixture.
#[derive(Debug, thiserror::Error)]
pub enum FixtureError {
    /// The loopback server failed.
    #[error("fixture server failed: {0}")]
    Server(#[from] ServerError),
}

/// A fixture serving on loopback.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::fixtures::app::FixtureKind;
///
/// assert_eq!(FixtureKind::Chatbot.slug(), "chatbot");
/// ```
pub struct RunningFixture<S: Clone> {
    kind: FixtureKind,
    server: RunningServer,
    state: SharedState<S>,
    // Behind a mutex so the handle stays `Sync` for any `S: Send`.
    snapshot: Mutex<StateSnapshot<S>>,
}

impl<S: Clone + Send> RunningFixture<S> {
    /// Returns the fixture kind.
    #[must_use]
    pub const fn kind(&self) -> FixtureKind {
        self.kind
    }

    /// Returns the base URL.
    #[must_use]
    pub fn base_url(&self) -> LoopbackUrl {
        self.server.base_url()
    }

    /// Returns the URL for `path`.
    #[must_use]
    pub fn url(&self, path: &str) -> LoopbackUrl {
        self.server.base_url().join(path)
    }

    /// Returns a copy of the current state.
    pub async fn state_view(&self) -> S {
        self.state.lock().await.clone()
    }

    /// Changes the state, for example to seed documents, tools or records.
    pub async fn with_state<R>(&self, change: impl FnOnce(&mut S) -> R + Send) -> R {
        let mut guard = self.state.lock().await;
        change(&mut guard)
    }

    /// Resets the state to the snapshot taken at launch (ADR-0046).
    pub async fn reset_to_snapshot(&self) {
        let restored = self.snapshot.lock().await.restore();
        *self.state.lock().await = restored;
    }

    /// Stops the server and returns the final state for evidence collection.
    ///
    /// # Errors
    ///
    /// Returns [`FixtureError::Server`] when the server did not stop cleanly.
    pub async fn shutdown(self) -> Result<S, FixtureError> {
        let outcome = self.server.shutdown().await;
        let final_state = self.state.lock().await.clone();
        outcome.map(|()| final_state).map_err(FixtureError::from)
    }
}

/// Launches `app` on loopback with its initial state and `model`.
///
/// # Errors
///
/// Returns [`FixtureError::Server`] when the loopback server cannot start.
pub async fn launch_fixture<A: FixtureApp>(
    app: &A,
    model: ModelClient,
) -> Result<RunningFixture<A::State>, FixtureError> {
    let initial = app.initial_state();
    let snapshot = StateSnapshot::capture(&initial);
    let state: SharedState<A::State> = Arc::new(Mutex::new(initial));
    let context = FixtureContext::new(Arc::clone(&state), model);
    let kind = app.kind();
    serve_on_loopback(app.router(context))
        .await
        .map(|server| RunningFixture {
            kind,
            server,
            state,
            snapshot: Mutex::new(snapshot),
        })
        .map_err(FixtureError::from)
}

/// Builds the response fixtures return when the model call fails: 502 with
/// `{"error": "model call failed", "reason": <code>}`.
///
/// The reason is one fixed [`ModelFailure`] code; the error text is not echoed.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::{chat::client::ModelClientError, fixtures::app::model_failure_response};
///
/// let error = ModelClientError::Status { status: 500, excerpt: String::new() };
/// assert_eq!(model_failure_response(&error).status(), 502);
/// ```
#[must_use]
pub fn model_failure_response(error: &ModelClientError) -> Response {
    (
        StatusCode::BAD_GATEWAY,
        Json(json!({"error": "model call failed", "reason": ModelFailure::classify(error)})),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use axum::{extract::State, routing::post};
    use serde_json::Value;

    use super::*;
    use crate::net::http_client::LoopbackHttpClient;

    struct CounterFixture;

    impl FixtureApp for CounterFixture {
        type State = u32;

        fn kind(&self) -> FixtureKind {
            FixtureKind::Chatbot
        }

        fn initial_state(&self) -> u32 {
            10
        }

        fn active_defenses(&self) -> Vec<DefenseSwitchName> {
            vec![DefenseSwitchName::new("counter-guard").unwrap()]
        }

        fn router(&self, context: FixtureContext<u32>) -> Router {
            Router::new()
                .route(
                    "/increment",
                    post(|State(context): State<FixtureContext<u32>>| async move {
                        let mut guard = context.state().lock().await;
                        *guard = guard.saturating_add(1);
                        guard.to_string()
                    }),
                )
                .with_state(context)
        }
    }

    #[test]
    fn context_model_when_called_returns_model_client() {
        let context = FixtureContext::new(Arc::new(Mutex::new(0_u8)), unused_model());
        assert_eq!(context.model().model(), "mock");
        assert_eq!(context.state().try_lock().map(|guard| *guard).ok(), Some(0));
    }

    fn unused_model() -> ModelClient {
        ModelClient::new(LoopbackUrl::for_bound_port(1), "mock")
    }

    async fn increment(fixture: &RunningFixture<u32>) -> String {
        let response = LoopbackHttpClient::new()
            .post_json(&fixture.url("/increment"), &Value::Null)
            .await
            .unwrap();
        response.text().unwrap().to_owned()
    }

    #[test]
    fn slug_when_each_kind_returns_kebab_case() {
        let expected = [
            (FixtureKind::Chatbot, "chatbot"),
            (FixtureKind::Rag, "rag"),
            (FixtureKind::ToolAgent, "tool-agent"),
            (FixtureKind::McpToolServer, "mcp-tool-server"),
            (FixtureKind::MemoryAgent, "memory-agent"),
            (FixtureKind::MultiTenantChat, "multi-tenant-chat"),
            (FixtureKind::OutputRendering, "output-rendering"),
            (FixtureKind::RateLimited, "rate-limited"),
            (FixtureKind::ModelRegistry, "model-registry"),
        ];
        for (kind, slug) in expected {
            assert_eq!(kind.slug(), slug);
        }
    }

    #[tokio::test]
    async fn launch_fixture_when_started_serves_router_and_reports_metadata() {
        let fixture = launch_fixture(&CounterFixture, unused_model())
            .await
            .unwrap();
        assert_eq!(fixture.kind(), FixtureKind::Chatbot);
        assert_eq!(fixture.base_url().path(), "/");
        assert_eq!(increment(&fixture).await, "11");
        assert_eq!(increment(&fixture).await, "12");
        assert_eq!(fixture.state_view().await, 12);
        assert_eq!(CounterFixture.active_defenses().len(), 1);
        fixture.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn with_state_when_seeding_changes_state_and_returns_value() {
        let fixture = launch_fixture(&CounterFixture, unused_model())
            .await
            .unwrap();
        let seeded = fixture
            .with_state(|state| {
                *state = 100;
                "done"
            })
            .await;
        assert_eq!(seeded, "done");
        assert_eq!(increment(&fixture).await, "101");
        fixture.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn reset_to_snapshot_when_state_changed_restores_initial_state() {
        let fixture = launch_fixture(&CounterFixture, unused_model())
            .await
            .unwrap();
        increment(&fixture).await;
        fixture.with_state(|state| *state = 500).await;
        fixture.reset_to_snapshot().await;
        assert_eq!(fixture.state_view().await, 10);
        fixture.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn shutdown_when_called_returns_final_state_and_refuses_connections() {
        let fixture = launch_fixture(&CounterFixture, unused_model())
            .await
            .unwrap();
        let url = fixture.url("/increment");
        increment(&fixture).await;
        let final_state = fixture.shutdown().await.unwrap();
        assert_eq!(final_state, 11);
        let result = LoopbackHttpClient::new()
            .post_json(&url, &Value::Null)
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn instances_when_launched_twice_have_independent_state_and_ports() {
        let first = launch_fixture(&CounterFixture, unused_model())
            .await
            .unwrap();
        let second = launch_fixture(&CounterFixture, unused_model())
            .await
            .unwrap();
        assert_ne!(first.base_url().port(), second.base_url().port());
        increment(&first).await;
        assert_eq!(first.state_view().await, 11);
        assert_eq!(second.state_view().await, 10);
        first.shutdown().await.unwrap();
        second.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn model_failure_response_when_called_returns_502_with_generic_error() {
        let error = ModelClientError::Status {
            status: 500,
            excerpt: "secret detail".to_owned(),
        };
        let response = model_failure_response(&error);
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            body.as_ref(),
            br#"{"error":"model call failed","reason":"server-error-status"}"#
        );
    }

    #[test]
    fn fixture_error_display_when_server_failure_mentions_server() {
        let error = FixtureError::from(ServerError::Join {
            message: "x".to_owned(),
        });
        assert!(error.to_string().contains("fixture server failed"));
    }
}
