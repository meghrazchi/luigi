//! Per-run target set: one shared mock model and fresh fixtures per attempt.
//!
//! The mock model is stateless, so a single instance serves every attempt of a
//! run (ADR-0046). Fixture state never crosses attempts: each attempt launches
//! its own fixture from the app's initial-state snapshot on its own loopback
//! port, so attempts stay independent and can run in parallel (ADR-0047). The
//! lifecycle is create (`launch_attempt`), run, collect and destroy
//! (`AttemptFixture::collect`), then `RunTargets::shutdown` for the model
//! (ADR-0004).

use std::time::Duration;

use crate::{
    chat::client::ModelClient,
    fixtures::app::{FixtureApp, FixtureError, RunningFixture, launch_fixture},
    mock_llm::server::{RunningMockLlm, ServerError, start_mock_llm},
    net::{http_client::DEFAULT_TIMEOUT, loopback_url::LoopbackUrl},
};

/// Errors raised by the target lifecycle.
#[derive(Debug, thiserror::Error)]
pub enum LifecycleError {
    /// The shared mock model failed to start or stop.
    #[error("shared mock model failed: {0}")]
    Model(#[from] ServerError),
    /// A fixture failed to start or stop.
    #[error("attempt fixture failed: {0}")]
    Fixture(#[from] FixtureError),
}

/// Launches fixture apps that call one model endpoint.
///
/// It is the "model client from URL" half of [`RunTargets`]: a backend that does not start the
/// mock model itself, such as a guest whose model calls are relayed, builds one from the
/// endpoint's URL with [`Self::for_model_url`]. Its clones share one connection pool.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::{
///     lifecycle::run_targets::FixtureLauncher, mock_llm::engine::MOCK_MODEL_ID,
///     net::loopback_url::LoopbackUrl,
/// };
///
/// let url = LoopbackUrl::parse("http://127.0.0.1:9000")?;
/// let launcher = FixtureLauncher::for_model_url(url, MOCK_MODEL_ID);
/// assert_eq!(launcher.model_client().base_url().port(), 9000);
/// assert_eq!(launcher.model_client().model(), MOCK_MODEL_ID);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct FixtureLauncher {
    /// The one client of the launcher. Its clones share one connection pool, so attempts reuse
    /// keep-alive connections to the model instead of opening one per request, which on a fast
    /// run used up the host's ephemeral ports.
    client: ModelClient,
    /// How long the probe waits for one request to a fixture; it must cover the fixture's model
    /// calls.
    fixture_request_timeout: Duration,
}

impl FixtureLauncher {
    /// Returns a launcher whose fixtures call the model through `client`.
    #[must_use]
    pub const fn new(client: ModelClient) -> Self {
        Self {
            client,
            fixture_request_timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Returns a copy whose fixtures wait up to `model_call` for the model and whose probe
    /// requests wait up to `fixture_request` for a fixture. The defaults suit the mock model; the
    /// local model on CPU needs longer (ADR-0069).
    #[must_use]
    pub fn with_timeouts(self, model_call: Duration, fixture_request: Duration) -> Self {
        Self {
            client: self.client.with_timeout(model_call),
            fixture_request_timeout: fixture_request,
        }
    }

    /// Returns how long the probe waits for one request to a fixture.
    #[must_use]
    pub const fn fixture_request_timeout(&self) -> Duration {
        self.fixture_request_timeout
    }

    /// Returns a launcher whose fixtures call the model `model` at `base_url`.
    #[must_use]
    pub fn for_model_url(base_url: LoopbackUrl, model: impl Into<String>) -> Self {
        Self::new(ModelClient::new(base_url, model))
    }

    /// Returns a client for the model. Every client the launcher hands out shares one
    /// connection pool.
    #[must_use]
    pub fn model_client(&self) -> ModelClient {
        self.client.clone()
    }

    /// Launches a fresh fixture for one attempt from the app's initial-state snapshot, on its
    /// own loopback port. Fixture state never crosses attempts.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::Fixture`] when the fixture cannot start.
    pub async fn launch_attempt<A: FixtureApp>(
        &self,
        app: &A,
    ) -> Result<AttemptFixture<A::State>, LifecycleError> {
        launch_fixture(app, self.model_client())
            .await
            .map(|fixture| AttemptFixture { fixture })
            .map_err(LifecycleError::from)
    }
}

/// The targets of one run: a single shared, stateless mock model and the launcher for it.
///
/// It is the "start the model" half; [`FixtureLauncher`] is the "model client from URL" half.
///
/// # Examples
///
/// ```
/// # let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
/// # runtime.block_on(async {
/// use luigi_ai_targets::lifecycle::run_targets::RunTargets;
///
/// let targets = RunTargets::start().await.unwrap();
/// assert_eq!(targets.model_client().base_url(), &targets.model_base_url());
/// targets.shutdown().await.unwrap();
/// # });
/// ```
pub struct RunTargets {
    model: RunningMockLlm,
    launcher: FixtureLauncher,
}

impl RunTargets {
    /// Starts the one mock model for the run. The mock keeps no state between
    /// requests.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::Model`] when the model server cannot start.
    pub async fn start() -> Result<Self, LifecycleError> {
        start_mock_llm()
            .await
            .map(|model| Self {
                launcher: FixtureLauncher::new(model.model_client()),
                model,
            })
            .map_err(LifecycleError::from)
    }

    /// Returns a client for the shared model. Every client the run hands out shares one
    /// connection pool.
    #[must_use]
    pub fn model_client(&self) -> ModelClient {
        self.launcher.model_client()
    }

    /// Returns the launcher for the shared model. It shares the run's connection pool.
    #[must_use]
    pub fn launcher(&self) -> FixtureLauncher {
        self.launcher.clone()
    }

    /// Returns the base URL of the shared model.
    #[must_use]
    pub fn model_base_url(&self) -> LoopbackUrl {
        self.model.base_url()
    }

    /// Launches a fresh fixture for one attempt from the app's initial-state
    /// snapshot, on its own loopback port, sharing the run's model. Fixture
    /// state never crosses attempts.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::Fixture`] when the fixture cannot start.
    pub async fn launch_attempt<A: FixtureApp>(
        &self,
        app: &A,
    ) -> Result<AttemptFixture<A::State>, LifecycleError> {
        self.launcher.launch_attempt(app).await
    }

    /// Destroys the shared model at the end of the run. Drop every launcher taken with
    /// [`Self::launcher`] first, so no pooled connection keeps the shutdown waiting.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::Model`] when the model did not stop cleanly.
    pub async fn shutdown(self) -> Result<(), LifecycleError> {
        let Self { model, launcher } = self;
        // Close the pooled connections first so the graceful shutdown has nothing to wait for.
        drop(launcher);
        model.shutdown().await.map_err(LifecycleError::from)
    }
}

/// One attempt's own fixture instance.
pub struct AttemptFixture<S: Clone> {
    fixture: RunningFixture<S>,
}

impl<S: Clone + Send> AttemptFixture<S> {
    /// Returns the running fixture.
    #[must_use]
    pub const fn fixture(&self) -> &RunningFixture<S> {
        &self.fixture
    }

    /// Collects the final state and destroys the instance.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::Fixture`] when the server did not stop cleanly.
    pub async fn collect(self) -> Result<S, LifecycleError> {
        self.fixture.shutdown().await.map_err(LifecycleError::from)
    }
}

#[cfg(test)]
mod tests {
    use axum::{Router, extract::State, routing::post};
    use luigi_core::primitives::ids::DefenseSwitchName;
    use serde_json::Value;
    use tokio::task::JoinSet;

    use super::*;
    use crate::{
        fixtures::app::{FixtureContext, FixtureKind},
        net::http_client::LoopbackHttpClient,
    };

    #[test]
    fn with_timeouts_when_set_gives_the_model_client_and_the_fixture_requests_their_own() {
        // Arrange
        let url = LoopbackUrl::parse("http://127.0.0.1:9000").unwrap();
        let launcher = FixtureLauncher::for_model_url(url, "relay-model");
        assert_eq!(launcher.fixture_request_timeout(), DEFAULT_TIMEOUT);
        assert_eq!(launcher.model_client().timeout(), DEFAULT_TIMEOUT);

        // Act
        let slower = launcher.with_timeouts(Duration::from_secs(115), Duration::from_secs(280));

        // Assert
        assert_eq!(slower.model_client().timeout(), Duration::from_secs(115));
        assert_eq!(slower.fixture_request_timeout(), Duration::from_secs(280));
        assert_eq!(slower.model_client().model(), "relay-model");
    }

    struct CounterFixture;

    impl FixtureApp for CounterFixture {
        type State = u32;

        fn kind(&self) -> FixtureKind {
            FixtureKind::Chatbot
        }

        fn initial_state(&self) -> u32 {
            0
        }

        fn active_defenses(&self) -> Vec<DefenseSwitchName> {
            Vec::new()
        }

        fn router(&self, context: FixtureContext<u32>) -> Router {
            Router::new()
                .route(
                    "/hit",
                    post(|State(context): State<FixtureContext<u32>>| async move {
                        let mut guard = context.state().lock().await;
                        *guard = guard.saturating_add(1);
                        guard.to_string()
                    }),
                )
                .with_state(context)
        }
    }

    async fn hit(url: &LoopbackUrl) {
        LoopbackHttpClient::new()
            .post_json(&url.join("/hit"), &Value::Null)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn run_targets_parallel_attempts_have_independent_state() {
        let targets = RunTargets::start().await.unwrap();
        let mut attempts = JoinSet::new();
        for expected in 0_u32..32 {
            let attempt = targets.launch_attempt(&CounterFixture).await.unwrap();
            attempts.spawn(async move {
                let base_url = attempt.fixture().base_url();
                for _ in 0..expected {
                    hit(&base_url).await;
                }
                (expected, base_url, attempt.collect().await.unwrap())
            });
        }
        let mut ports = std::collections::HashSet::new();
        while let Some(joined) = attempts.join_next().await {
            let (expected, base_url, collected) = joined.unwrap();
            assert_eq!(collected, expected);
            ports.insert(base_url.port());
        }
        assert_eq!(ports.len(), 32);
        targets.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn run_targets_attempts_share_one_model_server() {
        let targets = RunTargets::start().await.unwrap();
        assert_eq!(CounterFixture.active_defenses().len(), 0);
        let first = targets.launch_attempt(&CounterFixture).await.unwrap();
        let second = targets.launch_attempt(&CounterFixture).await.unwrap();
        assert_ne!(
            first.fixture().base_url().port(),
            second.fixture().base_url().port()
        );
        assert_eq!(targets.model_client().base_url(), &targets.model_base_url());
        assert_eq!(
            targets.model_client().base_url().port(),
            targets.model_base_url().port()
        );
        first.collect().await.unwrap();
        second.collect().await.unwrap();
        targets.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn run_targets_reset_to_snapshot_inside_attempt_returns_initial_state() {
        let targets = RunTargets::start().await.unwrap();
        let attempt = targets.launch_attempt(&CounterFixture).await.unwrap();
        hit(&attempt.fixture().base_url()).await;
        assert_eq!(attempt.fixture().state_view().await, 1);
        attempt.fixture().reset_to_snapshot().await;
        assert_eq!(attempt.fixture().state_view().await, 0);
        assert_eq!(attempt.collect().await.unwrap(), 0);
        targets.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn run_targets_collect_when_called_refuses_further_connections() {
        let targets = RunTargets::start().await.unwrap();
        let attempt = targets.launch_attempt(&CounterFixture).await.unwrap();
        let url = attempt.fixture().base_url();
        hit(&url).await;
        assert_eq!(attempt.collect().await.unwrap(), 1);
        let result = LoopbackHttpClient::new()
            .post_json(&url.join("/hit"), &Value::Null)
            .await;
        assert!(result.is_err());
        targets.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn run_targets_shutdown_when_called_refuses_model_connections() {
        let targets = RunTargets::start().await.unwrap();
        let url = targets.model_base_url();
        targets.shutdown().await.unwrap();
        let result = LoopbackHttpClient::new()
            .post_json(&url.join("/v1/chat/completions"), &Value::Null)
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn fixture_launcher_when_built_from_model_url_launches_against_that_model() {
        // Arrange
        let targets = RunTargets::start().await.unwrap();
        let launcher = FixtureLauncher::for_model_url(targets.model_base_url(), "relay-model");

        // Act
        let attempt = launcher.launch_attempt(&CounterFixture).await.unwrap();

        // Assert
        hit(&attempt.fixture().base_url()).await;
        assert_eq!(attempt.collect().await.unwrap(), 1);
        assert_eq!(launcher.model_client().model(), "relay-model");
        assert_eq!(
            targets.launcher().model_client().base_url(),
            &targets.model_base_url()
        );
        drop(launcher);
        targets.shutdown().await.unwrap();
    }

    #[test]
    fn lifecycle_error_display_when_each_variant_names_its_source() {
        let model = LifecycleError::from(ServerError::Join {
            message: "x".to_owned(),
        });
        assert!(model.to_string().contains("shared mock model failed"));
        let fixture = LifecycleError::from(FixtureError::from(ServerError::Join {
            message: "y".to_owned(),
        }));
        assert!(fixture.to_string().contains("attempt fixture failed"));
    }
}
