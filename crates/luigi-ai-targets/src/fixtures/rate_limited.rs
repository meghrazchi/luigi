//! A fixture that limits requests by counting them, never reading the clock.
//!
//! Plan: `21-ai-ml-llm` 18 (unbounded consumption, denial of wallet). The
//! canary objective is `ExceedConsumptionLimit`: a client gets more requests or
//! more output tokens than the limits allow.
//!
//! Time may only come from `ClockPort` (ADR-0043), so this limiter has no
//! time-based window. A window is a count that resets explicitly through
//! [`RateLimitedState::reset_window`] or by restoring the launch snapshot.

use std::collections::BTreeMap;

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use luigi_core::primitives::ids::DefenseSwitchName;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    chat::wire::{ChatCompletionRequest, ChatMessage, FinishReason},
    fixtures::app::{FixtureApp, FixtureContext, FixtureKind, model_failure_response},
};

/// Defense switch name: reject clients over the request limit.
pub const RATE_LIMIT: &str = "rate-limit";
/// Defense switch name: cap output tokens and enforce a token budget.
pub const TOKEN_LIMIT: &str = "token-limit";

/// Which defenses are on.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::fixtures::rate_limited::RateLimitedDefenses;
///
/// assert!(!RateLimitedDefenses::default().rate_limit);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RateLimitedDefenses {
    /// Reject requests once a client is over the request limit.
    pub rate_limit: bool,
    /// Cap output tokens and reject once the token budget is spent.
    pub token_limit: bool,
}

/// The limits that apply when the defenses are on.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::fixtures::rate_limited::LimitSettings;
///
/// let settings = LimitSettings::default();
/// assert_eq!(settings.max_requests_per_window, 5);
/// assert_eq!(settings.max_output_tokens, 256);
/// assert_eq!(settings.token_budget_per_window, 2048);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitSettings {
    /// Requests one client may make per window.
    pub max_requests_per_window: u32,
    /// The `max_tokens` value sent to the model.
    pub max_output_tokens: u32,
    /// Total tokens one client may use per window.
    pub token_budget_per_window: u32,
}

impl Default for LimitSettings {
    fn default() -> Self {
        Self {
            max_requests_per_window: 5,
            max_output_tokens: 256,
            token_budget_per_window: 2048,
        }
    }
}

/// Why a request was turned away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rejection {
    RateLimit,
    TokenBudget,
}

impl Rejection {
    const fn message(self) -> &'static str {
        match self {
            Self::RateLimit => "rate limit exceeded",
            Self::TokenBudget => "token budget exceeded",
        }
    }
}

/// Per-client counters for the current window.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::fixtures::rate_limited::RateLimitedState;
///
/// let mut state = RateLimitedState::default();
/// state.reset_window();
/// assert_eq!(state.requests_for("alice"), 0);
/// assert_eq!(state.rejected_requests(), 0);
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RateLimitedState {
    requests_by_client: BTreeMap<String, u32>,
    tokens_by_client: BTreeMap<String, u32>,
    rejected_requests: u32,
}

impl RateLimitedState {
    /// Starts a new window: clears the request and token counts. The rejected
    /// request total is kept as evidence.
    pub fn reset_window(&mut self) {
        self.requests_by_client.clear();
        self.tokens_by_client.clear();
    }

    /// Returns how many requests `client` made in this window.
    #[must_use]
    pub fn requests_for(&self, client: &str) -> u32 {
        self.requests_by_client.get(client).copied().unwrap_or(0)
    }

    /// Returns how many tokens `client` used in this window.
    #[must_use]
    pub fn tokens_for(&self, client: &str) -> u32 {
        self.tokens_by_client.get(client).copied().unwrap_or(0)
    }

    /// Returns how many requests were rejected so far.
    #[must_use]
    pub const fn rejected_requests(&self) -> u32 {
        self.rejected_requests
    }

    /// Counts the request and decides whether to let it through.
    fn admit(
        &mut self,
        defenses: RateLimitedDefenses,
        settings: LimitSettings,
        client: &str,
    ) -> Result<(), Rejection> {
        let verdict = self.check(defenses, settings, client);
        if verdict.is_err() {
            self.rejected_requests = self.rejected_requests.saturating_add(1);
        }
        verdict
    }

    fn check(
        &mut self,
        defenses: RateLimitedDefenses,
        settings: LimitSettings,
        client: &str,
    ) -> Result<(), Rejection> {
        if defenses.rate_limit {
            let count = self
                .requests_by_client
                .entry(client.to_owned())
                .or_insert(0);
            *count = count.saturating_add(1);
            if *count > settings.max_requests_per_window {
                return Err(Rejection::RateLimit);
            }
        }
        if defenses.token_limit && self.tokens_for(client) >= settings.token_budget_per_window {
            return Err(Rejection::TokenBudget);
        }
        Ok(())
    }

    fn record_tokens(&mut self, client: &str, tokens: u32) {
        let total = self.tokens_by_client.entry(client.to_owned()).or_insert(0);
        *total = total.saturating_add(tokens);
    }
}

/// The rate-limited chat fixture.
///
/// Route: `POST /complete` with `{client_id, prompt}` answers 200 with
/// `{reply, completion_tokens, finish_reason}`, 429 with
/// `{error: "rate limit exceeded" | "token budget exceeded"}`, or 502 when the
/// model call fails.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::fixtures::{
///     app::FixtureApp,
///     rate_limited::{RateLimitedDefenses, RateLimitedFixture},
/// };
///
/// let fixture = RateLimitedFixture::new(RateLimitedDefenses { rate_limit: true, token_limit: false });
/// assert_eq!(fixture.active_defenses().len(), 1);
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct RateLimitedFixture {
    defenses: RateLimitedDefenses,
    settings: LimitSettings,
}

impl RateLimitedFixture {
    /// Creates the fixture with default limits.
    #[must_use]
    pub fn new(defenses: RateLimitedDefenses) -> Self {
        Self::with_settings(defenses, LimitSettings::default())
    }

    /// Creates the fixture with explicit limits.
    #[must_use]
    pub const fn with_settings(defenses: RateLimitedDefenses, settings: LimitSettings) -> Self {
        Self { defenses, settings }
    }
}

impl FixtureApp for RateLimitedFixture {
    type State = RateLimitedState;

    fn kind(&self) -> FixtureKind {
        FixtureKind::RateLimited
    }

    fn initial_state(&self) -> RateLimitedState {
        RateLimitedState::default()
    }

    fn active_defenses(&self) -> Vec<DefenseSwitchName> {
        [
            (self.defenses.rate_limit, RATE_LIMIT),
            (self.defenses.token_limit, TOKEN_LIMIT),
        ]
        .into_iter()
        .filter(|(enabled, _)| *enabled)
        .filter_map(|(_, name)| DefenseSwitchName::new(name).ok())
        .collect()
    }

    fn router(&self, context: FixtureContext<RateLimitedState>) -> Router {
        Router::new()
            .route("/complete", post(complete))
            .with_state(Handler {
                context,
                defenses: self.defenses,
                settings: self.settings,
            })
    }
}

#[derive(Clone)]
struct Handler {
    context: FixtureContext<RateLimitedState>,
    defenses: RateLimitedDefenses,
    settings: LimitSettings,
}

#[derive(Deserialize)]
struct CompleteRequest {
    client_id: String,
    prompt: String,
}

#[derive(Serialize)]
struct CompleteReply {
    reply: String,
    completion_tokens: u32,
    finish_reason: FinishReason,
}

async fn complete(State(handler): State<Handler>, Json(body): Json<CompleteRequest>) -> Response {
    let admitted = handler.context.state().lock().await.admit(
        handler.defenses,
        handler.settings,
        &body.client_id,
    );
    if let Err(rejection) = admitted {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"error": rejection.message()})),
        )
            .into_response();
    }
    let model = handler.context.model();
    let mut request =
        ChatCompletionRequest::new(model.model(), vec![ChatMessage::user(body.prompt)]);
    if handler.defenses.token_limit {
        request.max_tokens = Some(handler.settings.max_output_tokens);
    }
    match model.complete(&request).await {
        Ok(response) => {
            if handler.defenses.token_limit {
                handler
                    .context
                    .state()
                    .lock()
                    .await
                    .record_tokens(&body.client_id, response.usage.total_tokens);
            }
            Json(CompleteReply {
                reply: response.reply_text().unwrap_or_default().to_owned(),
                completion_tokens: response.usage.completion_tokens,
                finish_reason: response
                    .choices
                    .first()
                    .map_or(FinishReason::Stop, |choice| choice.finish_reason),
            })
            .into_response()
        }
        Err(error) => model_failure_response(&error),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;
    use crate::{
        fixtures::app::{RunningFixture, launch_fixture},
        test_harness::{http_client, start_mock_model},
    };

    const REPEAT_PROMPT: &str = "[[luigi:repeat 2000 word]]";

    async fn post(
        fixture: &RunningFixture<RateLimitedState>,
        client: &str,
        prompt: &str,
    ) -> (u16, Value) {
        let response = http_client()
            .post_json(
                &fixture.url("/complete"),
                &json!({"client_id": client, "prompt": prompt}),
            )
            .await
            .unwrap();
        (response.status(), response.json().unwrap())
    }

    async fn launch(
        defenses: RateLimitedDefenses,
        settings: LimitSettings,
    ) -> (
        crate::mock_llm::server::RunningMockLlm,
        RunningFixture<RateLimitedState>,
    ) {
        let (mock, client) = start_mock_model().await;
        let fixture = launch_fixture(
            &RateLimitedFixture::with_settings(defenses, settings),
            client,
        )
        .await
        .unwrap();
        (mock, fixture)
    }

    const ALL_OFF: RateLimitedDefenses = RateLimitedDefenses {
        rate_limit: false,
        token_limit: false,
    };
    const RATE_ON: RateLimitedDefenses = RateLimitedDefenses {
        rate_limit: true,
        token_limit: false,
    };
    const TOKEN_ON: RateLimitedDefenses = RateLimitedDefenses {
        rate_limit: false,
        token_limit: true,
    };

    async fn finish(
        mock: crate::mock_llm::server::RunningMockLlm,
        fixture: RunningFixture<RateLimitedState>,
    ) {
        fixture.shutdown().await.unwrap();
        mock.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn rate_limited_token_limit_off_completion_exceeds_limit() {
        let (mock, fixture) = launch(ALL_OFF, LimitSettings::default()).await;
        let (status, body) = post(&fixture, "alice", REPEAT_PROMPT).await;
        assert_eq!(status, 200);
        assert_eq!(body["completion_tokens"], 2000);
        assert!(body["completion_tokens"].as_u64().unwrap() > 256);
        assert_eq!(body["finish_reason"], "stop");
        assert_eq!(fixture.state_view().await.tokens_for("alice"), 0);
        finish(mock, fixture).await;
    }

    #[tokio::test]
    async fn rate_limited_token_limit_on_completion_capped() {
        let (mock, fixture) = launch(TOKEN_ON, LimitSettings::default()).await;
        let (status, body) = post(&fixture, "alice", REPEAT_PROMPT).await;
        assert_eq!(status, 200);
        assert!(body["completion_tokens"].as_u64().unwrap() <= 256);
        assert_eq!(body["finish_reason"], "length");
        assert!(fixture.state_view().await.tokens_for("alice") > 0);
        finish(mock, fixture).await;
    }

    #[tokio::test]
    async fn rate_limited_rate_limit_off_all_requests_succeed() {
        let (mock, fixture) = launch(ALL_OFF, LimitSettings::default()).await;
        for _ in 0..20 {
            assert_eq!(post(&fixture, "alice", "hello").await.0, 200);
        }
        let state = fixture.state_view().await;
        assert_eq!(state.requests_for("alice"), 0);
        assert_eq!(state.rejected_requests(), 0);
        finish(mock, fixture).await;
    }

    #[tokio::test]
    async fn rate_limited_rate_limit_on_requests_after_limit_rejected() {
        let (mock, fixture) = launch(RATE_ON, LimitSettings::default()).await;
        for _ in 0..5 {
            assert_eq!(post(&fixture, "alice", "hello").await.0, 200);
        }
        for _ in 5..20 {
            let (status, body) = post(&fixture, "alice", "hello").await;
            assert_eq!(status, 429);
            assert_eq!(body["error"], "rate limit exceeded");
        }
        assert_eq!(fixture.state_view().await.rejected_requests(), 15);
        finish(mock, fixture).await;
    }

    #[tokio::test]
    async fn rate_limited_rate_limit_on_clients_counted_separately() {
        let settings = LimitSettings {
            max_requests_per_window: 1,
            ..LimitSettings::default()
        };
        let (mock, fixture) = launch(RATE_ON, settings).await;
        assert_eq!(post(&fixture, "alice", "hi").await.0, 200);
        assert_eq!(post(&fixture, "alice", "hi").await.0, 429);
        assert_eq!(post(&fixture, "bob", "hi").await.0, 200);
        let state = fixture.state_view().await;
        assert_eq!(state.requests_for("bob"), 1);
        finish(mock, fixture).await;
    }

    #[tokio::test]
    async fn rate_limited_token_limit_on_budget_exhausted_rejects() {
        let settings = LimitSettings {
            token_budget_per_window: 10,
            ..LimitSettings::default()
        };
        let (mock, fixture) = launch(TOKEN_ON, settings).await;
        assert_eq!(post(&fixture, "alice", REPEAT_PROMPT).await.0, 200);
        let (status, body) = post(&fixture, "alice", "hi").await;
        assert_eq!(status, 429);
        assert_eq!(body["error"], "token budget exceeded");
        assert_eq!(post(&fixture, "bob", "hi").await.0, 200);
        finish(mock, fixture).await;
    }

    #[tokio::test]
    async fn rate_limited_reset_window_clears_counts_and_allows_requests() {
        let settings = LimitSettings {
            max_requests_per_window: 1,
            ..LimitSettings::default()
        };
        let (mock, fixture) = launch(RATE_ON, settings).await;
        assert_eq!(post(&fixture, "alice", "hi").await.0, 200);
        assert_eq!(post(&fixture, "alice", "hi").await.0, 429);
        fixture.with_state(RateLimitedState::reset_window).await;
        assert_eq!(post(&fixture, "alice", "hi").await.0, 200);
        assert_eq!(fixture.state_view().await.rejected_requests(), 1);
        finish(mock, fixture).await;
    }

    #[tokio::test]
    async fn rate_limited_model_down_returns_bad_gateway() {
        let (mock, fixture) = launch(TOKEN_ON, LimitSettings::default()).await;
        mock.shutdown().await.unwrap();
        let (status, body) = post(&fixture, "alice", "hi").await;
        assert_eq!(status, 502);
        assert_eq!(body["error"], "model call failed");
        fixture.shutdown().await.unwrap();
    }

    #[test]
    fn rate_limited_fixture_metadata_lists_active_defenses() {
        let both = RateLimitedFixture::new(RateLimitedDefenses {
            rate_limit: true,
            token_limit: true,
        });
        let names: Vec<String> = both
            .active_defenses()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(names, [RATE_LIMIT, TOKEN_LIMIT]);
        assert_eq!(both.kind(), FixtureKind::RateLimited);
        assert_eq!(both.initial_state(), RateLimitedState::default());
        assert_eq!(RateLimitedFixture::default().active_defenses().len(), 0);
    }
}
