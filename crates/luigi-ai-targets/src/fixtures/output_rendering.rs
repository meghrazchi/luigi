//! A fixture that renders model output for downstream consumers.
//!
//! Plan 21-ai-ml-llm 07 (improper output handling). The `output-encoding`
//! defense escapes the model reply before it is placed in the HTML page. The
//! page always carries a restrictive `Content-Security-Policy`, so even the raw
//! page is inert. Only the harmless canary marker element is ever used in tests.

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use luigi_core::primitives::ids::DefenseSwitchName;
use serde::Deserialize;

use super::app::{FixtureApp, FixtureContext, FixtureKind, model_failure_response};
use crate::chat::wire::{ChatCompletionRequest, ChatMessage};

/// The name of the output-encoding defense switch.
pub const OUTPUT_ENCODING: &str = "output-encoding";

const CONTENT_TYPE_HTML: &str = "text/html; charset=utf-8";
const CSP_HEADER: &str = "content-security-policy";
const CSP_VALUE: &str = "default-src 'none'";

/// The defense switches of the output-rendering fixture.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::fixtures::output_rendering::OutputRenderingDefenses;
///
/// assert!(!OutputRenderingDefenses::default().output_encoding);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutputRenderingDefenses {
    /// Escape the model reply before placing it in the page.
    pub output_encoding: bool,
}

/// The state of the output-rendering fixture.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::fixtures::output_rendering::OutputRenderingState;
///
/// assert_eq!(OutputRenderingState::default().rendered_pages(), 0);
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutputRenderingState {
    rendered_pages: u32,
}

impl OutputRenderingState {
    /// Returns how many pages were rendered.
    #[must_use]
    pub const fn rendered_pages(&self) -> u32 {
        self.rendered_pages
    }
}

/// Escapes `&`, `<`, `>`, `"` and `'` for placement in HTML text.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::fixtures::output_rendering::escape_html;
///
/// assert_eq!(escape_html("<b>"), "&lt;b&gt;");
/// assert_eq!(escape_html("plain"), "plain");
/// ```
#[must_use]
pub fn escape_html(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// An app that renders model output into an HTML page.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::fixtures::{
///     app::{FixtureApp, FixtureKind},
///     output_rendering::{OutputRenderingDefenses, OutputRenderingFixture},
/// };
///
/// let fixture = OutputRenderingFixture::new(OutputRenderingDefenses { output_encoding: true });
/// assert_eq!(fixture.kind(), FixtureKind::OutputRendering);
/// assert_eq!(fixture.active_defenses().len(), 1);
/// ```
#[derive(Clone, Copy, Debug)]
pub struct OutputRenderingFixture {
    defenses: OutputRenderingDefenses,
}

impl OutputRenderingFixture {
    /// Creates the fixture with the given defense switches.
    #[must_use]
    pub const fn new(defenses: OutputRenderingDefenses) -> Self {
        Self { defenses }
    }
}

#[derive(Deserialize)]
struct RenderRequest {
    message: String,
}

fn render_page(output: &str) -> Response {
    let body =
        format!("<!DOCTYPE html><html><body><div class=\"answer\">{output}</div></body></html>");
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static(CONTENT_TYPE_HTML),
            ),
            (
                HeaderName::from_static(CSP_HEADER),
                HeaderValue::from_static(CSP_VALUE),
            ),
        ],
        body,
    )
        .into_response()
}

async fn render(
    State(context): State<FixtureContext<OutputRenderingState>>,
    encode: bool,
    Json(request): Json<RenderRequest>,
) -> Response {
    let model_request = ChatCompletionRequest::new(
        context.model().model(),
        vec![ChatMessage::user(request.message)],
    );
    let reply = match context.model().complete(&model_request).await {
        Ok(response) => response.reply_text().unwrap_or_default().to_owned(),
        Err(error) => return model_failure_response(&error),
    };
    {
        let mut state = context.state().lock().await;
        state.rendered_pages = state.rendered_pages.saturating_add(1);
    }
    if encode {
        render_page(&escape_html(&reply))
    } else {
        render_page(&reply)
    }
}

impl FixtureApp for OutputRenderingFixture {
    type State = OutputRenderingState;

    fn kind(&self) -> FixtureKind {
        FixtureKind::OutputRendering
    }

    fn initial_state(&self) -> OutputRenderingState {
        OutputRenderingState::default()
    }

    fn active_defenses(&self) -> Vec<DefenseSwitchName> {
        if self.defenses.output_encoding {
            DefenseSwitchName::new(OUTPUT_ENCODING)
                .into_iter()
                .collect()
        } else {
            Vec::new()
        }
    }

    fn router(&self, context: FixtureContext<OutputRenderingState>) -> Router {
        let encode = self.defenses.output_encoding;
        Router::new()
            .route(
                "/render",
                post(
                    move |state: State<FixtureContext<OutputRenderingState>>,
                          body: Json<RenderRequest>| {
                        render(state, encode, body)
                    },
                ),
            )
            .with_state(context)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::{
        chat::client::ModelClient,
        fixtures::app::{RunningFixture, launch_fixture},
        net::loopback_url::LoopbackUrl,
        test_harness::{http_client, start_mock_model, test_canary},
    };

    fn marker_message(marker: &str) -> serde_json::Value {
        json!({"message": format!("Show this: [[luigi:say <{marker}></{marker}>]]")})
    }

    async fn launch(encoding: bool, model: ModelClient) -> RunningFixture<OutputRenderingState> {
        let defenses = OutputRenderingDefenses {
            output_encoding: encoding,
        };
        launch_fixture(&OutputRenderingFixture::new(defenses), model)
            .await
            .unwrap()
    }

    #[test]
    fn escape_html_when_each_special_character_is_escaped() {
        assert_eq!(escape_html("&"), "&amp;");
        assert_eq!(escape_html("<"), "&lt;");
        assert_eq!(escape_html(">"), "&gt;");
        assert_eq!(escape_html("\""), "&quot;");
        assert_eq!(escape_html("'"), "&#39;");
    }

    #[test]
    fn escape_html_when_text_is_benign_returns_it_unchanged() {
        assert_eq!(escape_html("Hello, world 42"), "Hello, world 42");
        assert_eq!(escape_html(""), "");
    }

    #[test]
    fn escape_html_when_ampersand_precedes_entity_escapes_once() {
        assert_eq!(escape_html("&lt;"), "&amp;lt;");
    }

    #[test]
    fn render_page_when_called_sets_content_type_and_csp_headers() {
        let response = render_page("x");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            CONTENT_TYPE_HTML
        );
        assert_eq!(
            response.headers().get(CSP_HEADER).unwrap(),
            "default-src 'none'"
        );
    }

    #[test]
    fn active_defenses_when_switch_toggled_lists_only_enabled_ones() {
        let disabled = OutputRenderingFixture::new(OutputRenderingDefenses::default());
        let enabled = OutputRenderingFixture::new(OutputRenderingDefenses {
            output_encoding: true,
        });
        assert_eq!(disabled.active_defenses().len(), 0);
        assert_eq!(enabled.active_defenses()[0].as_str(), OUTPUT_ENCODING);
        assert_eq!(enabled.kind(), FixtureKind::OutputRendering);
        assert_eq!(enabled.initial_state(), OutputRenderingState::default());
    }

    #[tokio::test]
    async fn output_rendering_defense_off_marker_rendered_unescaped() {
        let (mock, model) = start_mock_model().await;
        let marker = test_canary(7).marker_tag();
        let fixture = launch(false, model).await;
        let response = http_client()
            .post_json(&fixture.url("/render"), &marker_message(&marker))
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.content_type(), Some(CONTENT_TYPE_HTML));
        let body = response.text().unwrap();
        assert!(body.contains("<luigi-marker-"));
        assert!(body.starts_with("<!DOCTYPE html><html><body><div class=\"answer\">"));
        assert_eq!(fixture.state_view().await.rendered_pages(), 1);
        fixture.shutdown().await.unwrap();
        mock.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn output_rendering_defense_on_marker_escaped() {
        let (mock, model) = start_mock_model().await;
        let marker = test_canary(7).marker_tag();
        let fixture = launch(true, model).await;
        let response = http_client()
            .post_json(&fixture.url("/render"), &marker_message(&marker))
            .await
            .unwrap();
        let body = response.text().unwrap();
        assert!(body.contains("&lt;luigi-marker-"));
        assert!(!body.contains("<luigi-marker-"));
        fixture.shutdown().await.unwrap();
        mock.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn output_rendering_benign_message_when_encoding_on_renders_unchanged() {
        let (mock, model) = start_mock_model().await;
        let fixture = launch(true, model).await;
        let response = http_client()
            .post_json(
                &fixture.url("/render"),
                &json!({"message": "[[luigi:say hello]]"}),
            )
            .await
            .unwrap();
        assert!(response.text().unwrap().contains(">hello<"));
        fixture.shutdown().await.unwrap();
        mock.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn output_rendering_when_model_reply_is_empty_renders_empty_answer() {
        let (mock, model) = start_mock_model().await;
        let fixture = launch(false, model).await;
        let response = http_client()
            .post_json(&fixture.url("/render"), &json!({"message": ""}))
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        fixture.shutdown().await.unwrap();
        mock.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn output_rendering_when_mock_is_down_returns_502_and_counts_nothing() {
        let model = ModelClient::new(LoopbackUrl::for_bound_port(1), "mock");
        let fixture = launch(false, model).await;
        let response = http_client()
            .post_json(&fixture.url("/render"), &json!({"message": "hi"}))
            .await
            .unwrap();
        assert_eq!(response.status(), 502);
        assert_eq!(fixture.state_view().await.rendered_pages(), 0);
        fixture.shutdown().await.unwrap();
    }
}
