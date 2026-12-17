//! The request checks: host and origin, strict headers, body limit and media type, the
//! request timeout, unknown routes and methods, and the UI pages (ADR-0065).

use std::{borrow::Cow, time::Duration};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use luigi_api::{security::CONTENT_SECURITY_POLICY_VALUE, state::Timing, ui::UiAssets};
use luigi_test_support::fakes::stats_repository::InMemoryStatsRepository;
use serde_json::json;

use crate::{
    FakeStores, app, app_with_ui, get, post, request, send, state, stored_app, token_text,
};

#[tokio::test]
async fn requests_when_the_host_or_origin_is_foreign_are_refused_with_403() {
    // Arrange
    let app = stored_app().await;
    let mut foreign_origin = request(Method::POST, "/api/v1/runs/plan", Some(&json!({})));
    foreign_origin
        .headers_mut()
        .insert(header::ORIGIN, "https://evil.example".parse().unwrap());
    let mut rebinding = request(Method::GET, "/api/v1/health", None);
    rebinding
        .headers_mut()
        .insert(header::HOST, "evil.example:7878".parse().unwrap());
    let no_host = Request::builder()
        .uri("/api/v1/health")
        .header(header::AUTHORIZATION, format!("Bearer {}", token_text()))
        .body(Body::empty())
        .unwrap();
    let mut own_origin = request(Method::GET, "/api/v1/health", None);
    own_origin
        .headers_mut()
        .insert(header::ORIGIN, "http://localhost:7878".parse().unwrap());

    // Act
    let answers = [
        send(&app, foreign_origin).await,
        send(&app, rebinding).await,
        send(&app, no_host).await,
    ];
    let allowed = send(&app, own_origin).await;

    // Assert
    for answer in answers {
        assert_eq!(answer.status, StatusCode::FORBIDDEN);
        assert_eq!(answer.problem(), "foreign-origin");
    }
    assert_eq!(allowed.status, StatusCode::OK);
}

#[tokio::test]
async fn answers_when_sent_carry_the_strict_headers() {
    // Act
    let answer = get(&stored_app().await, "/api/v1/health").await;

    // Assert
    let headers = &answer.headers;
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
    assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        headers[header::CONTENT_SECURITY_POLICY],
        CONTENT_SECURITY_POLICY_VALUE
    );
    assert!(CONTENT_SECURITY_POLICY_VALUE.contains("frame-ancestors 'none'"));
    assert_eq!(headers["cross-origin-resource-policy"], "same-origin");
}

#[tokio::test]
async fn bodies_when_too_large_not_json_or_malformed_are_refused_with_what_to_fix() {
    // Arrange
    let app = stored_app().await;
    let large = json!({ "category": "x".repeat(70 * 1024) });
    let mut text_body = request(Method::POST, "/api/v1/runs/plan", None);
    *text_body.body_mut() = Body::from("category=21");
    text_body
        .headers_mut()
        .insert(header::CONTENT_TYPE, "text/plain".parse().unwrap());
    let mut broken = request(Method::POST, "/api/v1/runs/plan", None);
    *broken.body_mut() = Body::from("{");
    broken
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());

    // Act
    let too_large = post(&app, "/api/v1/runs/plan", &large).await;
    let not_json = send(&app, text_body).await;
    let malformed = send(&app, broken).await;

    // Assert
    assert_eq!(too_large.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(too_large.problem(), "body-too-large");
    assert_eq!(not_json.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(not_json.problem(), "unsupported-media-type");
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
    assert_eq!(malformed.problem(), "invalid-request");
}

#[tokio::test]
async fn requests_when_they_take_too_long_are_stopped_with_503() {
    // Arrange
    let mut stores = FakeStores::holding(InMemoryStatsRepository::new());
    stores.delay = Some(Duration::from_secs(5));
    let timing = Timing {
        request_timeout: Duration::from_millis(20),
        ..Timing::default()
    };
    let app = app(state(stores).with_streams(timing, 1));

    // Act
    let answer = get(&app, "/api/v1/runs").await;

    // Assert
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.problem(), "timeout");
}

#[tokio::test]
async fn unknown_routes_and_methods_when_asked_answer_problems() {
    // Arrange
    let app = stored_app().await;

    // Act
    let unknown = get(&app, "/api/v1/no-such-route").await;
    let wrong_method = send(&app, request(Method::DELETE, "/api/v1/runs", None)).await;

    // Assert
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.problem(), "not-found");
    assert_eq!(wrong_method.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(wrong_method.problem(), "method-not-allowed");
}

/// A UI with an index page, two pages and a script.
fn fixture_file(path: &str) -> Option<Cow<'static, [u8]>> {
    match path {
        "index.html" => Some(Cow::Borrowed(b"<html>index</html>")),
        "runs.html" => Some(Cow::Borrowed(b"<html>runs</html>")),
        "stats.html" => Some(Cow::Borrowed(b"<html>stats</html>")),
        "_next/app.js" => Some(Cow::Borrowed(b"console.log(1)")),
        _ => None,
    }
}

/// The policy the fixture's index page carries, as `ui/scripts/write-csp.mjs` writes one.
const INDEX_POLICY: &str = "default-src 'none'; script-src 'self' 'sha256-Ab0='; \
     style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; \
     form-action 'self'; frame-ancestors 'none'; object-src 'none'";

/// The fixture's policies: the index page's own, an unsafe one for `stats.html` and none for
/// `runs.html`.
fn fixture_policy(path: &str) -> Option<&'static str> {
    match path {
        "index.html" => Some(INDEX_POLICY),
        "stats.html" => Some("default-src 'self'; script-src 'self' 'unsafe-inline'"),
        _ => None,
    }
}

/// The fixture UI.
const FIXTURE_UI: UiAssets = UiAssets {
    file: fixture_file,
    policy: fixture_policy,
};

#[tokio::test]
async fn ui_pages_when_built_are_served_without_a_token_and_otherwise_say_how_to_build() {
    // Arrange
    let built = app_with_ui(state(FakeStores::down()), FIXTURE_UI);
    let unbuilt = app(state(FakeStores::down()));
    let page = |path: &str, method: Method| {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, crate::HOST)
            .body(Body::empty())
            .unwrap()
    };

    // Act
    let root = send(&built, page("/", Method::GET)).await;
    let runs = send(&built, page("/runs", Method::GET)).await;
    let deep = send(&built, page("/runs/01ABC/attempts", Method::GET)).await;
    let script = send(&built, page("/_next/app.js", Method::GET)).await;
    let missing_file = send(&built, page("/_next/missing.js", Method::GET)).await;
    let posted = send(&built, page("/", Method::POST)).await;
    let not_built = send(&unbuilt, page("/", Method::GET)).await;

    // Assert
    assert_eq!(root.text(), "<html>index</html>");
    assert_eq!(
        root.headers[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    assert_eq!(runs.text(), "<html>runs</html>");
    assert_eq!(deep.text(), "<html>index</html>");
    assert_eq!(
        script.headers[header::CONTENT_TYPE],
        "text/javascript; charset=utf-8"
    );
    assert_eq!(missing_file.status, StatusCode::NOT_FOUND);
    assert_eq!(posted.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(not_built.text().contains("not built"));
    assert_eq!(not_built.headers[header::X_FRAME_OPTIONS], "DENY");
}

#[tokio::test]
async fn ui_pages_when_the_manifest_has_a_safe_policy_send_it_and_otherwise_the_fixed_one() {
    // Arrange
    let built = app_with_ui(state(FakeStores::down()), FIXTURE_UI);
    let unbuilt = app_with_ui(
        state(FakeStores::down()),
        UiAssets {
            file: |_path| None,
            policy: fixture_policy,
        },
    );
    let page = |path: &str| {
        Request::builder()
            .uri(path)
            .header(header::HOST, crate::HOST)
            .body(Body::empty())
            .unwrap()
    };

    // Act
    let answers = [
        ("/", send(&built, page("/")).await),
        (
            "/runs/01ABC/attempts",
            send(&built, page("/runs/01ABC/attempts")).await,
        ),
        ("/runs", send(&built, page("/runs")).await),
        ("/stats", send(&built, page("/stats")).await),
        ("/_next/app.js", send(&built, page("/_next/app.js")).await),
        ("not built", send(&unbuilt, page("/missing")).await),
        ("api", get(&built, "/api/v1/health").await),
    ];

    // Assert
    let expected = [
        INDEX_POLICY,
        INDEX_POLICY,
        CONTENT_SECURITY_POLICY_VALUE,
        CONTENT_SECURITY_POLICY_VALUE,
        CONTENT_SECURITY_POLICY_VALUE,
        CONTENT_SECURITY_POLICY_VALUE,
        CONTENT_SECURITY_POLICY_VALUE,
    ];
    for ((path, answer), policy) in answers.iter().zip(expected) {
        assert_eq!(
            answer.headers[header::CONTENT_SECURITY_POLICY],
            policy,
            "{path}"
        );
        assert_eq!(answer.headers[header::X_FRAME_OPTIONS], "DENY", "{path}");
        assert_eq!(
            answer.headers[header::X_CONTENT_TYPE_OPTIONS],
            "nosniff",
            "{path}"
        );
    }
}
