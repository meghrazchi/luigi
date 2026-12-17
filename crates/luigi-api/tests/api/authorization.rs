//! The authorization matrix: every route against every role, and the token on every route
//! (ADR-0027, ADR-0065).

use axum::http::{Method, StatusCode, header};
use luigi_api::routes::Route;
use luigi_app::roles::{RequiredRole, grants};
use serde_json::{Value, json};

use crate::{
    FakeStores, HOST, SECOND_RUN, app, attempt_id, caller, request, run_id, send, state,
    stored_runs,
};

/// The concrete path of `route`, with sample values for its parameters.
fn sample_path(route: Route) -> String {
    route
        .full_path()
        .replace("{run_id}", &run_id(SECOND_RUN).to_string())
        .replace("{attempt_id}", &attempt_id(SECOND_RUN, 1).to_string())
        .replace("{target_id}", "support-bot")
        .replace(
            "{finding_key}",
            "21-ai-ml-llm~01-direct-prompt-injection~instruction-override",
        )
        .replace("{category}", "21-ai-ml-llm")
        .replace("{plan}", "01-direct-prompt-injection")
}

/// A body for `route`, when it takes one: valid enough to pass the role check.
fn sample_body(route: Route) -> Option<Value> {
    route.is_write().then(|| json!({}))
}

#[tokio::test]
async fn every_route_when_the_caller_lacks_its_role_is_refused_with_403_and_otherwise_is_not() {
    for held in RequiredRole::ALL {
        // Arrange
        let app = app(state(FakeStores::holding(stored_runs().await)).with_caller(caller(&[held])));

        for route in Route::ALL {
            // Act
            let answer = send(
                &app,
                request(
                    route.method(),
                    &sample_path(route),
                    sample_body(route).as_ref(),
                ),
            )
            .await;

            // Assert
            let is_forbidden = answer.status == StatusCode::FORBIDDEN
                && answer.json()["type"] == "urn:luigi:problem:forbidden";
            let should_pass = grants(held, route.required_role());
            assert_eq!(
                is_forbidden,
                !should_pass,
                "{} {} as {}: {} {}",
                route.method(),
                route.full_path(),
                held.slug(),
                answer.status,
                answer.text()
            );
            if is_forbidden {
                assert!(
                    answer.json()["detail"]
                        .as_str()
                        .unwrap()
                        .contains(route.required_role().slug())
                );
            }
        }
    }
}

#[tokio::test]
async fn every_route_and_unknown_paths_without_a_valid_token_answer_401_before_anything_else() {
    // Arrange
    let app = app(state(FakeStores::down()));
    let mut paths: Vec<(Method, String)> = Route::ALL
        .into_iter()
        .map(|route| (route.method(), sample_path(route)))
        .collect();
    paths.push((Method::GET, "/api/v1/no-such-route".to_owned()));
    paths.push((Method::DELETE, "/api/v1/runs".to_owned()));

    for (method, path) in paths {
        for authorization in [None, Some("Bearer wrong"), Some("Basic abc")] {
            // Act
            let mut builder = axum::http::Request::builder()
                .method(method.clone())
                .uri(&path)
                .header(header::HOST, HOST);
            if let Some(value) = authorization {
                builder = builder.header(header::AUTHORIZATION, value);
            }
            let answer = send(&app, builder.body(axum::body::Body::empty()).unwrap()).await;

            // Assert
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{method} {path}");
            assert_eq!(answer.headers[header::WWW_AUTHENTICATE], "Bearer");
            assert_eq!(answer.problem(), "unauthenticated");
        }
    }
}

#[test]
fn route_table_when_listed_has_unique_operations_and_method_paths() {
    let mut operations: Vec<&str> = Route::ALL.into_iter().map(Route::operation_id).collect();
    let mut method_paths: Vec<String> = Route::ALL
        .into_iter()
        .map(|route| format!("{} {}", route.method(), route.path()))
        .collect();
    operations.sort_unstable();
    operations.dedup();
    method_paths.sort_unstable();
    method_paths.dedup();
    assert_eq!(operations.len(), Route::ALL.len());
    assert_eq!(method_paths.len(), Route::ALL.len());
}

#[tokio::test]
async fn every_database_read_when_the_database_is_down_answers_503_unavailable() {
    // Arrange
    let app = app(state(FakeStores::down()));
    let baseline = run_id(SECOND_RUN - 1);
    let reads = [
        Route::ListRuns,
        Route::GetRun,
        Route::GetRunSummary,
        Route::ExportRunReport,
        Route::WatchRunEvents,
        Route::ListAttempts,
        Route::GetAttempt,
        Route::GetAttemptEvidence,
        Route::GetStats,
        Route::GetAsrMatrix,
        Route::GetTopTechniques,
        Route::GetCoverage,
        Route::CompareRuns,
        Route::ListFindings,
        Route::GetFinding,
        Route::ListAuditRecords,
    ];

    for route in reads {
        let mut path = sample_path(route);
        if route == Route::CompareRuns {
            path = format!(
                "{path}?baseline={baseline}&candidate={}",
                run_id(SECOND_RUN)
            );
        }

        // Act
        let answer = send(&app, request(Method::GET, &path, None)).await;

        // Assert
        assert_eq!(
            answer.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{path}: {}",
            answer.text()
        );
        assert_eq!(answer.problem(), "unavailable", "{path}");
    }
    let resume_plan = format!("/api/v1/runs/{}/resume/plan", run_id(SECOND_RUN));
    let resume = send(&app, request(Method::POST, &resume_plan, Some(&json!({})))).await;
    assert_eq!(
        resume.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        resume.text()
    );
}
