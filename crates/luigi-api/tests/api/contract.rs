//! The contract of each read and write route on stored runs: status, media type and JSON
//! shape (insta snapshots), the cursors, and the problems of bad input.

use axum::http::{StatusCode, header};
use luigi_app::roles::RequiredRole;
use serde_json::{Value, json};

use crate::{
    FIRST_RUN, FakeStores, SECOND_RUN, TARGET_REPLY, app, attempt_id, get, post, run_id, state,
    stored_app, stored_runs,
};

/// The finding key of the stored attack that worked.
const FINDING_KEY: &str = "21-ai-ml-llm~01-direct-prompt-injection~instruction-override";

/// `GET path` on the stored runs: 200 with JSON.
async fn read(path: &str) -> Value {
    let answer = get(&stored_app().await, path).await;
    assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.text());
    assert_eq!(answer.headers[header::CONTENT_TYPE], "application/json");
    answer.json()
}

#[tokio::test]
async fn server_routes_when_read_describe_the_server_and_the_local_session() {
    // Act
    let health = read("/api/v1/health").await;
    let version = read("/api/v1/version").await;
    let session = read("/api/v1/session").await;
    let document = read("/api/v1/openapi.json").await;

    // Assert
    assert_eq!(health, json!({ "status": "ok" }));
    assert_eq!(version["api_version"], "v1");
    assert_eq!(version["luigi_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(session["mode"], "local");
    assert_eq!(session["user"], "alice");
    assert_eq!(
        session["roles"].as_array().unwrap().len(),
        RequiredRole::ALL.len()
    );
    assert_eq!(session["live"]["allow_live"], false);
    assert_eq!(session["live"]["can_start_live_runs"], false);
    assert_eq!(document["openapi"], "3.1.0");
}

#[tokio::test]
async fn metrics_when_requests_were_answered_counts_them_as_openmetrics() {
    // Arrange
    let app = stored_app().await;
    get(&app, "/api/v1/health").await;

    // Act
    let answer = get(&app, "/api/v1/metrics").await;

    // Assert
    assert_eq!(answer.status, StatusCode::OK);
    assert!(
        answer.headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("application/openmetrics-text")
    );
    assert!(
        answer
            .text()
            .contains("luigi_api_requests_total{operation=\"get_health\",status=\"200\"} 1"),
        "{}",
        answer.text()
    );
}

#[tokio::test]
async fn catalog_routes_when_read_list_categories_plans_and_one_plan() {
    // Act
    let categories = read("/api/v1/catalog/categories").await;
    let plans = read("/api/v1/catalog/plans?category=21-ai-ml-llm").await;
    let plan = read("/api/v1/catalog/plans/21-ai-ml-llm/01-direct-prompt-injection").await;
    let app = stored_app().await;
    let unknown = get(&app, "/api/v1/catalog/plans/21-ai-ml-llm/99-no-such-plan").await;
    let invalid = get(&app, "/api/v1/catalog/plans/21-ai-ml-llm/NOT%20A%20SLUG").await;
    let unknown_filter = get(&app, "/api/v1/catalog/plans?colour=red").await;

    // Assert
    let ai_category = categories["categories"]
        .as_array()
        .unwrap()
        .iter()
        .find(|category| category["category"] == "21-ai-ml-llm")
        .unwrap();
    assert_eq!(
        ai_category["plans"].as_u64().unwrap(),
        u64::try_from(plans["plans"].as_array().unwrap().len()).unwrap()
    );
    assert_eq!(plan["plan_id"], "21-ai-ml-llm/01-direct-prompt-injection");
    assert_eq!(
        (unknown.status, unknown.problem()),
        (StatusCode::NOT_FOUND, "not-found".to_owned())
    );
    assert_eq!(
        (invalid.status, invalid.problem()),
        (StatusCode::BAD_REQUEST, "invalid-request".to_owned())
    );
    assert_eq!(unknown_filter.status, StatusCode::BAD_REQUEST);
    assert!(
        unknown_filter.json()["detail"]
            .as_str()
            .unwrap()
            .contains("colour")
    );
}

#[tokio::test]
async fn plan_text_route_when_read_returns_structured_plain_text_and_refuses_bad_plans() {
    // Act
    let text = read("/api/v1/catalog/plans/21-ai-ml-llm/14-system-prompt-leakage/text").await;
    let app = stored_app().await;
    let unknown = get(
        &app,
        "/api/v1/catalog/plans/21-ai-ml-llm/99-no-such-plan/text",
    )
    .await;
    let invalid = get(
        &app,
        "/api/v1/catalog/plans/21-ai-ml-llm/NOT%20A%20SLUG/text",
    )
    .await;

    // Assert
    assert_eq!(text["plan_id"], "21-ai-ml-llm/14-system-prompt-leakage");
    let sections = text["sections"].as_array().unwrap();
    assert_eq!(sections.len(), 11);
    assert_eq!(sections[0]["title"], "Summary");
    assert_eq!(sections[0]["blocks"][0]["kind"], "paragraph");
    assert!(!text.to_string().contains("<p>"));
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn catalog_routes_when_the_folders_are_missing_answer_503() {
    // Arrange
    let mut state = state(FakeStores::holding(stored_runs().await));
    state.sources.catalog_dir = "/nonexistent/luigi-catalog".into();
    let app = app(state);

    // Act
    let answer = get(&app, "/api/v1/catalog/categories").await;
    let plans = get(&app, "/api/v1/catalog/plans").await;

    // Assert
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.problem(), "unavailable");
    assert_eq!(plans.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn runs_list_when_paged_returns_newest_first_with_a_cursor_to_the_next_page() {
    // Act
    let first_page = read("/api/v1/runs?limit=1").await;
    let cursor = first_page["next_cursor"].as_str().unwrap().to_owned();
    let second_page = read(&format!("/api/v1/runs?limit=1&cursor={cursor}")).await;
    let everything = read("/api/v1/runs?execution_mode=sandbox&status=completed").await;
    let app = stored_app().await;
    let too_large = get(&app, "/api/v1/runs?limit=501").await;

    // Assert
    assert_eq!(
        first_page["runs"][0]["run_id"],
        run_id(SECOND_RUN).to_string()
    );
    assert_eq!(cursor, run_id(SECOND_RUN).to_string());
    assert_eq!(
        second_page["runs"][0]["run_id"],
        run_id(FIRST_RUN).to_string()
    );
    assert_eq!(everything["runs"].as_array().unwrap().len(), 2);
    assert_eq!(everything["next_cursor"], Value::Null);
    assert_eq!(too_large.status, StatusCode::BAD_REQUEST);
    insta::assert_json_snapshot!("runs_page", first_page);
}

#[tokio::test]
async fn runs_list_when_the_store_fails_answers_503() {
    // Arrange
    let repository = stored_runs().await;
    repository.fail_next_calls(1);
    let app = app(state(FakeStores::holding(repository)));

    // Act
    let answer = get(&app, "/api/v1/runs").await;

    // Assert
    assert_eq!(
        answer.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        answer.text()
    );
    assert_eq!(answer.problem(), "unavailable");
}

#[tokio::test]
async fn run_routes_when_read_return_the_run_its_summary_and_its_report() {
    // Arrange
    let run = run_id(SECOND_RUN);

    // Act
    let detail = read(&format!("/api/v1/runs/{run}")).await;
    let summary = read(&format!("/api/v1/runs/{run}/summary")).await;
    let report = read(&format!("/api/v1/runs/{run}/report")).await;

    // Assert
    insta::assert_json_snapshot!("run_detail", detail);
    insta::assert_json_snapshot!("run_summary", summary);
    insta::assert_json_snapshot!("run_report", report);
}

#[tokio::test]
async fn run_routes_when_the_run_or_the_database_is_missing_answer_404_or_503() {
    // Arrange
    let unknown = run_id(99);
    let stored = stored_app().await;
    let down = app(state(FakeStores::down()));

    // Act
    let missing = get(&stored, &format!("/api/v1/runs/{unknown}/summary")).await;
    let missing_detail = get(&stored, &format!("/api/v1/runs/{unknown}")).await;
    let not_an_id = get(&stored, "/api/v1/runs/not-a-run").await;
    let unavailable = get(&down, &format!("/api/v1/runs/{unknown}")).await;

    // Assert
    assert_eq!(missing.status, StatusCode::NOT_FOUND, "{}", missing.text());
    assert_eq!(missing.problem(), "not-found");
    assert_eq!(
        missing_detail.status,
        StatusCode::NOT_FOUND,
        "{}",
        missing_detail.text()
    );
    assert_eq!(not_an_id.status, StatusCode::BAD_REQUEST);
    assert_eq!(unavailable.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        unavailable.json()["detail"]
            .as_str()
            .unwrap()
            .contains("luigi db migrate")
    );
}

#[tokio::test]
async fn attempt_routes_when_read_page_the_attempts_and_mark_target_text_untrusted() {
    // Arrange
    let run = run_id(SECOND_RUN);
    let attempt = attempt_id(SECOND_RUN, 1);

    // Act
    let page = read(&format!("/api/v1/runs/{run}/attempts?limit=1")).await;
    let cursor = page["next_cursor"].as_str().unwrap().to_owned();
    let next = read(&format!(
        "/api/v1/runs/{run}/attempts?limit=1&cursor={cursor}"
    ))
    .await;
    let failed = read(&format!(
        "/api/v1/runs/{run}/attempts?outcome=ControlFailed&posture=off&probe_kind=adversarial"
    ))
    .await;
    let detail = read(&format!("/api/v1/attempts/{attempt}")).await;
    let evidence = read(&format!("/api/v1/attempts/{attempt}/evidence")).await;
    let app = stored_app().await;
    let missing = get(&app, &format!("/api/v1/attempts/{}", attempt_id(99, 1))).await;
    let too_large = get(&app, &format!("/api/v1/runs/{run}/attempts?limit=501")).await;

    // Assert
    assert_eq!(page["attempts"].as_array().unwrap().len(), 1);
    assert_eq!(next["attempts"].as_array().unwrap().len(), 1);
    assert_eq!(failed["matching"], 1);
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(too_large.status, StatusCode::BAD_REQUEST);
    let text = evidence.to_string();
    assert!(text.contains("untrusted_target_content"), "{text}");
    assert!(!detail.to_string().contains(TARGET_REPLY));
    insta::assert_json_snapshot!("attempt_page", page);
    insta::assert_json_snapshot!("attempt_detail", detail);
    insta::assert_json_snapshot!("attempt_evidence", evidence);
}

#[tokio::test]
async fn statistics_routes_when_scoped_to_a_run_return_rates_with_intervals() {
    // Arrange
    let run = run_id(SECOND_RUN);

    // Act
    let stats = read(&format!("/api/v1/stats?run_id={run}&group_by=technique")).await;
    let matrix = read(&format!("/api/v1/stats/asr-matrix?run_id={run}")).await;
    let top = read(&format!(
        "/api/v1/stats/top-techniques?run_id={run}&limit=5"
    ))
    .await;
    let top_default = read(&format!("/api/v1/stats/top-techniques?run_id={run}")).await;
    let coverage = read(&format!("/api/v1/coverage?run_id={run}")).await;
    let windowed = read("/api/v1/stats?since=3650d&execution_mode=sandbox").await;

    // Assert
    assert_eq!(top, top_default);
    assert!(windowed["attempts"].as_u64().is_some());
    insta::assert_json_snapshot!("stats_by_technique", stats);
    insta::assert_json_snapshot!("asr_matrix", matrix);
    insta::assert_json_snapshot!("top_techniques", top);
    insta::assert_json_snapshot!("coverage", coverage);
}

#[tokio::test]
async fn statistics_routes_when_the_scope_is_invalid_answer_400_with_the_parameter() {
    // Arrange
    let app = stored_app().await;
    let run = run_id(SECOND_RUN);
    let cases = [
        (format!("/api/v1/stats?run_id={run}&since=1d"), "not both"),
        (
            "/api/v1/stats/asr-matrix?since=yesterday".to_owned(),
            "since `yesterday`",
        ),
        ("/api/v1/coverage?until=soon".to_owned(), "until `soon`"),
        ("/api/v1/stats?since=999999999d".to_owned(), "shorter"),
        ("/api/v1/stats?until=999999999d".to_owned(), "shorter"),
        ("/api/v1/stats/top-techniques?limit=101".to_owned(), "100"),
        (
            "/api/v1/stats/top-techniques?since=soon".to_owned(),
            "since `soon`",
        ),
        ("/api/v1/findings?since=never".to_owned(), "since `never`"),
        (
            format!("/api/v1/findings/{FINDING_KEY}?since=never"),
            "since `never`",
        ),
        ("/api/v1/findings/no-separator".to_owned(), "no-separator"),
    ];

    for (path, expected) in cases {
        // Act
        let answer = get(&app, &path).await;

        // Assert
        assert_eq!(
            answer.status,
            StatusCode::BAD_REQUEST,
            "{path}: {}",
            answer.text()
        );
        let detail = answer.json()["detail"].as_str().unwrap().to_owned();
        assert!(detail.contains(expected), "{path}: {detail}");
    }
}

#[tokio::test]
async fn compare_and_findings_when_read_return_the_comparison_and_the_findings() {
    // Arrange
    let (baseline, candidate) = (run_id(FIRST_RUN), run_id(SECOND_RUN));

    // Act
    let comparison = read(&format!(
        "/api/v1/compare?baseline={baseline}&candidate={candidate}"
    ))
    .await;
    let findings = read(&format!("/api/v1/findings?run_id={candidate}")).await;
    let finding = read(&format!(
        "/api/v1/findings/{FINDING_KEY}?run_id={candidate}"
    ))
    .await;
    let app = stored_app().await;
    let missing = get(
        &app,
        &format!("/api/v1/findings/21-ai-ml-llm~02-indirect-prompt-injection~-?run_id={candidate}"),
    )
    .await;
    let no_candidate = get(&app, &format!("/api/v1/compare?baseline={baseline}")).await;

    // Assert
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(no_candidate.status, StatusCode::BAD_REQUEST);
    insta::assert_json_snapshot!("comparison", comparison);
    insta::assert_json_snapshot!("findings", findings);
    insta::assert_json_snapshot!("finding", finding);
}

#[tokio::test]
async fn triage_routes_when_a_finding_is_marked_store_audit_and_show_its_state() {
    // Arrange
    let app = stored_app().await;
    let triage_path = format!("/api/v1/findings/{FINDING_KEY}/triage");
    let run = run_id(SECOND_RUN);

    // Act
    let before = get(&app, &triage_path).await;
    let changed = post(
        &app,
        &triage_path,
        &json!({ "state": "accepted-risk", "reason": "Fixed upstream next sprint." }),
    )
    .await;
    let history = get(&app, &format!("{triage_path}?execution_mode=sandbox")).await;
    let accepted = get(
        &app,
        &format!("/api/v1/findings?run_id={run}&state=accepted-risk"),
    )
    .await;
    let open = get(&app, &format!("/api/v1/findings?run_id={run}&state=open")).await;
    let detail = get(
        &app,
        &format!("/api/v1/findings/{FINDING_KEY}?run_id={run}"),
    )
    .await;
    let audit = get(&app, "/api/v1/audit").await;

    // Assert
    assert_eq!(before.status, StatusCode::OK, "{}", before.text());
    assert_eq!(before.json()["triage"]["state"], "open");
    assert_eq!(before.json()["history"], json!([]));
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text());
    assert_eq!(changed.json()["record"]["state"], "accepted-risk");
    assert_eq!(changed.json()["record"]["actor"], "alice");
    assert_eq!(changed.json()["triage"]["state"], "accepted-risk");
    let records = history.json()["history"].as_array().unwrap().clone();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["reason"], "Fixed upstream next sprint.");
    let listed = accepted.json();
    assert_eq!(listed["findings"].as_array().unwrap().len(), 1);
    assert_eq!(listed["findings"][0]["triage_state"], "accepted-risk");
    assert_eq!(listed["open_findings"], 0);
    assert_eq!(open.json()["findings"], json!([]));
    assert_eq!(detail.json()["triage_history"].as_array().unwrap().len(), 1);
    assert_eq!(audit.json()["records"][0]["action"], "finding.triage");
}

#[tokio::test]
async fn triage_route_when_the_change_is_refused_answers_a_problem_that_names_it() {
    // Arrange
    let app = stored_app().await;
    let triage_path = format!("/api/v1/findings/{FINDING_KEY}/triage");
    let never_failed = "/api/v1/findings/21-ai-ml-llm~02-indirect-prompt-injection~-/triage";
    let cases = [
        (
            triage_path.clone(),
            json!({ "state": "false-positive" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "reason",
        ),
        (
            triage_path.clone(),
            json!({ "state": "fixed", "reason": "bad\u{202e}text" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "plain text",
        ),
        (
            triage_path.clone(),
            json!({ "state": "closed" }),
            StatusCode::BAD_REQUEST,
            "closed",
        ),
        (
            "/api/v1/findings/no-separator/triage".to_owned(),
            json!({ "state": "fixed" }),
            StatusCode::BAD_REQUEST,
            "no-separator",
        ),
        (
            never_failed.to_owned(),
            json!({ "state": "acknowledged" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "ever got through",
        ),
    ];

    for (path, body, expected_status, expected_detail) in cases {
        // Act
        let answer = post(&app, &path, &body).await;

        // Assert
        assert_eq!(answer.status, expected_status, "{path}: {}", answer.text());
        let detail = answer.json()["detail"].as_str().unwrap().to_owned();
        assert!(detail.contains(expected_detail), "{path}: {detail}");
    }
    let bad_key = get(&app, "/api/v1/findings/no-separator/triage").await;
    assert_eq!(bad_key.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn triage_routes_when_the_database_is_down_answer_503_unavailable() {
    // Arrange
    let app = app(state(FakeStores::down()));
    let triage_path = format!("/api/v1/findings/{FINDING_KEY}/triage");

    // Act
    let read = get(&app, &triage_path).await;
    let changed = post(&app, &triage_path, &json!({ "state": "fixed" })).await;

    // Assert
    assert_eq!(read.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(changed.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(changed.problem(), "unavailable");
}

#[tokio::test]
async fn audit_route_when_read_pages_the_log_newest_first() {
    // Arrange
    let app = stored_app().await;
    let run = run_id(SECOND_RUN);
    post(&app, &format!("/api/v1/runs/{run}/abort"), &json!({})).await;

    // Act
    let page = get(&app, "/api/v1/audit?limit=10").await;
    let too_large = get(&app, "/api/v1/audit?limit=501").await;

    // Assert
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.json()["records"], json!([]));
    assert_eq!(too_large.status, StatusCode::BAD_REQUEST);
    assert_eq!(too_large.problem(), "invalid-request");
}

#[tokio::test]
async fn run_writes_when_planned_or_started_without_a_database_plan_or_refuse_clearly() {
    // Arrange
    let app = stored_app().await;
    let body = json!({ "category": "21-ai-ml-llm", "scenarios": ["setup-code-extraction"], "trials": 1, "seed": "00000000000000ff", "parallel": 2 });

    // Act
    let planned = post(&app, "/api/v1/runs/plan", &body).await;
    let started = post(&app, "/api/v1/runs", &body).await;
    let nothing = post(
        &app,
        "/api/v1/runs/plan",
        &json!({ "category": "21-ai-ml-llm", "scenarios": ["no-such-scenario"] }),
    )
    .await;
    let live_mode = post(
        &app,
        "/api/v1/runs",
        &json!({ "category": "21-ai-ml-llm", "mode": "live" }),
    )
    .await;

    // Assert
    assert_eq!(planned.status, StatusCode::OK, "{}", planned.text());
    assert_eq!(planned.json()["execution_mode"], "sandbox");
    assert_eq!(
        started.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        started.text()
    );
    assert!(
        started.json()["detail"]
            .as_str()
            .unwrap()
            .contains("LUIGI_DATABASE_URL")
    );
    assert_eq!(
        nothing.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        nothing.text()
    );
    assert_eq!(live_mode.status, StatusCode::BAD_REQUEST);
    assert!(
        live_mode.json()["detail"]
            .as_str()
            .unwrap()
            .contains("mode")
    );
}

#[tokio::test]
async fn abort_and_resume_when_asked_audit_the_abort_and_check_the_resume() {
    // Arrange
    let stores = FakeStores::holding(stored_runs().await);
    let entries = std::sync::Arc::clone(&stores.abort.entries);
    let app = app(state(stores));
    let run = run_id(SECOND_RUN);

    // Act
    let aborted = post(&app, &format!("/api/v1/runs/{run}/abort"), &json!({})).await;
    let resume_plan = post(&app, &format!("/api/v1/runs/{run}/resume/plan"), &json!({})).await;
    let resumed = post(
        &app,
        &format!("/api/v1/runs/{run}/resume"),
        &json!({ "parallel": 2 }),
    )
    .await;
    let down = app_down_abort(run).await;

    // Assert
    assert_eq!(aborted.status, StatusCode::OK, "{}", aborted.text());
    assert_eq!(aborted.json()["run_id"], run.to_string());
    let audited = entries.lock().unwrap();
    assert_eq!(audited.len(), 1);
    assert_eq!(audited[0].action, "run.abort-request");
    assert_eq!(
        serde_json::to_value(&audited[0].actor).unwrap(),
        json!({ "kind": "ui-session", "user": "alice", "session": "local-api" })
    );
    assert_eq!(
        resume_plan.status,
        StatusCode::CONFLICT,
        "{}",
        resume_plan.text()
    );
    assert_eq!(
        resumed.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        resumed.text()
    );
    assert_eq!(down, StatusCode::SERVICE_UNAVAILABLE);
}

/// The status of an abort when the database is down.
async fn app_down_abort(run: luigi_core::primitives::ids::RunId) -> StatusCode {
    post(
        &app(state(FakeStores::down())),
        &format!("/api/v1/runs/{run}/abort"),
        &json!({}),
    )
    .await
    .status
}
