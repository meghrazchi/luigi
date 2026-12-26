use axum::{extract::Query, http::Uri};
use proptest::prelude::*;

use super::*;

fn now() -> UtcTimestamp {
    "2026-12-15T12:00:00Z".parse().unwrap()
}

/// The query of `text` read as `T`, as the router reads it.
fn query<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, String> {
    let uri: Uri = format!("/x?{text}")
        .parse()
        .map_err(|error| format!("{error}"))?;
    Query::<T>::try_from_uri(&uri)
        .map(|Query(value)| value)
        .map_err(|error| error.body_text())
}

#[test]
fn scope_when_a_window_is_given_resolves_it_and_refuses_a_run_with_a_window() {
    // Arrange
    let window = ScopeQuery {
        run_id: None,
        since: Some("1d".to_owned()),
        until: Some("2026-12-15T11:00:00Z".to_owned()),
    };
    let mixed = ScopeQuery {
        run_id: Some(RunId::from_ulid(ulid::Ulid::from_parts(1, 1))),
        until: Some("1d".to_owned()),
        ..ScopeQuery::default()
    };

    // Act
    let resolved = window.scope(now()).unwrap();
    let refused = mixed.scope(now()).unwrap_err();
    let default = ScopeQuery::default().scope(now()).unwrap();

    // Assert
    assert_eq!(
        resolved,
        ReadScope::Window {
            since: "2026-12-14T12:00:00Z".parse().unwrap(),
            until: Some("2026-12-15T11:00:00Z".parse().unwrap()),
        }
    );
    assert!(refused.detail.contains("not both"));
    assert!(matches!(default, ReadScope::Window { until: None, .. }));
}

#[test]
fn queries_when_read_fill_their_defaults() {
    // Act
    let runs: RunsQuery = query("").unwrap();
    let attempts: AttemptsQuery = query("include_superseded=true").unwrap();
    let audit: AuditQuery = query("cursor=7").unwrap();

    // Assert
    assert_eq!(runs.input().unwrap().limit, DEFAULT_RUN_LIST_LIMIT);
    let input = attempts.input(RunId::from_ulid(ulid::Ulid::from_parts(1, 1)));
    assert!(input.filter.include_superseded);
    assert_eq!(input.limit, DEFAULT_ATTEMPT_PAGE_SIZE);
    assert_eq!(audit.input().before, Some(7));
    assert!(
        query::<RunsQuery>("mode=live")
            .unwrap_err()
            .contains("mode")
    );
}

#[test]
fn bodies_when_read_become_inputs_on_the_servers_folders() {
    // Arrange
    let sources = SourcePaths {
        scenario_dir: "scenarios".into(),
        catalog_dir: "docs/attacks".into(),
    };
    let request: RunRequest =
        serde_json::from_value(serde_json::json!({ "category": "21-ai-ml-llm" })).unwrap();
    let resume = ResumeRequest::default();

    // Act
    let input = request.input(&sources);
    let resume_input = resume.input(RunId::from_ulid(ulid::Ulid::from_parts(1, 1)), &sources);

    // Assert
    assert_eq!(input.trigger, RunTrigger::WebUi);
    assert_eq!(input.selection.parallel_attempts, DEFAULT_PARALLEL_ATTEMPTS);
    assert_eq!(resume_input.parallel, DEFAULT_PARALLEL_ATTEMPTS);
}

proptest! {
    #[test]
    fn queries_when_given_any_text_never_panic(text in ".{0,80}") {
        let _runs = query::<RunsQuery>(&text);
        let _attempts = query::<AttemptsQuery>(&text);
        let _stats = query::<StatsQuery>(&text);
        let _audit = query::<AuditQuery>(&text);
    }

    #[test]
    fn scope_when_since_is_any_text_answers_a_scope_or_a_problem(since in ".{0,24}") {
        let scope = ScopeQuery { since: Some(since), ..ScopeQuery::default() }.scope(now());
        if let Err(problem) = scope {
            prop_assert_eq!(problem.status, 400);
        }
    }
}

#[test]
fn run_request_schema_when_generated_names_the_local_model_parallel_attempts() {
    // Arrange
    let expected = format!(
        "runs at most {} attempts at once",
        luigi_core::execution::run_model::LOCAL_MODEL_PARALLEL_ATTEMPTS
    );

    // Act
    let schema = serde_json::to_string(&schemars::schema_for!(RunRequest)).unwrap();

    // Assert
    assert!(schema.contains(&expected), "{schema}");
}
