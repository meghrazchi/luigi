//! Tests of the read window, the filter, the scoped read and the read errors.

use luigi_core::ports::stats_repository::InvalidFilterReason;

use super::*;
use crate::{
    test_events::{FIRST_RUN, SECOND_RUN, stored_runs},
    test_facts::{attempt_id, run_id},
};

fn window(since: Option<&str>, until: Option<&str>) -> ReadWindow {
    ReadWindow {
        run: None,
        since: since.map(|text| text.parse().unwrap()),
        until: until.map(|text| text.parse().unwrap()),
    }
}

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

#[test]
fn resolve_when_a_run_is_given_reads_the_run() {
    // Arrange
    let window = ReadWindow {
        run: Some(run_id(4)),
        ..window(None, None)
    };

    // Act
    let scope = ReadScope::resolve(&window, now()).unwrap();

    // Assert
    assert_eq!(scope, ReadScope::Run(run_id(4)));
}

#[test]
fn resolve_when_an_age_reaches_too_far_back_says_to_shorten_it() {
    // Arrange
    let since_too_early = window(Some("99999999d"), None);
    let until_too_early = window(Some("1d"), Some("99999999d"));

    // Act
    let errors = [
        ReadScope::resolve(&since_too_early, now()).unwrap_err(),
        ReadScope::resolve(&until_too_early, now()).unwrap_err(),
    ];

    // Assert
    for error in errors {
        assert!(
            error
                .to_string()
                .ends_with("use a shorter age for --since or --until")
        );
    }
}

#[test]
fn load_scoped_facts_when_a_run_is_filtered_keeps_only_matching_attempts() {
    // Arrange
    let repository = stored_runs();
    let live_only = AttemptFilter {
        execution_mode: Some(ExecutionMode::Live),
        ..AttemptFilter::default()
    };

    // Act
    let all = block_on(load_scoped_facts(
        &repository,
        ReadScope::Run(run_id(SECOND_RUN)),
        StatsFilter::default(),
    ))
    .unwrap();
    let none = block_on(load_scoped_facts(
        &repository,
        ReadScope::Run(run_id(SECOND_RUN)),
        live_only.stats_filter(),
    ))
    .unwrap();

    // Assert
    assert_eq!(all.len(), 6);
    assert_eq!(none.len(), 0);
}

#[test]
fn load_scoped_facts_when_a_window_is_given_reads_across_runs() {
    // Arrange
    let repository = stored_runs();
    let scope = ReadScope::Window {
        since: "2026-12-15T00:00:00Z".parse().unwrap(),
        until: None,
    };
    let filter = AttemptFilter {
        execution_mode: Some(ExecutionMode::Sandbox),
        ..AttemptFilter::default()
    };

    // Act
    let facts = block_on(load_scoped_facts(&repository, scope, filter.stats_filter())).unwrap();

    // Assert
    let runs: std::collections::BTreeSet<RunId> = facts.iter().map(|fact| fact.run_id).collect();
    assert_eq!(
        runs.into_iter().collect::<Vec<_>>(),
        [run_id(FIRST_RUN), run_id(SECOND_RUN)]
    );
}

#[test]
fn from_when_the_repository_fails_keeps_the_hint() {
    // Arrange
    let missing_attempt = StatsRepositoryError::AttemptNotFound {
        attempt_id: attempt_id(1, 1),
    };
    let empty_window = StatsRepositoryError::InvalidFilter {
        reason: InvalidFilterReason::EmptyWindow {
            since: now(),
            until: now(),
        },
    };

    // Act
    let errors = [
        ReadError::from(missing_attempt),
        ReadError::from(empty_window),
    ];

    // Assert
    assert!(
        errors[0]
            .to_string()
            .contains("luigi findings --run <run-id>")
    );
    assert!(
        errors[1]
            .to_string()
            .contains("change the filter and try again")
    );
}

#[test]
fn connect_for_reading_when_nothing_listens_reports_the_setup_error() {
    // Arrange
    let closed = |name: &str| {
        (name == "LUIGI_DATABASE_URL").then(|| "postgres://luigi@127.0.0.1:1/luigi".to_owned())
    };
    let config = read_config(&closed).unwrap();

    // Act
    let error = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(connect_for_reading(&config))
        .unwrap_err();

    // Assert
    assert!(
        matches!(error, ReadError::Setup(RunError::Store(_))),
        "{error}"
    );
}

#[test]
fn read_scope_when_serialized_names_the_run_or_the_window() {
    // Act
    let run = serde_json::to_value(ReadScope::Run(run_id(1))).unwrap();
    let schema = serde_json::to_value(schemars::schema_for!(ReadScope)).unwrap();

    // Assert
    assert_eq!(run["run"], run_id(1).to_string());
    assert!(schema["oneOf"].is_array());
}
