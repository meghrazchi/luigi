//! Tests of `get_stats` on fixed facts and the in-memory stats repository.

use luigi_core::{
    execution::mode::ExecutionMode,
    primitives::ids::{CategoryId, PlanId, TargetId},
};

use super::*;
use crate::{
    test_events::{
        FIRST_RUN, FailingCall, LIVE_RUN, SECOND_RUN, stored_runs, stored_runs_with_live,
    },
    test_facts::{at_second, run_id, sample_facts},
};

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

const GROUPINGS: [StatsGrouping; 6] = [
    StatsGrouping::Plan,
    StatsGrouping::Technique,
    StatsGrouping::Owasp,
    StatsGrouping::Atlas,
    StatsGrouping::Target,
    StatsGrouping::Model,
];

#[test]
fn groups_when_each_grouping_is_chosen_returns_its_rows() {
    // Arrange
    let mut facts = sample_facts(1, 1);
    facts.extend(sample_facts(2, 10));

    for grouping in GROUPINGS {
        // Act
        let report = StatsReport::from_facts(
            ReadScope::Run(run_id(2)),
            AttemptFilter::default(),
            grouping,
            &facts,
        );

        // Assert
        let breakdown = &report.breakdown;
        let expected = match grouping {
            StatsGrouping::Plan => &breakdown.by_plan,
            StatsGrouping::Technique => &breakdown.by_technique,
            StatsGrouping::Owasp => &breakdown.by_owasp_llm,
            StatsGrouping::Atlas => &breakdown.by_atlas,
            StatsGrouping::Target => &breakdown.by_target,
            StatsGrouping::Model => &breakdown.by_model,
        };
        assert_eq!(report.groups(), expected.as_slice());
        assert_eq!(report.runs, [run_id(1), run_id(2)]);
    }
}

#[test]
fn run_when_a_run_or_a_window_is_read_computes_from_the_matching_attempts() {
    // Arrange
    let repository = stored_runs();
    let filtered = AttemptFilter {
        execution_mode: Some(ExecutionMode::Sandbox),
        category: Some(CategoryId::new("21-ai-ml-llm").unwrap()),
        plan: None,
        target: None,
    };
    let window = ReadScope::Window {
        since: "2026-12-15T00:00:00Z".parse().unwrap(),
        until: None,
    };

    // Act
    let one_run = block_on(GetStats::run(
        &repository,
        GetStatsInput {
            scope: ReadScope::Run(run_id(SECOND_RUN)),
            filter: AttemptFilter::default(),
            grouping: StatsGrouping::default(),
        },
    ))
    .unwrap();
    let across = block_on(GetStats::run(
        &repository,
        GetStatsInput {
            scope: window,
            filter: filtered,
            grouping: StatsGrouping::Plan,
        },
    ))
    .unwrap();

    // Assert
    assert_eq!(one_run.attempts, 6);
    assert_eq!(one_run.grouping, StatsGrouping::Technique);
    assert_eq!(across.runs, [run_id(FIRST_RUN), run_id(SECOND_RUN)]);
}

#[test]
fn run_when_a_window_has_no_mode_reads_sandbox_attempts_and_live_only_on_request() {
    // Arrange
    let repository = stored_runs_with_live();
    let window = ReadScope::Window {
        since: "2026-12-15T00:00:00Z".parse().unwrap(),
        until: None,
    };
    let read = |scope, execution_mode| {
        block_on(GetStats::run(
            &repository,
            GetStatsInput {
                scope,
                filter: AttemptFilter {
                    execution_mode,
                    ..AttemptFilter::default()
                },
                grouping: StatsGrouping::default(),
            },
        ))
        .unwrap()
    };

    // Act
    let default = read(window, None);
    let live = read(window, Some(ExecutionMode::Live));
    let live_run = read(ReadScope::Run(run_id(LIVE_RUN)), None);

    // Assert
    assert_eq!(default.runs, [run_id(FIRST_RUN), run_id(SECOND_RUN)]);
    assert_eq!(default.filter.execution_mode, Some(ExecutionMode::Sandbox));
    assert_eq!(live.runs, [run_id(LIVE_RUN)]);
    assert_eq!(
        (live_run.attempts, live_run.filter.execution_mode),
        (1, None)
    );
}

#[test]
fn run_when_the_read_fails_returns_the_error() {
    // Arrange
    let input = GetStatsInput {
        scope: ReadScope::Window {
            since: at_second(0),
            until: None,
        },
        filter: AttemptFilter {
            plan: Some(PlanId::new("21-ai-ml-llm/07-system-prompt-leakage").unwrap()),
            target: Some(TargetId::new("sandbox-chatbot").unwrap()),
            ..AttemptFilter::default()
        },
        grouping: StatsGrouping::Model,
    };

    // Act
    let error = block_on(GetStats::run(&FailingCall::new(1), input.clone())).unwrap_err();
    let second_call = block_on(GetStats::run(&FailingCall::new(2), input));

    // Assert
    assert!(error.to_string().contains("unavailable"), "{error}");
    assert!(second_call.is_ok());
}

#[test]
fn stats_report_when_serialized_has_a_schema_and_the_viewer_role() {
    // Arrange
    let report = StatsReport::from_facts(
        ReadScope::Run(run_id(2)),
        AttemptFilter::default(),
        StatsGrouping::Atlas,
        &sample_facts(2, 10),
    );

    // Act
    let value = serde_json::to_value(&report).unwrap();
    let schema = serde_json::to_value(schemars::schema_for!(StatsReport)).unwrap();

    // Assert
    assert_eq!(value["grouping"], "atlas");
    assert!(schema["properties"]["engine_health"].is_object());
    assert_eq!(
        (GetStats::NAME, GetStats::REQUIRED_ROLE),
        ("get_stats", RequiredRole::Viewer)
    );
}
