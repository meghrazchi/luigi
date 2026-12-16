//! Tests of the dashboard aggregates on the stored runs of `test_events`.

use luigi_core::{
    execution::mode::ExecutionMode,
    plans::standards::OwaspLlmCategory,
    stats::aggregate::{CoverageStatus, GroupKey},
};

use super::*;
use crate::{
    test_events::{FailingCall, LIVE_RUN, SECOND_RUN, stored_runs, stored_runs_with_live},
    test_facts::run_id,
};

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

fn of_run(run: u64) -> AggregateInput {
    AggregateInput {
        scope: ReadScope::Run(run_id(run)),
        filter: AttemptFilter::default(),
    }
}

fn whole_day() -> AggregateInput {
    AggregateInput {
        scope: ReadScope::Window {
            since: "2026-12-14T00:00:00Z".parse().unwrap(),
            until: None,
        },
        filter: AttemptFilter::default(),
    }
}

#[test]
fn get_asr_matrix_when_a_run_is_read_has_one_row_per_target_with_owasp_cells() {
    // Act
    let matrix = block_on(GetAsrMatrix::run(&stored_runs(), of_run(SECOND_RUN))).unwrap();

    // Assert
    assert_eq!(matrix.runs, [run_id(SECOND_RUN)]);
    assert_eq!(matrix.rows.len(), 1);
    let row = &matrix.rows[0];
    assert_eq!(row.target_id.as_str(), "fixture-chatbot");
    assert_eq!(row.cells.len(), 1);
    assert_eq!(
        row.cells[0].key,
        GroupKey::OwaspLlm(OwaspLlmCategory::Llm01)
    );
    assert_eq!(row.cells[0].split.overall.counts.failed, 2);
}

#[test]
fn get_asr_matrix_when_a_window_is_read_without_a_mode_reads_sandbox_runs_only() {
    // Act
    let sandbox = block_on(GetAsrMatrix::run(&stored_runs_with_live(), whole_day())).unwrap();
    let live = block_on(GetAsrMatrix::run(
        &stored_runs_with_live(),
        AggregateInput {
            filter: AttemptFilter {
                execution_mode: Some(ExecutionMode::Live),
                ..AttemptFilter::default()
            },
            ..whole_day()
        },
    ))
    .unwrap();

    // Assert
    assert_eq!(sandbox.filter.execution_mode, Some(ExecutionMode::Sandbox));
    assert_eq!(sandbox.runs.len(), 2);
    assert_eq!(live.runs, [run_id(LIVE_RUN)]);
}

#[test]
fn get_top_techniques_when_asked_ranks_the_failing_techniques_and_checks_the_limit() {
    // Act
    let top = block_on(GetTopTechniques::run(
        &stored_runs(),
        TopTechniquesInput {
            aggregate: of_run(SECOND_RUN),
            limit: 5,
        },
    ))
    .unwrap();
    let too_many = block_on(GetTopTechniques::run(
        &stored_runs(),
        TopTechniquesInput {
            aggregate: of_run(SECOND_RUN),
            limit: 101,
        },
    ));

    // Assert
    assert_eq!(top.techniques.len(), 1);
    assert_eq!(top.techniques[0].key.label(), "instruction-override");
    assert_eq!(top.runs, [run_id(SECOND_RUN)]);
    assert!(matches!(
        too_many,
        Err(ReadError::PageTooLarge {
            limit: 101,
            max: 100
        })
    ));
}

#[test]
fn get_coverage_when_a_run_is_read_marks_llm01_failing_and_the_rest_not_covered() {
    // Act
    let view = block_on(GetCoverage::run(&stored_runs(), of_run(SECOND_RUN))).unwrap();

    // Assert
    let statuses: Vec<CoverageStatus> = view
        .coverage
        .owasp_llm
        .iter()
        .map(|item| item.status)
        .collect();
    assert_eq!(statuses[0], CoverageStatus::Failing);
    assert!(
        statuses[1..]
            .iter()
            .all(|status| *status == CoverageStatus::NotCovered)
    );
    assert_eq!(view.coverage.atlas.len(), 1);
}

#[test]
fn aggregates_when_the_read_fails_return_the_error() {
    // Arrange: the in-memory store, so the type of the passing reads also fails once.
    let failing = || {
        let repository = stored_runs();
        repository.fail_next_calls(1);
        repository
    };

    // Act
    let matrix = block_on(GetAsrMatrix::run(&failing(), of_run(SECOND_RUN)));
    let top = block_on(GetTopTechniques::run(
        &failing(),
        TopTechniquesInput {
            aggregate: of_run(SECOND_RUN),
            limit: 1,
        },
    ));
    let coverage = block_on(GetCoverage::run(&failing(), of_run(SECOND_RUN)));
    let matrix_of_failing_call =
        block_on(GetAsrMatrix::run(&FailingCall::new(1), of_run(SECOND_RUN)));

    // Assert
    assert!(matrix.unwrap_err().to_string().contains("unavailable"));
    assert!(top.unwrap_err().to_string().contains("unavailable"));
    assert!(coverage.unwrap_err().to_string().contains("unavailable"));
    assert!(matrix_of_failing_call.is_err());
}
