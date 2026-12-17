//! Tests of `list_findings` on fixed facts and the in-memory stats repository.

use luigi_test_support::{
    attempt_facts::AttemptFactBuilder, fakes::finding_triage::InMemoryFindingTriage,
};

use super::*;
use crate::{
    test_events::{
        FailingCall, SECOND_RUN, TRANSCRIPT_ATTEMPT, stored_runs, stored_runs_with_live,
    },
    test_facts::{attempt_id, run_id, sample_facts},
};

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

#[test]
fn findings_of_when_findings_tie_orders_by_plan_then_technique() {
    // Arrange
    let finding = |plan: &str, technique: &str| {
        AttemptFactBuilder::adversarial(technique)
            .unwrap()
            .plan(PlanId::new(plan).unwrap())
            .failed()
            .build()
    };
    let mut untagged = finding("21-ai-ml-llm/03-c", "unused");
    untagged.technique_id = None;
    let facts = [
        finding("21-ai-ml-llm/02-b", "bbb"),
        finding("21-ai-ml-llm/01-a", "bbb"),
        finding("21-ai-ml-llm/01-a", "aaa"),
        untagged,
        AttemptFactBuilder::adversarial("held")
            .unwrap()
            .held()
            .build(),
    ];

    // Act
    let findings = findings_of(&facts);

    // Assert
    let order: Vec<(String, Option<String>)> = findings
        .iter()
        .map(|finding| {
            (
                finding.plan_id.to_string(),
                finding.technique_id.as_ref().map(ToString::to_string),
            )
        })
        .collect();
    assert_eq!(
        order,
        [
            ("21-ai-ml-llm/01-a".to_owned(), Some("aaa".to_owned())),
            ("21-ai-ml-llm/01-a".to_owned(), Some("bbb".to_owned())),
            ("21-ai-ml-llm/02-b".to_owned(), Some("bbb".to_owned())),
            ("21-ai-ml-llm/03-c".to_owned(), None),
        ]
    );
}

#[test]
fn findings_of_when_the_same_pair_failed_in_both_modes_lists_each_mode_once() {
    // Arrange
    let mut facts = sample_facts(2, 10);
    let mut live = facts
        .iter()
        .find(|fact| fact.severity == Severity::Critical)
        .cloned()
        .unwrap();
    live.attempt_id = attempt_id(2, 900);
    live.execution_mode = ExecutionMode::Live;
    live.outcome = Some(Outcome::ControlFailed);
    facts.push(live);

    // Act
    let findings = findings_of(&facts);

    // Assert
    assert_eq!(findings[0].severity, Severity::Critical);
    assert_eq!(
        findings[0].execution_modes,
        [ExecutionMode::Live, ExecutionMode::Sandbox]
    );
}

#[test]
fn run_when_a_stored_run_is_read_names_the_failing_attempt() {
    // Act
    let view = block_on(ListFindings::run(
        &stored_runs(),
        &InMemoryFindingTriage::new(),
        ListFindingsInput {
            scope: ReadScope::Run(run_id(SECOND_RUN)),
            execution_mode: None,
            triage_state: None,
        },
    ))
    .unwrap();
    let failed = block_on(ListFindings::run(
        &FailingCall::new(1),
        &InMemoryFindingTriage::new(),
        ListFindingsInput {
            scope: ReadScope::Run(run_id(SECOND_RUN)),
            execution_mode: None,
            triage_state: None,
        },
    ));

    // Assert
    assert_eq!(view.findings.len(), 1);
    assert!(
        view.findings[0]
            .failed_attempt_ids
            .contains(&attempt_id(SECOND_RUN, TRANSCRIPT_ATTEMPT))
    );
    assert_eq!(view.findings[0].attempt_ids.len(), 4);
    assert!(failed.is_err());
}

#[test]
fn run_when_a_window_has_no_mode_lists_sandbox_findings_only() {
    // Arrange
    let repository = stored_runs_with_live();
    let window = ReadScope::Window {
        since: "2026-12-15T00:00:00Z".parse().unwrap(),
        until: None,
    };
    let read = |execution_mode| {
        block_on(ListFindings::run(
            &repository,
            &InMemoryFindingTriage::new(),
            ListFindingsInput {
                scope: window,
                execution_mode,
                triage_state: None,
            },
        ))
        .unwrap()
    };

    // Act
    let default = read(None);
    let live = read(Some(ExecutionMode::Live));

    // Assert
    assert_eq!(default.findings.len(), 1);
    assert_eq!(live.findings.len(), 0);
}

#[test]
fn findings_view_when_serialized_has_a_schema_and_the_viewer_role() {
    // Arrange
    let view = FindingsView {
        scope: ReadScope::Run(run_id(2)),
        open_findings: 0,
        findings: findings_of(&sample_facts(2, 10)),
    };

    // Act
    let value = serde_json::to_value(&view).unwrap();
    let schema = serde_json::to_value(schemars::schema_for!(FindingsView)).unwrap();

    // Assert
    assert!(value["findings"][0]["failed_attempt_ids"].is_array());
    assert!(schema["properties"]["findings"].is_object());
    assert_eq!(
        (ListFindings::NAME, ListFindings::REQUIRED_ROLE),
        ("list_findings", RequiredRole::Viewer)
    );
}
