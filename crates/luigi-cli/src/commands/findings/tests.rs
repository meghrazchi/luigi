//! Tests of `luigi findings`: snapshots from fixed facts, and the reads on the in-memory stats
//! repository. The PostgreSQL path is in `tests/stats/main.rs`.

use luigi_core::{
    execution::{mode::ExecutionMode, outcome::Outcome},
    plans::severity::Severity,
    ports::stats_repository::StatsRepositoryPort,
    primitives::ids::PlanId,
    stats::facts::AttemptFact,
};
use luigi_test_support::attempt_facts::AttemptFactBuilder;

use super::*;
use crate::{
    test_events::{SECOND_RUN, TRANSCRIPT_ATTEMPT, stored_runs},
    test_facts::{at_second, attempt_id, berlin, run_id, sample_facts},
    test_harness::{assert_fails_at_every_offset, block_on, luigi_without_database},
};

/// Run 2 of the sample, plus a live attempt and an attack without a technique.
fn facts() -> Vec<AttemptFact> {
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
    let mut untagged = AttemptFactBuilder::adversarial("unused")
        .unwrap()
        .attempt_id(attempt_id(2, 901))
        .run(run_id(2))
        .failed()
        .build();
    untagged.technique_id = None;
    facts.push(untagged);
    facts
}

fn view() -> FindingsView {
    FindingsView {
        scope: ReadScope::Run(run_id(2)),
        findings: findings_of(&facts()),
        open_findings: 3,
    }
}

fn rendered(view: &FindingsView, format: OutputFormat) -> String {
    let mut out = Vec::new();
    render_findings(view, &berlin(), format, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn render_findings_when_attacks_got_through_as_a_table_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(&view(), OutputFormat::Table));
}

#[test]
fn render_findings_when_attacks_got_through_as_json_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(&view(), OutputFormat::Json));
}

#[test]
fn render_findings_when_nothing_got_through_says_so() {
    // Arrange
    let empty = FindingsView {
        scope: ReadScope::Window {
            since: at_second(0),
            until: Some(at_second(60)),
        },
        findings: Vec::new(),
        open_findings: 0,
    };

    // Act
    let table = rendered(&empty, OutputFormat::Table);

    // Assert
    assert!(table.contains("Nothing to show: every decided attack was stopped"));
    assert!(table.contains("attempts scheduled from 2026-12-15 11:00:00 +01:00 (Europe/Berlin)"));
}

#[test]
fn render_findings_when_a_fixed_finding_got_through_again_says_seen_again() {
    // Arrange
    let mut seen_view = view();
    let first = seen_view.findings.first_mut().unwrap();
    first.triage_state = luigi_core::results::triage::TriageState::Fixed;
    first.seen_again = Some(luigi_core::results::triage::SeenAgain {
        marked: luigi_core::results::triage::TriageState::Fixed,
        since: at_second(10),
        latest_failure_at: at_second(20),
    });

    // Act
    let table = rendered(&seen_view, OutputFormat::Table);
    let json: serde_json::Value =
        serde_json::from_str(&rendered(&seen_view, OutputFormat::Json)).unwrap();

    // Assert
    assert!(
        table.contains("Triage: fixed\n  Seen again since"),
        "{table}"
    );
    assert_eq!(json["findings"][0]["seen_again"]["marked"], "fixed");
    assert_fails_at_every_offset(|out| {
        render_findings(&seen_view, &berlin(), OutputFormat::Table, out)
    });
}

#[test]
fn render_findings_when_the_output_breaks_anywhere_returns_an_error() {
    // Arrange
    let view = view();

    // Act and assert
    for format in [OutputFormat::Table, OutputFormat::Json] {
        assert_fails_at_every_offset(|out| render_findings(&view, &berlin(), format, out));
    }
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
    let facts = [
        finding("21-ai-ml-llm/02-b", "bbb"),
        finding("21-ai-ml-llm/01-a", "bbb"),
        finding("21-ai-ml-llm/01-a", "aaa"),
        AttemptFactBuilder::adversarial("held")
            .unwrap()
            .held()
            .build(),
    ];

    // Act
    let findings = findings_of(&facts);

    // Assert
    let order: Vec<(String, &str)> = findings
        .iter()
        .map(|finding| (finding.plan_id.to_string(), technique_label(finding)))
        .collect();
    assert_eq!(
        order,
        [
            ("21-ai-ml-llm/01-a".to_owned(), "aaa"),
            ("21-ai-ml-llm/01-a".to_owned(), "bbb"),
            ("21-ai-ml-llm/02-b".to_owned(), "bbb"),
        ]
    );
}

#[test]
fn findings_of_when_read_from_a_stored_run_names_the_failing_attempt() {
    // Act
    let facts = block_on(stored_runs().load_attempt_facts(run_id(SECOND_RUN))).unwrap();
    let findings = findings_of(&facts);

    // Assert
    assert_eq!(findings.len(), 1);
    assert!(
        findings[0]
            .failed_attempt_ids
            .contains(&attempt_id(SECOND_RUN, TRANSCRIPT_ATTEMPT))
    );
    assert_eq!(findings[0].attempt_ids.len(), 4);
}

#[test]
fn run_findings_when_no_database_or_a_bad_window_explains_what_to_do() {
    // Act
    let (no_database, _, database_error) = luigi_without_database(&["findings"]);
    let (bad_window, _, window_error) =
        luigi_without_database(&["findings", "--until", "99999999d"]);

    // Assert
    assert_eq!(no_database, 1);
    assert!(database_error.starts_with("error: no database is configured"));
    assert_eq!(bad_window, 1);
    assert!(window_error.contains("use a shorter age"));
}
