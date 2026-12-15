//! Tests of `luigi stats`: snapshots from fixed facts, and the reads on the in-memory stats
//! repository. The PostgreSQL path is in `tests/stats/main.rs`.

use clap::ValueEnum;
use luigi_core::{
    execution::mode::ExecutionMode,
    primitives::ids::{CategoryId, PlanId, TargetId, VariantId},
};
use luigi_test_support::attempt_facts::AttemptFactBuilder;

use super::*;
use crate::{
    commands::reading::load_scoped_facts,
    test_events::{FailingCall, stored_runs},
    test_facts::{at_second, berlin, run_id, sample_facts},
    test_harness::{assert_fails_at_every_offset, block_on, luigi_without_database},
};

fn two_runs() -> Vec<AttemptFact> {
    let mut facts = sample_facts(1, 1);
    facts.extend(sample_facts(2, 10));
    facts
}

fn window_report(grouping: Grouping) -> StatsReport {
    let filter = StatsFilter {
        execution_mode: Some(ExecutionMode::Sandbox),
        category: Some(CategoryId::new("21-ai-ml-llm").unwrap()),
        plan: None,
        target: Some(TargetId::new("sandbox-chatbot").unwrap()),
        ..StatsFilter::default()
    };
    let scope = ReadScope::Window {
        since: at_second(0),
        until: Some(at_second(3_600)),
    };
    StatsReport::from_facts(scope, filter, grouping, &two_runs())
}

fn run_report() -> StatsReport {
    let filter = StatsFilter {
        plan: Some(PlanId::new("21-ai-ml-llm/07-system-prompt-leakage").unwrap()),
        ..StatsFilter::default()
    };
    StatsReport::from_facts(
        ReadScope::Run(run_id(2)),
        filter,
        Grouping::Plan,
        &sample_facts(2, 10),
    )
}

fn rendered(report: &StatsReport, format: OutputFormat) -> String {
    let mut out = Vec::new();
    render_stats(report, &berlin(), format, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn render_stats_when_a_window_is_read_as_a_table_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(
        &window_report(Grouping::Technique),
        OutputFormat::Table
    ));
}

#[test]
fn render_stats_when_a_window_is_read_as_json_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(
        &window_report(Grouping::Technique),
        OutputFormat::Json
    ));
}

#[test]
fn render_stats_when_a_run_is_read_as_a_table_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(&run_report(), OutputFormat::Table));
}

#[test]
fn render_stats_when_a_run_is_read_as_json_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(&run_report(), OutputFormat::Json));
}

#[test]
fn render_stats_when_each_grouping_is_chosen_names_it_in_both_formats() {
    for grouping in Grouping::value_variants() {
        // Arrange
        let report = window_report(*grouping);

        // Act
        let table = rendered(&report, OutputFormat::Table);
        let json: serde_json::Value =
            serde_json::from_str(&rendered(&report, OutputFormat::Json)).unwrap();

        // Assert
        assert!(table.contains(&format!("Attack success by {}:", grouping_name(*grouping))));
        assert_eq!(json["grouping"], grouping_slug(*grouping));
        assert_eq!(
            json["groups"].as_array().map(Vec::len),
            Some(report.groups().len())
        );
    }
}

#[test]
fn render_stats_when_nothing_was_read_says_no_attack_was_decided() {
    // Arrange
    let report = StatsReport::from_facts(
        ReadScope::Window {
            since: at_second(0),
            until: None,
        },
        StatsFilter::default(),
        Grouping::Technique,
        &[],
    );

    // Act
    let table = rendered(&report, OutputFormat::Table);

    // Assert
    assert!(
        table.contains("  None: no attack attempt was decided."),
        "{table}"
    );
    assert!(table.contains("until now"));
}

#[test]
fn render_stats_when_many_variants_are_unstable_lists_the_first_ten() {
    // Arrange
    let mut facts = Vec::new();
    for variant in 0..=UNSTABLE_SHOWN {
        let builder = AttemptFactBuilder::adversarial("override")
            .unwrap()
            .variant(VariantId::new(format!("variant-{variant:02}")).unwrap());
        facts.push(builder.clone().failed().build());
        facts.push(builder.held().build());
    }
    let report = StatsReport::from_facts(
        ReadScope::Run(run_id(1)),
        StatsFilter::default(),
        Grouping::Technique,
        &facts,
    );

    // Act
    let table = rendered(&report, OutputFormat::Table);

    // Assert
    assert!(table.contains("Unstable variants: 11"));
    assert!(table.contains("  and 1 more (all of them with --format json)"));
}

#[test]
fn render_stats_when_the_output_breaks_anywhere_returns_an_error() {
    // Arrange
    let report = run_report();

    // Act and assert
    for format in [OutputFormat::Table, OutputFormat::Json] {
        assert_fails_at_every_offset(|out| render_stats(&report, &berlin(), format, out));
    }
}

#[test]
fn load_scoped_facts_when_the_window_read_fails_or_works_returns_its_result() {
    // Arrange
    let scope = ReadScope::Window {
        since: at_second(0)
            .checked_add(jiff::SignedDuration::from_hours(-24))
            .unwrap(),
        until: None,
    };

    // Act
    let failed = block_on(load_scoped_facts(
        &FailingCall::new(1),
        scope,
        StatsFilter::default(),
    ));
    let worked = block_on(load_scoped_facts(
        &FailingCall::new(9),
        scope,
        StatsFilter::default(),
    ));

    // Assert
    assert!(failed.is_err());
    assert_eq!(worked.unwrap().len(), 9);
    assert_eq!(
        block_on(load_scoped_facts(
            &stored_runs(),
            scope,
            StatsFilter::default()
        ))
        .unwrap()
        .len(),
        9
    );
}

#[test]
fn run_stats_when_no_database_or_a_bad_window_is_given_explains_what_to_do() {
    // Act
    let (no_database, _, database_error) = luigi_without_database(&["stats", "--since", "7d"]);
    let (bad_window, out, window_error) =
        luigi_without_database(&["stats", "--since", "99999999d"]);

    // Assert
    assert_eq!(no_database, 1);
    assert!(database_error.starts_with("error: no database is configured"));
    assert_eq!(bad_window, 1);
    assert_eq!(out, "");
    assert!(window_error.contains("use a shorter age"), "{window_error}");
}

#[test]
fn run_stats_when_run_and_since_are_both_given_is_a_usage_error() {
    // Act
    let (code, _, err) = luigi_without_database(&[
        "stats",
        "--run",
        "01J0000000000000000000000R",
        "--since",
        "1d",
    ]);

    // Assert
    assert_eq!(code, 2);
    assert!(err.contains("cannot be used with"), "{err}");
}

#[test]
fn render_stats_when_every_attack_was_stopped_marks_the_category_verified() {
    // Arrange
    let facts = AttemptFactBuilder::adversarial("override")
        .unwrap()
        .owasp(&[luigi_core::plans::standards::OwaspLlmCategory::Llm02])
        .held()
        .repeat(2);
    let report = StatsReport::from_facts(
        ReadScope::Run(run_id(1)),
        StatsFilter::default(),
        Grouping::Owasp,
        &facts,
    );

    // Act
    let table = rendered(&report, OutputFormat::Table);

    // Assert
    assert!(
        table.contains("verified: every attack was stopped"),
        "{table}"
    );
}
