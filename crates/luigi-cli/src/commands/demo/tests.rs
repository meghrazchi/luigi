//! Tests of `luigi demo` up to the database. The PostgreSQL run is in `tests/run/main.rs`.

use super::*;
use crate::{
    arguments::{DisplayArguments, OutputFormat},
    test_harness::{FailAfter, SharedBuffer, real_sources, with_context},
};

fn no_database(_name: &str) -> Option<String> {
    None
}

fn arguments() -> DemoArguments {
    DemoArguments {
        sources: real_sources(),
        display: DisplayArguments {
            format: OutputFormat::Table,
            time_zone: "UTC".parse().unwrap(),
        },
    }
}

#[test]
fn demo_selection_when_built_in_selects_three_scenarios_with_three_trials() {
    // Act
    let selection = demo_selection(&DEMO_SCENARIOS).unwrap();

    // Assert
    assert_eq!(selection.category.as_str(), DEMO_CATEGORY);
    let names: Vec<&str> = selection.scenarios.iter().map(ScenarioId::as_str).collect();
    assert_eq!(names, DEMO_SCENARIOS);
    assert_eq!(selection.trials, Some(DEMO_TRIALS));
    assert_eq!(DEMO_TRIALS.get(), 3);
}

#[test]
fn run_demo_when_no_database_is_configured_explains_how_to_set_one() {
    // Arrange
    let (mut out, mut err) = (Vec::new(), Vec::new());

    // Act
    let code = with_context(&no_database, &SharedBuffer::default(), |context| {
        run_demo(&arguments(), context, &mut out, &mut err).unwrap()
    });

    // Assert
    assert_eq!(code, CHECK_FAILED);
    assert!(
        String::from_utf8(err)
            .unwrap()
            .starts_with("error: no database is configured")
    );
}

#[test]
fn run_demo_of_when_the_scenario_list_is_invalid_reports_a_bug() {
    // Arrange
    let (mut out, mut err) = (Vec::new(), Vec::new());

    // Act
    let code = with_context(&no_database, &SharedBuffer::default(), |context| {
        run_demo_of(&["Not An Id"], &arguments(), context, &mut out, &mut err).unwrap()
    });
    let unwritable = with_context(&no_database, &SharedBuffer::default(), |context| {
        run_demo_of(
            &["Not An Id"],
            &arguments(),
            context,
            &mut Vec::new(),
            &mut FailAfter { remaining: 0 },
        )
    });

    // Assert
    assert_eq!(code, CHECK_FAILED);
    assert!(
        String::from_utf8(err)
            .unwrap()
            .contains("this is a Luigi bug")
    );
    assert!(unwritable.is_err());
}
