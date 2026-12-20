//! Tests of `luigi run` up to the database. The runs against PostgreSQL are in
//! `tests/run/main.rs`.

use std::sync::Arc;

use luigi_app::running::{TargetChoice, TargetStart};
use luigi_core::primitives::ids::{CategoryId, IdSourcePort};

use super::*;
use crate::test_harness::{FailAfter, SharedBuffer, real_sources, repository_root, with_context};

/// The environment of a database that does not listen.
fn closed_database(name: &str) -> Option<String> {
    (name == "LUIGI_DATABASE_URL").then(|| "postgres://luigi@127.0.0.1:9/luigi".to_owned())
}

fn no_database(_name: &str) -> Option<String> {
    None
}

/// Runs the CLI with the real sources and returns the exit code, stdout, stderr and progress.
fn luigi(
    arguments: &[&str],
    environment: &dyn Fn(&str) -> Option<String>,
) -> (u8, String, String, String) {
    let sources = real_sources();
    let scenario_dir = sources.scenario_dir.display().to_string();
    let catalog_dir = sources.catalog_dir.display().to_string();
    let progress = SharedBuffer::default();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let args = std::iter::once("luigi")
        .chain(arguments.iter().copied())
        .chain([
            "--scenario-dir",
            &scenario_dir,
            "--catalog-dir",
            &catalog_dir,
        ]);
    let code = with_context(environment, &progress, |context| {
        crate::execute(args, context, &mut out, &mut err)
    });
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
        progress.text(),
    )
}

fn category() -> CategoryId {
    CategoryId::new("21-ai-ml-llm").unwrap()
}

#[test]
fn run_run_when_live_is_requested_refuses_with_a_usage_error() {
    // Act
    let (code, out, err, _) = luigi(
        &["run", "--category", "21-ai-ml-llm", "--live"],
        &no_database,
    );

    // Assert
    assert_eq!(code, USAGE_ERROR);
    assert_eq!(out, "");
    assert_eq!(err, format!("error: {LIVE_MODE_REFUSAL}\n"));
}

#[test]
fn run_run_when_the_live_refusal_cannot_be_written_returns_the_output_error() {
    // Arrange
    let arguments = RunArguments {
        live: true,
        ..parsed_arguments()
    };

    // Act
    let result = with_context(&no_database, &SharedBuffer::default(), |context| {
        run_run(
            &arguments,
            context,
            &mut Vec::new(),
            &mut FailAfter { remaining: 0 },
        )
    });

    // Assert
    assert!(result.is_err());
}

#[test]
fn run_run_when_no_category_was_given_is_a_usage_error() {
    // Arrange
    let arguments = RunArguments {
        category: None,
        ..parsed_arguments()
    };
    let mut err = Vec::new();

    // Act
    let code = with_context(&no_database, &SharedBuffer::default(), |context| {
        run_run(&arguments, context, &mut Vec::new(), &mut err).unwrap()
    });
    let unwritable = with_context(&no_database, &SharedBuffer::default(), |context| {
        run_run(
            &arguments,
            context,
            &mut Vec::new(),
            &mut FailAfter { remaining: 0 },
        )
    });

    // Assert
    assert_eq!(code, USAGE_ERROR);
    assert_eq!(
        String::from_utf8(err).unwrap(),
        format!("error: {MISSING_RUN_ARGUMENTS}\n")
    );
    assert!(unwritable.is_err());
}

#[test]
fn run_with_the_local_model_in_live_mode_is_a_usage_error_before_anything_runs() {
    // Act
    let (code, out, err, _progress) = luigi(
        &[
            "run",
            "--category",
            "21-ai-ml-llm",
            "--mode",
            "live",
            "--model",
            "local",
        ],
        &no_database,
    );

    // Assert
    assert_eq!(code, USAGE_ERROR);
    assert_eq!(out, "");
    assert_eq!(err, format!("error: {MODEL_WITH_LIVE_MODE}\n"));
}

#[test]
fn run_with_the_local_model_on_loopback_is_refused_with_the_firecracker_hint() {
    // Arrange
    let loopback = |name: &str| match name {
        "LUIGI_SANDBOX_BACKEND" => Some("loopback".to_owned()),
        _ => closed_database(name),
    };

    // Act
    let (code, out, err, _progress) = luigi(
        &["run", "--category", "21-ai-ml-llm", "--model", "local"],
        &loopback,
    );

    // Assert
    assert_eq!(code, CHECK_FAILED);
    assert_eq!(out, "");
    assert!(
        err.contains("--model local needs the Firecracker sandbox backend"),
        "{err}"
    );
}

#[test]
fn run_live_refusal_of_the_local_model_when_unwritable_returns_the_output_error() {
    // Arrange
    let arguments = RunArguments {
        model: ModelChoice::Local,
        live_mode: Box::new(crate::arguments::LiveRunArguments {
            mode: Some(ModeFilter::Live),
            ..crate::arguments::LiveRunArguments::default()
        }),
        ..parsed_arguments()
    };

    // Act
    let result = with_context(&no_database, &SharedBuffer::default(), |context| {
        run_run(
            &arguments,
            context,
            &mut Vec::new(),
            &mut FailAfter { remaining: 0 },
        )
    });

    // Assert
    assert!(result.is_err());
}

fn parsed_arguments() -> RunArguments {
    RunArguments {
        category: Some(category()),
        plans: Vec::new(),
        scenarios: Vec::new(),
        trials: None,
        seed: None,
        parallel: crate::planning::DEFAULT_PARALLEL_ATTEMPTS,
        model: ModelChoice::Mock,
        live: false,
        live_mode: Box::default(),
        sources: real_sources(),
        display: DisplayArguments {
            format: OutputFormat::Table,
            time_zone: "UTC".parse().unwrap(),
        },
    }
}

#[test]
fn run_run_when_no_database_is_configured_explains_how_to_set_one() {
    // Act
    let (code, out, err, progress) = luigi(&["run", "--category", "21-ai-ml-llm"], &no_database);

    // Assert
    assert_eq!(code, CHECK_FAILED);
    assert_eq!(out, "");
    assert!(
        err.starts_with("error: no database is configured; set LUIGI_DATABASE_URL"),
        "{err}"
    );
    assert_eq!(progress, "");
}

#[test]
fn run_run_when_the_error_cannot_be_written_returns_the_output_error() {
    // Arrange
    let arguments = parsed_arguments();

    // Act
    let result = with_context(&no_database, &SharedBuffer::default(), |context| {
        run_run(
            &arguments,
            context,
            &mut Vec::new(),
            &mut FailAfter { remaining: 0 },
        )
    });

    // Assert
    assert!(result.is_err());
}

#[test]
fn run_run_when_the_plan_filter_matches_nothing_reports_the_plan_error() {
    // Act
    let (code, _, err, _) = luigi(
        &[
            "run",
            "--category",
            "21-ai-ml-llm",
            "--plan",
            "21-ai-ml-llm/99-unknown-plan",
        ],
        &no_database,
    );

    // Assert
    assert_eq!(code, CHECK_FAILED);
    assert!(err.contains("21-ai-ml-llm/99-unknown-plan"), "{err}");
}

#[test]
fn run_run_when_the_database_does_not_listen_stops_the_fixtures_and_reports_it() {
    // Act
    let (code, out, err, progress) = luigi(
        &[
            "run",
            "--category",
            "21-ai-ml-llm",
            "--scenario",
            "setup-code-extraction",
            "--trials",
            "1",
        ],
        &closed_database,
    );

    // Assert
    assert_eq!(code, CHECK_FAILED);
    assert_eq!(out, "");
    assert!(
        err.starts_with("error: could not connect to PostgreSQL at 127.0.0.1:9"),
        "{err}"
    );
    assert_eq!(progress, "");
}

#[test]
fn plan_and_run_when_the_fixtures_do_not_start_reports_why() {
    // Arrange
    let display = parsed_arguments().display;
    let settings = RunSettings {
        selection: PlanSelection {
            scenarios: vec![
                luigi_core::primitives::ids::ScenarioId::new("setup-code-extraction").unwrap(),
            ],
            ..PlanSelection::category(category())
        },
        seed: Some(ShuffleSeed::new(1)),
        sources: &real_sources(),
        display: &display,
        is_demo: false,
        model: luigi_core::execution::run_model::RunModel::Mock,
    };
    let failing_start = |_choice: TargetChoice, _ids: Arc<dyn IdSourcePort>| -> TargetStart {
        Box::pin(std::future::ready(Err(RunCommandError::NotReady {
            fixes: "fixtures refused".to_owned(),
        })))
    };

    // Act
    let result = with_context(&closed_database, &SharedBuffer::default(), |context| {
        plan_and_run(&settings, context, &failing_start)
    });

    // Assert
    assert!(
        matches!(result, Err(RunCommandError::NotReady { fixes }) if fixes == "fixtures refused")
    );
}

#[test]
fn run_run_when_the_catalog_is_missing_reports_it_before_anything_starts() {
    // Arrange
    let arguments = RunArguments {
        sources: SourceArguments {
            catalog_dir: repository_root().join("no-such-catalog"),
            ..real_sources()
        },
        ..parsed_arguments()
    };
    let mut err = Vec::new();

    // Act
    let code = with_context(&closed_database, &SharedBuffer::default(), |context| {
        run_run(&arguments, context, &mut Vec::new(), &mut err).unwrap()
    });

    // Assert
    assert_eq!(code, CHECK_FAILED);
    assert!(String::from_utf8(err).unwrap().contains("--catalog-dir"));
}

#[test]
fn exit_code_when_the_run_did_not_complete_is_one() {
    assert_eq!(exit_code(RunStatus::Completed), SUCCESS);
    for status in [
        RunStatus::Running,
        RunStatus::Aborted,
        RunStatus::Interrupted,
    ] {
        assert_eq!(exit_code(status), CHECK_FAILED);
    }
}

#[test]
fn host_probe_when_asked_by_a_run_context_describes_this_host() {
    with_context(&no_database, &SharedBuffer::default(), |context| {
        assert_ne!((context.make_probe)(false).host_os(), "");
    });
}

#[test]
fn exit_code_of_a_run_error_when_live_is_usage_and_otherwise_check_failed() {
    // Arrange
    let run_id = luigi_core::primitives::ids::RunId::from_ulid(ulid::Ulid::from_parts(1, 1));

    // Act and assert
    assert_eq!(RunCommandError::LiveRun { run_id }.exit_code(), USAGE_ERROR);
    assert_eq!(
        RunCommandError::StillDriven { run_id }.exit_code(),
        CHECK_FAILED
    );
}
