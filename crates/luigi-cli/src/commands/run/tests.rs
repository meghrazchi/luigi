//! Tests of `luigi run` up to the database. The runs against PostgreSQL are in
//! `tests/run/main.rs`.

use luigi_core::primitives::ids::CategoryId;
use luigi_test_support::sequential_id_source::SequentialIdSource;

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

fn parsed_arguments() -> RunArguments {
    RunArguments {
        category: Some(category()),
        plans: Vec::new(),
        scenarios: Vec::new(),
        trials: None,
        seed: None,
        parallel: crate::planning::DEFAULT_PARALLEL_ATTEMPTS,
        live: false,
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
        profile: LOOPBACK_PROFILE,
        is_demo: false,
    };
    let failing_start = |_ids: Arc<dyn IdSourcePort>| -> TargetStart {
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
fn load_sources_when_the_catalog_is_missing_points_at_catalog_dir() {
    // Arrange
    let sources = SourceArguments {
        catalog_dir: repository_root().join("no-such-catalog"),
        ..real_sources()
    };

    // Act
    let error = load_sources(&sources, &category()).unwrap_err();

    // Assert
    assert!(matches!(error, RunCommandError::Catalog(_)));
    assert!(error.to_string().contains("--catalog-dir"));
}

#[test]
fn load_sources_when_the_scenario_folder_is_missing_points_at_scenario_dir() {
    // Arrange
    let sources = SourceArguments {
        scenario_dir: repository_root().join("no-such-scenarios"),
        ..real_sources()
    };

    // Act
    let error = load_sources(&sources, &category()).unwrap_err();

    // Assert
    assert!(matches!(error, RunCommandError::Scenarios(_)));
    assert!(error.to_string().contains("--scenario-dir"));
}

#[test]
fn load_sources_when_a_manifest_is_invalid_lists_it_and_runs_nothing() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let plan_folder = folder.path().join("21-ai-ml-llm/14-system-prompt-leakage");
    std::fs::create_dir_all(&plan_folder).unwrap();
    std::fs::write(plan_folder.join("broken.toml"), "this is = not [valid").unwrap();
    let sources = SourceArguments {
        scenario_dir: folder.path().to_path_buf(),
        ..real_sources()
    };

    // Act
    let error = load_sources(&sources, &category()).unwrap_err();

    // Assert
    assert!(
        matches!(error, RunCommandError::InvalidScenarios { count: 1, .. }),
        "{error}"
    );
    assert!(error.to_string().contains("broken.toml"));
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
fn fresh_seed_when_ids_differ_gives_different_seeds() {
    // Arrange
    let ids = SequentialIdSource::new(1);

    // Act
    let first = fresh_seed(&ids);
    let second = fresh_seed(&ids);

    // Assert
    assert_ne!(first, second);
}

#[test]
fn cli_actor_when_user_is_set_or_blank_names_the_account() {
    // Arrange
    let alice = |name: &str| (name == "USER").then(|| "alice".to_owned());
    let blank = |name: &str| (name == "USER").then(|| "  ".to_owned());

    // Act and assert
    assert_eq!(
        cli_actor(&alice),
        AuditActor::CliUser {
            user: "alice".to_owned()
        }
    );
    assert_eq!(
        cli_actor(&blank),
        AuditActor::CliUser {
            user: UNKNOWN_USER.to_owned()
        }
    );
    assert_eq!(
        cli_actor(&no_database),
        AuditActor::CliUser {
            user: UNKNOWN_USER.to_owned()
        }
    );
}

#[test]
fn host_probe_when_asked_by_a_run_context_describes_this_host() {
    with_context(&no_database, &SharedBuffer::default(), |context| {
        assert_ne!((context.make_probe)(false).host_os(), "");
    });
}

#[test]
fn summary_state_when_the_summary_cannot_be_read_keeps_the_reason() {
    // Arrange
    let failed = Err(
        luigi_core::ports::stats_repository::StatsRepositoryError::Unavailable {
            reason: "timeout".to_owned(),
        },
    );

    // Act
    let state = summary_state(failed);

    // Assert
    assert_eq!(
        state,
        SummaryState::Unavailable(
            "stats repository unavailable: timeout; check the database and retry".to_owned()
        )
    );
}

#[test]
fn summary_state_when_the_summary_was_read_is_ready() {
    // Arrange
    let view = crate::output::summary::tests::regressed_view();

    // Act
    let state = summary_state(Ok(view.clone()));

    // Assert
    assert_eq!(state, SummaryState::Ready(Box::new(view)));
}
