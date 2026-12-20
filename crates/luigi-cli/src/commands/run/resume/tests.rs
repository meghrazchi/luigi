//! Tests of `luigi run resume` up to the database. The use case's own tests are in
//! `luigi-app`; the runs against PostgreSQL are in `tests/run/resume.rs`.

use std::sync::Arc;

use clap::Parser;
use luigi_app::{
    planning::resume::RebuildError,
    progress::RunTally,
    running::{TargetChoice, TargetStart, session::RunAnnouncement},
};
use luigi_core::{
    execution::{
        events::{payload::RunEventPayload, sequencer::RunEventSequencer},
        run::RunStatus,
        sandbox_backend::SandboxBackend,
    },
    primitives::ids::{CategoryId, EventId, IdSourcePort, RunId},
};
use luigi_engine::plan::RunPlan;

use super::*;
use crate::{
    arguments::{CliArguments, Command, DisplayArguments, OutputFormat, RunAction, RunCommand},
    commands::{
        CHECK_FAILED,
        run::{RunErrorExitCode, run_run_command},
    },
    progress::announcement_text,
    test_harness::{FailAfter, SharedBuffer, real_sources, small_plan, with_context},
};

fn run_id() -> RunId {
    small_plan("setup-code-extraction", 1).start.run_id
}

/// The line written once the resumed run can be aborted.
fn announcement(run_id: RunId, tally: &RunTally) -> String {
    announcement_text(
        &RunAnnouncement::Resumed {
            run_id,
            counts: tally.resume_counts(),
        },
        SandboxBackend::Loopback.isolation_label(),
    )
}

#[test]
fn announcement_when_attempts_finished_and_did_not_names_both_counts() {
    // Arrange
    let RunPlan { start, matrix, .. } = small_plan("setup-code-extraction", 2);
    let mut sequencer = RunEventSequencer::new(start.run_id);
    let mut seal = |attempt: u128, payload| {
        sequencer
            .seal(
                EventId::from_ulid(ulid::Ulid::from_parts(6, attempt)),
                Some(luigi_core::primitives::ids::AttemptId::from_ulid(
                    ulid::Ulid::from_parts(8, attempt),
                )),
                start.started_at,
                payload,
            )
            .unwrap()
    };
    let mut stored = Vec::new();
    for (attempt, coordinates) in (1_u128..).zip(matrix.into_cells()) {
        stored.push(seal(
            attempt,
            RunEventPayload::AttemptScheduled {
                coordinates,
                attempt_number: std::num::NonZeroU32::MIN,
                retry_of: None,
            },
        ));
    }
    stored.push(seal(
        1,
        RunEventPayload::AttemptFinished {
            outcome: luigi_core::execution::outcome::Outcome::ControlHeld,
            duration: luigi_core::execution::events::payload::Milliseconds::new(5),
            usage: None,
        },
    ));
    let tally = RunTally::default();
    tally.record(&stored);

    // Act
    let text = announcement(run_id(), &tally);

    // Assert
    assert!(stored.len() > 2);
    insta::assert_snapshot!(text);
}

#[test]
fn run_command_error_when_resume_is_refused_says_what_to_do_next() {
    // Arrange
    let run_id = run_id();
    let errors = [
        RunCommandError::StillDriven { run_id },
        RunCommandError::UnknownRun { run_id },
        RunCommandError::LiveRun { run_id },
        RunCommandError::RunFinished {
            run_id,
            status: RunStatus::Completed,
        },
        RunCommandError::RunFinished {
            run_id,
            status: RunStatus::Aborted,
        },
        RunCommandError::Rebuild {
            run_id,
            source: Box::new(RebuildError::ScenariosChanged {
                category: CategoryId::new("21-ai-ml-llm").unwrap(),
                missing: vec![luigi_core::primitives::ids::ScenarioId::new("deleted").unwrap()],
                changed: vec![
                    luigi_core::primitives::ids::ScenarioId::new("setup-code-extraction").unwrap(),
                ],
            }),
        },
    ];

    // Act
    let text: Vec<String> = errors
        .iter()
        .map(|error| format!("[exit {}] {error}", error.exit_code()))
        .collect();

    // Assert
    insta::assert_snapshot!(text.join("\n\n"));
}

#[test]
fn run_resume_when_no_database_is_configured_or_listens_reports_it() {
    // Arrange
    let environments: [&Environment; 2] = [&no_database, &closed_database];

    // Act
    let outcomes: Vec<(u8, String)> = environments
        .into_iter()
        .map(|environment| {
            let mut err = Vec::new();
            let code = with_context(environment, &SharedBuffer::default(), |context| {
                run_resume(&resume_arguments(), context, &mut Vec::new(), &mut err).unwrap()
            });
            (code, String::from_utf8(err).unwrap())
        })
        .collect();

    // Assert
    assert_eq!(outcomes[0].0, CHECK_FAILED);
    assert!(
        outcomes[0]
            .1
            .starts_with("error: no database is configured"),
        "{}",
        outcomes[0].1
    );
    assert_eq!(outcomes[1].0, CHECK_FAILED);
    assert!(
        outcomes[1]
            .1
            .starts_with("error: could not connect to PostgreSQL at 127.0.0.1:9"),
        "{}",
        outcomes[1].1
    );
}

#[test]
fn run_resume_when_the_error_cannot_be_written_returns_the_output_error() {
    // Act
    let result = with_context(&|_| None, &SharedBuffer::default(), |context| {
        run_resume(
            &resume_arguments(),
            context,
            &mut Vec::new(),
            &mut FailAfter { remaining: 0 },
        )
    });

    // Assert
    assert!(result.is_err());
}

#[test]
fn run_run_command_when_resume_is_parsed_runs_the_resume() {
    // Arrange
    let Command::Run(parsed) =
        CliArguments::try_parse_from(["luigi", "run", "resume", "01J0000000000000000000000R"])
            .unwrap()
            .command
    else {
        panic!("not a run command");
    };
    let command = RunCommand {
        action: Some(RunAction::Resume(resume_arguments())),
        ..parsed
    };
    let mut err = Vec::new();

    // Act
    let code = with_context(&|_| None, &SharedBuffer::default(), |context| {
        run_run_command(&command, context, &mut Vec::new(), &mut err).unwrap()
    });

    // Assert
    assert_eq!(code, CHECK_FAILED);
    assert!(
        String::from_utf8(err)
            .unwrap()
            .contains("LUIGI_DATABASE_URL")
    );
}

#[test]
fn resume_and_run_when_the_fixtures_do_not_start_reports_why() {
    // Arrange
    let failing_start = |_choice: TargetChoice, _ids: Arc<dyn IdSourcePort>| -> TargetStart {
        Box::pin(std::future::ready(Err(RunCommandError::NotReady {
            fixes: "fixtures refused".to_owned(),
        })))
    };

    // Act
    let result = with_context(&closed_database, &SharedBuffer::default(), |context| {
        resume_and_run(&resume_arguments(), context, &failing_start)
    });

    // Assert
    assert!(
        matches!(result, Err(RunCommandError::NotReady { fixes }) if fixes == "fixtures refused")
    );
}

fn resume_arguments() -> ResumeArguments {
    ResumeArguments {
        run_id: run_id(),
        parallel: crate::planning::DEFAULT_PARALLEL_ATTEMPTS,
        sources: real_sources(),
        display: DisplayArguments {
            format: OutputFormat::Table,
            time_zone: "UTC".parse().unwrap(),
        },
    }
}

/// A process environment, as the CLI reads it.
type Environment = dyn Fn(&str) -> Option<String>;

const fn no_database(_name: &str) -> Option<String> {
    None
}

fn closed_database(name: &str) -> Option<String> {
    (name == "LUIGI_DATABASE_URL").then(|| "postgres://luigi@127.0.0.1:9/luigi".to_owned())
}
