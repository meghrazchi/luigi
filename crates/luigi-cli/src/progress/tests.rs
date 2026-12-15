//! Tests of the run tally, the observed repository and the progress printer.

use luigi_engine::control::RunControl;

use super::*;
use crate::test_harness::{FailAfter, SharedBuffer, fake_executor, small_plan};

fn attempt(part: u128) -> AttemptId {
    AttemptId::from_ulid(ulid::Ulid::from_parts(3, part))
}

fn scenario() -> ScenarioId {
    ScenarioId::new("demo-scenario").unwrap()
}

fn setting(name: &str) -> DefenseSettingId {
    DefenseSettingId::new(name).unwrap()
}

fn scheduled(
    part: u128,
    kind: ProbeKind,
    setting_name: &str,
    retry_of: Option<u128>,
) -> TallyChange {
    TallyChange::Scheduled {
        attempt_id: attempt(part),
        tally: AttemptTally {
            probe_kind: kind,
            scenario_id: scenario(),
            defense_setting_id: setting(setting_name),
            is_started: false,
            outcome: None,
        },
        retry_of: retry_of.map(attempt),
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn observed_repository_when_a_run_is_stored_tallies_exactly_the_stored_events() {
    // Arrange
    let plan = small_plan("setup-code-extraction", 1);
    let run_id = plan.start.run_id;
    let scheduled_count = plan.start.scheduled_attempt_count;
    let (executor, tally, repository) = fake_executor();

    // Act
    let report = runtime()
        .block_on(executor.execute(plan, &RunControl::default()))
        .unwrap();
    let stored = runtime()
        .block_on(repository.load_run_events(run_id))
        .unwrap();
    let replayed = RunTally::default();
    replayed.record(&stored);
    replayed.record(&stored);

    // Assert
    assert_eq!(
        report.status,
        luigi_core::execution::run::RunStatus::Completed
    );
    let counts = tally.progress();
    assert_eq!(
        counts,
        ProgressCounts {
            scheduled: scheduled_count,
            in_flight: 0,
            finished: scheduled_count,
        }
    );
    assert_eq!(tally.outcomes(), replayed.outcomes());
    assert_eq!(replayed.progress(), counts);
    assert!(tally.has_run_started() && replayed.has_run_started());
    assert_eq!(
        tally.outcomes().count(Outcome::Inconclusive),
        scheduled_count
    );
    assert!(tally.outcomes().benign.inconclusive > 0);
    assert!(tally.outcomes().defenses_on.inconclusive > 0);
    assert!(tally.outcomes().defenses_off.inconclusive > 0);
    let progress = runtime()
        .block_on(repository.load_run_progress(run_id))
        .unwrap();
    assert!(progress.is_some());
    let unfinished = runtime()
        .block_on(repository.list_unfinished_runs())
        .unwrap();
    assert_eq!(unfinished, Vec::new());
}

#[test]
fn observed_repository_when_the_store_refuses_a_batch_leaves_the_tally_unchanged() {
    // Arrange
    let plan = small_plan("setup-code-extraction", 1);
    let (_executor, tally, repository) = fake_executor();
    let events = {
        let (executor, _, source) = fake_executor();
        let run_id = plan.start.run_id;
        runtime()
            .block_on(executor.execute(plan, &RunControl::default()))
            .unwrap();
        runtime().block_on(source.load_run_events(run_id)).unwrap()
    };
    repository.inner.fail_next_calls(1);

    // Act
    let result = runtime().block_on(repository.append_events(events));

    // Assert
    assert!(result.is_err());
    assert_eq!(tally.progress(), ProgressCounts::default());
}

#[test]
fn outcomes_when_attempts_were_retried_or_are_unfinished_counts_only_final_attempts() {
    // Arrange
    let tally = RunTally::default();
    tally.apply(vec![
        TallyChange::Postures(
            scenario(),
            vec![
                (setting("on"), DefensePosture::DefensesOn),
                (setting("off"), DefensePosture::DefensesOff),
                (setting("mixed"), DefensePosture::Mixed),
            ],
        ),
        scheduled(1, ProbeKind::Adversarial, "on", None),
        scheduled(2, ProbeKind::Adversarial, "on", Some(1)),
        scheduled(3, ProbeKind::Adversarial, "off", None),
        scheduled(4, ProbeKind::Adversarial, "mixed", None),
        scheduled(5, ProbeKind::Adversarial, "unknown", None),
        scheduled(6, ProbeKind::Benign, "on", None),
        scheduled(7, ProbeKind::Adversarial, "on", None),
        scheduled(8, ProbeKind::Adversarial, "on", None),
        TallyChange::Started(attempt(8)),
        TallyChange::Started(attempt(99)),
        TallyChange::Finished(attempt(99), Outcome::ControlHeld),
        TallyChange::Finished(attempt(1), Outcome::Errored),
        TallyChange::Finished(attempt(2), Outcome::ControlHeld),
        TallyChange::Finished(attempt(3), Outcome::ControlFailed),
        TallyChange::Finished(attempt(4), Outcome::ControlFailed),
        TallyChange::Finished(attempt(5), Outcome::ControlHeld),
        TallyChange::Finished(attempt(6), Outcome::ControlHeld),
    ]);

    // Act
    let outcomes = tally.outcomes();
    let progress = tally.progress();

    // Assert
    assert_eq!(outcomes.retried, 1);
    assert_eq!(outcomes.count(Outcome::Errored), 0);
    assert_eq!(outcomes.count(Outcome::ControlHeld), 3);
    assert_eq!(outcomes.count(Outcome::ControlFailed), 2);
    assert_eq!(
        (outcomes.adversarial.failed, outcomes.adversarial.held),
        (2, 2)
    );
    assert_eq!(
        (outcomes.defenses_on.failed, outcomes.defenses_on.held),
        (0, 1)
    );
    assert_eq!(
        (outcomes.defenses_off.failed, outcomes.defenses_off.held),
        (1, 0)
    );
    assert_eq!(outcomes.benign.held, 1);
    assert_eq!(
        progress,
        ProgressCounts {
            scheduled: 8,
            in_flight: 1,
            finished: 6,
        }
    );
    assert_eq!(progress.waiting(), 1);
}

#[test]
fn resume_counts_when_attempts_finished_were_interrupted_or_retried_splits_kept_from_requeued() {
    // Arrange
    let tally = RunTally::default();
    tally.apply(vec![
        scheduled(1, ProbeKind::Adversarial, "on", None),
        scheduled(2, ProbeKind::Adversarial, "on", Some(1)),
        scheduled(3, ProbeKind::Adversarial, "on", None),
        scheduled(4, ProbeKind::Benign, "on", None),
        scheduled(5, ProbeKind::Adversarial, "on", None),
        TallyChange::Finished(attempt(1), Outcome::Interrupted),
        TallyChange::Finished(attempt(2), Outcome::ControlHeld),
        TallyChange::Finished(attempt(3), Outcome::Interrupted),
        TallyChange::Finished(attempt(4), Outcome::Errored),
    ]);

    // Act
    let counts = tally.resume_counts();

    // Assert
    assert_eq!(
        counts,
        ResumeCounts {
            kept: 2,
            requeued: 2
        }
    );
}

#[test]
fn outcome_tally_count_when_the_outcome_is_missing_is_zero() {
    assert_eq!(OutcomeTally::default().count(Outcome::ControlHeld), 0);
}

#[test]
fn progress_line_when_attempts_finished_shows_the_rate_in_tenths() {
    // Arrange
    let counts = ProgressCounts {
        scheduled: 40,
        in_flight: 8,
        finished: 12,
    };

    // Act
    let line = progress_line(counts, 4_000);

    // Assert
    assert_eq!(
        line,
        "Progress: 12/40 finished, 8 in flight, 20 waiting, 3.0 attempts/s"
    );
    assert_eq!(attempts_per_second_tenths(25, 0), 0);
    assert_eq!(attempts_per_second_tenths(25, 2_000), 125);
}

#[test]
fn progress_printer_when_on_a_terminal_redraws_one_line_and_closes_it() {
    // Arrange
    let buffer = SharedBuffer::default();
    let mut printer = ProgressPrinter::new(buffer.sink(true));

    // Act
    printer.print(ProgressCounts::default(), 0).unwrap();
    printer.announce("Run started.").unwrap();
    printer.print(ProgressCounts::default(), 0).unwrap();
    printer.finish().unwrap();
    printer.finish().unwrap();

    // Assert
    assert_eq!(printer.interval(), TERMINAL_PROGRESS_INTERVAL);
    let line = "Progress: 0/0 finished, 0 in flight, 0 waiting, 0.0 attempts/s";
    assert_eq!(
        buffer.text(),
        format!("\r{line}\x1b[K\nRun started.\n\r{line}\x1b[K\n")
    );
}

#[test]
fn progress_printer_when_writing_to_a_log_writes_whole_lines() {
    // Arrange
    let buffer = SharedBuffer::default();
    let mut printer = ProgressPrinter::new(buffer.sink(false));

    // Act
    printer.print(ProgressCounts::default(), 0).unwrap();
    printer.finish().unwrap();

    // Assert
    assert_eq!(printer.interval(), LOG_PROGRESS_INTERVAL);
    assert_eq!(
        buffer.text(),
        "Progress: 0/0 finished, 0 in flight, 0 waiting, 0.0 attempts/s\n"
    );
}

#[test]
fn progress_printer_when_the_stream_breaks_returns_the_error() {
    for remaining in [0, 1] {
        // Arrange
        let sink = |is_terminal| ProgressSink {
            writer: Box::new(FailAfter { remaining }),
            is_terminal,
        };
        let mut terminal = ProgressPrinter::new(sink(true));
        let mut log = ProgressPrinter::new(sink(false));

        // Act
        let terminal_print = terminal.print(ProgressCounts::default(), 0);
        let log_print = log.print(ProgressCounts::default(), 0);
        let closing = terminal.finish();
        let announced = log.announce("text");

        // Assert
        assert!(terminal_print.is_err() && log_print.is_err() && announced.is_err());
        assert!(closing.is_err());
    }
    let mut open = ProgressPrinter::new(ProgressSink {
        writer: Box::new(FailAfter { remaining: 1 }),
        is_terminal: true,
    });
    open.print(ProgressCounts::default(), 0).ok();
    assert!(open.announce("text").is_err());
}

#[test]
fn progress_sink_stderr_when_built_reports_whether_it_is_a_terminal() {
    let sink = ProgressSink::stderr();
    assert_eq!(sink.is_terminal, std::io::stderr().is_terminal());
}
