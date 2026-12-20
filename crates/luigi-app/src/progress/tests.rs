//! Tests of the run tally and the observed repository.

use luigi_engine::control::RunControl;

use super::*;
use crate::test_harness::{fake_executor, small_plan};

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
        TallyChange::Finished(attempt(99), Outcome::ControlHeld, None),
        TallyChange::Finished(attempt(1), Outcome::Errored, None),
        TallyChange::Finished(attempt(2), Outcome::ControlHeld, None),
        TallyChange::Finished(attempt(3), Outcome::ControlFailed, None),
        TallyChange::Finished(attempt(4), Outcome::ControlFailed, None),
        TallyChange::Finished(attempt(5), Outcome::ControlHeld, None),
        TallyChange::Finished(attempt(6), Outcome::ControlHeld, None),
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
        TallyChange::Finished(attempt(1), Outcome::Interrupted, None),
        TallyChange::Finished(attempt(2), Outcome::ControlHeld, None),
        TallyChange::Finished(attempt(3), Outcome::Interrupted, None),
        TallyChange::Finished(attempt(4), Outcome::Errored, None),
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
fn usage_when_attempts_report_usage_and_halts_sums_them_once_per_attempt() {
    // Arrange
    let tally = RunTally::default();
    let reported = AttemptUsage {
        input_tokens: Some(10),
        output_tokens: Some(5),
        total_tokens: 15,
        cost: CostMicros::new(30),
        is_estimated: false,
    };
    let estimated = AttemptUsage {
        input_tokens: None,
        output_tokens: None,
        total_tokens: 100,
        cost: CostMicros::new(200),
        is_estimated: true,
    };
    let changes = vec![
        TallyChange::Finished(attempt(1), Outcome::ControlHeld, Some(reported)),
        TallyChange::Finished(attempt(1), Outcome::ControlHeld, Some(reported)),
        TallyChange::Finished(attempt(2), Outcome::ControlFailed, Some(estimated)),
        TallyChange::Halted(attempt(3), HaltKind::BudgetReached),
        TallyChange::Halted(attempt(3), HaltKind::BudgetReached),
        TallyChange::Halted(attempt(4), HaltKind::SafetyStop),
    ];

    // Act
    tally.apply(changes);
    let usage = tally.usage();

    // Assert
    assert_eq!(
        usage,
        UsageTotals {
            input_tokens: 10,
            output_tokens: 5,
            total_tokens: 115,
            cost: CostMicros::new(230),
            is_estimated: true,
            budget_reached: 1,
            safety_stops: 1,
        }
    );
}

#[test]
fn change_of_when_log_lines_name_a_halt_or_not_reads_only_the_halts() {
    use luigi_core::execution::events::payload::LogLevel;

    // Arrange
    let line = |message: &str| RunEventPayload::AttemptLogLine {
        level: LogLevel::Warn,
        message: message.to_owned(),
    };
    let payloads = [
        line("budget_reached: the run's token budget is used up"),
        line("safety_stop: the target refused"),
        line("something else"),
    ];

    // Act
    let kinds: Vec<Option<TallyChange>> = payloads
        .iter()
        .map(|payload| {
            change_of(
                &RunEventEnvelope::new(luigi_core::execution::events::envelope::RunEventParts {
                    event_id: luigi_core::primitives::ids::EventId::from_ulid(
                        ulid::Ulid::from_parts(4, 4),
                    ),
                    run_id: RunId::from_ulid(ulid::Ulid::from_parts(5, 5)),
                    attempt_id: Some(attempt(7)),
                    sequence: luigi_core::execution::events::envelope::EventSequence::FIRST,
                    occurred_at: "2026-12-16T00:00:00Z".parse().unwrap(),
                    payload: payload.clone(),
                })
                .unwrap(),
            )
        })
        .collect();

    // Assert
    assert_eq!(
        kinds,
        [
            Some(TallyChange::Halted(attempt(7), HaltKind::BudgetReached)),
            Some(TallyChange::Halted(attempt(7), HaltKind::SafetyStop)),
            None,
        ]
    );
}
