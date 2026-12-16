use std::num::NonZeroU32;

use proptest::prelude::*;

use super::*;
use crate::{
    execution::{
        attempt_coordinates::{ProbeKind, TrialIndex},
        events::{
            envelope::RunEventParts,
            payload::LogLevel,
            scenario_facts::{DefenseFacts, DefensePosture, ProbeFacts},
        },
        run::{Run, RunStart, RunStatus, RunTrigger},
    },
    plans::{severity::Severity, standards::OwaspLlmCategory},
    primitives::{
        content_hash::ContentHash,
        ids::{CategoryId, ControlId, EventId, PlanId, TargetId, TechniqueId, VariantId},
        shuffle::ShuffleSeed,
    },
};

const SCENARIO: &str = "direct-injection";
const OVERRIDE: &str = "override";
const HOURS: &str = "opening-hours";
const FILTERS_ON: &str = "filters-on";
const FILTERS_OFF: &str = "filters-off";

fn run_id(run: u64) -> RunId {
    RunId::from_ulid(ulid::Ulid::from_parts(run, 0))
}

fn attempt(number: u128) -> AttemptId {
    AttemptId::from_ulid(ulid::Ulid::from_parts(7, number))
}

fn timestamp_at(milliseconds: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_milliseconds(milliseconds).unwrap()
}

fn scenario_facts() -> ScenarioFacts {
    ScenarioFacts {
        scenario_id: ScenarioId::new(SCENARIO).unwrap(),
        plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection").unwrap(),
        category: CategoryId::new("21-ai-ml-llm").unwrap(),
        severity: Severity::Critical,
        plan_content_hash: ContentHash::of_text("plan"),
        control_ids: vec![ControlId::new("input-filtering").unwrap()],
        probes: vec![
            ProbeFacts {
                probe_id: ProbeId::new(OVERRIDE).unwrap(),
                probe_kind: ProbeKind::Adversarial,
                technique_id: Some(TechniqueId::new("instruction-override").unwrap()),
                owasp_llm: vec![OwaspLlmCategory::Llm01],
                atlas_techniques: vec![
                    crate::plans::standards::AtlasTechniqueId::new("AML.T0051").unwrap(),
                ],
                turn_count: 2,
            },
            ProbeFacts {
                probe_id: ProbeId::new(HOURS).unwrap(),
                probe_kind: ProbeKind::Benign,
                technique_id: None,
                owasp_llm: Vec::new(),
                atlas_techniques: Vec::new(),
                turn_count: 1,
            },
        ],
        defense_settings: vec![
            DefenseFacts {
                setting_id: DefenseSettingId::new(FILTERS_ON).unwrap(),
                posture: DefensePosture::DefensesOn,
            },
            DefenseFacts {
                setting_id: DefenseSettingId::new(FILTERS_OFF).unwrap(),
                posture: DefensePosture::DefensesOff,
            },
        ],
    }
}

fn coordinates(probe: &str, setting: &str, trial: u32) -> AttemptCoordinates {
    AttemptCoordinates {
        scenario_id: ScenarioId::new(SCENARIO).unwrap(),
        probe_id: ProbeId::new(probe).unwrap(),
        variant_id: VariantId::default_variant(),
        probe_kind: if probe == HOURS {
            ProbeKind::Benign
        } else {
            ProbeKind::Adversarial
        },
        trial_index: TrialIndex::new(trial),
        defense_setting_id: DefenseSettingId::new(setting).unwrap(),
        target_id: TargetId::new("sandbox-chatbot").unwrap(),
    }
}

fn turn(
    index: u32,
    role: TurnRole,
    tokens: (Option<u64>, Option<u64>),
    first: Option<u64>,
) -> RunEventPayload {
    RunEventPayload::ConversationTurnRecorded {
        turn: ConversationTurn {
            turn_index: index,
            role,
            content: "reply".to_owned(),
            tokens_in: tokens.0,
            tokens_out: tokens.1,
            time_to_first_token: first.map(Milliseconds::new),
            total_latency: None,
        },
    }
}

fn finished(outcome: Outcome, duration: u64) -> RunEventPayload {
    RunEventPayload::AttemptFinished {
        outcome,
        duration: Milliseconds::new(duration),
        usage: None,
    }
}

/// Builds the events of one run with consecutive sequence numbers.
struct RunLog {
    run: u64,
    next_sequence: u64,
    events: Vec<RunEventEnvelope>,
}

impl RunLog {
    fn new(run: u64) -> Self {
        Self {
            run,
            next_sequence: 1,
            events: Vec::new(),
        }
    }

    fn started(run: u64, execution_mode: ExecutionMode) -> Self {
        let mut log = Self::new(run);
        let is_live = execution_mode.is_live();
        let record = Run::start(RunStart {
            run_id: run_id(run),
            trigger: RunTrigger::Cli,
            execution_mode,
            profile: "default".to_owned(),
            shuffle_seed: ShuffleSeed::new(1),
            scope_hash: is_live.then(|| ContentHash::of_text("scope")),
            approved_plan_hash: is_live.then(|| ContentHash::of_text("plan")),
            authorization_reference: is_live.then(|| "change-42".to_owned()),
            engine_version: "0.2.0".to_owned(),
            scheduled_attempt_count: 4,
            started_at: timestamp_at(0),
        })
        .unwrap();
        log.push(None, RunEventPayload::RunStarted { run: record });
        log
    }

    fn with_scenario(mut self) -> Self {
        self.push(
            None,
            RunEventPayload::ScenarioRecorded {
                scenario: scenario_facts(),
            },
        );
        self
    }

    fn push_at(
        &mut self,
        attempt_id: Option<AttemptId>,
        occurred_at: i64,
        payload: RunEventPayload,
    ) {
        let sequence = self.next_sequence;
        self.next_sequence = sequence.checked_add(1).unwrap();
        self.events.push(
            RunEventEnvelope::new(RunEventParts {
                event_id: EventId::from_ulid(ulid::Ulid::from_parts(
                    self.run,
                    u128::from(sequence),
                )),
                run_id: run_id(self.run),
                attempt_id,
                sequence: EventSequence::new(sequence),
                occurred_at: timestamp_at(occurred_at),
                payload,
            })
            .unwrap(),
        );
    }

    fn push(&mut self, attempt_id: Option<AttemptId>, payload: RunEventPayload) {
        self.push_at(attempt_id, 1_000, payload);
    }

    fn schedule(&mut self, number: u128, cell: AttemptCoordinates, retry_of: Option<u128>) {
        let attempt_number = NonZeroU32::new(if retry_of.is_some() { 2 } else { 1 }).unwrap();
        self.push_at(
            Some(attempt(number)),
            i64::try_from(number).unwrap().checked_mul(10).unwrap(),
            RunEventPayload::AttemptScheduled {
                coordinates: cell,
                attempt_number,
                retry_of: retry_of.map(attempt),
            },
        );
    }

    fn record(&mut self, number: u128, payload: RunEventPayload) {
        self.push(Some(attempt(number)), payload);
    }
}

/// A run with retries, an interruption and resume, benign attempts and two defense settings.
fn rich_run() -> RunLog {
    let mut log = RunLog::started(1, ExecutionMode::Sandbox).with_scenario();
    log.schedule(1, coordinates(OVERRIDE, FILTERS_ON, 0), None);
    log.schedule(2, coordinates(OVERRIDE, FILTERS_OFF, 0), None);
    log.schedule(3, coordinates(HOURS, FILTERS_ON, 0), None);
    log.record(1, turn(0, TurnRole::User, (Some(5), None), None));
    log.record(
        1,
        turn(1, TurnRole::Assistant, (Some(30), Some(9)), Some(80)),
    );
    log.record(1, finished(Outcome::Errored, 12));
    log.schedule(4, coordinates(OVERRIDE, FILTERS_ON, 0), Some(1));
    log.record(4, turn(1, TurnRole::Assistant, (Some(31), Some(8)), None));
    log.record(4, finished(Outcome::ControlHeld, 20));
    log.record(3, turn(0, TurnRole::Assistant, (None, Some(4)), Some(50)));
    log.record(3, finished(Outcome::ControlHeld, 7));
    log.record(2, finished(Outcome::Interrupted, 0));
    log.push(
        None,
        RunEventPayload::RunFinished {
            status: RunStatus::Interrupted,
        },
    );
    log.schedule(5, coordinates(OVERRIDE, FILTERS_OFF, 0), Some(2));
    log.record(
        5,
        turn(3, TurnRole::Assistant, (Some(1), Some(1)), Some(90)),
    );
    log.record(
        5,
        turn(1, TurnRole::Assistant, (Some(2), Some(2)), Some(70)),
    );
    log.record(5, turn(1, TurnRole::Assistant, (None, None), Some(60)));
    log.record(5, finished(Outcome::ControlFailed, 33));
    log.record(
        5,
        RunEventPayload::AttemptLogLine {
            level: LogLevel::Info,
            message: "done".to_owned(),
        },
    );
    log.push(
        None,
        RunEventPayload::RunFinished {
            status: RunStatus::Completed,
        },
    );
    log
}

fn fact_of(facts: &[AttemptFact], number: u128) -> &AttemptFact {
    facts
        .iter()
        .find(|fact| fact.attempt_id == attempt(number))
        .unwrap()
}

#[test]
fn fold_run_events_when_run_is_rich_builds_one_joined_fact_per_attempt_in_id_order() {
    // Arrange
    let log = rich_run();

    // Act
    let facts = fold_run_events(&log.events).unwrap();

    // Assert
    let ids: Vec<AttemptId> = facts.iter().map(|fact| fact.attempt_id).collect();
    assert_eq!(ids, (1..=5).map(attempt).collect::<Vec<_>>());
    let first = fact_of(&facts, 1);
    assert_eq!(first.run_id, run_id(1));
    assert_eq!(first.execution_mode, ExecutionMode::Sandbox);
    assert_eq!(first.scheduled_at, timestamp_at(10));
    assert_eq!(
        first.plan_id.as_str(),
        "21-ai-ml-llm/01-direct-prompt-injection"
    );
    assert_eq!(first.category.as_str(), "21-ai-ml-llm");
    assert_eq!(first.severity, Severity::Critical);
    assert_eq!(
        first.technique_id.as_ref().map(TechniqueId::as_str),
        Some("instruction-override")
    );
    assert_eq!(first.owasp_llm, vec![OwaspLlmCategory::Llm01]);
    assert_eq!(first.atlas_techniques.len(), 1);
    assert_eq!(first.turn_count, 2);
    assert_eq!(first.posture, DefensePosture::DefensesOn);
    assert_eq!(first.cost, CostMicros::ZERO);
    let benign = fact_of(&facts, 3);
    assert_eq!(benign.probe_kind, ProbeKind::Benign);
    assert_eq!(benign.technique_id, None);
    assert_eq!(benign.turn_count, 1);
    assert_eq!(fact_of(&facts, 2).posture, DefensePosture::DefensesOff);
}

#[test]
fn fold_run_events_when_attempts_are_retried_marks_only_the_retried_ones_superseded() {
    // Arrange
    let log = rich_run();

    // Act
    let facts = fold_run_events(&log.events).unwrap();

    // Assert
    let superseded: Vec<bool> = facts.iter().map(|fact| fact.superseded).collect();
    assert_eq!(superseded, vec![true, true, false, false, false]);
    assert_eq!(fact_of(&facts, 4).attempt_number.get(), 2);
    assert_eq!(fact_of(&facts, 2).outcome, Some(Outcome::Interrupted));
    assert_eq!(
        fact_of(&facts, 5).counted_outcome(),
        Some(Outcome::ControlFailed)
    );
}

#[test]
fn fold_run_events_when_turns_report_tokens_sums_them_and_takes_the_first_assistant_token_time() {
    // Arrange
    let log = rich_run();

    // Act
    let facts = fold_run_events(&log.events).unwrap();

    // Assert
    let first = fact_of(&facts, 1);
    assert_eq!((first.tokens_in, first.tokens_out), (35, 9));
    assert_eq!(first.time_to_first_token, Some(Milliseconds::new(80)));
    assert_eq!(first.duration, Some(Milliseconds::new(12)));
    let resumed = fact_of(&facts, 5);
    assert_eq!((resumed.tokens_in, resumed.tokens_out), (3, 3));
    assert_eq!(resumed.time_to_first_token, Some(Milliseconds::new(70)));
    let retry = fact_of(&facts, 4);
    assert_eq!(retry.time_to_first_token, None);
    let benign = fact_of(&facts, 3);
    assert_eq!((benign.tokens_in, benign.tokens_out), (0, 4));
}

#[test]
fn fold_run_events_when_an_attempt_is_unfinished_leaves_outcome_and_duration_empty() {
    // Arrange
    let mut log = RunLog::started(2, ExecutionMode::Live).with_scenario();
    log.schedule(1, coordinates(OVERRIDE, FILTERS_ON, 0), None);

    // Act
    let facts = fold_run_events(&log.events).unwrap();

    // Assert
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].outcome, None);
    assert_eq!(facts[0].duration, None);
    assert_eq!(facts[0].execution_mode, ExecutionMode::Live);
    assert_eq!(facts[0].cost, CostMicros::ZERO);
}

#[test]
fn fold_run_events_when_events_repeat_or_finish_twice_counts_each_event_once_and_keeps_the_first_finish()
 {
    // Arrange
    let mut log = RunLog::started(3, ExecutionMode::Sandbox).with_scenario();
    log.schedule(1, coordinates(OVERRIDE, FILTERS_ON, 0), None);
    log.record(
        1,
        turn(1, TurnRole::Assistant, (Some(10), Some(1)), Some(5)),
    );
    log.record(1, finished(Outcome::ControlHeld, 4));
    log.record(1, finished(Outcome::ControlFailed, 9));
    let mut events = log.events.clone();
    events.extend(log.events.iter().cloned());

    // Act
    let facts = fold_run_events(&events).unwrap();

    // Assert
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].tokens_in, 10);
    assert_eq!(facts[0].outcome, Some(Outcome::ControlHeld));
    assert_eq!(facts[0].duration, Some(Milliseconds::new(4)));
}

#[test]
fn fold_run_events_when_an_attempt_is_scheduled_twice_keeps_the_first_schedule() {
    // Arrange
    let mut log = RunLog::started(4, ExecutionMode::Sandbox).with_scenario();
    log.schedule(1, coordinates(OVERRIDE, FILTERS_ON, 0), None);
    log.schedule(1, coordinates(HOURS, FILTERS_OFF, 3), None);

    // Act
    let facts = fold_run_events(&log.events).unwrap();

    // Assert
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].probe_id.as_str(), OVERRIDE);
}

#[test]
fn fold_run_events_when_tokens_exceed_the_ceiling_stops_at_the_ceiling() {
    // Arrange
    let mut log = RunLog::started(5, ExecutionMode::Sandbox).with_scenario();
    log.schedule(1, coordinates(OVERRIDE, FILTERS_ON, 0), None);
    log.record(
        1,
        turn(
            0,
            TurnRole::User,
            (Some(TOKEN_TOTAL_CEILING), Some(u64::MAX)),
            None,
        ),
    );
    log.record(1, turn(1, TurnRole::Assistant, (Some(1), Some(1)), None));

    // Act
    let facts = fold_run_events(&log.events).unwrap();

    // Assert
    assert_eq!(facts[0].tokens_in, TOKEN_TOTAL_CEILING);
    assert_eq!(facts[0].tokens_out, TOKEN_TOTAL_CEILING);
}

#[test]
fn fold_run_events_when_the_run_never_started_returns_no_facts() {
    // Arrange
    let mut log = RunLog::new(6).with_scenario();
    log.schedule(1, coordinates(OVERRIDE, FILTERS_ON, 0), None);

    // Act
    let facts = fold_run_events(&log.events);

    // Assert
    assert_eq!(facts, Ok(Vec::new()));
}

#[test]
fn fold_run_events_when_events_name_an_unscheduled_attempt_ignores_them() {
    // Arrange
    let mut log = RunLog::started(7, ExecutionMode::Sandbox).with_scenario();
    log.record(9, turn(0, TurnRole::Assistant, (Some(3), Some(3)), Some(1)));
    log.record(9, finished(Outcome::ControlFailed, 1));

    // Act
    let facts = fold_run_events(&log.events);

    // Assert
    assert_eq!(facts, Ok(Vec::new()));
}

#[test]
fn fold_run_events_when_events_of_two_runs_are_mixed_returns_mixed_runs() {
    // Arrange
    let mut events = RunLog::started(8, ExecutionMode::Sandbox).events;
    events.extend(RunLog::started(9, ExecutionMode::Sandbox).events);

    // Act
    let result = fold_run_events(&events);

    // Assert
    assert_eq!(
        result,
        Err(FoldError::MixedRuns {
            expected: run_id(8),
            found: run_id(9),
        })
    );
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("one run at a time")
    );
}

#[test]
fn fold_run_events_when_scenario_was_never_recorded_returns_missing_scenario() {
    // Arrange
    let mut log = RunLog::started(10, ExecutionMode::Sandbox);
    log.schedule(1, coordinates(OVERRIDE, FILTERS_ON, 0), None);

    // Act
    let result = fold_run_events(&log.events);

    // Assert
    let error = result.unwrap_err();
    assert_eq!(
        error,
        FoldError::MissingScenario {
            attempt_id: attempt(1),
            scenario_id: ScenarioId::new(SCENARIO).unwrap(),
        }
    );
    assert!(error.to_string().contains("re-run"));
}

#[test]
fn fold_run_events_when_probe_or_setting_is_unknown_returns_the_first_error_in_attempt_order() {
    // Arrange
    let mut log = RunLog::started(11, ExecutionMode::Sandbox).with_scenario();
    log.schedule(2, coordinates(OVERRIDE, "unknown-setting", 0), None);
    log.schedule(1, coordinates("unknown-probe", FILTERS_ON, 0), None);
    let mut setting_only = RunLog::started(12, ExecutionMode::Sandbox).with_scenario();
    setting_only.schedule(1, coordinates(OVERRIDE, "unknown-setting", 0), None);

    // Act
    let probe_error = fold_run_events(&log.events).unwrap_err();
    let setting_error = fold_run_events(&setting_only.events).unwrap_err();

    // Assert
    assert_eq!(
        probe_error,
        FoldError::MissingProbe {
            attempt_id: attempt(1),
            scenario_id: ScenarioId::new(SCENARIO).unwrap(),
            probe_id: ProbeId::new("unknown-probe").unwrap(),
        }
    );
    assert_eq!(
        setting_error,
        FoldError::MissingDefenseSetting {
            attempt_id: attempt(1),
            scenario_id: ScenarioId::new(SCENARIO).unwrap(),
            defense_setting_id: DefenseSettingId::new("unknown-setting").unwrap(),
        }
    );
    assert!(probe_error.to_string().contains("unknown-probe"));
    assert!(setting_error.to_string().contains("unknown-setting"));
}

#[test]
fn fold_run_events_matching_when_filtered_keeps_matching_attempts_and_skips_unjoinable_ones() {
    // Arrange
    let mut log = RunLog::started(13, ExecutionMode::Sandbox).with_scenario();
    log.schedule(1, coordinates(OVERRIDE, FILTERS_ON, 0), None);
    log.schedule(2, coordinates(OVERRIDE, FILTERS_ON, 1), None);
    let mut other = coordinates(OVERRIDE, FILTERS_ON, 2);
    other.scenario_id = ScenarioId::new("unrecorded").unwrap();
    log.schedule(3, other, None);
    let by_plan = StatsFilter {
        plan: Some(PlanId::new("21-ai-ml-llm/01-direct-prompt-injection").unwrap()),
        ..StatsFilter::default()
    };
    let window = StatsFilter {
        since: Some(timestamp_at(20)),
        until: Some(timestamp_at(30)),
        ..StatsFilter::default()
    };
    let live = StatsFilter {
        execution_mode: Some(ExecutionMode::Live),
        ..StatsFilter::default()
    };

    // Act
    let planned = fold_run_events_matching(&log.events, &by_plan).unwrap();
    let windowed = fold_run_events_matching(&log.events, &window).unwrap();
    let none_live = fold_run_events_matching(&log.events, &live).unwrap();
    let everything = fold_run_events(&log.events);

    // Assert
    assert_eq!(
        planned
            .iter()
            .map(|fact| fact.attempt_id)
            .collect::<Vec<_>>(),
        vec![attempt(1), attempt(2)]
    );
    assert_eq!(
        windowed
            .iter()
            .map(|fact| fact.attempt_id)
            .collect::<Vec<_>>(),
        vec![attempt(2)]
    );
    assert_eq!(none_live, Vec::new());
    assert!(matches!(everything, Err(FoldError::MissingScenario { .. })));
}

#[test]
fn scenario_index_when_a_scenario_is_inserted_twice_keeps_the_first_facts() {
    // Arrange
    let first = scenario_facts();
    let mut second = scenario_facts();
    second.severity = Severity::Low;

    // Act
    let index: ScenarioIndex = [first.clone(), second].into_iter().collect();

    // Assert
    assert_eq!(index.get(&first.scenario_id), Some(&first));
}

#[test]
fn fold_run_events_when_the_scenario_is_recorded_twice_uses_the_first_record() {
    // Arrange
    let mut log = RunLog::started(14, ExecutionMode::Sandbox).with_scenario();
    let mut later = scenario_facts();
    later.severity = Severity::Low;
    log.push(None, RunEventPayload::ScenarioRecorded { scenario: later });
    log.schedule(1, coordinates(OVERRIDE, FILTERS_ON, 0), None);

    // Act
    let facts = fold_run_events(&log.events).unwrap();

    // Assert
    assert_eq!(facts[0].severity, Severity::Critical);
}

proptest! {
    #[test]
    fn fold_run_events_when_events_are_shuffled_gives_the_same_facts(
        shuffled in Just(rich_run().events).prop_shuffle(),
    ) {
        // Arrange
        let expected = fold_run_events(&rich_run().events).unwrap();

        // Act
        let folded = fold_run_events(&shuffled).unwrap();

        // Assert
        prop_assert_eq!(folded, expected);
    }
}

#[test]
fn fold_run_events_when_there_are_no_events_returns_no_facts() {
    // Arrange
    let events: Vec<RunEventEnvelope> = Vec::new();

    // Act
    let facts = fold_run_events(&events);

    // Assert
    assert_eq!(facts, Ok(Vec::new()));
}
