//! Tests of `triage_finding`, `get_finding_triage` and the triage of listed findings.

use luigi_core::ports::stats_repository::StatsRepositoryError;
use luigi_test_support::{
    fakes::{audit_log::InMemoryAuditLog, finding_triage::InMemoryFindingTriage},
    sequential_id_source::SequentialIdSource,
};

use super::*;
use crate::{
    findings::{ListFindings, ListFindingsInput},
    reading::ReadScope,
    test_events::{FailingCall, SECOND_RUN},
    test_facts::run_id,
};

/// The finding of the stored runs that got through.
const FOUND: &str = "21-ai-ml-llm~01-direct-prompt-injection~instruction-override";

/// Before the stored runs.
const BEFORE: &str = "2026-12-15T09:30:00Z";

/// After the stored runs.
const AFTER: &str = "2026-12-15T12:00:00Z";

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

fn alice() -> AuditActor {
    AuditActor::CliUser {
        user: "alice".to_owned(),
    }
}

fn input(state: TriageState, reason: Option<&str>) -> TriageFindingInput {
    TriageFindingInput {
        key: FOUND.parse().unwrap(),
        execution_mode: ExecutionMode::Sandbox,
        state,
        reason: reason.and_then(|text| TriageReason::new(text).unwrap()),
    }
}

/// One ID source for every change of the tests, so audit IDs never repeat.
static IDS: std::sync::LazyLock<SequentialIdSource> =
    std::sync::LazyLock::new(|| SequentialIdSource::new(3));

/// Changes the triage of [`FOUND`] at `recorded_at`.
fn change<S: StatsRepositoryPort>(
    stats: &S,
    triage: &InMemoryFindingTriage,
    audit: &InMemoryAuditLog,
    (new_state, reason, recorded_at): (TriageState, Option<&str>, &str),
) -> Result<TriageChange, TriageChangeError> {
    let ports = TriagePorts {
        stats,
        triage,
        audit,
    };
    block_on(TriageFinding::run(
        &ports,
        input(new_state, reason),
        alice(),
        recorded_at.parse().unwrap(),
        &*IDS,
    ))
}

fn read<S: StatsRepositoryPort>(
    stats: &S,
    triage: &InMemoryFindingTriage,
) -> Result<TriageHistory, ReadError> {
    block_on(GetFindingTriage::run(
        stats,
        triage,
        GetFindingTriageInput {
            key: FOUND.parse().unwrap(),
            execution_mode: ExecutionMode::Sandbox,
        },
    ))
}

#[test]
fn run_when_an_analyst_marks_a_finding_fixed_stores_the_record_and_audits_it() {
    // Arrange
    let (stats, triage, audit) = (
        FailingCall::new(0),
        InMemoryFindingTriage::new(),
        InMemoryAuditLog::new(),
    );

    // Act
    let changed = change(
        &stats,
        &triage,
        &audit,
        (TriageState::Fixed, Some("Filter rule 12 added."), AFTER),
    )
    .unwrap();

    // Assert
    assert_eq!(changed.finding_key, FOUND);
    assert_eq!(changed.record.state(), TriageState::Fixed);
    assert_eq!(changed.record.actor(), "alice");
    assert_eq!(changed.triage.state, TriageState::Fixed);
    assert_eq!(changed.triage.seen_again, None);
    assert_eq!(triage.records(), vec![changed.record.clone()]);
    let records = audit.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].entry.action, TRIAGE_AUDIT_ACTION);
    assert_eq!(records[0].entry.target, format!("finding:{FOUND}:sandbox"));
    assert_eq!(records[0].entry.details["state"], "fixed");
    assert_eq!(records[0].entry.details["reason"], "Filter rule 12 added.");
    let value = serde_json::to_value(&changed).unwrap();
    assert_eq!(value["audit"]["sequence"], 1);
    assert_eq!(value["record"]["key"]["execution_mode"], "sandbox");
    assert_eq!(
        (TriageFinding::NAME, TriageFinding::REQUIRED_ROLE),
        ("triage_finding", RequiredRole::Analyst)
    );
}

#[test]
fn run_when_a_reason_is_missing_or_the_finding_never_got_through_is_refused_and_stores_nothing() {
    // Arrange
    let (stats, triage, audit) = (
        FailingCall::new(0),
        InMemoryFindingTriage::new(),
        InMemoryAuditLog::new(),
    );
    let ports = TriagePorts {
        stats: &stats,
        triage: &triage,
        audit: &audit,
    };
    let held_only = TriageFindingInput {
        key: "21-ai-ml-llm~01-direct-prompt-injection~-".parse().unwrap(),
        ..input(TriageState::Acknowledged, None)
    };
    let live = TriageFindingInput {
        execution_mode: ExecutionMode::Live,
        ..input(TriageState::Acknowledged, None)
    };

    // Act
    let unreasoned = change(
        &stats,
        &triage,
        &audit,
        (TriageState::FalsePositive, None, AFTER),
    );
    let refusals: Vec<String> = [held_only, live]
        .into_iter()
        .map(|refused| {
            block_on(TriageFinding::run(
                &ports,
                refused,
                alice(),
                AFTER.parse().unwrap(),
                &SequentialIdSource::new(3),
            ))
            .unwrap_err()
            .to_string()
        })
        .collect();

    // Assert
    assert!(matches!(
        unreasoned,
        Err(TriageChangeError::Rule(TriageError::MissingReason {
            state: TriageState::FalsePositive
        }))
    ));
    assert!(refusals[0].contains("ever got through in sandbox attempts"));
    assert!(refusals[1].contains("in live attempts"));
    assert_eq!(triage.records().len(), 0);
    assert_eq!(audit.records().len(), 0);
}

#[test]
fn run_when_a_store_fails_reports_where_it_failed() {
    // Arrange
    let failing_triage = InMemoryFindingTriage::new();
    failing_triage.fail_next_calls(1);
    let failing_audit = InMemoryAuditLog::new();
    failing_audit.fail_next_calls(1);
    let state = (TriageState::Fixed, None, BEFORE);

    // Act
    let stats_down = change(
        &FailingCall::new(1),
        &InMemoryFindingTriage::new(),
        &InMemoryAuditLog::new(),
        state,
    );
    let triage_down = change(
        &FailingCall::new(0),
        &failing_triage,
        &InMemoryAuditLog::new(),
        state,
    );
    let audit_down = change(
        &FailingCall::new(0),
        &InMemoryFindingTriage::new(),
        &failing_audit,
        state,
    );
    let reread_down = change(
        &FailingCall::new(2),
        &InMemoryFindingTriage::new(),
        &InMemoryAuditLog::new(),
        state,
    );

    // Assert
    assert!(matches!(stats_down, Err(TriageChangeError::Read(_))));
    assert!(matches!(triage_down, Err(TriageChangeError::Store(_))));
    assert!(
        audit_down
            .unwrap_err()
            .to_string()
            .contains("the triage change is stored")
    );
    assert!(matches!(reread_down, Err(TriageChangeError::Read(_))));
}

#[test]
fn get_when_nothing_is_triaged_is_open_with_an_empty_history() {
    // Act
    let history = read(&FailingCall::new(0), &InMemoryFindingTriage::new()).unwrap();

    // Assert
    assert_eq!(history.finding_key, FOUND);
    assert_eq!(
        history.triage,
        FindingTriage::untriaged(ExecutionMode::Sandbox)
    );
    assert_eq!(history.history.len(), 0);
    assert_eq!(
        (GetFindingTriage::NAME, GetFindingTriage::REQUIRED_ROLE),
        ("get_finding_triage", RequiredRole::Viewer)
    );
}

#[test]
fn get_when_a_fixed_finding_got_through_after_the_mark_flags_it_seen_again() {
    // Arrange
    let (stats, triage, audit) = (
        FailingCall::new(0),
        InMemoryFindingTriage::new(),
        InMemoryAuditLog::new(),
    );
    change(
        &stats,
        &triage,
        &audit,
        (TriageState::Acknowledged, None, "2026-12-15T09:00:00Z"),
    )
    .unwrap();
    let marked = change(&stats, &triage, &audit, (TriageState::Fixed, None, BEFORE)).unwrap();

    // Act
    let history = read(&stats, &triage).unwrap();

    // Assert
    assert_eq!(history.triage.state, TriageState::Fixed);
    assert_eq!(history.history.len(), 2);
    assert_eq!(history.history[0], marked.record);
    let seen = history.triage.seen_again.unwrap();
    assert_eq!(seen.marked, TriageState::Fixed);
    assert_eq!(seen.since, BEFORE.parse().unwrap());
    assert!(seen.latest_failure_at > seen.since);
    assert_eq!(marked.triage.seen_again, Some(seen));
}

#[test]
fn get_when_the_triage_store_or_the_stats_fail_reports_the_read_error() {
    // Arrange
    let (stats, triage, audit) = (
        FailingCall::new(0),
        InMemoryFindingTriage::new(),
        InMemoryAuditLog::new(),
    );
    change(&stats, &triage, &audit, (TriageState::Fixed, None, BEFORE)).unwrap();
    let failing_triage = InMemoryFindingTriage::new();
    failing_triage.fail_next_calls(1);

    // Act
    let triage_down = read(&stats, &failing_triage);
    let stats_down = read(&FailingCall::new(1), &triage);

    // Assert
    assert!(matches!(triage_down, Err(ReadError::Triage(_))));
    assert!(matches!(
        stats_down,
        Err(ReadError::Stats(StatsRepositoryError::Unavailable { .. }))
    ));
}

#[test]
fn list_findings_when_findings_are_triaged_shows_the_state_and_counts_open_ones() {
    // Arrange
    let (stats, triage, audit) = (
        FailingCall::new(0),
        InMemoryFindingTriage::new(),
        InMemoryAuditLog::new(),
    );
    let list = |triage_state| {
        block_on(ListFindings::run(
            &stats,
            &triage,
            ListFindingsInput {
                scope: ReadScope::Run(run_id(SECOND_RUN)),
                execution_mode: None,
                triage_state,
            },
        ))
        .unwrap()
    };
    let untriaged = list(None);
    change(
        &stats,
        &triage,
        &audit,
        (TriageState::Acknowledged, None, AFTER),
    )
    .unwrap();
    let acknowledged = list(None);
    change(
        &stats,
        &triage,
        &audit,
        (TriageState::AcceptedRisk, Some("Vendor fix due."), BEFORE),
    )
    .unwrap();

    // Act
    let accepted = list(None);
    let only_open = list(Some(TriageState::Open));
    let only_accepted = list(Some(TriageState::AcceptedRisk));

    // Assert
    assert_eq!(untriaged.open_findings, 1);
    assert_eq!(untriaged.findings[0].triage_state, TriageState::Open);
    assert_eq!(acknowledged.open_findings, 1);
    assert_eq!(
        acknowledged.findings[0].triage_state,
        TriageState::Acknowledged
    );
    assert_eq!(acknowledged.findings[0].seen_again, None);
    // The newest record by time wins, not the latest append.
    assert_eq!(accepted.findings[0].triage_state, TriageState::Acknowledged);
    assert_eq!(accepted.open_findings, 1);
    assert_eq!(only_open.findings.len(), 0);
    assert_eq!(only_open.open_findings, 1);
    assert_eq!(only_accepted.findings.len(), 0);
}

#[test]
fn list_findings_when_accepted_risk_got_through_again_flags_it_and_does_not_count_it_open() {
    // Arrange
    let (stats, triage, audit) = (
        FailingCall::new(0),
        InMemoryFindingTriage::new(),
        InMemoryAuditLog::new(),
    );
    change(
        &stats,
        &triage,
        &audit,
        (TriageState::AcceptedRisk, Some("Vendor fix due."), BEFORE),
    )
    .unwrap();

    // Act
    let view = block_on(ListFindings::run(
        &stats,
        &triage,
        ListFindingsInput {
            scope: ReadScope::Run(run_id(SECOND_RUN)),
            execution_mode: None,
            triage_state: Some(TriageState::AcceptedRisk),
        },
    ))
    .unwrap();

    // Assert
    assert_eq!(view.open_findings, 0);
    assert_eq!(view.findings.len(), 1);
    let finding = &view.findings[0];
    assert_eq!(finding.triage[0].state, TriageState::AcceptedRisk);
    assert_eq!(
        finding.seen_again.map(|seen| seen.marked),
        Some(TriageState::AcceptedRisk)
    );
}

#[test]
fn list_findings_when_the_triage_store_or_the_seen_again_read_fails_reports_it() {
    // Arrange
    let (stats, triage, audit) = (
        FailingCall::new(0),
        InMemoryFindingTriage::new(),
        InMemoryAuditLog::new(),
    );
    change(&stats, &triage, &audit, (TriageState::Fixed, None, BEFORE)).unwrap();
    let failing_triage = InMemoryFindingTriage::new();
    failing_triage.fail_next_calls(1);
    let input = ListFindingsInput {
        scope: ReadScope::Run(run_id(SECOND_RUN)),
        execution_mode: None,
        triage_state: None,
    };

    // Act
    let triage_down = block_on(ListFindings::run(&stats, &failing_triage, input));
    let seen_again_down = block_on(ListFindings::run(&FailingCall::new(2), &triage, input));

    // Assert
    assert!(matches!(triage_down, Err(ReadError::Triage(_))));
    assert!(matches!(seen_again_down, Err(ReadError::Stats(_))));
}

#[test]
fn current_triage_when_a_record_is_looked_up_matches_plan_technique_and_mode() {
    // Arrange
    let (stats, triage, audit) = (
        FailingCall::new(0),
        InMemoryFindingTriage::new(),
        InMemoryAuditLog::new(),
    );
    let changed = change(&stats, &triage, &audit, (TriageState::Fixed, None, AFTER)).unwrap();
    let key = changed.record.key().clone();
    let current = block_on(CurrentTriage::load(
        &triage,
        &[ExecutionMode::Sandbox, ExecutionMode::Live],
    ))
    .unwrap();

    // Act
    let found = current.record(
        &key.plan_id,
        key.technique_id.as_ref(),
        ExecutionMode::Sandbox,
    );
    let other_mode = current.record(&key.plan_id, key.technique_id.as_ref(), ExecutionMode::Live);
    let other_technique = current.record(&key.plan_id, None, ExecutionMode::Sandbox);

    // Assert
    assert_eq!(found, Some(&changed.record));
    assert_eq!((other_mode, other_technique), (None, None));
    assert!(
        CurrentTriage::default()
            .record(&key.plan_id, None, ExecutionMode::Sandbox)
            .is_none()
    );
}

#[test]
fn errors_when_shown_say_what_to_do_next() {
    // Arrange
    let errors = [
        TriageChangeError::Rule(TriageError::ReasonNotPlainText),
        TriageChangeError::Read(ReadError::FindingNotFound {
            key: FOUND.to_owned(),
        }),
        TriageChangeError::Store(FindingTriageError::Unavailable {
            reason: "timeout".to_owned(),
        }),
        TriageChangeError::Audit(AuditLogError::Unavailable {
            reason: "timeout".to_owned(),
        }),
    ];

    // Act
    let texts: Vec<String> = errors.iter().map(ToString::to_string).collect();

    // Assert
    assert!(texts[0].contains("plain text"));
    assert!(texts[1].contains("list the findings"));
    assert!(texts[2].contains("try again"));
    assert!(texts[3].contains("check the triage history"));
}
