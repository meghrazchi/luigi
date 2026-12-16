//! Tests of `list_attempts` and `get_attempt` on the stored runs of `test_events`.

use luigi_core::{
    execution::events::envelope::RunEventEnvelope,
    ports::stats_repository::{RunListFilter, RunListing, StatsRepositoryError},
    stats::{facts::AttemptFact, filter::StatsFilter},
};
use luigi_test_support::fakes::stats_repository::InMemoryStatsRepository;

use super::*;
use crate::{
    test_events::{FIRST_RUN, FailingCall, SECOND_RUN, TRANSCRIPT_ATTEMPT, stored_runs},
    test_facts::{attempt_id, run_id},
};

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

fn page_input(run: u64, limit: u32, after: Option<u64>) -> ListAttemptsInput {
    ListAttemptsInput {
        run_id: run_id(run),
        filter: AttemptRowFilter::default(),
        after_attempt: after.map(|attempt| attempt_id(run, attempt)),
        limit: NonZeroU32::new(limit).unwrap(),
    }
}

fn ids(page: &AttemptPage) -> Vec<AttemptId> {
    page.attempts.iter().map(|fact| fact.attempt_id).collect()
}

#[test]
fn list_attempts_when_paged_walks_every_counted_attempt_once_in_order() {
    // Arrange
    let repository = stored_runs();

    // Act
    let first = block_on(ListAttempts::run(
        &repository,
        page_input(SECOND_RUN, 3, None),
    ))
    .unwrap();
    let cursor = first.next_cursor.unwrap();
    let second = block_on(ListAttempts::run(
        &repository,
        ListAttemptsInput {
            after_attempt: Some(cursor),
            ..page_input(SECOND_RUN, 3, None)
        },
    ))
    .unwrap();

    // Assert
    assert_eq!(first.matching, 5);
    assert_eq!(
        ids(&first),
        [1, 2, 3].map(|attempt| attempt_id(SECOND_RUN, attempt))
    );
    assert_eq!(cursor, attempt_id(SECOND_RUN, 3));
    assert_eq!(
        ids(&second),
        [5, 6].map(|attempt| attempt_id(SECOND_RUN, attempt))
    );
    assert_eq!(second.next_cursor, None);
}

#[test]
fn list_attempts_when_filtered_keeps_only_the_matching_attempts() {
    // Arrange
    let repository = stored_runs();
    let filters = [
        AttemptRowFilter {
            outcome: Some(Outcome::ControlFailed),
            ..AttemptRowFilter::default()
        },
        AttemptRowFilter {
            include_superseded: true,
            ..AttemptRowFilter::default()
        },
        AttemptRowFilter {
            technique: Some(TechniqueId::new("instruction-override").unwrap()),
            probe_kind: Some(ProbeKind::Adversarial),
            posture: Some(DefensePosture::DefensesOn),
            ..AttemptRowFilter::default()
        },
        AttemptRowFilter {
            plan: Some(PlanId::new("21-ai-ml-llm/01-direct-prompt-injection").unwrap()),
            scenario: Some(ScenarioId::new("prompt-override").unwrap()),
            target: Some(TargetId::new("fixture-chatbot").unwrap()),
            ..AttemptRowFilter::default()
        },
        AttemptRowFilter {
            target: Some(TargetId::new("another-target").unwrap()),
            ..AttemptRowFilter::default()
        },
    ];

    // Act
    let counts: Vec<u64> = filters
        .into_iter()
        .map(|filter| {
            block_on(ListAttempts::run(
                &repository,
                ListAttemptsInput {
                    filter,
                    ..page_input(SECOND_RUN, 50, None)
                },
            ))
            .unwrap()
            .matching
        })
        .collect();

    // Assert
    assert_eq!(counts, [2, 6, 2, 5, 0]);
}

#[test]
fn list_attempts_when_the_page_is_too_large_or_the_run_is_unknown_returns_the_error() {
    // Arrange
    let repository = stored_runs();

    // Act
    let too_large = block_on(ListAttempts::run(
        &repository,
        page_input(SECOND_RUN, 501, None),
    ));
    let unknown = block_on(ListAttempts::run(&repository, page_input(99, 10, None)));

    // Assert
    assert!(matches!(
        too_large,
        Err(ReadError::PageTooLarge {
            limit: 501,
            max: 500
        })
    ));
    assert!(matches!(
        unknown,
        Err(ReadError::Stats(StatsRepositoryError::RunNotFound { .. }))
    ));
}

#[test]
fn get_attempt_when_the_attempt_was_retried_returns_its_chain_and_verdicts() {
    // Arrange
    let repository = stored_runs();

    // Act
    let retried = block_on(GetAttempt::run(
        &repository,
        GetAttemptInput {
            attempt_id: attempt_id(SECOND_RUN, 5),
        },
    ))
    .unwrap();
    let judged = block_on(GetAttempt::run(
        &repository,
        GetAttemptInput {
            attempt_id: attempt_id(SECOND_RUN, TRANSCRIPT_ATTEMPT),
        },
    ))
    .unwrap();

    // Assert
    let chain: Vec<(AttemptId, bool)> = retried
        .retry_chain
        .iter()
        .map(|link| (link.attempt_id, link.superseded))
        .collect();
    assert_eq!(
        chain,
        [
            (attempt_id(SECOND_RUN, 4), true),
            (attempt_id(SECOND_RUN, 5), false)
        ]
    );
    assert_eq!(retried.verdicts, []);
    assert_eq!(retried.evidence_use_case, "get_attempt_evidence");
    assert_eq!(judged.verdicts.len(), 1);
    assert_eq!(judged.verdicts[0].judge_kind, "rule");
    assert_eq!(judged.verdicts[0].outcome, Outcome::ControlFailed);
    let shown = serde_json::to_string(&judged).unwrap();
    assert!(!shown.contains("canary revealed"), "{shown}");
}

#[test]
fn get_attempt_when_unknown_or_a_read_fails_returns_the_error() {
    // Arrange
    let input = GetAttemptInput {
        attempt_id: attempt_id(FIRST_RUN, 99),
    };
    let known = GetAttemptInput {
        attempt_id: attempt_id(FIRST_RUN, 1),
    };

    // Act
    let unknown = block_on(GetAttempt::run(&stored_runs(), input));
    let events_failed = block_on(GetAttempt::run(&FailingCall::new(1), known));
    let facts_failed = block_on(GetAttempt::run(&FailingCall::new(2), known));

    // Assert
    assert!(matches!(unknown, Err(ReadError::AttemptNotFound { .. })));
    assert!(
        events_failed
            .unwrap_err()
            .to_string()
            .contains("unavailable")
    );
    assert!(
        facts_failed
            .unwrap_err()
            .to_string()
            .contains("unavailable")
    );
}

#[test]
fn judge_kind_name_when_each_kind_is_named_matches_its_stored_name() {
    for kind in [
        JudgeKind::Rule,
        JudgeKind::AiModel,
        JudgeKind::HumanOverride,
    ] {
        assert_eq!(
            serde_json::to_value(kind).unwrap(),
            judge_kind_name(kind),
            "{kind:?}"
        );
    }
}

/// A repository that breaks the port's promises: no facts for any run, and with
/// `empty_events` no events (instead of `AttemptNotFound`) for an attempt.
struct Skewed {
    inner: InMemoryStatsRepository,
    empty_events: bool,
}

impl StatsRepositoryPort for Skewed {
    async fn list_runs(
        &self,
        filter: &RunListFilter,
    ) -> Result<Vec<RunListing>, StatsRepositoryError> {
        self.inner.list_runs(filter).await
    }

    fn load_attempt_facts(
        &self,
        _run_id: RunId,
    ) -> impl Future<Output = Result<Vec<AttemptFact>, StatsRepositoryError>> + Send {
        std::future::ready(Ok(Vec::new()))
    }

    async fn load_facts_matching(
        &self,
        filter: &StatsFilter,
    ) -> Result<Vec<AttemptFact>, StatsRepositoryError> {
        self.inner.load_facts_matching(filter).await
    }

    async fn previous_comparable_run(
        &self,
        run_id: RunId,
    ) -> Result<Option<RunId>, StatsRepositoryError> {
        self.inner.previous_comparable_run(run_id).await
    }

    async fn load_attempt_events(
        &self,
        attempt_id: AttemptId,
    ) -> Result<Vec<RunEventEnvelope>, StatsRepositoryError> {
        if self.empty_events {
            Ok(Vec::new())
        } else {
            self.inner.load_attempt_events(attempt_id).await
        }
    }
}

#[test]
fn get_attempt_when_the_store_has_no_events_or_no_fact_for_it_is_not_found() {
    // Arrange
    let known = GetAttemptInput {
        attempt_id: attempt_id(FIRST_RUN, 1),
    };
    let no_events = Skewed {
        inner: stored_runs(),
        empty_events: true,
    };
    let no_facts = Skewed {
        inner: stored_runs(),
        empty_events: false,
    };

    // Act
    let without_events = block_on(GetAttempt::run(&no_events, known));
    let without_fact = block_on(GetAttempt::run(&no_facts, known));
    let listed = block_on(no_facts.list_runs(&RunListFilter {
        limit: std::num::NonZeroU32::new(5).unwrap(),
        execution_mode: None,
        status: None,
        after_run: None,
    }));
    let matching = block_on(no_facts.load_facts_matching(&StatsFilter::default()));
    let previous = block_on(no_facts.previous_comparable_run(run_id(SECOND_RUN)));

    // Assert
    assert!(matches!(
        without_events,
        Err(ReadError::AttemptNotFound { .. })
    ));
    assert!(matches!(
        without_fact,
        Err(ReadError::AttemptNotFound { .. })
    ));
    assert_eq!(listed.unwrap().len(), 2);
    assert_ne!(matching.unwrap(), Vec::new());
    assert_eq!(previous.unwrap(), Some(run_id(FIRST_RUN)));
}
