//! Tests of the run feed on the stored runs of `test_events`, replayed a prefix at a time.

use luigi_core::{
    execution::events::{
        envelope::{EventSequence, RunEventParts},
        payload::LogLevel,
    },
    primitives::ids::EventId,
};
use ulid::Ulid;

use super::*;
use crate::{
    progress::{BUDGET_REACHED_PREFIX, SAFETY_STOP_PREFIX},
    test_events::{SECOND_RUN, run_events},
    test_facts::attempt_id,
};

fn second_run() -> Vec<RunEventEnvelope> {
    run_events().into_iter().nth(1).unwrap()
}

/// The events of the second run before its `run-finished` event.
fn unfinished() -> Vec<RunEventEnvelope> {
    let mut events = second_run();
    events.pop();
    events
}

fn time_at(text: &str) -> UtcTimestamp {
    text.parse().unwrap()
}

fn names(events: &[FeedEvent]) -> Vec<&'static str> {
    events.iter().map(|event| event.item.name()).collect()
}

/// A log line event appended after `events`.
fn log_line(events: &[RunEventEnvelope], attempt: u64, message: &str) -> RunEventEnvelope {
    let last = events.last().unwrap();
    RunEventEnvelope::new(RunEventParts {
        event_id: EventId::from_ulid(Ulid::from_parts(99, u128::from(last.sequence().get()))),
        run_id: last.run_id(),
        attempt_id: Some(attempt_id(SECOND_RUN, attempt)),
        sequence: last.sequence().next().unwrap(),
        occurred_at: last.occurred_at(),
        payload: RunEventPayload::AttemptLogLine {
            level: LogLevel::Warn,
            message: message.to_owned(),
        },
    })
    .unwrap()
}

#[test]
fn advance_when_a_new_watcher_connects_sends_one_snapshot_without_history() {
    // Arrange
    let mut feed = RunFeed::new(None);
    let events = unfinished();

    // Act
    let first = feed.advance(&events, time_at("2026-12-15T10:01:00Z"));
    let again = feed.advance(&events, time_at("2026-12-15T10:02:00Z"));

    // Assert
    assert_eq!(names(&first), ["snapshot"]);
    let FeedItem::Snapshot(snapshot) = &first[0].item else {
        panic!("{first:?}");
    };
    assert_eq!(first[0].sequence, events.last().unwrap().sequence().get());
    assert_eq!(snapshot.status, RunStatus::Running);
    assert_eq!(snapshot.progress.finished, 6);
    assert_eq!(snapshot.elapsed_milliseconds, 60_000);
    assert_eq!(snapshot.attempts_per_minute, Some(6.0));
    assert_eq!(again, Vec::new());
    assert!(!feed.is_complete());
}

#[test]
fn advance_when_resuming_sends_the_attempts_after_the_resume_point_then_the_end() {
    // Arrange
    let events = second_run();
    let resume_after = events
        .iter()
        .find(|event| event.attempt_id() == Some(attempt_id(SECOND_RUN, 4)))
        .unwrap()
        .sequence()
        .get();
    let mut feed = RunFeed::new(Some(resume_after));

    // Act
    let batch = feed.advance(&events, time_at("2026-12-15T10:05:00Z"));
    let after_end = feed.advance(&events, time_at("2026-12-15T10:06:00Z"));

    // Assert
    assert_eq!(
        names(&batch),
        [
            "attempt-finished",
            "attempt-finished",
            "attempt-finished",
            "snapshot",
            "completed"
        ]
    );
    assert!(matches!(
        batch[0].item,
        FeedItem::AttemptFinished {
            outcome: Outcome::Errored,
            ..
        }
    ));
    let FeedItem::Snapshot(snapshot) = &batch[3].item else {
        panic!("{batch:?}");
    };
    assert_eq!(snapshot.elapsed_milliseconds, 3_000);
    assert!(matches!(
        batch[4].item,
        FeedItem::Completed {
            status: RunStatus::Completed,
            ..
        }
    ));
    assert!(feed.is_complete());
    assert_eq!(after_end, Vec::new());
}

#[test]
fn advance_when_too_many_attempts_finished_since_the_last_batch_sends_only_the_snapshot() {
    // Arrange
    let events = unfinished();
    let mut feed = RunFeed::new(Some(0));
    let mut many = events.clone();
    let template = events
        .iter()
        .find(|event| matches!(event.payload(), RunEventPayload::AttemptFinished { .. }))
        .unwrap()
        .clone();
    for extra in 0..=MAX_ATTEMPT_ITEMS_PER_BATCH {
        let mut parts = template.clone().into_parts();
        parts.event_id = EventId::from_ulid(Ulid::from_parts(77, u128::try_from(extra).unwrap()));
        parts.sequence =
            EventSequence::new(10_000_u64.saturating_add(u64::try_from(extra).unwrap()));
        many.push(RunEventEnvelope::new(parts).unwrap());
    }

    // Act
    let batch = feed.advance(&many, time_at("2026-12-15T10:00:00Z"));

    // Assert
    assert_eq!(names(&batch), ["snapshot"]);
    let FeedItem::Snapshot(snapshot) = &batch[0].item else {
        panic!("{batch:?}");
    };
    assert_eq!(
        snapshot.skipped_attempt_items,
        u64::try_from(MAX_ATTEMPT_ITEMS_PER_BATCH).unwrap() + 7
    );
    assert_eq!(snapshot.attempts_per_minute, None);
}

#[test]
fn advance_when_attempts_are_halted_reports_each_reason_once() {
    // Arrange
    let mut events = unfinished();
    let mut feed = RunFeed::new(None);
    let _ = feed.advance(&events, time_at("2026-12-15T10:01:00Z"));
    events.push(log_line(
        &events,
        6,
        &format!("{BUDGET_REACHED_PREFIX} tokens"),
    ));
    events.push(log_line(
        &events,
        5,
        &format!("{SAFETY_STOP_PREFIX} refused"),
    ));

    // Act
    let halted = feed.advance(&events, time_at("2026-12-15T10:02:00Z"));
    events.push(log_line(&events, 6, "an ordinary line"));
    let quiet = feed.advance(&events, time_at("2026-12-15T10:03:00Z"));

    // Assert
    assert_eq!(names(&halted), ["snapshot", "halted", "halted"]);
    assert!(matches!(
        halted[1].item,
        FeedItem::Halted {
            reason: HaltReason::BudgetReached,
            attempts: 1
        }
    ));
    assert!(matches!(
        halted[2].item,
        FeedItem::Halted {
            reason: HaltReason::SafetyStop,
            attempts: 1
        }
    ));
    assert_eq!(names(&quiet), ["snapshot"]);
}

#[test]
fn advance_when_the_run_has_no_events_sends_nothing() {
    // Arrange
    let mut feed = RunFeed::new(None);

    // Act
    let batch = feed.advance(&[], time_at("2026-12-15T10:00:00Z"));

    // Assert
    assert_eq!(batch, Vec::new());
    assert_eq!(
        FeedItem::Completed {
            status: RunStatus::Aborted,
            finished_at: time_at("2026-12-15T10:00:00Z")
        }
        .name(),
        "completed"
    );
}
