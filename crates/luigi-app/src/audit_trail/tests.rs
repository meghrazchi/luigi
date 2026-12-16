//! Tests of `list_audit_records` on the in-memory audit log.

use std::future::{Future, ready};

use luigi_core::{
    ports::audit_log::AuditReceipt,
    primitives::{content_hash::ContentHash, ids::AuditId},
    results::audit_chain::{AuditActor, AuditEntry, AuditHead, AuditSafetyDecision},
};
use luigi_test_support::fakes::audit_log::InMemoryAuditLog;
use ulid::Ulid;

use super::*;

fn block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

fn entry(number: u64) -> AuditEntry {
    AuditEntry {
        audit_id: AuditId::from_ulid(Ulid::from_parts(number, 1)),
        occurred_at: UtcTimestamp::from_unix_milliseconds(1_765_792_800_000).unwrap(),
        actor: AuditActor::CliUser {
            user: "alice".to_owned(),
        },
        action: "run.start".to_owned(),
        target: format!("run-{number}"),
        safety_decision: AuditSafetyDecision::Allowed,
        details: serde_json::json!({ "number": number }),
    }
}

fn log_of(count: u64) -> InMemoryAuditLog {
    let log = InMemoryAuditLog::new();
    for number in 1..=count {
        block_on(log.append(entry(number))).unwrap();
    }
    log
}

fn page(log: &InMemoryAuditLog, before: Option<u64>, limit: u32) -> AuditPage {
    block_on(ListAuditRecords::run(
        log,
        ListAuditRecordsInput {
            before,
            limit: NonZeroU32::new(limit).unwrap(),
        },
    ))
    .unwrap()
}

fn sequences(page: &AuditPage) -> Vec<u64> {
    page.records.iter().map(|record| record.sequence).collect()
}

#[test]
fn list_audit_records_when_paged_walks_the_log_newest_first() {
    // Arrange
    let log = log_of(5);

    // Act
    let first = page(&log, None, 2);
    let second = page(&log, first.next_cursor, 2);
    let last = page(&log, second.next_cursor, 2);

    // Assert
    assert_eq!(sequences(&first), [5, 4]);
    assert_eq!(sequences(&second), [3, 2]);
    assert_eq!(sequences(&last), [1]);
    assert_eq!(last.next_cursor, None);
    assert_eq!(first.head_sequence, 5);
    let newest = &first.records[0];
    assert_eq!(newest.actor["kind"], "cli-user");
    assert_eq!(newest.safety_decision["decision"], "allowed");
    assert_eq!(newest.target, "run-5");
}

#[test]
fn list_audit_records_when_nothing_is_before_the_cursor_returns_an_empty_page() {
    // Act
    let empty_log = page(&InMemoryAuditLog::new(), None, 10);
    let before_first = page(&log_of(2), Some(1), 10);
    let beyond_head = page(&log_of(2), Some(99), 10);

    // Assert
    assert_eq!(sequences(&empty_log), Vec::<u64>::new());
    assert_eq!(sequences(&before_first), Vec::<u64>::new());
    assert_eq!(sequences(&beyond_head), [2, 1]);
}

/// A log whose head reads and whose range read fails.
struct BrokenRange;

impl AuditLogPort for BrokenRange {
    fn append(
        &self,
        _entry: AuditEntry,
    ) -> impl Future<Output = Result<AuditReceipt, AuditLogError>> + Send {
        ready(Err(AuditLogError::Unavailable {
            reason: "read only".to_owned(),
        }))
    }

    fn load_range(
        &self,
        _first: AuditSequence,
        _limit: usize,
    ) -> impl Future<Output = Result<Vec<AuditRecord>, AuditLogError>> + Send {
        ready(Err(AuditLogError::Unavailable {
            reason: "range".to_owned(),
        }))
    }

    fn latest_head(&self) -> impl Future<Output = Result<AuditHead, AuditLogError>> + Send {
        ready(Ok(AuditHead {
            sequence: AuditSequence::new(3),
            entry_hash: ContentHash::of_text("head"),
        }))
    }
}

#[test]
fn list_audit_records_when_the_page_is_too_large_or_a_read_fails_returns_the_error() {
    // Arrange
    let failing_head = log_of(1);
    failing_head.fail_next_calls(1);
    let input = |limit| ListAuditRecordsInput {
        before: None,
        limit: NonZeroU32::new(limit).unwrap(),
    };

    // Act
    let too_large = block_on(ListAuditRecords::run(&log_of(1), input(501)));
    let head_failed = block_on(ListAuditRecords::run(&failing_head, input(5)));
    let range_failed = block_on(ListAuditRecords::run(&BrokenRange, input(5)));

    // Assert
    assert!(matches!(
        too_large,
        Err(AuditTrailError::PageTooLarge {
            limit: 501,
            max: 500
        })
    ));
    assert!(
        head_failed
            .unwrap_err()
            .to_string()
            .contains("luigi doctor")
    );
    assert!(range_failed.unwrap_err().to_string().contains("range"));
    assert!(block_on(BrokenRange.append(entry(1))).is_err());
}
