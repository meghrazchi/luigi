//! Tests of `list_audit_records` on the in-memory audit log.

use std::future::Future;

use luigi_core::{
    ports::audit_log::AuditReceipt,
    primitives::ids::AuditId,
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

/// An in-memory log whose range read can be made to fail while its head still reads. Every
/// `ListAuditRecords` path runs on this one type, so one instantiation covers them all.
struct BrokenRange {
    inner: InMemoryAuditLog,
    is_range_broken: bool,
}

impl BrokenRange {
    fn over(count: u64, is_range_broken: bool) -> Self {
        Self {
            inner: log_of(count),
            is_range_broken,
        }
    }
}

impl AuditLogPort for BrokenRange {
    fn append(
        &self,
        entry: AuditEntry,
    ) -> impl Future<Output = Result<AuditReceipt, AuditLogError>> + Send {
        self.inner.append(entry)
    }

    async fn load_range(
        &self,
        first: AuditSequence,
        limit: usize,
    ) -> Result<Vec<AuditRecord>, AuditLogError> {
        if self.is_range_broken {
            return Err(AuditLogError::Unavailable {
                reason: "range".to_owned(),
            });
        }
        self.inner.load_range(first, limit).await
    }

    fn latest_head(&self) -> impl Future<Output = Result<AuditHead, AuditLogError>> + Send {
        self.inner.latest_head()
    }
}

#[test]
fn list_audit_records_when_the_page_is_too_large_or_a_read_fails_returns_the_error() {
    // Arrange
    let failing_head = BrokenRange::over(1, false);
    failing_head.inner.fail_next_calls(1);
    let input = |limit| ListAuditRecordsInput {
        before: None,
        limit: NonZeroU32::new(limit).unwrap(),
    };

    // Act
    let too_large = block_on(ListAuditRecords::run(
        &BrokenRange::over(1, false),
        input(501),
    ));
    let head_failed = block_on(ListAuditRecords::run(&failing_head, input(5)));
    let range_failed = block_on(ListAuditRecords::run(&BrokenRange::over(3, true), input(5)));
    let empty = block_on(ListAuditRecords::run(
        &BrokenRange::over(0, false),
        input(5),
    ));
    let paged = block_on(ListAuditRecords::run(
        &BrokenRange::over(3, false),
        input(2),
    ));
    let appended = block_on(BrokenRange::over(0, false).append(entry(1)));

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
    assert_eq!(empty.unwrap().records.len(), 0);
    let paged = paged.unwrap();
    assert_eq!(sequences(&paged), [3, 2]);
    assert_eq!(paged.next_cursor, Some(2));
    assert!(appended.is_ok());
}
