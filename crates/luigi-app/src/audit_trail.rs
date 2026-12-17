//! `list_audit_records`: the tamper-evident audit log, newest first, a page at a time
//! (ADR-0012, ADR-0027, ADR-0065).
//!
//! Required role: `admin` (the design brief's audit log page; open question Q10 asks whether
//! auditors get their own role). The log is a hash chain with contiguous sequence numbers, so
//! the cursor is a sequence number: a page lists the records before it.

use std::num::NonZeroU32;

use luigi_core::{
    ports::audit_log::{AuditLogError, AuditLogPort},
    primitives::time::UtcTimestamp,
    results::audit_chain::{AuditRecord, AuditSequence},
};
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::Value;

use crate::roles::{RequiredRole, UseCase};

/// The page size when none is asked for.
pub const DEFAULT_AUDIT_PAGE_SIZE: NonZeroU32 = NonZeroU32::MIN.saturating_add(49);

/// The largest page of audit records.
pub const MAX_AUDIT_PAGE_SIZE: u32 = 500;

/// One audit record as the audit page shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AuditRecordView {
    /// Its position in the chain, from 1.
    pub sequence: u64,
    /// The entry's identifier.
    pub audit_id: String,
    /// When the action ran (UTC).
    pub occurred_at: UtcTimestamp,
    /// Who acted: `{"kind": "cli-user", "user": ...}` and the like.
    pub actor: Value,
    /// The action, such as `run.start` or `live.dry-run`.
    pub action: String,
    /// What it acted on, such as a run ID.
    pub target: String,
    /// What the safety policy decided.
    pub safety_decision: Value,
    /// Extra structured details, recorded by Luigi itself.
    pub details: Value,
    /// The hash of the record before it.
    pub previous_hash: String,
    /// The hash of this record.
    pub entry_hash: String,
}

impl AuditRecordView {
    /// The view of a stored record.
    fn from_record(record: AuditRecord) -> Self {
        let entry = record.entry;
        Self {
            sequence: record.sequence.get(),
            audit_id: entry.audit_id.to_string(),
            occurred_at: entry.occurred_at,
            actor: serde_json::to_value(&entry.actor).unwrap_or(Value::Null),
            action: entry.action,
            target: entry.target,
            safety_decision: serde_json::to_value(&entry.safety_decision).unwrap_or(Value::Null),
            details: entry.details,
            previous_hash: record.previous_hash.to_string(),
            entry_hash: record.entry_hash.to_string(),
        }
    }
}

/// One page of the audit log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AuditPage {
    /// The records, newest first.
    pub records: Vec<AuditRecordView>,
    /// The sequence number of the newest record of the log.
    pub head_sequence: u64,
    /// The cursor of the next (older) page; `None` on the last page.
    pub next_cursor: Option<u64>,
}

/// Which page to list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListAuditRecordsInput {
    /// Only records before this sequence number; the newest records when `None`.
    pub before: Option<u64>,
    /// The most records to return, at most [`MAX_AUDIT_PAGE_SIZE`].
    pub limit: NonZeroU32,
}

/// Why the audit log could not be listed.
#[derive(Debug, thiserror::Error)]
pub enum AuditTrailError {
    /// A page larger than [`MAX_AUDIT_PAGE_SIZE`].
    #[error("a page of {limit} audit records is above the maximum of {max}; ask for fewer")]
    PageTooLarge {
        /// The requested size.
        limit: u32,
        /// The largest page.
        max: u32,
    },
    /// The log could not be read.
    #[error("{0}; check the database with `luigi doctor`")]
    Log(#[source] AuditLogError),
}

/// The `list_audit_records` use case.
#[derive(Clone, Copy, Debug)]
pub struct ListAuditRecords;

impl UseCase for ListAuditRecords {
    const NAME: &'static str = "list_audit_records";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Admin;
    type Input = ListAuditRecordsInput;
    type Output = AuditPage;
}

impl ListAuditRecords {
    /// Reads the head, then the page of records before the cursor.
    ///
    /// # Errors
    ///
    /// [`AuditTrailError::PageTooLarge`] above [`MAX_AUDIT_PAGE_SIZE`], and
    /// [`AuditTrailError::Log`] when the log cannot be read.
    pub async fn run<A: AuditLogPort>(
        audit_log: &A,
        input: ListAuditRecordsInput,
    ) -> Result<AuditPage, AuditTrailError> {
        let limit = input.limit.get();
        if limit > MAX_AUDIT_PAGE_SIZE {
            return Err(AuditTrailError::PageTooLarge {
                limit,
                max: MAX_AUDIT_PAGE_SIZE,
            });
        }
        let head = audit_log
            .latest_head()
            .await
            .map_err(AuditTrailError::Log)?
            .sequence
            .get();
        let newest = input
            .before
            .map_or(head, |before| before.saturating_sub(1).min(head));
        if newest == 0 {
            return Ok(AuditPage {
                records: Vec::new(),
                head_sequence: head,
                next_cursor: None,
            });
        }
        let oldest = newest
            .saturating_sub(u64::from(limit).saturating_sub(1))
            .max(1);
        let count =
            usize::try_from(newest.saturating_sub(oldest).saturating_add(1)).unwrap_or(usize::MAX);
        let mut records: Vec<AuditRecordView> = audit_log
            .load_range(AuditSequence::new(oldest), count)
            .await
            .map_err(AuditTrailError::Log)?
            .into_iter()
            .map(AuditRecordView::from_record)
            .collect();
        records.reverse();
        Ok(AuditPage {
            records,
            head_sequence: head,
            next_cursor: (oldest > 1).then_some(oldest),
        })
    }
}

#[cfg(test)]
mod tests;
