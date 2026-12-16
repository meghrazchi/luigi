//! The live steps with their audit entries, shared by the CLI and the MCP server (ADR-0062 m).
//!
//! Each step writes its entry before its result is shown: a dry run or its refusal, then an
//! approval or its refusal. A refusal's entry is best effort, because the refusal stands either
//! way; a dry run or an approval that cannot be audited is refused.

use std::sync::Arc;

use luigi_core::{
    primitives::{
        ids::{IdSourcePort, TargetId},
        time::UtcTimestamp,
    },
    results::audit_chain::AuditActor,
};
use luigi_live::egress::resolver::EgressResolver;

use super::{
    error::LiveError,
    onboarding::{PreparedCheck, TargetCheck, check_entry, send_check},
    run::{
        ApprovedLiveRun, Confirmation, LiveAuditLog, LiveRunRequest, PreparedLiveRun,
        approval_entry, dry_run_entry, record, refusal_entry,
    },
};

/// Who acts, when and with which IDs.
#[derive(Clone, Copy)]
pub struct AuditContext<'context> {
    /// The person or client.
    pub actor: &'context AuditActor,
    /// Now.
    pub now: UtcTimestamp,
    /// The audit IDs.
    pub ids: &'context dyn IdSourcePort,
}

/// Audits the outcome of [`PlanLiveRun::prepare`](super::run::PlanLiveRun::prepare): the dry
/// run, or the refusal.
///
/// # Errors
///
/// The refusal of `planned`, or [`LiveError::AuditUnavailable`] when the dry run cannot be
/// audited.
pub async fn audit_dry_run<A: LiveAuditLog>(
    audit_log: &A,
    request: &LiveRunRequest,
    planned: Result<PreparedLiveRun, LiveError>,
    audit: AuditContext<'_>,
) -> Result<PreparedLiveRun, LiveError> {
    match planned {
        Ok(prepared) => {
            let entry = dry_run_entry(&prepared, audit.actor.clone(), audit.now, audit.ids);
            record(audit_log, entry).await.map(|()| prepared)
        }
        Err(error) => Err(refused(audit_log, request, error, audit).await),
    }
}

/// Approves the prepared run with `confirmation` and audits the approval, or the refusal.
///
/// # Errors
///
/// The [`LiveError`] of [`PreparedLiveRun::approve`], or [`LiveError::AuditUnavailable`] when the
/// approval cannot be audited; the run does not start then.
pub async fn approve_audited<A: LiveAuditLog>(
    audit_log: &A,
    request: &LiveRunRequest,
    prepared: PreparedLiveRun,
    confirmation: &Confirmation,
    audit: AuditContext<'_>,
) -> Result<ApprovedLiveRun, LiveError> {
    match prepared.approve(confirmation, audit.now) {
        Ok(approved) => {
            let entry = approval_entry(&approved, audit.actor.clone(), audit.now, audit.ids);
            record(audit_log, entry).await.map(|()| approved)
        }
        Err(error) => Err(refused(audit_log, request, error, audit).await),
    }
}

/// Audits a refusal as well as it can, and returns it.
///
/// # Errors
///
/// None: the refusal is returned whether or not its entry was written.
pub async fn refused<A: LiveAuditLog>(
    audit_log: &A,
    request: &LiveRunRequest,
    error: LiveError,
    audit: AuditContext<'_>,
) -> LiveError {
    refused_for(audit_log, &request.target_id, error, audit).await
}

/// Audits a refusal about `target_id` as well as it can, and returns it.
async fn refused_for<A: LiveAuditLog>(
    audit_log: &A,
    target_id: &TargetId,
    error: LiveError,
    audit: AuditContext<'_>,
) -> LiveError {
    let entry = refusal_entry(target_id, &error, audit.actor.clone(), audit.now, audit.ids);
    // The refusal stands whether or not its entry is written.
    let _unaudited = record(audit_log, entry).await;
    error
}

/// Sends the check of [`prepare_check`](super::onboarding::prepare_check) and audits it, or
/// audits its refusal. The report and its entry hold no text from the app.
///
/// # Errors
///
/// The refusal of `prepared`, or [`LiveError::AuditUnavailable`] when the check cannot be
/// audited.
pub async fn check_audited<A: LiveAuditLog>(
    audit_log: &A,
    target_id: &TargetId,
    prepared: Result<PreparedCheck, LiveError>,
    resolver: Arc<dyn EgressResolver>,
    audit: AuditContext<'_>,
) -> Result<TargetCheck, LiveError> {
    match prepared {
        Ok(prepared) => {
            let check = send_check(&prepared, resolver).await;
            let entry = check_entry(&check, audit.actor.clone(), audit.now, audit.ids);
            record(audit_log, entry).await.map(|()| check)
        }
        Err(error) => Err(refused_for(audit_log, target_id, error, audit).await),
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::results::audit_chain::AuditSafetyDecision;
    use luigi_test_support::{
        fakes::{audit_log::InMemoryAuditLog, keychain::MemoryKeychain},
        sequential_id_source::SequentialIdSource,
    };

    use super::*;
    use crate::{
        live::{
            dry_run::confirmation_code,
            run::{LivePorts, PlanLiveRun},
        },
        test_harness::{LIVE_AUTHORIZATION, LIVE_NOW, LiveFixture, live_environment},
    };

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

    #[test]
    fn plan_and_approve_audited_when_confirmed_write_the_dry_run_and_the_approval() {
        // Arrange
        let fixture = LiveFixture::standard();
        let request = fixture.request(Some(LIVE_AUTHORIZATION));
        let keychain = MemoryKeychain::default();
        let ports = LivePorts {
            environment: &live_environment,
            keychain: &keychain,
            now: LIVE_NOW.parse().unwrap(),
        };
        let ids = SequentialIdSource::new(300);
        let actor = alice();
        let audit = AuditContext {
            actor: &actor,
            now: ports.now,
            ids: &ids,
        };
        let audit_log = InMemoryAuditLog::new();

        // Act
        let planned = PlanLiveRun::prepare(&request, &ports, &ids);
        let prepared = block_on(audit_dry_run(&audit_log, &request, planned, audit))
            .ok()
            .unwrap();
        let code = Confirmation::TypedCode(confirmation_code(prepared.plan_hash()));
        let approved = block_on(approve_audited(
            &audit_log, &request, prepared, &code, audit,
        ))
        .unwrap();

        // Assert
        let actions: Vec<String> = audit_log
            .records()
            .iter()
            .map(|record| record.entry.action.clone())
            .collect();
        assert_eq!(actions, ["live.dry-run", "live.approve"]);
        assert_eq!(approved.dry_run().target_id.as_str(), "support-bot");
    }

    #[test]
    fn plan_and_approve_audited_when_refused_audit_the_refusal_even_if_the_log_fails() {
        // Arrange
        let fixture = LiveFixture::standard();
        let request = fixture.request(Some(LIVE_AUTHORIZATION));
        let keychain = MemoryKeychain::default();
        let late = LivePorts {
            environment: &live_environment,
            keychain: &keychain,
            now: "2027-02-01T00:00:00Z".parse().unwrap(),
        };
        let ports = LivePorts {
            now: LIVE_NOW.parse().unwrap(),
            ..late
        };
        let ids = SequentialIdSource::new(300);
        let actor = alice();
        let audit = AuditContext {
            actor: &actor,
            now: ports.now,
            ids: &ids,
        };
        let audit_log = InMemoryAuditLog::new();
        let broken_log = InMemoryAuditLog::new();

        // Act
        let audited = |log: &InMemoryAuditLog, ports: &LivePorts<'_>| {
            let planned = PlanLiveRun::prepare(&request, ports, &ids);
            block_on(audit_dry_run(log, &request, planned, audit))
        };
        let expired = audited(&audit_log, &late).err().unwrap();
        let prepared = audited(&audit_log, &ports).ok().unwrap();
        let stale = Confirmation::FullHash("blake3:00".to_owned());
        let refused_approval = block_on(approve_audited(
            &audit_log, &request, prepared, &stale, audit,
        ))
        .err()
        .unwrap();
        broken_log.fail_next_calls(1);
        let unaudited_dry_run = audited(&broken_log, &ports).err().unwrap();
        broken_log.fail_next_calls(1);
        let unaudited_refusal = audited(&broken_log, &late).err().unwrap();

        // Assert
        assert!(matches!(expired, LiveError::Scope { .. }));
        assert!(matches!(refused_approval, LiveError::StaleConfirmation));
        assert!(matches!(
            unaudited_dry_run,
            LiveError::AuditUnavailable { .. }
        ));
        assert!(matches!(unaudited_refusal, LiveError::Scope { .. }));
        let records = audit_log.records();
        let entries: Vec<_> = records.iter().map(|record| &record.entry).collect();
        assert_eq!(entries[0].action, "live.refused");
        assert!(matches!(
            entries[0].safety_decision,
            AuditSafetyDecision::Blocked { .. }
        ));
        assert_eq!(entries[1].action, "live.dry-run");
        assert_eq!(entries[2].action, "live.refused");
        assert_eq!(broken_log.records().len(), 0);
    }
}
