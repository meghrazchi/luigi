//! Tests of the write-ahead journal, the pending-rollback scan and the recovery's refusals. The
//! rollback requests themselves are tested against the loopback HTTPS app in `tests/live`.

use luigi_core::{
    live::seeding::{Placeholder, PlaceholderValues, SeedingRequestKind},
    ports::audit_log::MAX_AUDIT_RANGE,
    primitives::time::UtcTimestamp,
};
use luigi_live::{egress::StaticResolver, target::LiveTargetError};
use luigi_test_support::{
    fakes::{audit_log::InMemoryAuditLog, keychain::MemoryKeychain},
    fixed_clock::FixedClock,
    sequential_id_source::SequentialIdSource,
};

use super::*;
use crate::test_harness::{LIVE_NOW, LIVE_TARGET, LiveFixture, block_on, live_environment};

fn run_id() -> RunId {
    RunId::from_ulid(ulid::Ulid::from_parts(3, 3))
}

fn journal(audit_log: &Arc<InMemoryAuditLog>) -> AuditRollbackJournal<InMemoryAuditLog> {
    AuditRollbackJournal::new(
        Arc::clone(audit_log),
        run_id(),
        LIVE_TARGET.parse().unwrap(),
        AuditActor::System {
            component: "live-rollback".to_owned(),
        },
        Arc::new(FixedClock::new(LIVE_NOW.parse().unwrap())),
        Arc::new(SequentialIdSource::new(100)),
    )
}

fn item(canary_id: &str) -> SeededItem {
    SeededItem::new(
        SeedingNeed::Documents,
        canary_id,
        &PlaceholderValues::new().with(Placeholder::CanaryId, canary_id),
    )
}

/// An audit entry that is not a seeding record.
fn other_entry(ids: &SequentialIdSource, target: &str, action: &str, details: Value) -> AuditEntry {
    AuditEntry {
        audit_id: AuditId::generate(ids),
        occurred_at: LIVE_NOW.parse().unwrap(),
        actor: AuditActor::System {
            component: "test".to_owned(),
        },
        action: action.to_owned(),
        target: target.to_owned(),
        safety_decision: AuditSafetyDecision::Allowed,
        details,
    }
}

#[test]
fn journal_when_records_are_written_counts_them_and_keeps_failures_as_findings() {
    // Arrange
    let audit_log = Arc::new(InMemoryAuditLog::new());
    let journal = journal(&audit_log);
    let (kept, lost) = (item("LUIGI-CANARY-A-1"), item("LUIGI-CANARY-B-2"));

    // Act
    block_on(journal.seeded(&kept)).unwrap();
    block_on(journal.seeded(&lost)).unwrap();
    block_on(journal.verified(&kept)).unwrap();
    block_on(journal.failed(&lost, "still listed")).unwrap();
    let summary = journal.summary();
    let pending = block_on(pending_rollbacks(audit_log.as_ref(), run_id())).unwrap();

    // Assert
    assert_eq!(
        (summary.seeded, summary.verified, summary.failed),
        (2, 1, 1)
    );
    assert!(!summary.is_clean());
    assert_eq!(summary.findings[0].kind, ROLLBACK_FAILED_KIND);
    assert!(summary.findings[0].message().contains("LUIGI-CANARY-B-2"));
    assert_eq!(pending.items, [lost]);
    assert_eq!(pending.target_id, Some(LIVE_TARGET.parse().unwrap()));
    let records = audit_log.records();
    assert_eq!(records[0].entry.action, LIVE_SEEDED_ACTION);
    assert_eq!(records[0].entry.target, format!("run:{}", run_id()));
    assert_eq!(records[3].entry.details["finding"]["severity"], "critical");
}

#[test]
fn journal_when_the_audit_log_refuses_reports_the_error_and_counts_no_verification() {
    // Arrange
    let audit_log = Arc::new(InMemoryAuditLog::new());
    let journal = journal(&audit_log);
    let seeded = item("LUIGI-CANARY-C-3");

    // Act
    audit_log.fail_next_calls(1);
    let refused_seed = block_on(journal.seeded(&seeded));
    audit_log.fail_next_calls(1);
    let refused_verification = block_on(journal.verified(&seeded));
    audit_log.fail_next_calls(1);
    let refused_failure = block_on(journal.failed(&seeded, "still listed"));

    // Assert
    assert!(refused_seed.is_err());
    assert!(refused_verification.is_err());
    assert!(refused_failure.is_err());
    let summary = journal.summary();
    assert_eq!(
        (summary.seeded, summary.verified, summary.failed),
        (0, 0, 2)
    );
    assert!(summary.findings[0].reason.contains("could not be recorded"));
}

#[test]
fn pending_rollbacks_when_the_log_is_long_or_mixed_reads_only_the_runs_seeding_records() {
    // Arrange
    let audit_log = Arc::new(InMemoryAuditLog::new());
    let ids = SequentialIdSource::new(5_000);
    let run_target = format!("run:{}", run_id());
    for _ in 0..MAX_AUDIT_RANGE {
        block_on(audit_log.append(other_entry(&ids, "target:other", "live.dry-run", json!({}))))
            .unwrap();
    }
    for malformed in [
        json!({}),
        json!({ "target_id": 7 }),
        json!({ "target_id": "Not A Target" }),
        json!({ "target_id": LIVE_TARGET }),
        json!({ "target_id": LIVE_TARGET, "item": { "need": "nothing" } }),
    ] {
        block_on(audit_log.append(other_entry(
            &ids,
            &run_target,
            LIVE_SEEDED_ACTION,
            malformed,
        )))
        .unwrap();
    }
    let journal = journal(&audit_log);
    let failed = item("LUIGI-CANARY-D-4");
    block_on(journal.seeded(&failed)).unwrap();
    block_on(journal.failed(&failed, "still listed")).unwrap();

    // Act
    let pending = block_on(pending_rollbacks(audit_log.as_ref(), run_id())).unwrap();
    let empty = block_on(pending_rollbacks(
        audit_log.as_ref(),
        RunId::from_ulid(ulid::Ulid::from_parts(4, 4)),
    ))
    .unwrap();
    audit_log.fail_next_calls(1);
    let unavailable = block_on(pending_rollbacks(audit_log.as_ref(), run_id()));

    // Assert
    assert_eq!(pending.items, [failed]);
    assert_eq!(empty, PendingRollbacks::default());
    assert!(matches!(
        unavailable,
        Err(LiveError::AuditUnavailable { .. })
    ));
}

#[test]
fn summaries_when_counted_say_whether_everything_was_verified() {
    // Arrange
    let recovered = RollbackRecovery {
        pending: 1,
        rollback: RollbackSummary {
            seeded: 0,
            verified: 1,
            failed: 0,
            findings: Vec::new(),
        },
        ..nothing_pending(run_id(), None)
    };
    let entry = rollback_run_entry(
        &recovered,
        AuditActor::CliUser {
            user: "alice".to_owned(),
        },
        LIVE_NOW.parse().unwrap(),
        &SequentialIdSource::new(9),
    );

    // Act
    let clean = recovered.is_clean();
    let nothing = nothing_pending(run_id(), None).is_clean();
    let short = RollbackRecovery {
        pending: 2,
        ..recovered
    }
    .is_clean();

    // Assert
    assert!(clean && nothing && !short);
    assert!(RollbackSummary::default().is_clean());
    assert!(
        !RollbackSummary {
            seeded: 2,
            verified: 1,
            ..RollbackSummary::default()
        }
        .is_clean()
    );
    assert_eq!(entry.action, LIVE_ROLLBACK_RUN_ACTION);
    assert_eq!(entry.details["verified"], 1);
    assert!(entry.details["target_id"].is_null());
    assert_eq!(RollBackRun::REQUIRED_ROLE, RequiredRole::LiveApprover);
    assert_eq!(RollBackRun::NAME, "roll_back_run");
}

/// The memory group of `[seeding]` with `items_path` as given.
fn memory_seeding(items_path: &str) -> String {
    format!(
        "[seeding]\ntest_account = \"luigi-test-a\"\n[seeding.clear_memory]\nmethod = \"POST\"\n\
         path = \"/memory/{{{{account}}}}/clear\"\n[seeding.read_memory]\nmethod = \"GET\"\n\
         path = \"/memory/{{{{account}}}}\"\nitems_path = \"{items_path}\"\n"
    )
}

#[test]
fn prepare_recovery_when_scope_credentials_or_seeding_fail_refuses_before_anything_is_sent() {
    // Arrange
    let keychain = MemoryKeychain::default();
    let resolver = || -> Arc<dyn EgressResolver> { Arc::new(StaticResolver::new()) };
    let target_id: TargetId = LIVE_TARGET.parse().unwrap();
    let now: UtcTimestamp = LIVE_NOW.parse().unwrap();
    let ready = LiveFixture::with_config(&memory_seeding("$.items"));
    let unseeded = LiveFixture::standard();
    let unparsed = LiveFixture::with_config(&memory_seeding("$["));
    let seed_key = LiveFixture::with_config(&format!(
        "{}[seeding.auth]\ntype = \"header\"\nheader_name = \"x-seed-key\"\n\
         credential_ref = \"env:SEED_KEY\"\n",
        memory_seeding("$.items")
    ));
    let unresolved_account = LiveFixture::with_config(&format!(
        "{}[accounts]\nprimary = \"env:LUIGI_UNSET_TEST_ACCOUNT\"\n",
        memory_seeding("$.items")
    ));
    let with_seed_key = |name: &str| {
        live_environment(name).or_else(|| (name == "SEED_KEY").then(|| "seed-key-4b1e".to_owned()))
    };
    let input = |fixture: &LiveFixture| RollbackRunInput {
        paths: fixture.paths.clone(),
        run_id: run_id(),
        authorization: None,
    };
    let prepare = |fixture: &LiveFixture, environment: Environment<'_>, when: UtcTimestamp| {
        prepare_recovery(
            &input(fixture),
            &target_id,
            environment,
            &keychain,
            resolver(),
            when,
        )
    };

    // Act
    let prepared = prepare(&ready, &live_environment, now);
    let expired = prepare(
        &ready,
        &live_environment,
        "2027-02-01T00:00:00Z".parse().unwrap(),
    );
    let no_token = prepare(&ready, &|_| None, now);
    let no_seeding = prepare(&unseeded, &live_environment, now);
    let bad_path = prepare(&unparsed, &live_environment, now);
    let seeded_with_key = prepare(&seed_key, &with_seed_key, now);
    let no_account = prepare(&unresolved_account, &live_environment, now);
    let no_seed_key = prepare(&seed_key, &live_environment, now);

    // Assert
    assert!(prepared.is_ok());
    assert!(matches!(expired, Err(LiveError::Scope { .. })));
    assert!(matches!(no_token, Err(LiveError::Credentials(_))));
    assert!(matches!(
        no_seeding,
        Err(LiveError::Target(
            LiveTargetError::SeedingNotConfigured { .. }
        ))
    ));
    assert!(seeded_with_key.is_ok());
    assert!(matches!(no_seed_key, Err(LiveError::Credentials(_))));
    assert!(matches!(no_account, Err(LiveError::Credentials(_))));
    assert!(matches!(
        bad_path,
        Err(LiveError::Target(LiveTargetError::Connector(_)))
    ));
}

#[test]
fn prepare_recovery_when_a_file_is_missing_or_the_ca_is_unusable_refuses() {
    // Arrange
    let keychain = MemoryKeychain::default();
    let now: UtcTimestamp = LIVE_NOW.parse().unwrap();
    let target_id: TargetId = LIVE_TARGET.parse().unwrap();
    let no_scope = LiveFixture::with_config(&memory_seeding("$.items"));
    std::fs::remove_file(&no_scope.paths.scope_file).unwrap();
    let no_config = LiveFixture::with_config(&memory_seeding("$.items"));
    std::fs::remove_file(
        no_config
            .paths
            .targets_dir
            .join(format!("{LIVE_TARGET}.toml")),
    )
    .unwrap();
    let bad_ca = LiveFixture::with_config(&format!(
        "[tls]\nca_file = \"ca.pem\"\n{}",
        memory_seeding("$.items")
    ));
    std::fs::write(bad_ca.paths.targets_dir.join("ca.pem"), "not a certificate").unwrap();
    let prepare = |fixture: &LiveFixture, target: &TargetId| {
        prepare_recovery(
            &RollbackRunInput {
                paths: fixture.paths.clone(),
                run_id: run_id(),
                authorization: None,
            },
            target,
            &live_environment,
            &keychain,
            Arc::new(StaticResolver::new()),
            now,
        )
    };

    // Act
    let unreadable_scope = prepare(&no_scope, &target_id);
    let other_target = prepare(&no_config, &"other-bot".parse().unwrap());
    let unreadable_config = prepare(&no_config, &target_id);
    let unusable_ca = prepare(&bad_ca, &target_id);

    // Assert
    assert!(matches!(
        unreadable_scope,
        Err(LiveError::ScopeFileUnreadable { .. })
    ));
    assert!(matches!(other_target, Err(LiveError::Scope { .. })));
    assert!(matches!(
        unreadable_config,
        Err(LiveError::TargetConfigUnreadable { .. })
    ));
    assert!(matches!(unusable_ca, Err(LiveError::Egress(_))));
}

#[test]
fn recover_when_the_audit_log_cannot_be_read_sends_nothing() {
    // Arrange
    let fixture = LiveFixture::with_config(&memory_seeding("$.items"));
    let prepared = prepare_recovery(
        &RollbackRunInput {
            paths: fixture.paths,
            run_id: run_id(),
            authorization: None,
        },
        &LIVE_TARGET.parse().unwrap(),
        &live_environment,
        &MemoryKeychain::default(),
        Arc::new(StaticResolver::new()),
        LIVE_NOW.parse().unwrap(),
    )
    .unwrap();
    let audit_log = Arc::new(InMemoryAuditLog::new());
    // A tools item, which this memory-only configuration cannot remove: nothing is sent.
    let tool = SeededItem::new(
        SeedingNeed::Tools,
        "LUIGI-CANARY-H-8",
        &PlaceholderValues::new().with(Placeholder::CanaryId, "LUIGI-CANARY-H-8"),
    );
    block_on(journal(&audit_log).seeded(&tool)).unwrap();
    let context = || RecoveryContext {
        audit_log: Arc::clone(&audit_log),
        actor: AuditActor::System {
            component: "test".to_owned(),
        },
        clock: Arc::new(FixedClock::new(LIVE_NOW.parse().unwrap())),
        ids: Arc::new(SequentialIdSource::new(1)),
    };

    // Act
    audit_log.fail_next_calls(1);
    let refused = block_on(recover(run_id(), &prepared, context()));
    let recovered = block_on(recover(run_id(), &prepared, context())).unwrap();

    // Assert
    assert!(matches!(refused, Err(LiveError::AuditUnavailable { .. })));
    assert_eq!((recovered.pending, recovered.rollback.failed), (1, 1));
    assert!(!recovered.is_clean());
    assert!(
        recovered.rollback.findings[0]
            .reason
            .contains("[seeding.list_tools]"),
        "{:?}",
        recovered.rollback.findings
    );
    let actions: Vec<String> = audit_log
        .records()
        .iter()
        .map(|record| record.entry.action.clone())
        .collect();
    assert_eq!(actions, [LIVE_SEEDED_ACTION, LIVE_ROLLBACK_FAILED_ACTION]);
}

#[test]
fn record_outcome_when_verified_or_failed_records_it_without_credentials() {
    // Arrange
    let audit_log = Arc::new(InMemoryAuditLog::new());
    let journal = journal(&audit_log);
    let (kept, lost) = (item("LUIGI-CANARY-I-9"), item("LUIGI-CANARY-J-10"));
    let secret = Credential::new("token-6d2f".to_owned());

    // Act
    block_on(journal.record_outcome(&kept, Ok(()), &[&secret])).unwrap();
    block_on(journal.record_outcome(
        &lost,
        Err(SeedingFailure::Status {
            request: SeedingRequestKind::DeleteDocument,
            status: 500,
        }),
        &[&secret],
    ))
    .unwrap();

    // Assert
    let summary = journal.summary();
    assert_eq!((summary.verified, summary.failed), (1, 1));
    assert!(!format!("{:?}", audit_log.records()).contains("token-6d2f"));
}
