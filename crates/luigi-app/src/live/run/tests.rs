//! Tests of the live dry run, the confirmation and the audit entries. The run itself is tested
//! end to end against PostgreSQL and a loopback HTTPS app in `luigi-cli/tests/live`.

use std::future::{Future, ready};

use luigi_core::ports::{
    audit_log::{AuditLogError, AuditLogPort, AuditReceipt},
    run_lock::RunLockError,
};
use luigi_store::{abort::RunPhase, error::StoreError};
use luigi_test_support::{
    fakes::{audit_log::InMemoryAuditLog, keychain::MemoryKeychain},
    sequential_id_source::SequentialIdSource,
};

use super::*;
use crate::{
    live::dry_run::confirmation_code,
    test_harness::{LIVE_AUTHORIZATION, LIVE_NOW, LIVE_TARGET, LiveFixture, live_environment},
};

fn ports<'ports>(
    keychain: &'ports MemoryKeychain,
    environment: &'ports dyn Fn(&str) -> Option<String>,
    now: &str,
) -> LivePorts<'ports> {
    LivePorts {
        environment,
        keychain,
        now: now.parse().unwrap(),
    }
}

fn prepare(
    fixture: &LiveFixture,
    authorization: Option<&str>,
    now: &str,
) -> Result<PreparedLiveRun, LiveError> {
    let keychain = MemoryKeychain::default();
    PlanLiveRun::prepare(
        &fixture.request(authorization),
        &ports(&keychain, &live_environment, now),
        &SequentialIdSource::new(100),
    )
}

fn alice() -> AuditActor {
    AuditActor::CliUser {
        user: "alice".to_owned(),
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn prepare_when_every_file_and_setting_is_valid_describes_the_live_plan() {
    // Arrange
    let fixture = LiveFixture::standard();

    // Act
    let prepared = prepare(&fixture, None, LIVE_NOW).unwrap();

    // Assert
    let dry_run = prepared.dry_run();
    assert_eq!(dry_run.banner, "LIVE");
    assert_eq!(dry_run.execution_mode, ExecutionMode::Live);
    assert_eq!(dry_run.environment, "staging");
    assert!(!dry_run.is_production);
    assert_eq!(dry_run.endpoint, "bot.luigi-test.invalid:443");
    assert_eq!(dry_run.model_provider, "anthropic");
    assert!(!dry_run.authorization.reference_checked);
    assert_eq!(dry_run.scenarios.len(), 1);
    assert_eq!(dry_run.attempt_count, dry_run.scenarios[0].attempts);
    assert!(dry_run.estimate.cost_usd.is_some());
    assert!(dry_run.budget.estimate_within_budget);
    assert_eq!(dry_run.limits.requests_per_second, "2.5");
    assert_eq!(dry_run.limits.concurrency, 2);
    assert_eq!(dry_run.evidence_key_id, "66687aadf862bd77");
    assert_eq!(dry_run.plan_hash, prepared.plan_hash());
    assert_eq!(
        dry_run.confirmation_code,
        confirmation_code(prepared.plan_hash())
    );
    assert!(dry_run.next_step.contains("--confirm-live"));
    assert!(!prepared.has_authorization());
}

#[test]
fn prepare_when_planned_twice_gives_the_same_hash_and_a_changed_config_changes_it() {
    // Arrange
    let fixture = LiveFixture::standard();
    let changed = LiveFixture::with_config("");

    // Act
    let first = prepare(&fixture, None, LIVE_NOW).unwrap().plan_hash();
    let again = prepare(&fixture, Some(LIVE_AUTHORIZATION), LIVE_NOW)
        .unwrap()
        .plan_hash();
    let other = prepare(&changed, None, LIVE_NOW).unwrap();

    // Assert
    assert_eq!(first, again);
    assert_ne!(first, other.plan_hash());
    assert_eq!(other.dry_run().unplanted_canaries.len(), 1);
}

#[test]
fn prepare_when_the_scope_refuses_says_why_without_the_expected_reference() {
    // Arrange
    let fixture = LiveFixture::standard();
    let mut other_target = fixture.request(None);
    other_target.target_id = "other-bot".parse().unwrap();
    let keychain = MemoryKeychain::default();

    // Act
    let wrong_authorization = prepare(&fixture, Some("SEC-0000"), LIVE_NOW).err().unwrap();
    let expired = prepare(&fixture, None, "2027-02-01T00:00:00Z")
        .err()
        .unwrap();
    let not_in_scope = PlanLiveRun::prepare(
        &other_target,
        &ports(&keychain, &live_environment, LIVE_NOW),
        &SequentialIdSource::new(1),
    )
    .err()
    .unwrap();

    // Assert
    for error in [&wrong_authorization, &expired, &not_in_scope] {
        assert!(matches!(error, LiveError::Scope { .. }), "{error}");
        assert!(error.is_usage_refusal());
    }
    assert!(!wrong_authorization.to_string().contains(LIVE_AUTHORIZATION));
    assert!(
        expired
            .to_string()
            .contains("outside the authorization window")
    );
    assert!(
        not_in_scope
            .to_string()
            .contains("not in the authorized scope")
    );
}

#[test]
fn prepare_when_the_key_or_a_credential_is_missing_refuses_at_the_dry_run() {
    // Arrange
    let fixture = LiveFixture::standard();
    let keychain = MemoryKeychain::default();
    let without_key = |name: &str| match name {
        "LUIGI_EVIDENCE_KEY_REF" => None,
        other => live_environment(other),
    };
    let without_token = |name: &str| match name {
        "SUPPORT_BOT_TOKEN" => None,
        other => live_environment(other),
    };
    let request = fixture.request(None);
    let ids = SequentialIdSource::new(1);

    // Act
    let no_key =
        PlanLiveRun::prepare(&request, &ports(&keychain, &without_key, LIVE_NOW), &ids).err();
    let no_token =
        PlanLiveRun::prepare(&request, &ports(&keychain, &without_token, LIVE_NOW), &ids).err();

    // Assert
    assert!(matches!(no_key, Some(LiveError::EvidenceKeyMissing)));
    assert!(matches!(no_token, Some(LiveError::Credentials(_))));
}

#[test]
fn prepare_when_the_sources_or_the_selection_fail_refuses() {
    // Arrange
    let fixture = LiveFixture::standard();
    let keychain = MemoryKeychain::default();
    let mut no_catalog = fixture.request(None);
    no_catalog.sources.catalog_dir = fixture.folder.path().join("missing");
    let mut too_many_trials = fixture.request(None);
    too_many_trials.selection.trials = std::num::NonZeroU32::new(1_000_000);
    let ids = SequentialIdSource::new(1);
    let ports = ports(&keychain, &live_environment, LIVE_NOW);

    // Act
    let catalog_error = PlanLiveRun::prepare(&no_catalog, &ports, &ids)
        .err()
        .unwrap();
    let plan_error = PlanLiveRun::prepare(&too_many_trials, &ports, &ids)
        .err()
        .unwrap();

    // Assert
    assert!(matches!(
        catalog_error,
        LiveError::Run(RunError::Catalog(_))
    ));
    assert!(matches!(plan_error, LiveError::Run(RunError::Plan(_))));
    assert!(!plan_error.is_usage_refusal());
}

#[test]
fn approve_when_the_confirmation_matches_sets_the_approved_hash() {
    // Arrange
    let fixture = LiveFixture::standard();
    let typed = prepare(&fixture, Some(LIVE_AUTHORIZATION), LIVE_NOW).unwrap();
    let full = prepare(&fixture, Some(LIVE_AUTHORIZATION), LIVE_NOW).unwrap();
    let code = Confirmation::TypedCode(typed.dry_run().confirmation_code.clone());
    let hash = Confirmation::FullHash(full.plan_hash().to_string());
    let now = LIVE_NOW.parse().unwrap();

    // Act
    let by_code = typed.approve(&code, now).unwrap();
    let by_hash = full.approve(&hash, now).unwrap();

    // Assert
    assert_eq!(
        by_code.prepared.live_plan.plan.start.approved_plan_hash,
        Some(by_code.prepared.plan_hash)
    );
    assert_eq!(by_hash.dry_run().plan_hash, by_hash.prepared.plan_hash);
    assert_ne!(by_code.run_id(), RunId::from_ulid(ulid::Ulid::nil()));
}

#[test]
fn approve_when_authorization_hash_or_window_is_wrong_refuses() {
    // Arrange
    let fixture = LiveFixture::standard();
    let now: UtcTimestamp = LIVE_NOW.parse().unwrap();
    let without = prepare(&fixture, None, LIVE_NOW).unwrap();
    let stale = prepare(&fixture, Some(LIVE_AUTHORIZATION), LIVE_NOW).unwrap();
    let late = prepare(&fixture, Some(LIVE_AUTHORIZATION), LIVE_NOW).unwrap();
    let late_hash = Confirmation::FullHash(late.plan_hash().to_string());
    let old_hash = Confirmation::FullHash(ContentHash::of_text("old plan").to_string());

    // Act
    let missing = without.approve(&old_hash, now).err().unwrap();
    let mismatch = stale.approve(&old_hash, now).err().unwrap();
    let expired = late
        .approve(&late_hash, "2027-01-15T00:00:00Z".parse().unwrap())
        .err()
        .unwrap();

    // Assert
    assert!(matches!(missing, LiveError::AuthorizationMissing));
    assert!(matches!(mismatch, LiveError::StaleConfirmation));
    assert!(matches!(expired, LiveError::Scope { .. }));
}

#[test]
fn entries_when_recorded_name_the_hashes_the_reference_and_the_approver() {
    // Arrange
    let fixture = LiveFixture::standard();
    let prepared = prepare(&fixture, Some(LIVE_AUTHORIZATION), LIVE_NOW).unwrap();
    let ids = SequentialIdSource::new(500);
    let now: UtcTimestamp = LIVE_NOW.parse().unwrap();
    let audit_log = InMemoryAuditLog::new();
    let target_id: TargetId = "support-bot".parse().unwrap();
    let refusal = LiveError::Scope {
        violations: vec![SafetyViolation::MissingScope],
    };

    // Act
    let dry = dry_run_entry(&prepared, alice(), now, &ids);
    let code = Confirmation::TypedCode(prepared.dry_run().confirmation_code.clone());
    let approved = prepared.approve(&code, now).unwrap();
    let approval = approval_entry(&approved, alice(), now, &ids);
    let refused = refusal_entry(&target_id, &refusal, alice(), now, &ids);
    let not_evaluated = refusal_entry(&target_id, &LiveError::MissingTarget, alice(), now, &ids);
    let runtime = runtime();
    for entry in [dry.clone(), approval.clone(), refused.clone()] {
        runtime.block_on(record(&audit_log, entry)).unwrap();
    }

    // Assert
    assert_eq!(audit_log.records().len(), 3);
    assert_eq!(dry.action, LIVE_DRY_RUN_ACTION);
    assert_eq!(dry.target, "target:support-bot");
    assert_eq!(approval.action, LIVE_APPROVE_ACTION);
    assert_eq!(approval.details["approver"], "alice");
    assert_eq!(
        approval.details["authorization_reference"],
        LIVE_AUTHORIZATION
    );
    assert_eq!(
        approval.details["approved_plan_hash"],
        approved.dry_run().plan_hash.to_string()
    );
    assert!(approval.details["scope_file_hash"].is_string());
    assert!(matches!(
        refused.safety_decision,
        AuditSafetyDecision::Blocked { .. }
    ));
    assert_eq!(
        not_evaluated.safety_decision,
        AuditSafetyDecision::NotEvaluated
    );
}

#[test]
fn record_when_the_audit_log_is_unavailable_refuses_the_action() {
    // Arrange
    let audit_log = InMemoryAuditLog::new();
    audit_log.fail_next_calls(1);
    let ids = SequentialIdSource::new(1);
    let entry = refusal_entry(
        &"support-bot".parse().unwrap(),
        &LiveError::MissingTarget,
        alice(),
        LIVE_NOW.parse().unwrap(),
        &ids,
    );

    // Act
    let error = runtime().block_on(record(&audit_log, entry)).err().unwrap();

    // Assert
    assert!(matches!(error, LiveError::AuditUnavailable { .. }));
    assert!(!error.is_usage_refusal());
    assert!(runtime().block_on(audit_log.latest_head()).is_ok());
}

#[test]
fn connect_when_no_database_is_configured_or_reachable_refuses() {
    // Arrange
    let closed = |name: &str| {
        (name == "LUIGI_DATABASE_URL").then(|| "postgres://luigi@127.0.0.1:9/luigi".to_owned())
    };

    // Act
    let unconfigured = LiveDatabase::settings(&|_| None).err();
    let config = LiveDatabase::settings(&closed).unwrap();
    let unreachable = runtime().block_on(LiveDatabase::connect(&config)).err();

    // Assert
    assert!(matches!(
        unconfigured,
        Some(LiveError::AuditUnavailable { .. })
    ));
    assert!(matches!(
        unreachable,
        Some(LiveError::AuditUnavailable { .. })
    ));
}

#[test]
fn confirms_when_the_hash_is_given_without_its_prefix_or_the_code_is_short_decides() {
    let hash = ContentHash::of_text("plan");
    let hex = hash.to_string().replace("blake3:", "");
    assert!(Confirmation::FullHash(format!(" {hex} ")).confirms(hash));
    assert!(!Confirmation::TypedCode(hex.chars().take(6).collect()).confirms(hash));
}

/// An abort store whose audit log is down; a live action asks it for nothing else.
struct DownAuditStore;

impl AbortStore for DownAuditStore {
    fn run_phase(
        &self,
        _run_id: RunId,
    ) -> impl Future<Output = Result<RunPhase, StoreError>> + Send {
        ready(Err(StoreError::MissingDatabaseUrl))
    }

    fn is_run_driven(
        &self,
        _run_id: RunId,
    ) -> impl Future<Output = Result<bool, RunLockError>> + Send {
        ready(Ok(false))
    }

    fn request_abort(
        &self,
        _run_id: RunId,
        _requested_at: UtcTimestamp,
        _requested_by: &str,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::MissingDatabaseUrl))
    }

    fn audit(
        &self,
        _entry: AuditEntry,
    ) -> impl Future<Output = Result<AuditReceipt, AuditLogError>> + Send {
        ready(Err(AuditLogError::Unavailable {
            reason: "the audit log is down".to_owned(),
        }))
    }
}

#[test]
fn record_when_the_abort_store_refuses_the_entry_says_the_audit_log_is_unavailable() {
    // Arrange
    let ids = SequentialIdSource::new(1);
    let entry = refusal_entry(
        &"support-bot".parse().unwrap(),
        &LiveError::MissingTarget,
        alice(),
        LIVE_NOW.parse().unwrap(),
        &ids,
    );

    // Act
    let error = runtime()
        .block_on(record(&AbortStoreAudit(&DownAuditStore), entry))
        .err()
        .unwrap();

    // Assert
    assert!(
        matches!(&error, LiveError::AuditUnavailable { reason } if reason.contains("down")),
        "{error}"
    );
}

#[test]
fn prepare_when_the_scope_file_or_the_target_configuration_is_missing_refuses() {
    // Arrange
    let without_scope = LiveFixture::standard();
    std::fs::remove_file(&without_scope.paths.scope_file).unwrap();
    let without_config = LiveFixture::standard();
    std::fs::remove_file(
        without_config
            .paths
            .targets_dir
            .join(format!("{LIVE_TARGET}.toml")),
    )
    .unwrap();

    // Act
    let no_scope = prepare(&without_scope, None, LIVE_NOW).err().unwrap();
    let no_config = prepare(&without_config, None, LIVE_NOW).err().unwrap();

    // Assert
    assert!(
        matches!(no_scope, LiveError::ScopeFileUnreadable { .. }),
        "{no_scope}"
    );
    assert!(
        matches!(no_config, LiveError::TargetConfigUnreadable { .. }),
        "{no_config}"
    );
}

#[test]
fn prepare_when_the_whole_category_is_planned_for_a_self_hosted_app_shows_skips_and_the_cost_cap() {
    // Arrange
    let fixture = LiveFixture::standard();
    let scope = std::fs::read_to_string(&fixture.paths.scope_file).unwrap();
    std::fs::write(
        &fixture.paths.scope_file,
        scope.replace(
            "model_provider = \"anthropic\"",
            "model_provider = \"self-hosted\"",
        ),
    )
    .unwrap();
    let config_path = fixture
        .paths
        .targets_dir
        .join(format!("{LIVE_TARGET}.toml"));
    let config = std::fs::read_to_string(&config_path).unwrap();
    std::fs::write(
        &config_path,
        config.replace(
            "max_tokens_per_run = 200000",
            "max_tokens_per_run = 200000\nmax_cost_per_run_usd = 0.000001",
        ),
    )
    .unwrap();
    let mut request = fixture.request(None);
    request.selection.scenarios.clear();
    let keychain = MemoryKeychain::default();

    // Act
    let prepared = PlanLiveRun::prepare(
        &request,
        &ports(&keychain, &live_environment, LIVE_NOW),
        &SequentialIdSource::new(100),
    )
    .unwrap();

    // Assert
    let dry_run = prepared.dry_run();
    assert_eq!(dry_run.model_provider, "self-hosted");
    assert!(dry_run.provider_policy_note.contains("your own policies"));
    assert_ne!(dry_run.skipped.len(), 0);
    assert!(
        dry_run
            .skipped
            .iter()
            .all(|skipped| !skipped.reason.is_empty()),
        "{:?}",
        dry_run.skipped
    );
    assert!(dry_run.scenarios.len() > 1);
    assert_eq!(
        dry_run.budget.max_cost_per_run_usd.as_deref(),
        Some("0.000001 USD")
    );
    assert!(!dry_run.budget.estimate_within_budget);
}
