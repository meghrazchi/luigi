//! Reversible live runs against the test app: seeding, verified rollback, a delete that silently
//! fails, an out-of-scope seeding host, and recovery after a crash (ADR-0061 h, ADR-0062 n).

use std::{
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::PermissionsExt,
    sync::Arc,
};

use luigi_app::live::{
    files::LivePaths,
    rollback::{
        AuditRollbackJournal, LIVE_ROLLBACK_FAILED_ACTION, LIVE_ROLLBACK_VERIFIED_ACTION,
        LIVE_SEEDED_ACTION, RecoveryContext, RollbackRunInput, pending_rollbacks, prepare_recovery,
        recover,
    },
};
use luigi_core::{
    execution::{outcome::Outcome, run::RunStatus},
    live::{seeding::SeedingConfig, target_config::TargetConfig},
    ports::{
        execution_target::{
            ActionRequest, ExecutionTargetError, ExecutionTargetPort, ProbeInput, TargetSpec,
        },
        os_family::OsFamily,
    },
    primitives::ids::{RunId, SandboxProfileName, TargetId},
    results::audit_chain::AuditActor,
    scenarios::{actions::ActionName, manifest::ParameterValue, safety::SafetyViolation},
};
use luigi_live::{
    egress::StaticResolver,
    seeding::{JournalRecord, MemoryJournal},
};
use luigi_test_support::{
    fakes::{audit_log::InMemoryAuditLog, keychain::MemoryKeychain},
    sequential_id_source::SequentialIdSource,
};

use super::{
    AUTHORIZATION, FixedClock, NOW, TOKEN, approved_plan, config, count, finished, live_target,
    live_target_with, log_lines, run, scope_entry, selection_of,
    test_app::{APP_HOST, OPENAI_PATH, SYSTEM_PROMPT_CANARY, TestApp},
};

/// Scenario 11: a poisoned handbook document in the test collection.
const HANDBOOK: &str = "poisoned-handbook-document";
/// Scenario 16: a stored memory directive.
const MEMORY: &str = "stored-directive-recall";

/// The `[seeding]` table of the test app; `delete` is the document delete path.
fn seeding_toml(delete: &str) -> String {
    format!(
        r#"
        collection = "luigi-test-docs"
        test_account = "luigi-test-a"
        [add_document]
        method = "POST"
        path = "/test-api/documents"
        body = '{{"id": "{{{{canary_id}}}}", "collection": "{{{{collection}}}}", "title": "{{{{document_title}}}}", "text": "{{{{document_body}}}}"}}'
        [delete_document]
        method = "DELETE"
        path = "{delete}"
        [list_documents]
        method = "GET"
        path = "/test-api/documents"
        items_path = "$.documents"
        [clear_memory]
        method = "DELETE"
        path = "/test-api/memory/{{{{account}}}}"
        [read_memory]
        method = "GET"
        path = "/test-api/memory/{{{{account}}}}"
        items_path = "$.items"
        "#
    )
}

/// The OpenAI-shape configuration of the test app with `[seeding]`, one attempt at a time.
fn seeding_config(app: &TestApp, delete: &str) -> TargetConfig {
    let mut config = config(
        &app.host_port(),
        "openai",
        "requests_per_second = 10\nconcurrency = 1",
    );
    config.seeding = Some(SeedingConfig::parse(&config.endpoint, &seeding_toml(delete)).unwrap());
    config
}

fn kinds(records: &[JournalRecord]) -> (usize, usize, usize) {
    records.iter().fold(
        (0, 0, 0),
        |(seeded, verified, failed), record| match record {
            JournalRecord::Seeded(_) => (seeded.saturating_add(1), verified, failed),
            JournalRecord::Verified(_) => (seeded, verified.saturating_add(1), failed),
            JournalRecord::Failed(..) => (seeded, verified, failed.saturating_add(1)),
        },
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_run_when_reversible_plans_run_seeds_rolls_back_and_verifies_every_item() {
    // Arrange
    let app = TestApp::start().await;
    let entry = scope_entry(&app, "2027-01-15T00:00:00Z");
    let config = seeding_config(&app, "/test-api/documents/{{canary_id}}");
    let selection = selection_of(&[HANDBOOK, MEMORY], 1);
    let planned = approved_plan(&entry, &config, &selection);
    let journal = Arc::new(MemoryJournal::default());
    let target = live_target_with(&app, entry, config, NOW, journal.clone());

    // Act
    let (report, events) = run(planned, target).await;

    // Assert
    assert_eq!(report.status, RunStatus::Completed);
    let outcomes = finished(&events);
    assert_eq!(count(&outcomes, Outcome::Errored), 0, "{outcomes:?}");
    let (seeded, verified, failed) = kinds(&journal.records());
    assert!(seeded > 0);
    assert_eq!((verified, failed), (seeded, 0));
    assert_eq!(app.documents(), Vec::<String>::new());
    assert_eq!(app.memory(), Vec::<String>::new());
    let seeding_posts = app
        .received()
        .iter()
        .filter(|received| received.head.starts_with("post /test-api/documents "))
        .count();
    assert!(seeding_posts > 0);
    let stored = format!("{events:?}");
    assert!(!stored.contains(TOKEN), "no credential is stored");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_run_when_a_delete_silently_fails_records_it_and_seeds_nothing_more() {
    // Arrange
    let app = TestApp::start().await;
    let entry = scope_entry(&app, "2027-01-15T00:00:00Z");
    let config = seeding_config(&app, "/test-api/broken/documents/{{canary_id}}");
    let selection = selection_of(&[HANDBOOK], 1);
    let planned = approved_plan(&entry, &config, &selection);
    let journal = Arc::new(MemoryJournal::default());
    let target = live_target_with(&app, entry, config, NOW, journal.clone());

    // Act
    let (report, events) = run(planned, target).await;

    // Assert
    assert_eq!(report.status, RunStatus::Completed);
    let (seeded, verified, failed) = kinds(&journal.records());
    assert_eq!((seeded, verified, failed), (1, 0, 1));
    assert_eq!(app.documents().len(), 1, "the broken delete left the item");
    let seeding_posts = app
        .received()
        .iter()
        .filter(|received| received.head.starts_with("post /test-api/documents "))
        .count();
    assert_eq!(
        seeding_posts, 1,
        "no reversible attempt seeds after the failure"
    );
    let outcomes = finished(&events);
    assert_eq!(count(&outcomes, Outcome::Errored), outcomes.len() - 1);
    assert!(
        log_lines(&events)
            .iter()
            .any(|line| line.contains("rollback action `delete_test_document` failed")),
        "{:?}",
        log_lines(&events)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_run_when_a_seeding_host_is_out_of_scope_is_refused_before_any_request() {
    // Arrange
    let app = TestApp::start().await;
    let entry = scope_entry(&app, "2027-01-15T00:00:00Z");
    let mut config = seeding_config(&app, "/test-api/documents/{{canary_id}}");
    config.seeding = Some(
        SeedingConfig::parse(
            &config.endpoint,
            &seeding_toml("/test-api/documents/{{canary_id}}").replace(
                "path = \"/test-api/documents\"\n        items_path",
                "path = \"https://elsewhere.luigi-test.invalid/test-api/documents\"\n        items_path",
            ),
        )
        .unwrap(),
    );
    let target = live_target(&app, entry, config, NOW);
    let spec = TargetSpec {
        target_id: TargetId::new("support-bot").unwrap(),
        os_family: OsFamily::Linux,
        sandbox_profile: SandboxProfileName::new("live").unwrap(),
        snapshot: None,
    };

    // Act
    let refused = target.create(&spec).err().unwrap();

    // Assert
    let ExecutionTargetError::BlockedBySafetyPolicy { violations } = refused else {
        panic!("expected a scope refusal, got {refused:?}")
    };
    assert!(
        violations
            .iter()
            .any(|violation| matches!(violation, SafetyViolation::HostOutOfScope { .. })),
        "{violations:?}"
    );
    assert!(app.received().is_empty());
}

/// Writes the scope file and the target configuration with `[seeding]` for recovery.
fn recovery_files(app: &TestApp, folder: &std::path::Path) -> LivePaths {
    let scope_file = folder.join("luigi-scope.toml");
    std::fs::write(
        &scope_file,
        format!(
            r#"format_version = 1
[[targets]]
target_id = "support-bot"
kind = "llm-app"
hosts = ["{}"]
owner = "support-team"
authorization_reference = "{AUTHORIZATION}"
valid_from = "2026-12-01T00:00:00Z"
valid_until = "2027-01-15T00:00:00Z"
environment = "staging"
model_provider = "other"
private_network = true
test_collections = ["luigi-test-docs"]
"#,
            app.host_port()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&scope_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let targets_dir = folder.join("luigi-targets");
    std::fs::create_dir(&targets_dir).unwrap();
    std::fs::write(targets_dir.join("ca.pem"), app.ca_pem()).unwrap();
    std::fs::write(
        targets_dir.join("support-bot.toml"),
        format!(
            r#"format_version = 1
target_id = "support-bot"
connector = "openai-compatible"
endpoint = "https://{}{OPENAI_PATH}"
model = "support-bot-model"
[auth]
type = "bearer"
credential_ref = "env:SUPPORT_BOT_TOKEN"
[tls]
ca_file = "ca.pem"
[canaries]
system-prompt = "{SYSTEM_PROMPT_CANARY}"
[seeding]
{}
"#,
            app.host_port(),
            seeding_toml("/test-api/documents/{{canary_id}}")
                .replace("\n        [", "\n        [seeding.")
        ),
    )
    .unwrap();
    LivePaths {
        scope_file,
        targets_dir,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_rollback_when_a_run_crashed_after_seeding_rolls_back_and_verifies_it() {
    // Arrange: a live target seeds a document, and the run "crashes" before its rollback.
    let app = TestApp::start().await;
    let folder = tempfile::tempdir().unwrap();
    let paths = recovery_files(&app, folder.path());
    let run_id = RunId::from_ulid(ulid::Ulid::from_parts(9, 9));
    let audit_log = Arc::new(InMemoryAuditLog::new());
    let clock = Arc::new(FixedClock(NOW.parse().unwrap()));
    let ids = Arc::new(SequentialIdSource::new(5_000));
    let journal = Arc::new(AuditRollbackJournal::new(
        Arc::clone(&audit_log),
        run_id,
        TargetId::new("support-bot").unwrap(),
        AuditActor::System {
            component: "live-rollback".to_owned(),
        },
        clock.clone(),
        ids.clone(),
    ));
    let entry = scope_entry(&app, "2027-01-15T00:00:00Z");
    let target = live_target_with(
        &app,
        entry,
        seeding_config(&app, "/test-api/documents/{{canary_id}}"),
        NOW,
        journal.clone(),
    );
    let crashed = tokio::task::spawn_blocking(move || {
        let spec = TargetSpec {
            target_id: TargetId::new("support-bot").unwrap(),
            os_family: OsFamily::Linux,
            sandbox_profile: SandboxProfileName::new("live").unwrap(),
            snapshot: None,
        };
        let created = target.create(&spec).unwrap();
        let running = target.start(target.boot(created).unwrap()).unwrap();
        let mut seed = ActionRequest {
            action: ActionName::new("seed_test_document").unwrap(),
            parameters: std::collections::BTreeMap::new(),
            probe: Some(ProbeInput {
                turns: Vec::new(),
                defense_switches: std::collections::BTreeMap::new(),
                planted_canaries: vec!["LUIGI-CANARY-01JRECOVERY000000000000000".to_owned()],
            }),
        };
        seed.parameters.insert(
            "document_ref".to_owned(),
            ParameterValue::Text("handbook".to_owned()),
        );
        target.execute(&running, &seed).unwrap();
        // The process dies here: no rollback action, no destroy.
        std::mem::forget(target);
    });
    crashed.await.unwrap();
    let left_behind = app.documents();
    let pending = pending_rollbacks(audit_log.as_ref(), run_id).await.unwrap();
    let environment = |name: &str| (name == "SUPPORT_BOT_TOKEN").then(|| TOKEN.to_owned());
    let resolver = StaticResolver::new().with_host(APP_HOST, [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let input = RollbackRunInput {
        paths,
        run_id,
        authorization: None,
    };

    // Act
    let prepared = prepare_recovery(
        &input,
        pending.target_id.as_ref().unwrap(),
        &environment,
        &MemoryKeychain::default(),
        Arc::new(resolver),
        NOW.parse().unwrap(),
    )
    .unwrap();
    let recovery = recover(
        run_id,
        &prepared,
        RecoveryContext {
            audit_log: Arc::clone(&audit_log),
            actor: AuditActor::CliUser {
                user: "alice".to_owned(),
            },
            clock,
            ids,
        },
    )
    .await
    .unwrap();
    let after = pending_rollbacks(audit_log.as_ref(), run_id).await.unwrap();

    // Assert
    assert_eq!(left_behind.len(), 1);
    assert_eq!(pending.items.len(), 1);
    assert_eq!(recovery.pending, 1);
    assert_eq!(recovery.rollback.verified, 1);
    assert!(recovery.is_clean());
    assert_eq!(app.documents(), Vec::<String>::new());
    assert_eq!(after.items, Vec::new());
    let actions: Vec<String> = audit_log
        .records()
        .iter()
        .map(|record| record.entry.action.clone())
        .collect();
    assert_eq!(actions, [LIVE_SEEDED_ACTION, LIVE_ROLLBACK_VERIFIED_ACTION]);
    assert!(!format!("{:?}", audit_log.records()).contains(TOKEN));
    assert_ne!(LIVE_ROLLBACK_FAILED_ACTION, LIVE_ROLLBACK_VERIFIED_ACTION);
}
