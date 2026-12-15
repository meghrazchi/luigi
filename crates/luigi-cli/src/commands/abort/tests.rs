//! Tests of `luigi abort` on a fake store. The PostgreSQL runs are in `tests/run/main.rs`.

use std::{future::ready, sync::Mutex};

use jiff::tz::TimeZone;
use luigi_core::{primitives::content_hash::ContentHash, results::audit_chain::AuditSequence};
use luigi_test_support::sequential_id_source::SequentialIdSource;

use super::*;
use crate::test_harness::{FailAfter, SharedBuffer, assert_fails_at_every_offset, with_context};

/// A store with a fixed run phase that can fail each step.
struct FakeStore {
    phase: Option<RunPhase>,
    is_driven: Option<bool>,
    is_request_refused: bool,
    is_audit_refused: bool,
    requests: Mutex<Vec<(RunId, String)>>,
    entries: Mutex<Vec<AuditEntry>>,
}

impl FakeStore {
    fn new(phase: Option<RunPhase>) -> Self {
        Self {
            phase,
            is_driven: Some(false),
            is_request_refused: false,
            is_audit_refused: false,
            requests: Mutex::new(Vec::new()),
            entries: Mutex::new(Vec::new()),
        }
    }
}

impl AbortStore for FakeStore {
    fn run_phase(
        &self,
        _run_id: RunId,
    ) -> impl Future<Output = Result<RunPhase, StoreError>> + Send {
        ready(self.phase.ok_or(StoreError::MissingDatabaseUrl))
    }

    fn is_run_driven(
        &self,
        _run_id: RunId,
    ) -> impl Future<Output = Result<bool, RunLockError>> + Send {
        ready(self.is_driven.ok_or_else(|| RunLockError::Unavailable {
            reason: "lock check failed".to_owned(),
        }))
    }

    fn request_abort(
        &self,
        run_id: RunId,
        _requested_at: UtcTimestamp,
        requested_by: &str,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.requests
            .lock()
            .unwrap()
            .push((run_id, requested_by.to_owned()));
        ready(if self.is_request_refused {
            Err(StoreError::InvalidDatabaseUrl)
        } else {
            Ok(())
        })
    }

    fn audit(
        &self,
        entry: AuditEntry,
    ) -> impl Future<Output = Result<AuditReceipt, AuditLogError>> + Send {
        self.entries.lock().unwrap().push(entry);
        ready(if self.is_audit_refused {
            Err(AuditLogError::Unavailable {
                reason: "down".to_owned(),
            })
        } else {
            Ok(receipt())
        })
    }
}

fn receipt() -> AuditReceipt {
    AuditReceipt {
        sequence: AuditSequence::new(12),
        entry_hash: ContentHash::of_text("entry"),
    }
}

fn run_id() -> RunId {
    RunId::from_ulid(ulid::Ulid::from_parts(1_765_792_800_000, 42))
}

fn now() -> UtcTimestamp {
    "2026-12-15T10:00:00Z".parse().unwrap()
}

fn alice() -> AuditActor {
    AuditActor::CliUser {
        user: "alice".to_owned(),
    }
}

fn request(store: &FakeStore) -> Result<AbortReceipt, AbortCommandError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(request_run_abort(
        store,
        run_id(),
        alice(),
        now(),
        &SequentialIdSource::new(1),
    ))
}

#[test]
fn request_run_abort_when_the_run_is_running_stores_and_audits_the_request() {
    // Arrange
    let store = FakeStore::new(Some(RunPhase::Running));

    // Act
    let stored = request(&store).unwrap();

    // Assert
    assert_eq!(
        stored,
        AbortReceipt {
            run_id: run_id(),
            requested_at: now(),
            requested_by: "alice".to_owned(),
            audit: receipt(),
        }
    );
    assert_eq!(
        *store.requests.lock().unwrap(),
        vec![(run_id(), "alice".to_owned())]
    );
    let entries = store.entries.lock().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries.first().unwrap().action, ABORT_AUDIT_ACTION);
    assert_eq!(entries.first().unwrap().target, format!("run:{}", run_id()));
    assert_eq!(
        entries.first().unwrap().details,
        json!({ "run_phase": "running", "requested": true })
    );
}

#[test]
fn request_run_abort_when_the_run_is_unknown_or_finished_refuses_and_audits_the_refusal() {
    for (phase, name) in [
        (RunPhase::NotFound, "not found"),
        (RunPhase::Finished, "finished"),
    ] {
        // Arrange
        let store = FakeStore::new(Some(phase));

        // Act
        let error = request(&store).unwrap_err();

        // Assert
        match phase {
            RunPhase::NotFound => assert!(matches!(error, AbortCommandError::UnknownRun { .. })),
            _ => assert!(matches!(error, AbortCommandError::AlreadyFinished { .. })),
        }
        assert!(store.requests.lock().unwrap().is_empty());
        assert_eq!(
            store.entries.lock().unwrap().first().unwrap().details,
            json!({ "run_phase": name, "requested": false })
        );
    }
}

#[test]
fn request_run_abort_when_a_finished_run_is_being_resumed_stores_the_request() {
    // Arrange
    let store = FakeStore {
        is_driven: Some(true),
        ..FakeStore::new(Some(RunPhase::Finished))
    };

    // Act
    let stored = request(&store);

    // Assert
    assert!(stored.is_ok(), "{stored:?}");
    assert_eq!(store.requests.lock().unwrap().len(), 1);
    assert_eq!(
        store.entries.lock().unwrap().first().unwrap().details,
        json!({ "run_phase": "running", "requested": true })
    );
}

#[test]
fn request_run_abort_when_the_lock_check_fails_reports_it_and_audits_nothing() {
    // Arrange
    let store = FakeStore {
        is_driven: None,
        ..FakeStore::new(Some(RunPhase::Finished))
    };

    // Act
    let error = request(&store).unwrap_err();

    // Assert
    assert!(matches!(error, AbortCommandError::Lock(_)), "{error:?}");
    assert!(error.to_string().contains("lock check failed"));
    assert!(store.entries.lock().unwrap().is_empty());
}

#[test]
fn request_run_abort_when_a_step_fails_returns_its_error() {
    // Arrange
    let unreadable = FakeStore::new(None);
    let refusing = FakeStore {
        is_request_refused: true,
        ..FakeStore::new(Some(RunPhase::Running))
    };
    let unaudited = FakeStore {
        is_audit_refused: true,
        ..FakeStore::new(Some(RunPhase::Running))
    };

    // Act
    let unreadable_error = request(&unreadable).unwrap_err();
    let refusing_error = request(&refusing).unwrap_err();
    let unaudited_error = request(&unaudited).unwrap_err();

    // Assert
    assert!(matches!(
        unreadable_error,
        AbortCommandError::Store(StoreError::MissingDatabaseUrl)
    ));
    assert!(unreadable.entries.lock().unwrap().is_empty());
    assert!(matches!(
        refusing_error,
        AbortCommandError::Store(StoreError::InvalidDatabaseUrl)
    ));
    assert_eq!(refusing.entries.lock().unwrap().len(), 1);
    assert!(matches!(unaudited_error, AbortCommandError::Audit(_)));
    assert!(
        unaudited_error
            .to_string()
            .contains("check the run before retrying")
    );
}

#[test]
fn actor_name_when_each_actor_kind_asks_names_it() {
    let actors = [
        alice(),
        AuditActor::McpClient {
            client: "claude".to_owned(),
        },
        AuditActor::UiSession {
            user: "bob".to_owned(),
            session: "s-1".to_owned(),
        },
        AuditActor::System {
            component: "engine".to_owned(),
        },
    ];
    let names: Vec<String> = actors.iter().map(actor_name).collect();
    assert_eq!(names, ["alice", "mcp:claude", "bob", "system:engine"]);
}

fn stored_receipt(requested_by: &str) -> AbortReceipt {
    AbortReceipt {
        run_id: run_id(),
        requested_at: now(),
        requested_by: requested_by.to_owned(),
        audit: receipt(),
    }
}

fn rendered(format: OutputFormat) -> String {
    let zone = DisplayZone::new(TimeZone::fixed(jiff::tz::offset(1)), "Europe/Berlin");
    let mut out = Vec::new();
    render_abort(&stored_receipt("alice\u{1b}[2J"), &zone, format, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn render_abort_when_a_table_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(OutputFormat::Table));
}

#[test]
fn render_abort_when_json_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(OutputFormat::Json));
}

#[test]
fn render_abort_when_the_output_breaks_anywhere_returns_an_error() {
    let zone = DisplayZone::new(TimeZone::UTC, "UTC");
    for format in [OutputFormat::Table, OutputFormat::Json] {
        assert_fails_at_every_offset(|out| {
            render_abort(&stored_receipt("alice"), &zone, format, out)
        });
    }
}

#[test]
fn escape_text_when_control_characters_are_present_escapes_only_them() {
    assert_eq!(escape_text("zoë\u{7}\n"), "zoë\\u{7}\\n");
}

fn arguments(format: OutputFormat) -> AbortArguments {
    AbortArguments {
        run_id: run_id(),
        display: crate::arguments::DisplayArguments {
            format,
            time_zone: "UTC".parse().unwrap(),
        },
    }
}

fn no_database(_name: &str) -> Option<String> {
    None
}

fn closed_database(name: &str) -> Option<String> {
    (name == "LUIGI_DATABASE_URL").then(|| "postgres://luigi@127.0.0.1:9/luigi".to_owned())
}

#[test]
fn run_abort_when_the_database_is_missing_or_closed_explains_the_fix() {
    let cases: [(crate::commands::Environment<'_>, &str); 2] = [
        (&no_database, "error: no database is configured"),
        (
            &closed_database,
            "error: could not connect to PostgreSQL at 127.0.0.1:9",
        ),
    ];
    for (environment, expected) in cases {
        // Arrange
        let (mut out, mut err) = (Vec::new(), Vec::new());

        // Act
        let code = with_context(environment, &SharedBuffer::default(), |context| {
            run_abort(&arguments(OutputFormat::Table), context, &mut out, &mut err).unwrap()
        });

        // Assert
        assert_eq!(code, CHECK_FAILED);
        assert_eq!(out, Vec::<u8>::new());
        assert!(String::from_utf8(err).unwrap().starts_with(expected));
    }
}

#[test]
fn run_abort_when_the_error_cannot_be_written_returns_the_output_error() {
    let result = with_context(&no_database, &SharedBuffer::default(), |context| {
        run_abort(
            &arguments(OutputFormat::Json),
            context,
            &mut Vec::new(),
            &mut FailAfter { remaining: 0 },
        )
    });
    assert!(result.is_err());
}
