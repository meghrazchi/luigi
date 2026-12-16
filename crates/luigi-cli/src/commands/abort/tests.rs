//! Tests of `luigi abort`: the rendering of a stored request and the errors without a
//! database. The use case is tested in `luigi-app`; the PostgreSQL runs are in
//! `tests/run/main.rs`.

use jiff::tz::TimeZone;
use luigi_core::{
    ports::audit_log::AuditReceipt,
    primitives::{content_hash::ContentHash, ids::RunId},
    results::audit_chain::AuditSequence,
};

use super::*;
use crate::test_harness::{FailAfter, SharedBuffer, assert_fails_at_every_offset, with_context};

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
