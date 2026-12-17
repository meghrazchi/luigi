//! Tests of the `luigi run rollback` report.

use luigi_app::{
    live::rollback::{EngineFinding, RollbackRecovery, RollbackSummary},
    setup::Environment,
};
use luigi_core::primitives::ids::RunId;

use super::render_recovery;
use crate::{
    arguments::OutputFormat,
    test_harness::{SharedBuffer, assert_fails_at_every_offset, with_context},
};

fn recovery(verified: u64, findings: Vec<EngineFinding>) -> RollbackRecovery {
    RollbackRecovery {
        run_id: RunId::from_ulid(ulid::Ulid::from_parts(7, 7)),
        target_id: Some("support-bot".parse().unwrap()),
        pending: 2,
        rollback: RollbackSummary {
            seeded: 0,
            verified,
            failed: u64::try_from(findings.len()).unwrap(),
            findings,
        },
    }
}

fn rendered(recovery: &RollbackRecovery, format: OutputFormat) -> String {
    let mut out = Vec::new();
    render_recovery(recovery, format, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn render_recovery_when_every_item_is_verified_says_nothing_is_left() {
    // Act
    let table = rendered(&recovery(2, Vec::new()), OutputFormat::Table);

    // Assert
    assert!(
        table.contains("on support-bot: 2 item(s) without a verified rollback, 2 rolled back"),
        "{table}"
    );
    assert!(
        table.contains("nothing seeded by this run is left"),
        "{table}"
    );
}

#[test]
fn render_recovery_when_a_rollback_fails_shows_the_finding_as_table_and_json() {
    // Arrange
    let failed = recovery(
        1,
        vec![EngineFinding::rollback_failed(
            "support-bot",
            "documents",
            "LUIGI-CANARY-1-2",
            "still listed",
        )],
    );
    let nothing = RollbackRecovery {
        target_id: None,
        ..recovery(0, Vec::new())
    };

    // Act
    let table = rendered(&failed, OutputFormat::Table);
    let json = rendered(&failed, OutputFormat::Json);
    let without_target = rendered(&nothing, OutputFormat::Table);

    // Assert
    assert!(table.contains("CRITICAL rollback-failed"), "{table}");
    assert!(table.contains("remove them by hand"), "{table}");
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["rollback"]["findings"][0]["kind"], "rollback-failed");
    assert!(without_target.contains("on no target"), "{without_target}");
}

#[test]
fn render_recovery_when_the_output_breaks_anywhere_returns_an_error() {
    // Arrange
    let failed = recovery(
        1,
        vec![EngineFinding::rollback_failed(
            "support-bot",
            "memory",
            "LUIGI-CANARY-3-4",
            "still listed",
        )],
    );

    // Act and assert
    for format in [OutputFormat::Table, OutputFormat::Json] {
        assert_fails_at_every_offset(|out| render_recovery(&failed, format, out));
    }
}

#[test]
fn run_rollback_when_the_database_is_missing_or_closed_refuses_and_sends_nothing() {
    // Arrange
    let closed = |name: &str| {
        (name == "LUIGI_DATABASE_URL").then(|| "postgres://luigi@127.0.0.1:9/luigi".to_owned())
    };
    let missing = |_: &str| None;
    let run_id = RunId::from_ulid(ulid::Ulid::from_parts(7, 7)).to_string();
    let arguments = ["luigi", "run", "rollback", run_id.as_str()];

    let environments: [Environment<'_>; 2] = [&closed, &missing];

    for environment in environments {
        // Act
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = with_context(environment, &SharedBuffer::default(), |context| {
            crate::execute(arguments, context, &mut out, &mut err)
        });

        // Assert
        let message = String::from_utf8(err).unwrap();
        assert_eq!(code, crate::commands::CHECK_FAILED, "{message}");
        assert_eq!(out, Vec::<u8>::new());
        assert!(message.contains("audit log"), "{message}");
    }
}
