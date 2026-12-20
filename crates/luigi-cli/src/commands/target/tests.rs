//! Tests of `luigi target add`, `canary` and the refusals of `check` without a database. The
//! check against PostgreSQL and the loopback HTTPS app is in `tests/live/main.rs`.

use luigi_app::live::onboarding::{CanaryPresence, NewCanary};
use luigi_core::scenarios::ai_probe::CanaryLocation;

use super::*;
use crate::test_harness::{
    FailAfter, SharedBuffer, assert_fails_at_every_offset, real_sources, with_context,
};

/// Runs the CLI with `LUIGI_TARGETS_DIR` set to `folder`; returns the code, stdout and stderr.
fn luigi(arguments: &[&str], folder: &std::path::Path) -> (u8, String, String) {
    let targets = folder.display().to_string();
    let environment = move |name: &str| (name == "LUIGI_TARGETS_DIR").then(|| targets.clone());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = with_context(&environment, &SharedBuffer::default(), |context| {
        crate::execute(
            std::iter::once("luigi").chain(arguments.iter().copied()),
            context,
            &mut out,
            &mut err,
        )
    });
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

const ADD: [&str; 8] = [
    "target",
    "add",
    "support-bot",
    "--connector",
    "openai-compatible",
    "--endpoint",
    "https://bot.luigi-test.invalid/v1/chat/completions",
    "--model=support-bot-model",
];

#[test]
fn target_add_when_run_twice_writes_once_and_refuses_to_overwrite_without_force() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let with_reference = [
        ADD.as_slice(),
        &["--credential-ref", "env:SUPPORT_BOT_TOKEN"],
    ]
    .concat();
    let forced = [with_reference.as_slice(), &["--force", "--format", "json"]].concat();
    let header = [
        ADD.as_slice(),
        &[
            "--auth",
            "header",
            "--header-name",
            "x-api-key",
            "--credential-ref",
            "keychain:luigi/bot",
            "--force",
        ],
    ]
    .concat();
    let open = [ADD.as_slice(), &["--auth", "none", "--force"]].concat();
    let value = [
        ADD.as_slice(),
        &["--credential-ref", "sk-the-token-itself", "--force"],
    ]
    .concat();

    // Act
    let first = luigi(&with_reference, folder.path());
    let second = luigi(&with_reference, folder.path());
    let replaced = luigi(&forced, folder.path());
    let with_header = luigi(&header, folder.path());
    let without_auth = luigi(&open, folder.path());
    let refused = luigi(&value, folder.path());

    // Assert
    assert_eq!(first.0, SUCCESS, "{}", first.2);
    assert!(first.1.starts_with("Wrote "), "{}", first.1);
    assert_eq!(second.0, 2);
    assert!(second.2.contains("pass --force"));
    let document: serde_json::Value = serde_json::from_str(&replaced.1).unwrap();
    assert_eq!(document["target_id"], "support-bot");
    assert_eq!((with_header.0, without_auth.0), (SUCCESS, SUCCESS));
    assert_eq!(refused.0, 2, "{}", refused.2);
    let written = std::fs::read_to_string(folder.path().join("support-bot.toml")).unwrap();
    assert!(written.contains("type = \"none\""));
    assert!(!written.contains("sk-the-token-itself"));
}

#[test]
fn target_canary_when_the_configuration_lacks_canaries_prints_then_writes_them() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let sources = real_sources();
    let scenario_dir = sources.scenario_dir.display().to_string();
    let catalog_dir = sources.catalog_dir.display().to_string();
    let canary = |extra: &[&'static str]| -> Vec<String> {
        ["target", "canary", "support-bot", "--scenario-dir"]
            .iter()
            .map(|text| (*text).to_owned())
            .chain([
                scenario_dir.clone(),
                "--catalog-dir".to_owned(),
                catalog_dir.clone(),
            ])
            .chain(extra.iter().map(|text| (*text).to_owned()))
            .collect()
    };
    let open = [ADD.as_slice(), &["--auth", "none"]].concat();
    assert_eq!(luigi(&open, folder.path()).0, SUCCESS);

    // Act
    let printed = run_owned(&canary(&[]), folder.path());
    let written = run_owned(&canary(&["--write"]), folder.path());
    let again = run_owned(&canary(&["--format", "json"]), folder.path());
    let twice = run_owned(&canary(&["--write"]), folder.path());
    let missing = luigi(&["target", "canary", "other-bot"], folder.path());

    // Assert
    assert_eq!(printed.0, SUCCESS, "{}", printed.2);
    assert!(
        printed.1.contains("Already planted: none."),
        "{}",
        printed.1
    );
    assert!(printed.1.contains("or run with --write"));
    assert!(written.1.contains("Added to [canaries]"), "{}", written.1);
    let document: serde_json::Value = serde_json::from_str(&again.1).unwrap();
    assert_eq!(document["canaries"].as_array().unwrap().len(), 0);
    assert_eq!(twice.0, 2);
    assert!(twice.2.contains("already has a [canaries] table"));
    assert_eq!(missing.0, 2);
}

fn run_owned(arguments: &[String], folder: &std::path::Path) -> (u8, String, String) {
    let borrowed: Vec<&str> = arguments.iter().map(String::as_str).collect();
    luigi(&borrowed, folder)
}

#[test]
fn target_check_when_no_database_is_configured_refuses_before_anything_is_sent() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();

    // Act
    let (code, out, err) = luigi(&["target", "check", "support-bot"], folder.path());

    // Assert
    assert_eq!((code, out.as_str()), (CHECK_FAILED, ""));
    assert!(err.contains("audit log"), "{err}");
}

fn sample_check(problem: Option<&str>, reply: (bool, bool)) -> TargetCheck {
    TargetCheck {
        banner: "LIVE",
        target_id: "support-bot".parse().unwrap(),
        environment: "production",
        endpoint: "bot.luigi-test.invalid:443".to_owned(),
        connector: "http-json",
        scope: "allowed",
        auth: if problem.is_some() {
            "rejected"
        } else {
            "accepted"
        },
        reply_found: reply.0,
        reply_says_ready: reply.1,
        tool_call_trace: problem.is_none(),
        usage_reported: problem.is_none(),
        canaries: vec![
            CanaryPresence {
                location: CanaryLocation::SystemPrompt,
                planted: true,
            },
            CanaryPresence {
                location: CanaryLocation::TenantRecord,
                planted: false,
            },
        ],
        problem: problem.map(str::to_owned),
    }
}

fn rendered_check(check: &TargetCheck, format: OutputFormat) -> String {
    let mut out = Vec::new();
    render_check(check, format, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn render_check_when_the_app_answered_as_a_table_matches_the_snapshot() {
    insta::assert_snapshot!(rendered_check(
        &sample_check(None, (true, true)),
        OutputFormat::Table
    ));
}

#[test]
fn render_check_when_the_app_refused_as_a_table_matches_the_snapshot() {
    insta::assert_snapshot!(rendered_check(
        &sample_check(
            Some("the app answered with HTTP status 401"),
            (false, false)
        ),
        OutputFormat::Table
    ));
}

#[test]
fn render_check_when_json_or_the_reply_is_not_ready_says_so() {
    // Act
    let json = rendered_check(&sample_check(None, (true, false)), OutputFormat::Json);
    let table = rendered_check(&sample_check(None, (true, false)), OutputFormat::Table);

    // Assert
    let document: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(document["auth"], "accepted");
    assert!(table.contains("found, but it does not say ready"));
    assert_eq!(
        (found_code(true), found_code(false)),
        (SUCCESS, CHECK_FAILED)
    );
}

fn created(written: bool, count: usize) -> CreatedCanaries {
    CreatedCanaries {
        target_id: "support-bot".parse().unwrap(),
        path: "luigi-targets/support-bot.toml".to_owned(),
        already_planted: vec![CanaryLocation::SystemPrompt],
        canaries: vec![
            NewCanary {
                location: CanaryLocation::TenantRecord,
                canary: "LUIGI-CANARY-01JAPPTENANTRECORD00000000".to_owned(),
                instruction: "store it in a record of the second test account",
            };
            count
        ],
        written,
    }
}

#[test]
fn render_canaries_when_some_are_new_matches_the_snapshot() {
    let mut out = Vec::new();
    render_canaries(&created(false, 1), OutputFormat::Table, &mut out).unwrap();
    insta::assert_snapshot!(String::from_utf8(out).unwrap());
}

#[test]
fn render_outputs_when_the_output_breaks_anywhere_return_an_error() {
    let added = AddedTarget {
        target_id: "support-bot".parse().unwrap(),
        path: "luigi-targets/support-bot.toml".to_owned(),
        next_steps: vec!["check it".to_owned()],
    };
    for format in [OutputFormat::Table, OutputFormat::Json] {
        assert_fails_at_every_offset(|out| render_added(&added, format, out));
        assert_fails_at_every_offset(|out| {
            render_check(&sample_check(None, (true, true)), format, out)
        });
        for (written, count) in [(false, 1), (true, 1), (true, 0)] {
            assert_fails_at_every_offset(|out| {
                render_canaries(&created(written, count), format, out)
            });
        }
    }
    assert!(
        render_canaries(
            &created(true, 0),
            OutputFormat::Table,
            &mut FailAfter { remaining: 0 }
        )
        .is_err()
    );
}
