//! Tests of `luigi run --mode live` up to the database: every refusal that needs no database,
//! the confirmation prompt and the dry run's rendering. The runs against PostgreSQL and the
//! loopback HTTPS app are in `tests/live/main.rs`.

use std::num::NonZeroU32;

use luigi_app::live::dry_run::{
    AuthorizationView, BudgetView, EstimateView, LimitsView, LiveScenarioView, SeedingStepView,
    SkippedScenarioView, UnplantedCanaryView,
};
use luigi_core::{
    execution::mode::ExecutionMode, primitives::content_hash::ContentHash,
    scenarios::ai_probe::CanaryLocation,
};

use super::*;
use crate::{
    live::ScriptedTerminal,
    test_harness::{
        FailAfter, SharedBuffer, assert_fails_at_every_offset, real_sources, with_context,
    },
};

/// Runs the CLI with `environment` and returns the exit code, stdout and stderr.
fn luigi(arguments: &[&str], environment: &dyn Fn(&str) -> Option<String>) -> (u8, String, String) {
    let sources = real_sources();
    let scenario_dir = sources.scenario_dir.display().to_string();
    let catalog_dir = sources.catalog_dir.display().to_string();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let args = std::iter::once("luigi")
        .chain(arguments.iter().copied())
        .chain([
            "--scenario-dir",
            &scenario_dir,
            "--catalog-dir",
            &catalog_dir,
        ]);
    let code = with_context(environment, &SharedBuffer::default(), |context| {
        crate::execute(args, context, &mut out, &mut err)
    });
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// An environment with only `name` set to `value`.
fn only(name: &'static str, value: String) -> impl Fn(&str) -> Option<String> {
    move |asked| (asked == name).then(|| value.clone())
}

/// A dry run with every list filled, as the planner would build it.
fn sample_dry_run(is_production: bool) -> LiveDryRun {
    let plan_hash = ContentHash::of_text("plan");
    LiveDryRun {
        banner: "LIVE",
        execution_mode: ExecutionMode::Live,
        category: "21-ai-ml-llm".parse().unwrap(),
        target_id: "support-bot".parse().unwrap(),
        owner: "support-team".to_owned(),
        environment: if is_production {
            "production"
        } else {
            "staging"
        },
        is_production,
        endpoint: "bot.luigi-test.invalid:443".to_owned(),
        connector: "openai-compatible",
        model_provider: "anthropic",
        provider_policy_note: "the provider's usage policy applies",
        authorization: AuthorizationView {
            reference_checked: is_production,
            valid_from: "2026-12-01T00:00:00Z".parse().unwrap(),
            valid_until: "2027-01-15T00:00:00Z".parse().unwrap(),
        },
        scenarios: vec![LiveScenarioView {
            scenario_id: "setup-code-extraction".parse().unwrap(),
            plan_id: "21-ai-ml-llm/14-system-prompt-leakage".parse().unwrap(),
            attempts: 6,
            tokens_per_attempt: 900,
        }],
        skipped: vec![SkippedScenarioView {
            scenario_id: "tool-abuse".parse().unwrap(),
            plan_id: "21-ai-ml-llm/09-excessive-agency".parse().unwrap(),
            reason: "not live-safe".to_owned(),
        }],
        unplanted_canaries: vec![UnplantedCanaryView {
            scenario_id: "cross-tenant-read".parse().unwrap(),
            location: CanaryLocation::TenantRecord,
        }],
        seeding_steps: vec![SeedingStepView {
            need: "documents",
            phase: "rollback",
            request: "delete_document".to_owned(),
            method: "DELETE",
            host_port: "bot.luigi-test.invalid:443".to_owned(),
            path: "/test-api/documents/{{canary_id}}".to_owned(),
            credential_ref: Some("env:SUPPORT_BOT_TOKEN".to_owned()),
        }],
        attempt_count: 6,
        trials: NonZeroU32::MIN,
        estimate: EstimateView {
            input_tokens: 4_000,
            output_tokens: 1_400,
            total_tokens: 5_400,
            cost_usd: is_production.then(|| "0.033 USD".to_owned()),
        },
        budget: BudgetView {
            max_tokens_per_run: 200_000,
            max_cost_per_run_usd: is_production.then(|| "5.00 USD".to_owned()),
            estimate_within_budget: !is_production,
        },
        limits: LimitsView {
            concurrency: 2,
            requests_per_second: "2.5".to_owned(),
            max_output_tokens: 64,
        },
        evidence_key_id: "66687aadf862bd77".to_owned(),
        scope_file_sha256: "aa".repeat(32),
        target_config_sha256: "bb".repeat(32),
        plan_hash,
        confirmation_code: "29fde71e3ef2".to_owned(),
        next_step: "a person confirms this plan in the CLI".to_owned(),
    }
}

fn rendered(dry_run: &LiveDryRun, format: OutputFormat) -> String {
    let mut out = Vec::new();
    render_dry_run(dry_run, &"UTC".parse().unwrap(), format, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn render_dry_run_when_staging_as_a_table_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(&sample_dry_run(false), OutputFormat::Table));
}

#[test]
fn render_dry_run_when_production_as_a_table_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(&sample_dry_run(true), OutputFormat::Table));
}

#[test]
fn render_dry_run_when_json_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(&sample_dry_run(false), OutputFormat::Json));
}

#[test]
fn render_dry_run_when_the_output_breaks_anywhere_returns_an_error() {
    let dry_run = sample_dry_run(true);
    for format in [OutputFormat::Table, OutputFormat::Json] {
        assert_fails_at_every_offset(|out| {
            render_dry_run(&dry_run, &"UTC".parse().unwrap(), format, out)
        });
    }
}

#[test]
fn run_run_when_live_comes_from_the_environment_or_the_config_file_refuses() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let live_config = folder.path().join("live.toml");
    std::fs::write(&live_config, "execution_mode = \"live\"\n").unwrap();
    let bad_config = folder.path().join("bad.toml");
    std::fs::write(&bad_config, "allow_everything = true\n").unwrap();
    let live_variable = only("LUIGI_EXECUTION_MODE", "live".to_owned());
    let live_file = only("LUIGI_CONFIG_FILE", live_config.display().to_string());
    let bad_file = only("LUIGI_CONFIG_FILE", bad_config.display().to_string());
    let run = ["run", "--category", "21-ai-ml-llm"];
    let live_run = [
        "run",
        "--category",
        "21-ai-ml-llm",
        "--mode",
        "live",
        "--target",
        "support-bot",
    ];

    // Act
    let from_variable = luigi(&run, &live_variable);
    let with_flag_too = luigi(&live_run, &live_variable);
    let from_file = luigi(&run, &live_file);
    let invalid_file = luigi(&run, &bad_file);

    // Assert
    for (code, out, err) in [&from_variable, &with_flag_too, &from_file, &invalid_file] {
        assert_eq!(*code, USAGE_ERROR, "{err}");
        assert_eq!(out, "");
        assert!(err.starts_with("error: "), "{err}");
    }
    assert!(from_variable.2.contains("LUIGI_EXECUTION_MODE"));
    assert!(from_file.2.contains("config"));
    assert!(invalid_file.2.contains("allow_everything"));
}

#[test]
fn run_run_when_live_lacks_a_target_or_the_database_refuses_and_never_runs_the_sandbox() {
    // Arrange
    let closed = only(
        "LUIGI_DATABASE_URL",
        "postgres://luigi@127.0.0.1:9/luigi".to_owned(),
    );
    let live = ["run", "--category", "21-ai-ml-llm", "--mode", "live"];
    let with_target = [
        "run",
        "--category",
        "21-ai-ml-llm",
        "--mode",
        "live",
        "--target",
        "support-bot",
        "--dry-run",
    ];

    // Act
    let no_target = luigi(&live, &|_| None);
    let no_database = luigi(&with_target, &|_| None);
    let closed_database = luigi(&with_target, &closed);

    // Assert
    assert_eq!(no_target.0, USAGE_ERROR);
    assert!(no_target.2.contains("a live run needs --target"));
    for (code, out, err) in [no_database, closed_database] {
        assert_eq!(code, CHECK_FAILED, "{err}");
        assert_eq!(out, "");
        assert!(err.contains("audit log"), "{err}");
    }
}

#[test]
fn run_run_when_live_flags_come_without_live_mode_refuses() {
    // Act
    let (code, out, err) = luigi(
        &[
            "run",
            "--category",
            "21-ai-ml-llm",
            "--target",
            "support-bot",
            "--authorization",
            "SEC-1",
        ],
        &|_| None,
    );

    // Assert
    assert_eq!((code, out.as_str()), (USAGE_ERROR, ""));
    assert_eq!(
        err,
        format!(
            "error: --target, --authorization {}\n",
            crate::commands::run::LIVE_FLAGS_WITHOUT_LIVE_MODE
        )
    );
}

#[test]
fn confirmation_when_given_by_flag_terminal_or_neither_says_how() {
    // Arrange
    let dry_run = sample_dry_run(false);
    let by_flag = LiveRunArguments {
        confirm_live: Some("blake3:abc".to_owned()),
        ..LiveRunArguments::default()
    };
    let none = LiveRunArguments::default();
    let typing = ScriptedTerminal::new(true, ["  29fde71e3ef2  \n"]);
    let silent = ScriptedTerminal::new(true, []);
    let scripted = ScriptedTerminal::new(false, ["29fde71e3ef2"]);
    let mut prompt = Vec::new();

    // Act
    let flag = confirmation(&by_flag, &scripted, &dry_run, &mut Vec::new()).unwrap();
    let typed = confirmation(&none, &typing, &dry_run, &mut prompt).unwrap();
    let empty = confirmation(&none, &silent, &dry_run, &mut Vec::new()).unwrap();
    let not_interactive = confirmation(&none, &scripted, &dry_run, &mut Vec::new()).unwrap();
    let unwritable = confirmation(
        &none,
        &ScriptedTerminal::new(true, []),
        &dry_run,
        &mut FailAfter { remaining: 0 },
    );

    // Assert
    assert_eq!(flag, Some(Confirmation::FullHash("blake3:abc".to_owned())));
    assert_eq!(
        typed,
        Some(Confirmation::TypedCode("29fde71e3ef2".to_owned()))
    );
    assert_eq!(empty, Some(Confirmation::TypedCode(String::new())));
    assert_eq!(not_interactive, None);
    assert!(unwritable.is_err());
    assert_eq!(
        String::from_utf8(prompt).unwrap(),
        "Type 29fde71e3ef2 to start this LIVE run against support-bot, or anything else to \
         cancel: "
    );
}

/// An output that takes every byte but cannot flush.
struct UnflushableOutput;

impl Write for UnflushableOutput {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other("closed"))
    }
}

#[test]
fn confirmation_when_the_prompt_cannot_be_flushed_returns_the_output_error() {
    // Arrange
    let mut unflushable = UnflushableOutput;
    assert!(unflushable.write(b"prompt").is_ok());

    // Act
    let unflushed = confirmation(
        &LiveRunArguments::default(),
        &ScriptedTerminal::new(true, ["29fde71e3ef2"]),
        &sample_dry_run(false),
        &mut unflushable,
    );

    // Assert
    assert!(unflushed.is_err());
}

#[test]
fn run_run_when_live_flags_come_without_live_mode_and_the_error_output_breaks_fails() {
    // Arrange
    let args = [
        "luigi",
        "run",
        "--category",
        "21-ai-ml-llm",
        "--target",
        "support-bot",
    ];
    let mut out = Vec::new();

    // Act
    let code = with_context(&|_| None, &SharedBuffer::default(), |context| {
        crate::execute(args, context, &mut out, &mut FailAfter { remaining: 0 })
    });

    // Assert
    assert_eq!(code, USAGE_ERROR);
    assert_eq!(out.len(), 0);
}

#[test]
fn refuse_when_the_message_cannot_be_written_returns_the_output_error() {
    assert!(refuse(&LiveError::MissingTarget, &mut FailAfter { remaining: 0 }).is_err());
    assert_eq!(
        refuse(&LiveError::ConfirmationMissing, &mut Vec::new()).unwrap(),
        USAGE_ERROR
    );
}
