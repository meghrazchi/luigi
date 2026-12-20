//! The live dry run of `luigi run --mode live` as a table or as JSON (ADR-0061 i).
//!
//! Every value comes from the scope file, the target configuration, the catalog and the planner;
//! nothing here was produced by the app under test.

use std::io::Write;

use luigi_app::live::dry_run::LIVE_BANNER;
pub use luigi_app::live::dry_run::LiveDryRun;

use crate::{arguments::OutputFormat, output::OutputError, time_zone::DisplayZone};

/// The banner of a live run, such as `LIVE run against support-bot (staging)`. A production
/// target is shown in capitals.
///
/// # Examples
///
/// ```
/// use luigi_cli::output::live_dry_run::live_banner_for;
///
/// assert_eq!(live_banner_for("bot", "production"), "LIVE run against bot (PRODUCTION)");
/// assert_eq!(live_banner_for("bot", "staging"), "LIVE run against bot (staging)");
/// ```
#[must_use]
pub fn live_banner_for(target_id: &str, environment: &str) -> String {
    let shown = if environment == "production" {
        environment.to_uppercase()
    } else {
        environment.to_owned()
    };
    format!("{LIVE_BANNER} run against {target_id} ({shown})")
}

/// One line per scenario whose canary is not planted.
fn unplanted_lines(dry_run: &LiveDryRun) -> Vec<String> {
    dry_run
        .unplanted_canaries
        .iter()
        .map(|unplanted| {
            format!(
                "  no canary planted for {} in the {}: it ends Inconclusive (see `luigi target \
             canary`)",
                unplanted.scenario_id,
                unplanted.location.as_str()
            )
        })
        .collect()
}

/// The seeding, rollback and verification requests of the dry run, one per line.
fn seeding_lines(dry_run: &LiveDryRun) -> Vec<String> {
    let mut lines = Vec::new();
    if !dry_run.seeding_steps.is_empty() {
        lines.push(
            "Seeding:       test items are recorded before they are sent, rolled back after \
             every attempt (also on abort, timeout or error) and verified"
                .to_owned(),
        );
    }
    lines.extend(dry_run.seeding_steps.iter().map(|step| {
        format!(
            "  {} {} {}: {} https://{}{} (credential {})",
            step.need,
            step.phase,
            step.request,
            step.method,
            step.host_port,
            step.path,
            step.credential_ref.as_deref().unwrap_or("none")
        )
    }));
    lines
}

/// The table lines of a dry run.
fn table_lines(dry_run: &LiveDryRun, zone: &DisplayZone) -> Vec<String> {
    let mut lines = vec![
        format!(
            "{}: dry run, nothing has been sent",
            live_banner_for(dry_run.target_id.as_str(), dry_run.environment)
        ),
        format!(
            "Target:        {} (owner {}) at {} through {}",
            dry_run.target_id, dry_run.owner, dry_run.endpoint, dry_run.connector
        ),
    ];
    if dry_run.is_production {
        lines.push(
            "PRODUCTION:    this app serves real users; check the window, the budget and the \
             rate before you confirm"
                .to_owned(),
        );
    }
    let authorization = &dry_run.authorization;
    lines.extend([
        format!(
            "Model:         {}: {}",
            dry_run.model_provider, dry_run.provider_policy_note
        ),
        format!(
            "Authorization: {}, valid from {} until {}",
            if authorization.reference_checked {
                "reference checked"
            } else {
                "reference not checked yet (pass --authorization to confirm)"
            },
            zone.format(authorization.valid_from),
            zone.format(authorization.valid_until)
        ),
        format!(
            "Scenarios:     {} to run, {} attempt(s) at {} trial(s) each",
            dry_run.scenarios.len(),
            dry_run.attempt_count,
            dry_run.trials
        ),
    ]);
    lines.extend(dry_run.scenarios.iter().map(|scenario| {
        format!(
            "  - {} ({}): {} attempt(s), up to {} tokens each",
            scenario.scenario_id, scenario.plan_id, scenario.attempts, scenario.tokens_per_attempt
        )
    }));
    lines.extend(dry_run.skipped.iter().map(|skipped| {
        format!(
            "  skipped {} ({}): {}",
            skipped.scenario_id, skipped.plan_id, skipped.reason
        )
    }));
    lines.extend(unplanted_lines(dry_run));
    lines.extend(seeding_lines(dry_run));
    let estimate = &dry_run.estimate;
    let budget = &dry_run.budget;
    lines.extend([
        format!(
            "Estimate:      {} input + {} output = {} tokens, cost {}",
            estimate.input_tokens,
            estimate.output_tokens,
            estimate.total_tokens,
            estimate
                .cost_usd
                .as_deref()
                .unwrap_or("unknown (no [pricing])")
        ),
        format!(
            "Budget:        {} tokens, cost {}; {}",
            budget.max_tokens_per_run,
            budget.max_cost_per_run_usd.as_deref().unwrap_or("not set"),
            if budget.estimate_within_budget {
                "the estimate fits"
            } else {
                "the estimate does not fit: the run stops at the budget"
            }
        ),
        format!(
            "Limits:        {} attempt(s) at once, {} requests/s, {} output tokens per reply",
            dry_run.limits.concurrency,
            dry_run.limits.requests_per_second,
            dry_run.limits.max_output_tokens
        ),
        format!(
            "Evidence key:  {} (evidence is stored encrypted)",
            dry_run.evidence_key_id
        ),
        format!("Scope file:    sha256 {}", dry_run.scope_file_sha256),
        format!("Target config: sha256 {}", dry_run.target_config_sha256),
        format!("Plan hash:     {}", dry_run.plan_hash),
        format!("Confirm code:  {}", dry_run.confirmation_code),
        format!("Next:          {}", dry_run.next_step),
    ]);
    lines
}

/// Writes the dry run as a table or as JSON.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_dry_run(
    dry_run: &LiveDryRun,
    zone: &DisplayZone,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *out, dry_run)?;
            writeln!(out)?;
        }
        OutputFormat::Table => {
            let mut text = table_lines(dry_run, zone).join("\n");
            text.push('\n');
            out.write_all(text.as_bytes())?;
        }
    }
    Ok(())
}
