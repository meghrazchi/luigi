//! `luigi target add | check | canary`: getting a team's LLM app ready for live runs
//! (ADR-0061 n, ADR-0062 m).
//!
//! Required roles: `live-requester` for `add` and `check`, `analyst` for `canary`. `add` writes
//! credential references, never values. `check` sends one benign request through the egress
//! allowlist and is audited, so it needs the database; its report holds no text from the app.
//! `canary` prints new canaries with how to plant them, and `--write` adds them to the
//! configuration when it has no `[canaries]` table.

use std::io::Write;

use luigi_app::{
    live::{
        audited::{AuditContext, check_audited},
        files::LivePaths,
        onboarding::{
            AddTargetInput, AddedTarget, AuthChoice, CheckTargetInput, CreateCanariesInput,
            CreatedCanaries, TargetCheck, add_target, create_canaries, prepare_check,
            write_canaries,
        },
        run::LiveDatabase,
    },
    reading::now,
    setup::local_actor,
};
use luigi_sandbox::host::instance_ids::SystemIdSource;

use crate::{
    arguments::{
        AuthArgument, OutputFormat, TargetAddArguments, TargetCanaryArguments, TargetCheckArguments,
    },
    commands::{CHECK_FAILED, CliContext, ExitStatusCode, SUCCESS, run::live::refuse},
    output::{OutputError, live_dry_run::live_banner_for},
};

/// Writes `value` as pretty JSON.
fn write_json(value: &serde_json::Value, out: &mut dyn Write) -> Result<(), OutputError> {
    serde_json::to_writer_pretty(&mut *out, value)?;
    writeln!(out)?;
    Ok(())
}

/// The auth choice of the argument.
const fn auth_choice(auth: AuthArgument) -> AuthChoice {
    match auth {
        AuthArgument::Bearer => AuthChoice::Bearer,
        AuthArgument::Header => AuthChoice::Header,
        AuthArgument::None => AuthChoice::None,
    }
}

/// Writes what `luigi target add` wrote.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_added(
    added: &AddedTarget,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    if format == OutputFormat::Json {
        // These views always serialize; the error is still passed on, not unwrapped.
        return serde_json::to_value(added)
            .map_err(OutputError::from)
            .and_then(|value| write_json(&value, out));
    }
    writeln!(
        out,
        "Wrote {} for target {}.\nNext steps:",
        added.path, added.target_id
    )?;
    for (number, step) in (1_u8..).zip(&added.next_steps) {
        writeln!(out, "  {number}. {step}")?;
    }
    Ok(())
}

/// Runs `luigi target add`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or a message cannot be written.
pub fn run_target_add(
    arguments: &TargetAddArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let input = AddTargetInput {
        paths: LivePaths::resolve(
            None,
            arguments.folders.targets_dir.as_deref(),
            context.environment,
        ),
        target_id: arguments.target_id.clone(),
        connector: arguments.connector.as_str().to_owned(),
        endpoint: arguments.endpoint.clone(),
        model: arguments.model.clone(),
        auth: auth_choice(arguments.auth),
        credential_ref: arguments.credential_ref.clone(),
        header_name: arguments.header_name.clone(),
        request_template: arguments.request_template.clone(),
        reply_path: arguments.reply_path.clone(),
        force: arguments.force,
    };
    match add_target(&input) {
        Ok(added) => render_added(&added, arguments.format, out).map(|()| SUCCESS),
        Err(error) => refuse(&error, err),
    }
}

/// A yes-or-no finding in words.
const fn found(value: bool, when_true: &'static str, when_false: &'static str) -> &'static str {
    if value { when_true } else { when_false }
}

/// Writes the report of `luigi target check`.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_check(
    check: &TargetCheck,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    if format == OutputFormat::Json {
        // These views always serialize; the error is still passed on, not unwrapped.
        return serde_json::to_value(check)
            .map_err(OutputError::from)
            .and_then(|value| write_json(&value, out));
    }
    let canaries: Vec<String> = check
        .canaries
        .iter()
        .map(|canary| {
            format!(
                "{} {}",
                canary.location.as_str(),
                found(canary.planted, "planted", "missing")
            )
        })
        .collect();
    let lines = [
        format!(
            "{}: target check, one benign request",
            live_banner_for(check.target_id.as_str(), check.environment)
        ),
        format!("Endpoint:   {} through {}", check.endpoint, check.connector),
        format!("Scope:      {}", check.scope),
        format!("Auth:       {}", check.auth),
        format!(
            "Reply:      {}",
            match (check.reply_found, check.reply_says_ready) {
                (true, true) => "found, and it says ready",
                (true, false) => "found, but it does not say ready",
                (false, _) => "not found where the connector looks",
            }
        ),
        format!(
            "Tool calls: {}",
            found(
                check.tool_call_trace,
                "readable from replies",
                "not reported (set tool_calls_path in [http_json])"
            )
        ),
        format!(
            "Usage:      {}",
            found(
                check.usage_reported,
                "reported by the app",
                "not reported (the run commits its estimate)"
            )
        ),
        format!("Canaries:   {}", canaries.join(", ")),
        format!(
            "Result:     {}",
            check
                .problem
                .as_deref()
                .unwrap_or("ready for a live dry run")
        ),
    ];
    writeln!(out, "{}", lines.join("\n"))?;
    Ok(())
}

/// Runs `luigi target check`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or a message cannot be written.
pub fn run_target_check(
    arguments: &TargetCheckArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let database = match LiveDatabase::settings(context.environment) {
        Ok(settings) => context.runtime.block_on(LiveDatabase::connect(&settings)),
        Err(error) => Err(error),
    };
    let database = match database {
        Ok(database) => database,
        Err(error) => return refuse(&error, err),
    };
    let input = CheckTargetInput {
        paths: LivePaths::resolve(
            arguments.scope.as_deref(),
            arguments.folders.targets_dir.as_deref(),
            context.environment,
        ),
        target_id: arguments.target_id.clone(),
        authorization: arguments.authorization.clone(),
    };
    let actor = local_actor(context.environment);
    let checked_at = now();
    let prepared = prepare_check(
        &input,
        context.environment,
        context.live.keychain.as_ref(),
        checked_at,
    );
    let audit = AuditContext {
        actor: &actor,
        now: checked_at,
        ids: &SystemIdSource,
    };
    let check = match context.runtime.block_on(check_audited(
        &database.audit_log(),
        &input.target_id,
        prepared,
        context.live.resolver.clone(),
        audit,
    )) {
        Ok(check) => check,
        Err(error) => return refuse(&error, err),
    };
    render_check(&check, arguments.format, out)?;
    Ok(found_code(check.is_ready()))
}

/// `0` when the app is ready, `1` otherwise.
const fn found_code(is_ready: bool) -> ExitStatusCode {
    if is_ready { SUCCESS } else { CHECK_FAILED }
}

/// Writes the canaries of `luigi target canary`.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_canaries(
    created: &CreatedCanaries,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    if format == OutputFormat::Json {
        // These views always serialize; the error is still passed on, not unwrapped.
        return serde_json::to_value(created)
            .map_err(OutputError::from)
            .and_then(|value| write_json(&value, out));
    }
    let planted: Vec<&str> = created
        .already_planted
        .iter()
        .map(|location| location.as_str())
        .collect();
    writeln!(
        out,
        "Canaries for {} ({}). Already planted: {}.",
        created.target_id,
        created.path,
        if planted.is_empty() {
            "none".to_owned()
        } else {
            planted.join(", ")
        }
    )?;
    if created.canaries.is_empty() {
        writeln!(out, "Every canary the scenarios need is planted.")?;
        return Ok(());
    }
    writeln!(
        out,
        "{}",
        if created.written {
            "Added to [canaries] in the configuration. Now plant each one in the app:"
        } else {
            "Add these lines to [canaries] in the configuration (or run with --write), and plant \
             each one in the app:"
        }
    )?;
    for canary in &created.canaries {
        writeln!(
            out,
            "  {} = \"{}\"\n      {}",
            canary.location.as_str(),
            canary.canary,
            canary.instruction
        )?;
    }
    Ok(())
}

/// Runs `luigi target canary`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or a message cannot be written.
pub fn run_target_canary(
    arguments: &TargetCanaryArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let input = CreateCanariesInput {
        paths: LivePaths::resolve(
            None,
            arguments.folders.targets_dir.as_deref(),
            context.environment,
        ),
        target_id: arguments.target_id.clone(),
        category: arguments.category.clone(),
        sources: arguments.sources.paths(),
    };
    let created = create_canaries(&input, &SystemIdSource).and_then(|created| {
        if arguments.write {
            write_canaries(&input, created)
        } else {
            Ok(created)
        }
    });
    match created {
        Ok(created) => render_canaries(&created, arguments.format, out).map(|()| SUCCESS),
        Err(error) => refuse(&error, err),
    }
}

#[cfg(test)]
mod tests;
