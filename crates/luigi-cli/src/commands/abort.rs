//! `luigi abort <run-id>`: asks a running `luigi run` to stop (ADR-0057 g).
//!
//! Required role: `runner`. The command stores an abort request in the append-only
//! `abort_requests` table; the run checks for one about every second and aborts through its run
//! control, exactly as Ctrl-C does. The request and every refusal are written to the audit log.
//! A run that was never started, or that already finished, is refused with a clear message. A
//! finished run that `luigi run resume` drives again holds its run lock (ADR-0059 d), so it counts
//! as running and can be aborted like any other.

use std::io::Write;

pub use luigi_app::abort_run::{ABORT_AUDIT_ACTION, AbortError as AbortCommandError, AbortReceipt};
use luigi_app::{
    abort_run::{AbortRun, AbortRunInput, PgAbortStore},
    running::RunError,
    setup::{local_actor, store_config},
};
use luigi_core::primitives::time::UtcTimestamp;
use luigi_sandbox::host::instance_ids::SystemIdSource;
use serde_json::json;

use crate::{
    arguments::{AbortArguments, OutputFormat},
    commands::{CHECK_FAILED, CliContext, ExitStatusCode, SUCCESS},
    output::OutputError,
    time_zone::DisplayZone,
};

/// Runs `luigi abort`: the [`AbortRun`] use case, rendered.
///
/// Required role: `runner` (ADR-0027). Exit code `0` when the request is stored, `1` when it is
/// refused or the database fails.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
///
/// # Examples
///
/// ```
/// use clap::Parser;
/// use luigi_cli::arguments::{CliArguments, Command};
/// use luigi_cli::commands::{CliContext, abort::run_abort, ctrl_c};
/// use luigi_sandbox::preflight::host_probe::{HostProbe, SystemHostProbe};
///
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// let make_probe = |_boot_canary: bool| -> Box<dyn HostProbe> { Box::new(SystemHostProbe::new(".".into())) };
/// let context = CliContext {
///     make_probe: &make_probe,
///     environment: &|_| None,
///     runtime: &runtime,
///     interrupt: &ctrl_c,
///     progress_sink: &luigi_cli::progress::ProgressSink::stderr,
///     live: &luigi_cli::live::LiveContext::system(),
/// };
/// let Command::Abort(arguments) = CliArguments::try_parse_from(["luigi", "abort", "01J0000000000000000000000R"])?.command else {
///     return Ok(());
/// };
/// let (mut out, mut err) = (Vec::new(), Vec::new());
/// assert_eq!(run_abort(&arguments, &context, &mut out, &mut err)?, 1);
/// assert!(String::from_utf8(err)?.contains("LUIGI_DATABASE_URL"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_abort(
    arguments: &AbortArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let actor = local_actor(context.environment);
    let input = AbortRunInput {
        run_id: arguments.run_id,
    };
    let outcome = store_config(context.environment)
        .map_err(|error| AbortCommandError::Setup(RunError::Store(error)))
        .and_then(|config| {
            context.runtime.block_on(async {
                let store = PgAbortStore::connect(&config).await?;
                let now = UtcTimestamp::from_jiff(jiff::Timestamp::now());
                AbortRun::run(&store, input, actor, now, &SystemIdSource).await
            })
        });
    match outcome {
        Ok(receipt) => render_abort(
            &receipt,
            &arguments.display.time_zone,
            arguments.display.format,
            out,
        )
        .map(|()| SUCCESS),
        Err(error) => {
            writeln!(err, "error: {error}")?;
            Ok(CHECK_FAILED)
        }
    }
}

/// Writes a stored abort request as a table or as JSON.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_abort(
    receipt: &AbortReceipt,
    zone: &DisplayZone,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Table => {
            writeln!(out, "Abort requested for run {}.", receipt.run_id)?;
            writeln!(out, "Requested: {}", zone.format(receipt.requested_at))?;
            writeln!(out, "By:        {}", escape_text(&receipt.requested_by))?;
            writeln!(out, "Audit:     record {}", receipt.audit.sequence.get())?;
            writeln!(
                out,
                "The run checks for requests about every second. It starts no new attempt, \
                 cancels the attempts in flight, records them as interrupted and ends aborted."
            )?;
        }
        OutputFormat::Json => {
            let document = json!({
                "run_id": receipt.run_id.to_string(),
                "status": "abort-requested",
                "requested_at": receipt.requested_at.to_string(),
                "requested_at_local": zone.format(receipt.requested_at),
                "time_zone": zone.label(),
                "requested_by": receipt.requested_by,
                "audit_sequence": receipt.audit.sequence.get(),
            });
            serde_json::to_writer_pretty(&mut *out, &document)?;
            writeln!(out)?;
        }
    }
    Ok(())
}

/// Replaces control characters with their escape, so a user name cannot move the cursor.
fn escape_text(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() {
                character.escape_default().collect()
            } else {
                character.to_string()
            }
        })
        .collect()
}

#[cfg(test)]
mod tests;
