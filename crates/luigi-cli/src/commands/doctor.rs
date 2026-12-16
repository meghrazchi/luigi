//! The `luigi doctor` command.

use std::io::Write;

use luigi_sandbox::preflight::{host_probe::run_preflight, report::PreflightReport};

use crate::{
    arguments::DoctorArguments,
    commands::{CHECK_FAILED, CliContext, ExitStatusCode, SUCCESS, database::database_check},
    output::{OutputError, render_report},
};

/// Runs the host preflight checks and the database check, and prints the report.
///
/// Required role: `viewer` (ADR-0027; see [`crate::roles`]). Without `--boot-canary` it changes
/// nothing and sends no traffic except, when a database is configured, one read-only session to
/// it. With `--boot-canary`, on Linux, it starts one short-lived canary sandbox and destroys it
/// again. When no database is configured, the `database` check is a warning, not a failure. CLI
/// only for now; MCP and UI parity follow in later phases.
///
/// # Errors
///
/// Returns [`OutputError`] when writing the report fails.
///
/// # Examples
///
/// ```
/// use luigi_cli::arguments::{DoctorArguments, OutputFormat};
/// use luigi_cli::commands::{CliContext, doctor::run_doctor};
/// use luigi_sandbox::preflight::host_probe::{HostProbe, SystemHostProbe};
///
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// let make_probe = |boot_canary: bool| -> Box<dyn HostProbe> {
///     Box::new(SystemHostProbe::new(".".into()).with_boot_canary(boot_canary))
/// };
/// let context = CliContext {
///     make_probe: &make_probe,
///     environment: &|_| None,
///     runtime: &runtime,
///     interrupt: &luigi_cli::commands::ctrl_c,
///     progress_sink: &luigi_cli::progress::ProgressSink::stderr,
///     live: &luigi_cli::live::LiveContext::system(),
/// };
/// let arguments = DoctorArguments { format: OutputFormat::Json, boot_canary: false };
/// let mut out = Vec::new();
/// let code = run_doctor(&arguments, &context, &mut out)?;
/// assert!(code <= 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_doctor(
    arguments: &DoctorArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let probe = (context.make_probe)(arguments.boot_canary);
    let host_report = run_preflight(probe.as_ref());
    let mut checks = host_report.checks().to_vec();
    checks.push(database_check(context.environment, context.runtime));
    let report = PreflightReport::new(
        host_report.host().clone(),
        checks,
        host_report.capabilities().to_vec(),
    );
    render_report(&report, arguments.format, out)?;
    Ok(if report.has_failures() {
        CHECK_FAILED
    } else {
        SUCCESS
    })
}
