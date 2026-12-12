//! The `luigi doctor` command.

use std::io::Write;

use luigi_sandbox::preflight::host_probe::{HostProbe, run_preflight};

use crate::{
    arguments::DoctorArguments,
    output::{OutputError, render_report},
};

/// Builds the host probe for a run. The flag says whether `--boot-canary` was given.
pub type ProbeFactory<'factory> = &'factory dyn Fn(bool) -> Box<dyn HostProbe>;

/// Process exit codes.
pub type ExitStatusCode = u8;

/// Everything worked.
pub const SUCCESS: ExitStatusCode = 0;
/// At least one check failed: something this host should run needs fixing.
pub const CHECK_FAILED: ExitStatusCode = 1;
/// Invalid usage or an output failure.
pub const USAGE_ERROR: ExitStatusCode = 2;

/// Runs the host preflight checks and prints the report.
///
/// Required role: none (local host diagnostics; ADR-0027). Without `--boot-canary` it changes
/// nothing and sends no network traffic. With it, on Linux, it starts one short-lived canary
/// sandbox and destroys it again. CLI only for now; MCP and UI parity follow in later phases.
///
/// # Errors
///
/// Returns [`OutputError`] when writing the report fails.
///
/// # Examples
///
/// ```
/// use luigi_cli::arguments::{DoctorArguments, OutputFormat};
/// use luigi_cli::commands::doctor::run_doctor;
/// use luigi_sandbox::preflight::host_probe::SystemHostProbe;
/// let mut out = Vec::new();
/// let arguments = DoctorArguments { format: OutputFormat::Json, boot_canary: false };
/// let make_probe = |boot_canary: bool| -> Box<dyn luigi_sandbox::preflight::host_probe::HostProbe> {
///     Box::new(SystemHostProbe::new(".".into()).with_boot_canary(boot_canary))
/// };
/// let code = run_doctor(&arguments, &make_probe, &mut out).unwrap();
/// assert!(code <= 1);
/// ```
pub fn run_doctor(
    arguments: &DoctorArguments,
    make_probe: ProbeFactory<'_>,
    out: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let probe = make_probe(arguments.boot_canary);
    let report = run_preflight(probe.as_ref());
    render_report(&report, arguments.format, out)?;
    Ok(if report.has_failures() {
        CHECK_FAILED
    } else {
        SUCCESS
    })
}
