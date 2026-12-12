//! The `luigi doctor` command.

use std::io::Write;

use luigi_sandbox::preflight::host_probe::{HostProbe, run_preflight};

use crate::{
    arguments::DoctorArguments,
    output::{OutputError, render_report},
};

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
/// Required role: none (local, read-only host diagnostics; ADR-0027). CLI only in Phase 2a; MCP and UI parity follow in Phases 5 and 6.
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
/// let arguments = DoctorArguments { format: OutputFormat::Json };
/// let code = run_doctor(&arguments, &SystemHostProbe::new(".".into()), &mut out).unwrap();
/// assert!(code <= 1);
/// ```
pub fn run_doctor(
    arguments: &DoctorArguments,
    probe: &dyn HostProbe,
    out: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let report = run_preflight(probe);
    render_report(&report, arguments.format, out)?;
    Ok(if report.has_failures() {
        CHECK_FAILED
    } else {
        SUCCESS
    })
}
