//! Rendering of command output.

use std::io::Write;

use luigi_sandbox::preflight::{
    platform::display_os_name,
    report::{CapabilityState, CheckStatus, PreflightReport},
};

use crate::arguments::OutputFormat;

/// Errors while writing output.
#[derive(Debug, thiserror::Error)]
pub enum OutputError {
    /// Writing to the output stream failed.
    #[error("failed to write output: {0}")]
    Write(#[from] std::io::Error),
    /// Serializing the report failed.
    #[error("failed to serialize output: {0}")]
    Json(#[from] serde_json::Error),
}

/// Indent that lines up detail lines under the check summary.
const DETAIL_INDENT: &str = "                   ";

/// Returns the one-line result for the end of the table.
///
/// # Examples
///
/// ```
/// use luigi_cli::output::result_line;
/// assert_eq!(result_line(0, 0), "Result: all checks passed.");
/// assert_eq!(result_line(1, 2), "Result: 1 problem to fix, 2 warnings. See Fix above.");
/// ```
#[must_use]
pub fn result_line(failures: usize, warnings: usize) -> String {
    let plural = |count: usize, word: &str| {
        if count == 1 {
            format!("{count} {word}")
        } else {
            format!("{count} {word}s")
        }
    };
    match (failures, warnings) {
        (0, 0) => "Result: all checks passed.".to_owned(),
        (0, _) => format!(
            "Result: nothing blocks this host; {}.",
            plural(warnings, "warning")
        ),
        (_, 0) => format!(
            "Result: {} to fix. See Fix above.",
            plural(failures, "problem")
        ),
        (_, _) => format!(
            "Result: {} to fix, {}. See Fix above.",
            plural(failures, "problem"),
            plural(warnings, "warning")
        ),
    }
}

/// Renders a preflight report in the given format.
///
/// The table shows one line per check, with "Needs" and "Fix" lines only for checks that did
/// not pass, then what the host can run, then a one-line result.
///
/// # Errors
///
/// Returns [`OutputError`] when serializing or writing fails.
///
/// # Examples
///
/// ```
/// use luigi_cli::arguments::OutputFormat;
/// use luigi_cli::output::render_report;
/// use luigi_sandbox::preflight::report::{HostSummary, PreflightReport};
/// let host = HostSummary { os: "linux".to_owned(), arch: "x86_64".to_owned() };
/// let mut out = Vec::new();
/// render_report(&PreflightReport::new(host, Vec::new(), Vec::new()), OutputFormat::Table, &mut out).unwrap();
/// assert!(String::from_utf8(out).unwrap().starts_with("Luigi doctor: Linux x86_64"));
/// ```
pub fn render_report(
    report: &PreflightReport,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Table => render_table(report, out)?,
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *out, report)?;
            writeln!(out)?;
        }
    }
    Ok(())
}

fn render_table(report: &PreflightReport, out: &mut dyn Write) -> std::io::Result<()> {
    let host = report.host();
    writeln!(
        out,
        "Luigi doctor: {} {}\n",
        display_os_name(&host.os),
        host.arch
    )?;
    for check in report.checks() {
        writeln!(
            out,
            "{:<4}  {:<11}  {}",
            check.status.slug().to_uppercase(),
            check.id.slug(),
            check.summary
        )?;
        if let Some(requirement) = &check.requirement {
            writeln!(out, "{DETAIL_INDENT}Needs: {requirement}")?;
        }
        if let Some(fix) = &check.fix {
            writeln!(out, "{DETAIL_INDENT}Fix:   {fix}")?;
        }
    }
    if !report.capabilities().is_empty() {
        writeln!(out, "\nWhat you can run here")?;
        for capability in report.capabilities() {
            let marker = if capability.state == CapabilityState::Ready {
                "yes"
            } else {
                "no "
            };
            match &capability.reason {
                Some(reason) => writeln!(
                    out,
                    "  {marker}  {}: {} ({reason})",
                    capability.id.label(),
                    capability.state.label()
                )?,
                None => writeln!(
                    out,
                    "  {marker}  {}: {}",
                    capability.id.label(),
                    capability.state.label()
                )?,
            }
        }
    }
    let count = |status: CheckStatus| {
        report
            .checks()
            .iter()
            .filter(|check| check.status == status)
            .count()
    };
    writeln!(
        out,
        "\n{}",
        result_line(count(CheckStatus::Fail), count(CheckStatus::Warn))
    )
}

#[cfg(test)]
mod tests {
    use luigi_sandbox::preflight::report::{
        Capability, CapabilityId, CheckId, HostSummary, PreflightCheck,
    };

    use super::*;

    fn report() -> PreflightReport {
        PreflightReport::new(
            HostSummary {
                os: "macos".to_owned(),
                arch: "aarch64".to_owned(),
            },
            vec![
                PreflightCheck::pass(CheckId::NonRoot, "normal user"),
                PreflightCheck::problem(
                    CheckId::Kvm,
                    CheckStatus::Fail,
                    "KVM not found",
                    "KVM",
                    "enable it",
                ),
            ],
            vec![
                Capability {
                    id: CapabilityId::DemoTargets,
                    state: CapabilityState::Ready,
                    reason: None,
                },
                Capability {
                    id: CapabilityId::SandboxRuns,
                    state: CapabilityState::NotSupported,
                    reason: Some("needs Linux".to_owned()),
                },
            ],
        )
    }

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("boom"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct FailAfter {
        remaining: usize,
    }

    impl Write for FailAfter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.remaining == 0 {
                return Err(std::io::Error::other("limit"));
            }
            self.remaining = self.remaining.saturating_sub(buf.len());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn render_report_when_table_shows_checks_details_capabilities_and_result() {
        let mut out = Vec::new();
        render_report(&report(), OutputFormat::Table, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Luigi doctor: macOS aarch64\n\n\
             PASS  non-root     normal user\n\
             FAIL  kvm          KVM not found\n\
             \x20                  Needs: KVM\n\
             \x20                  Fix:   enable it\n\
             \nWhat you can run here\n\
             \x20 yes  Demo targets (mock LLM and practice apps): ready\n\
             \x20 no   Sandbox runs: not supported here (needs Linux)\n\
             \nResult: 1 problem to fix. See Fix above.\n"
        );
    }

    #[test]
    fn render_report_when_no_capabilities_skips_that_section() {
        let host = HostSummary {
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
        };
        let mut out = Vec::new();
        render_report(
            &PreflightReport::new(host, Vec::new(), Vec::new()),
            OutputFormat::Table,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "Luigi doctor: Linux x86_64\n\n\nResult: all checks passed.\n"
        );
    }

    #[test]
    fn render_report_when_json_writes_expected_shape() {
        let mut out = Vec::new();
        render_report(&report(), OutputFormat::Json, &mut out).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["host"]["os"], "macos");
        assert_eq!(value["checks"][1]["id"], "kvm");
        assert_eq!(value["checks"][1]["status"], "fail");
        assert_eq!(value["checks"][1]["fix"], "enable it");
        assert_eq!(value["checks"][0]["fix"], serde_json::Value::Null);
        assert_eq!(value["capabilities"][1]["state"], "not-supported");
        assert_eq!(value["has_failures"], true);
    }

    #[test]
    fn result_line_when_counts_vary_uses_plurals() {
        assert_eq!(result_line(0, 0), "Result: all checks passed.");
        assert_eq!(
            result_line(0, 1),
            "Result: nothing blocks this host; 1 warning."
        );
        assert_eq!(
            result_line(0, 3),
            "Result: nothing blocks this host; 3 warnings."
        );
        assert_eq!(
            result_line(2, 0),
            "Result: 2 problems to fix. See Fix above."
        );
        assert_eq!(
            result_line(1, 1),
            "Result: 1 problem to fix, 1 warning. See Fix above."
        );
    }

    #[test]
    fn render_report_when_writer_fails_returns_error_for_both_formats() {
        assert!(FailingWriter.flush().is_ok());
        let table = render_report(&report(), OutputFormat::Table, &mut FailingWriter);
        assert!(matches!(table, Err(OutputError::Write(_))));
        let json = render_report(&report(), OutputFormat::Json, &mut FailingWriter);
        assert!(matches!(json, Err(OutputError::Json(_))));
    }

    #[test]
    fn render_report_when_writer_fails_at_every_offset_returns_write_error() {
        let mut full = Vec::new();
        render_report(&report(), OutputFormat::Table, &mut full).unwrap();
        let mut lines = 0_usize;
        for remaining in 0..full.len() {
            let mut limited = FailAfter { remaining };
            assert!(limited.flush().is_ok());
            let result = render_report(&report(), OutputFormat::Table, &mut limited);
            assert!(matches!(result, Err(OutputError::Write(_))));
            lines = lines.saturating_add(1);
        }
        assert_eq!(lines, full.len());
    }

    #[test]
    fn render_report_when_json_trailing_newline_fails_returns_write_error() {
        let mut full = Vec::new();
        render_report(&report(), OutputFormat::Json, &mut full).unwrap();
        let mut limited = FailAfter {
            remaining: full.len().saturating_sub(1),
        };
        let result = render_report(&report(), OutputFormat::Json, &mut limited);
        assert!(matches!(result, Err(OutputError::Write(_))));
    }

    #[test]
    fn output_error_when_json_variant_displays_message() {
        let source = serde_json::from_str::<u8>("x").unwrap_err();
        assert!(OutputError::from(source).to_string().contains("serialize"));
    }
}
