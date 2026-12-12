//! Rendering of command output.

use std::io::Write;

use luigi_sandbox::preflight::report::PreflightReport;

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

/// Renders a preflight report in the given format.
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
/// use luigi_sandbox::preflight::report::PreflightReport;
/// let mut out = Vec::new();
/// render_report(&PreflightReport::new(Vec::new()), OutputFormat::Table, &mut out).unwrap();
/// assert!(out.is_empty());
/// ```
pub fn render_report(
    report: &PreflightReport,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Table => {
            for check in report.checks() {
                writeln!(
                    out,
                    "{:<4}  {:<12}  {}",
                    check.status.slug().to_uppercase(),
                    check.id.slug(),
                    check.summary
                )?;
                writeln!(out, "      {}", check.explanation)?;
            }
        }
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *out, report)?;
            writeln!(out)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use luigi_sandbox::preflight::report::{CheckId, CheckStatus, PreflightCheck};

    use super::*;

    fn report() -> PreflightReport {
        PreflightReport::new(vec![PreflightCheck {
            id: CheckId::NonRoot,
            status: CheckStatus::Pass,
            summary: "sum".to_owned(),
            explanation: "exp".to_owned(),
        }])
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

    #[test]
    fn render_report_when_table_writes_status_slug_summary_and_explanation() {
        let mut out = Vec::new();
        render_report(&report(), OutputFormat::Table, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "PASS  non-root      sum\n      exp\n"
        );
    }

    #[test]
    fn render_report_when_json_writes_expected_shape() {
        let mut out = Vec::new();
        render_report(&report(), OutputFormat::Json, &mut out).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"checks":[{"id":"non-root","status":"pass","summary":"sum","explanation":"exp"}],"has_failures":false})
        );
    }

    #[test]
    fn render_report_when_writer_fails_returns_io_error_for_both_formats() {
        assert!(FailingWriter.flush().is_ok());
        let table = render_report(&report(), OutputFormat::Table, &mut FailingWriter);
        assert!(matches!(table, Err(OutputError::Write(_))));
        let json = render_report(&report(), OutputFormat::Json, &mut FailingWriter);
        assert!(matches!(json, Err(OutputError::Json(_))));
    }

    #[test]
    fn output_error_when_json_variant_displays_message() {
        let source = serde_json::from_str::<u8>("x").unwrap_err();
        assert!(OutputError::from(source).to_string().contains("serialize"));
    }

    #[test]
    fn render_report_when_json_trailing_newline_fails_returns_io_error() {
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
        let mut table = Vec::new();
        render_report(&report(), OutputFormat::Table, &mut table).unwrap();
        let mut table_limited = FailAfter {
            remaining: table.len().saturating_sub(1),
        };
        let table_result = render_report(&report(), OutputFormat::Table, &mut table_limited);
        assert!(matches!(table_result, Err(OutputError::Write(_))));
        let mut full = Vec::new();
        render_report(&report(), OutputFormat::Json, &mut full).unwrap();
        let mut limited = FailAfter {
            remaining: full.len().saturating_sub(1),
        };
        assert!(limited.flush().is_ok());
        let result = render_report(&report(), OutputFormat::Json, &mut limited);
        assert!(matches!(result, Err(OutputError::Write(_))));
    }
}
