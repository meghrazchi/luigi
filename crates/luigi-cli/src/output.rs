//! Rendering of command output.

pub mod live_dry_run;
pub mod run_report;
pub mod stat_text;
pub mod summary;
pub mod untrusted;

use std::io::Write;

use luigi_sandbox::preflight::{
    platform::display_os_name,
    report::{CapabilityState, CheckStatus, PreflightReport},
};
use luigi_store::schema::MigrationReport;
use serde_json::json;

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

/// Renders what `luigi db migrate` did.
///
/// The table names the database, lists the migrations this call applied (oldest first) and ends
/// with the schema level. The JSON has the fields `database`, `newly_applied`, `latest_applied`
/// and `is_up_to_date_already`.
///
/// # Errors
///
/// Returns [`OutputError`] when serializing or writing fails.
///
/// # Examples
///
/// ```
/// use luigi_cli::arguments::OutputFormat;
/// use luigi_cli::output::render_migration;
/// use luigi_store::schema::MigrationReport;
///
/// let report = MigrationReport { newly_applied: vec![], latest_applied: Some(7) };
/// let mut out = Vec::new();
/// render_migration("localhost:5432/luigi", &report, OutputFormat::Table, &mut out)?;
/// assert!(String::from_utf8(out)?.contains("already at migration 7"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn render_migration(
    location: &str,
    report: &MigrationReport,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    let latest = report.latest_applied.unwrap_or_default();
    match format {
        OutputFormat::Table => {
            writeln!(out, "Luigi database: {location}\n")?;
            if report.is_up_to_date_already() {
                writeln!(out, "Nothing to apply.")?;
                writeln!(
                    out,
                    "\nResult: the schema is already at migration {latest}."
                )?;
            } else {
                let count = report.newly_applied.len();
                let noun = if count == 1 {
                    "migration"
                } else {
                    "migrations"
                };
                writeln!(out, "Applied {count} {noun}:")?;
                for version in &report.newly_applied {
                    writeln!(out, "  {version}")?;
                }
                writeln!(out, "\nResult: the schema is now at migration {latest}.")?;
            }
        }
        OutputFormat::Json => {
            let value = json!({
                "database": location,
                "newly_applied": report.newly_applied,
                "latest_applied": latest,
                "is_up_to_date_already": report.is_up_to_date_already(),
            });
            serde_json::to_writer_pretty(&mut *out, &value)?;
            writeln!(out)?;
        }
    }
    Ok(())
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

    fn migration_reports() -> [(&'static str, MigrationReport); 3] {
        [
            (
                "applied_several",
                MigrationReport {
                    newly_applied: vec![20_261_215_000_001, 20_261_215_000_002],
                    latest_applied: Some(20_261_215_000_002),
                },
            ),
            (
                "applied_one",
                MigrationReport {
                    newly_applied: vec![20_261_215_000_007],
                    latest_applied: Some(20_261_215_000_007),
                },
            ),
            (
                "up_to_date",
                MigrationReport {
                    newly_applied: Vec::new(),
                    latest_applied: Some(20_261_215_000_007),
                },
            ),
        ]
    }

    fn rendered_migration(report: &MigrationReport, format: OutputFormat) -> String {
        let mut out = Vec::new();
        render_migration("localhost:5432/luigi", report, format, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn render_migration_when_rendered_matches_the_snapshots() {
        for (name, report) in migration_reports() {
            insta::assert_snapshot!(
                format!("db_migrate_{name}_table"),
                rendered_migration(&report, OutputFormat::Table)
            );
            insta::assert_snapshot!(
                format!("db_migrate_{name}_json"),
                rendered_migration(&report, OutputFormat::Json)
            );
        }
    }

    #[test]
    fn render_migration_when_writer_fails_at_every_offset_returns_an_error() {
        for (_, report) in migration_reports() {
            for format in [OutputFormat::Table, OutputFormat::Json] {
                // Failing exactly where each write starts reaches every error path.
                let full = rendered_migration(&report, format);
                let failures = (0..full.len())
                    .filter(|remaining| {
                        let mut limited = FailAfter {
                            remaining: *remaining,
                        };
                        render_migration("localhost:5432/luigi", &report, format, &mut limited)
                            .is_err()
                    })
                    .count();
                assert!(failures >= 3, "{failures}");
            }
        }
    }

    /// A doctor report with every kind of database check.
    fn doctor_with_database(check: PreflightCheck) -> String {
        let report = PreflightReport::new(
            HostSummary {
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
            },
            vec![PreflightCheck::pass(CheckId::NonRoot, "normal user"), check],
            Vec::new(),
        );
        let mut table = Vec::new();
        render_report(&report, OutputFormat::Table, &mut table).unwrap();
        let mut json = Vec::new();
        render_report(&report, OutputFormat::Json, &mut json).unwrap();
        format!(
            "{}\n--- json ---\n{}",
            String::from_utf8(table).unwrap(),
            String::from_utf8(json).unwrap()
        )
    }

    #[test]
    fn render_report_when_database_check_varies_matches_the_snapshots() {
        use luigi_store::doctor::DoctorReport;

        use crate::commands::database::{check_from_report, database_check};

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let healthy = DoctorReport {
            server_version: "17.2".to_owned(),
            server_version_num: 170_002,
            applied_migration: 20_261_215_000_007,
            expected_migration: 20_261_215_000_007,
            present_roles: vec![
                "luigi_app".to_owned(),
                "luigi_migrator".to_owned(),
                "luigi_readonly".to_owned(),
            ],
            is_tls_active: false,
        };
        let behind = DoctorReport {
            applied_migration: 0,
            present_roles: Vec::new(),
            ..healthy.clone()
        };
        let remote = |name: &str| {
            (name == "LUIGI_DATABASE_URL")
                .then(|| "postgres://luigi@db.example.com/luigi".to_owned())
        };
        let cases = [
            ("not_configured", database_check(&|_| None, &runtime)),
            ("invalid_settings", database_check(&remote, &runtime)),
            (
                "healthy",
                check_from_report("localhost:5432/luigi", &healthy),
            ),
            (
                "not_migrated",
                check_from_report("localhost:5432/luigi", &behind),
            ),
        ];
        for (name, check) in cases {
            insta::assert_snapshot!(
                format!("doctor_database_{name}"),
                doctor_with_database(check)
            );
        }
    }

    #[test]
    fn output_error_when_json_variant_displays_message() {
        let source = serde_json::from_str::<u8>("x").unwrap_err();
        assert!(OutputError::from(source).to_string().contains("serialize"));
    }
}
