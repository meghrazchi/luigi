//! The luigi command-line binary library: argument handling and command execution.
#![forbid(unsafe_code)]

pub mod arguments;
pub mod commands;
pub mod live;
pub mod output;
pub mod planning;
pub mod progress;
pub mod roles;
pub mod time_zone;

/// Relative and absolute times for `--since` and `--until`, shared with the other interfaces.
pub use luigi_app::time_window;

#[cfg(test)]
pub mod test_events;
#[cfg(test)]
pub mod test_facts;
#[cfg(test)]
pub mod test_harness;

use std::{ffi::OsString, io::Write};

use clap::{Parser, error::ErrorKind};
use luigi_sandbox::preflight::host_probe::{HostProbe, SystemHostProbe};
use tokio::runtime::Runtime;

use crate::{
    arguments::{CliArguments, Command, DbCommand, EvidenceCommand, FindingsAction, TargetCommand},
    commands::{
        CliContext, ExitStatusCode, SUCCESS, USAGE_ERROR,
        abort::run_abort,
        compare::run_compare,
        ctrl_c,
        database::run_db_migrate,
        demo::run_demo,
        doctor::run_doctor,
        evidence::run_evidence_show,
        findings::run_findings,
        init::run_init,
        lima::run_lima,
        mcp::run_mcp,
        plans::run_plans,
        report::run_report,
        run::run_run_command,
        runs::run_runs,
        serve::run_serve,
        stats::run_stats,
        target::{run_target_add, run_target_canary, run_target_check},
        triage::{run_findings_history, run_findings_triage},
    },
    output::OutputError,
    progress::ProgressSink,
};

/// Parses arguments, runs the command and returns the process exit code.
///
/// Help and version go to `out` with code 0. Usage errors go to `err` with
/// code 2. A failure to write output also returns 2. `context` supplies the host probe (built
/// once the arguments are known; its flag is `--boot-canary`), the environment and the async
/// runtime for database work.
///
/// # Examples
///
/// ```
/// use luigi_cli::commands::CliContext;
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
/// let (mut out, mut err) = (Vec::new(), Vec::new());
/// let code = luigi_cli::execute(["luigi", "--version"], &context, &mut out, &mut err);
/// assert_eq!(code, 0);
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn execute<I, T>(
    args: I,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    dispatch(CliArguments::try_parse_from(args), context, out, err)
}

/// Non-generic body of [`execute`], so coverage counts one instantiation.
fn dispatch(
    parsed: Result<CliArguments, clap::Error>,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    match parsed {
        Ok(parsed) => match run_command(&parsed.command, context, out, err) {
            Ok(code) => code,
            Err(error) => {
                let _ = writeln!(err, "error: {error}");
                USAGE_ERROR
            }
        },
        Err(error) => match error.kind() {
            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                if write!(out, "{}", error.render()).is_ok() {
                    SUCCESS
                } else {
                    USAGE_ERROR
                }
            }
            _ => {
                let _ = write!(err, "{}", error.render());
                USAGE_ERROR
            }
        },
    }
}

/// Runs one parsed command.
fn run_command(
    command: &Command,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    match command {
        Command::Doctor(arguments) => run_doctor(arguments, context, out),
        Command::Database(arguments) => match &arguments.command {
            DbCommand::Migrate(migrate) => run_db_migrate(migrate, context, out, err),
        },
        Command::Run(command) => run_run_command(command, context, out, err),
        Command::Abort(arguments) => run_abort(arguments, context, out, err),
        Command::Demo(arguments) => run_demo(arguments, context, out, err),
        Command::Init(arguments) => run_init(arguments, context, out, err),
        Command::Runs(arguments) => run_runs(arguments, context, out, err),
        Command::Stats(arguments) => run_stats(arguments, context, out, err),
        Command::Compare(arguments) => run_compare(arguments, context, out, err),
        Command::Findings(command) => match &command.action {
            None => run_findings(&command.arguments, context, out, err),
            Some(FindingsAction::Triage(triage)) => run_findings_triage(triage, context, out, err),
            Some(FindingsAction::History(history)) => {
                run_findings_history(history, context, out, err)
            }
        },
        Command::Evidence(arguments) => match &arguments.command {
            EvidenceCommand::Show(show) => run_evidence_show(show, context, out, err),
        },
        Command::Report(arguments) => run_report(arguments, context, out, err),
        Command::Plans(arguments) => run_plans(arguments, out, err),
        Command::Mcp(arguments) => run_mcp(arguments, context, err),
        Command::Serve(arguments) => run_serve(arguments, context, err),
        Command::Lima(arguments) => run_lima(arguments.command, context, out, err),
        Command::Target(arguments) => match &arguments.command {
            TargetCommand::Add(add) => run_target_add(add, context, out, err),
            TargetCommand::Check(check) => run_target_check(check, context, out, err),
            TargetCommand::Canary(canary) => run_target_canary(canary, context, out, err),
        },
    }
}

/// Runs the CLI with the real environment arguments, variables and host, on `runtime`.
///
/// # Examples
///
/// ```no_run
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// let (mut out, mut err) = (std::io::stdout(), std::io::stderr());
/// let _code = luigi_cli::run_from_environment(&runtime, &mut out, &mut err);
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn run_from_environment(runtime: &Runtime, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    run_on_system_host(std::env::args_os().collect(), runtime, out, err)
}

/// Runs the CLI with `args` against the real host and environment. Non-generic, so coverage
/// counts one copy.
fn run_on_system_host(
    args: Vec<OsString>,
    runtime: &Runtime,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    // Free space is measured where Luigi runs, because that is where it writes results.
    let data_directory = std::env::current_dir().unwrap_or_default();
    let make_probe = move |boot_canary: bool| -> Box<dyn HostProbe> {
        Box::new(SystemHostProbe::new(data_directory.clone()).with_boot_canary(boot_canary))
    };
    let environment = |name: &str| std::env::var(name).ok();
    let context = CliContext {
        make_probe: &make_probe,
        environment: &environment,
        runtime,
        interrupt: &ctrl_c,
        progress_sink: &ProgressSink::stderr,
        live: &crate::live::LiveContext::system(),
    };
    execute(args, &context, out, err)
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddrV4, path::Path};

    use luigi_sandbox::{
        host::sandbox_config::{SandboxConfig, SandboxConfigError},
        images::{
            catalog::OptionalImages,
            gvisor_pins::GvisorPins,
            manifest::{ImageError, VerifiedImage},
            pins::ArtifactPins,
        },
        preflight::{
            egress::{EgressProbe, EgressProbeResult},
            firecracker_tools::ToolVersion,
            gvisor_checks::{RunscFacts, RunscVersion, UserNamespaceFacts},
            kvm::KvmStatus,
            resources::RECOMMENDED_FREE_BYTES,
            sudo_support::SudoVersion,
        },
    };

    use super::*;
    use crate::commands::ProbeFactory;

    struct Blocked;

    impl EgressProbe for Blocked {
        fn probe(&self, _destination: SocketAddrV4) -> EgressProbeResult {
            EgressProbeResult::Blocked
        }
    }

    struct FakeHost {
        kvm: KvmStatus,
        os: &'static str,
    }

    #[allow(
        clippy::unnecessary_literal_bound,
        reason = "the trait signature returns borrowed text; the fake returns literals"
    )]
    impl HostProbe for FakeHost {
        fn host_os(&self) -> &str {
            self.os
        }
        fn host_arch(&self) -> &str {
            "aarch64"
        }
        fn in_container(&self) -> bool {
            false
        }
        fn kvm_status(&self) -> KvmStatus {
            self.kvm.clone()
        }
        fn effective_uid(&self) -> u32 {
            1000
        }
        fn data_directory(&self) -> &Path {
            Path::new("/data")
        }
        fn free_disk_bytes(&self) -> Option<u64> {
            Some(RECOMMENDED_FREE_BYTES)
        }
        fn available_cores(&self) -> Option<usize> {
            Some(4)
        }
        fn egress_probe(&self) -> &dyn EgressProbe {
            &Blocked
        }
        fn sandbox_config(&self) -> Result<SandboxConfig, SandboxConfigError> {
            SandboxConfig::from_lookup(&|_| None, 1000, 1000)
        }
        fn tool_version(&self, _binary: &Path) -> ToolVersion {
            ToolVersion::Missing
        }
        fn sudo_version(&self, _binary: &Path) -> SudoVersion {
            SudoVersion::Missing
        }
        fn guest_image(
            &self,
            config: &SandboxConfig,
            _pins: &ArtifactPins,
        ) -> Result<VerifiedImage, ImageError> {
            Err(ImageError::Missing {
                path: config.guest_image_dir.clone(),
            })
        }
        fn optional_images(&self, _config: &SandboxConfig, _pins: &ArtifactPins) -> OptionalImages {
            OptionalImages {
                ai_guest: Err(ImageError::NotInCatalog { image: "ai-guest" }),
                model: Err(ImageError::NotInCatalog {
                    image: "model-server",
                }),
            }
        }
        fn runsc_facts(&self, _config: &SandboxConfig, _pins: &GvisorPins) -> RunscFacts {
            RunscFacts {
                version: RunscVersion::Missing,
                install: Ok(()),
            }
        }
        fn user_namespace_facts(&self) -> UserNamespaceFacts {
            UserNamespaceFacts::default()
        }
    }

    fn factory(kvm: KvmStatus, os: &'static str) -> impl Fn(bool) -> Box<dyn HostProbe> {
        move |_boot_canary| {
            Box::new(FakeHost {
                kvm: kvm.clone(),
                os,
            })
        }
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

    fn runtime() -> Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    fn no_variables(_name: &str) -> Option<String> {
        None
    }

    /// Runs the CLI against a fake host and an environment without a database.
    fn execute_on(
        args: &[&str],
        make_probe: ProbeFactory<'_>,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> u8 {
        let runtime = runtime();
        let context = CliContext {
            make_probe,
            environment: &no_variables,
            runtime: &runtime,
            interrupt: &crate::commands::ctrl_c,
            progress_sink: &crate::progress::ProgressSink::stderr,
            live: &crate::test_harness::test_live(),
        };
        execute(args.iter().copied(), &context, out, err)
    }

    fn run(args: &[&str], kvm: KvmStatus) -> (u8, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = execute_on(args, &factory(kvm, "linux"), &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn execute_when_help_requested_writes_to_out_and_returns_zero() {
        let (code, out, _) = run(&["luigi", "--help"], KvmStatus::Available);
        assert_eq!(code, 0);
        assert!(out.contains("doctor"));
    }

    #[test]
    fn execute_when_version_requested_writes_to_out_and_returns_zero() {
        let (code, out, _) = run(&["luigi", "--version"], KvmStatus::Available);
        assert_eq!(code, 0);
        assert!(out.contains("luigi"));
    }

    #[test]
    fn execute_when_unknown_subcommand_writes_to_err_and_returns_two() {
        let (code, out, err) = run(&["luigi", "bogus"], KvmStatus::Available);
        assert_eq!(code, 2);
        assert_eq!(out.len(), 0);
        assert_ne!(err.len(), 0);
    }

    #[test]
    fn execute_when_doctor_all_pass_returns_zero() {
        let (code, out, _) = run(&["luigi", "doctor"], KvmStatus::Available);
        assert_eq!(code, 0);
        assert!(out.contains("PASS"));
    }

    #[test]
    fn execute_when_doctor_runs_on_linux_shows_the_sandbox_checks_with_fixes() {
        let (code, out, _) = run(&["luigi", "doctor"], KvmStatus::Available);
        assert_eq!(code, 0);
        for expected in [
            "WARN  firecracker  Firecracker not found at /usr/local/bin/firecracker",
            "WARN  jailer       jailer not found at /usr/local/bin/jailer",
            "WARN  guest-image  guest image not found in /srv/luigi/images/luigi-guest-agent",
            "WARN  sudo         sudo not found at /usr/bin/sudo",
            "Fix:   Install the pinned release (see the system requirements guide) or set LUIGI_JAILER_BIN.",
        ] {
            assert!(out.contains(expected), "missing {expected:?} in {out}");
        }
    }

    #[test]
    fn execute_when_boot_canary_is_given_the_probe_factory_gets_true() {
        let seen = std::cell::Cell::new(None);
        let make_probe = |boot_canary: bool| -> Box<dyn HostProbe> {
            seen.set(Some(boot_canary));
            Box::new(FakeHost {
                kvm: KvmStatus::Available,
                os: "linux",
            })
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = execute_on(
            &["luigi", "doctor", "--boot-canary"],
            &make_probe,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0);
        assert_eq!(seen.get(), Some(true));
        let code = execute_on(&["luigi", "doctor"], &make_probe, &mut out, &mut err);
        assert_eq!(code, 0);
        assert_eq!(seen.get(), Some(false));
    }

    #[test]
    fn execute_when_doctor_on_macos_without_kvm_returns_zero_with_demo_ready() {
        let host = factory(KvmStatus::Missing, "macos");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = execute_on(&["luigi", "doctor"], &host, &mut out, &mut err);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(code, 0);
        assert!(text.contains("macOS aarch64: demo targets only"));
        assert!(text.contains("yes  Demo targets"));
        assert!(text.contains("no   Sandbox runs: not supported here"));
        assert!(text.contains("Needs: Lima 2.3.0 or later, installed with Homebrew"));
    }

    #[test]
    fn execute_when_lima_has_no_limactl_fails_with_a_hint() {
        let environment =
            |name: &str| (name == "LUIGI_LIMACTL_BIN").then(|| "/nonexistent/limactl".to_owned());
        let (mut out, mut err) = (Vec::new(), Vec::new());

        let code = crate::test_harness::with_context(
            &environment,
            &crate::test_harness::SharedBuffer::default(),
            |context| execute(["luigi", "lima", "stop"], context, &mut out, &mut err),
        );

        assert_eq!(code, 1);
        assert!(
            String::from_utf8(err)
                .unwrap()
                .starts_with("error: Lima is ")
        );
    }

    #[test]
    fn execute_when_doctor_has_no_database_warns_and_still_returns_zero() {
        let (code, out, _) = run(&["luigi", "doctor"], KvmStatus::Available);
        assert_eq!(code, 0);
        assert!(out.contains("WARN  database     no database configured, so it was not checked"));
    }

    #[test]
    fn execute_when_db_migrate_has_no_database_reports_the_setup_error() {
        let (code, out, err) = run(&["luigi", "db", "migrate"], KvmStatus::Available);
        assert_eq!(code, 1);
        assert_eq!(out, "");
        assert!(err.starts_with("error: no database is configured; set LUIGI_DATABASE_URL"));
    }

    #[test]
    fn execute_when_db_migrate_error_cannot_be_written_returns_two() {
        let host = factory(KvmStatus::Available, "linux");
        let mut out = Vec::new();
        let code = execute_on(
            &["luigi", "db", "migrate"],
            &host,
            &mut out,
            &mut FailingWriter,
        );
        assert_eq!(code, 2);
    }

    #[test]
    fn execute_when_db_has_no_subcommand_shows_usage_error() {
        let (code, _, err) = run(&["luigi", "db"], KvmStatus::Available);
        assert_eq!(code, 2);
        assert!(err.contains("migrate"));
    }

    #[test]
    fn execute_when_doctor_check_fails_returns_one_in_table_format() {
        let (code, out, _) = run(&["luigi", "doctor"], KvmStatus::Missing);
        assert_eq!(code, 1);
        assert!(out.contains("FAIL"));
    }

    #[test]
    fn execute_when_doctor_check_fails_returns_one_in_json_format() {
        let (code, out, _) = run(&["luigi", "doctor", "--format", "json"], KvmStatus::Missing);
        assert_eq!(code, 1);
        assert!(out.contains("\"has_failures\": true"));
    }

    #[test]
    fn execute_when_output_write_fails_returns_two_without_panic() {
        let mut err = Vec::new();
        let host = factory(KvmStatus::Available, "linux");
        let code = execute_on(&["luigi", "doctor"], &host, &mut FailingWriter, &mut err);
        assert_eq!(code, 2);
        assert_ne!(err.len(), 0);
    }

    #[test]
    fn execute_when_help_write_fails_returns_two() {
        assert!(FailingWriter.flush().is_ok());
        let mut err = Vec::new();
        let host = factory(KvmStatus::Available, "linux");
        let code = execute_on(&["luigi", "--help"], &host, &mut FailingWriter, &mut err);
        assert_eq!(code, 2);
    }

    #[test]
    fn run_from_environment_when_test_binary_args_returns_usage_error() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_from_environment(&runtime(), &mut out, &mut err);
        assert_ne!(code, 0);
    }

    #[test]
    fn run_on_system_host_when_doctor_is_requested_prints_a_report_for_this_host() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let args = ["luigi", "doctor", "--format", "json"].map(OsString::from);
        let code = run_on_system_host(args.to_vec(), &runtime(), &mut out, &mut err);
        assert!(code <= 1);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\"guest-image\""));
        assert!(text.contains("\"database\""));
    }

    #[test]
    fn execute_when_abort_has_no_database_or_demo_no_catalog_says_what_is_missing() {
        // Arrange
        let folder = tempfile::tempdir().unwrap();
        let missing = folder.path().join("missing").display().to_string();

        // Act
        let (abort_code, _, abort_err) =
            crate::test_harness::luigi_without_database(&["abort", "01J0000000000000000000000R"]);
        let (demo_code, demo_out, demo_err) =
            crate::test_harness::luigi_without_database(&["demo", "--catalog-dir", &missing]);

        // Assert
        assert_eq!(abort_code, 1, "{abort_err}");
        assert!(
            abort_err.contains("no database is configured"),
            "{abort_err}"
        );
        assert_ne!(demo_code, 0, "{demo_err}");
        assert_eq!(demo_out, "");
        assert!(
            demo_err.contains("cannot read the catalog root"),
            "{demo_err}"
        );
    }
}
