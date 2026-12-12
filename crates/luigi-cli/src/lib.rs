//! The luigi command-line binary library: argument handling and command execution.
#![forbid(unsafe_code)]

pub mod arguments;
pub mod commands;
pub mod output;

use std::{ffi::OsString, io::Write};

use clap::{Parser, error::ErrorKind};
use luigi_sandbox::preflight::host_probe::{HostProbe, SystemHostProbe};

use crate::{
    arguments::{CliArguments, Command},
    commands::doctor::{ProbeFactory, SUCCESS, USAGE_ERROR, run_doctor},
};

/// Parses arguments, runs the command and returns the process exit code.
///
/// Help and version go to `out` with code 0. Usage errors go to `err` with
/// code 2. A failure to write output also returns 2. `make_probe` builds the host probe once the
/// arguments are known; its flag is `--boot-canary`.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::host_probe::{HostProbe, SystemHostProbe};
/// let (mut out, mut err) = (Vec::new(), Vec::new());
/// let make_probe = |boot_canary: bool| -> Box<dyn HostProbe> {
///     Box::new(SystemHostProbe::new(".".into()).with_boot_canary(boot_canary))
/// };
/// let code = luigi_cli::execute(["luigi", "--version"], &make_probe, &mut out, &mut err);
/// assert_eq!(code, 0);
/// ```
pub fn execute<I, T>(
    args: I,
    make_probe: ProbeFactory<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    dispatch(CliArguments::try_parse_from(args), make_probe, out, err)
}

/// Non-generic body of [`execute`], so coverage counts one instantiation.
fn dispatch(
    parsed: Result<CliArguments, clap::Error>,
    make_probe: ProbeFactory<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    match parsed {
        Ok(parsed) => match parsed.command {
            Command::Doctor(arguments) => match run_doctor(&arguments, make_probe, out) {
                Ok(code) => code,
                Err(error) => {
                    let _ = writeln!(err, "error: {error}");
                    USAGE_ERROR
                }
            },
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

/// Runs the CLI with the real environment arguments and host.
///
/// # Examples
///
/// ```no_run
/// let (mut out, mut err) = (std::io::stdout(), std::io::stderr());
/// let _code = luigi_cli::run_from_environment(&mut out, &mut err);
/// ```
pub fn run_from_environment(out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    run_on_system_host(std::env::args_os().collect(), out, err)
}

/// Runs the CLI with `args` against the real host. Non-generic, so coverage counts one copy.
fn run_on_system_host(args: Vec<OsString>, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    // Free space is measured where Luigi runs, because that is where it writes results.
    let data_directory = std::env::current_dir().unwrap_or_default();
    let make_probe = move |boot_canary: bool| -> Box<dyn HostProbe> {
        Box::new(SystemHostProbe::new(data_directory.clone()).with_boot_canary(boot_canary))
    };
    execute(args, &make_probe, out, err)
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddrV4, path::Path};

    use luigi_sandbox::{
        host::sandbox_config::{SandboxConfig, SandboxConfigError},
        images::{
            manifest::{ImageError, VerifiedImage},
            pins::ArtifactPins,
        },
        preflight::{
            egress::{EgressProbe, EgressProbeResult},
            firecracker_tools::ToolVersion,
            kvm::KvmStatus,
            resources::RECOMMENDED_FREE_BYTES,
            sudo_support::SudoVersion,
        },
    };

    use super::*;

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

    fn run(args: &[&str], kvm: KvmStatus) -> (u8, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = execute(
            args.iter().copied(),
            &factory(kvm, "linux"),
            &mut out,
            &mut err,
        );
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
        let code = execute(
            ["luigi", "doctor", "--boot-canary"],
            &make_probe,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0);
        assert_eq!(seen.get(), Some(true));
        let code = execute(["luigi", "doctor"], &make_probe, &mut out, &mut err);
        assert_eq!(code, 0);
        assert_eq!(seen.get(), Some(false));
    }

    #[test]
    fn execute_when_doctor_on_macos_without_kvm_returns_zero_with_demo_ready() {
        let host = factory(KvmStatus::Missing, "macos");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = execute(["luigi", "doctor"], &host, &mut out, &mut err);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(code, 0);
        assert!(text.contains("macOS aarch64: demo targets only"));
        assert!(text.contains("yes  Demo targets"));
        assert!(text.contains("no   Sandbox runs: not supported here"));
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
        let code = execute(["luigi", "doctor"], &host, &mut FailingWriter, &mut err);
        assert_eq!(code, 2);
        assert_ne!(err.len(), 0);
    }

    #[test]
    fn execute_when_help_write_fails_returns_two() {
        assert!(FailingWriter.flush().is_ok());
        let mut err = Vec::new();
        let host = factory(KvmStatus::Available, "linux");
        let code = execute(["luigi", "--help"], &host, &mut FailingWriter, &mut err);
        assert_eq!(code, 2);
    }

    #[test]
    fn run_from_environment_when_test_binary_args_returns_usage_error() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_from_environment(&mut out, &mut err);
        assert_ne!(code, 0);
    }

    #[test]
    fn run_on_system_host_when_doctor_is_requested_prints_a_report_for_this_host() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let args = ["luigi", "doctor", "--format", "json"].map(OsString::from);
        let code = run_on_system_host(args.to_vec(), &mut out, &mut err);
        assert!(code <= 1);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\"guest-image\""));
    }
}
