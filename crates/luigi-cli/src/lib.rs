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
    commands::doctor::{SUCCESS, USAGE_ERROR, run_doctor},
};

/// Parses arguments, runs the command and returns the process exit code.
///
/// Help and version go to `out` with code 0. Usage errors go to `err` with
/// code 2. A failure to write output also returns 2.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::host_probe::SystemHostProbe;
/// let (mut out, mut err) = (Vec::new(), Vec::new());
/// let probe = SystemHostProbe::new(".".into());
/// let code = luigi_cli::execute(["luigi", "--version"], &probe, &mut out, &mut err);
/// assert_eq!(code, 0);
/// ```
pub fn execute<I, T>(args: I, probe: &dyn HostProbe, out: &mut dyn Write, err: &mut dyn Write) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    dispatch(CliArguments::try_parse_from(args), probe, out, err)
}

/// Non-generic body of [`execute`], so coverage counts one instantiation.
fn dispatch(
    parsed: Result<CliArguments, clap::Error>,
    probe: &dyn HostProbe,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    match parsed {
        Ok(parsed) => match parsed.command {
            Command::Doctor(arguments) => match run_doctor(&arguments, probe, out) {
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
    // Free space is measured where Luigi runs, because that is where it writes results.
    let probe = SystemHostProbe::new(std::env::current_dir().unwrap_or_default());
    execute(std::env::args_os(), &probe, out, err)
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddrV4, path::Path};

    use luigi_sandbox::preflight::{
        egress::{EgressProbe, EgressProbeResult},
        kvm::KvmStatus,
        resources::RECOMMENDED_FREE_BYTES,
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

    impl FakeHost {
        const fn linux(kvm: KvmStatus) -> Self {
            Self { kvm, os: "linux" }
        }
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
            &FakeHost::linux(kvm),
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
    fn execute_when_doctor_on_macos_without_kvm_returns_zero_with_demo_ready() {
        let host = FakeHost {
            kvm: KvmStatus::Missing,
            os: "macos",
        };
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
        let host = FakeHost::linux(KvmStatus::Available);
        let code = execute(["luigi", "doctor"], &host, &mut FailingWriter, &mut err);
        assert_eq!(code, 2);
        assert_ne!(err.len(), 0);
    }

    #[test]
    fn execute_when_help_write_fails_returns_two() {
        assert!(FailingWriter.flush().is_ok());
        let mut err = Vec::new();
        let host = FakeHost::linux(KvmStatus::Available);
        let code = execute(["luigi", "--help"], &host, &mut FailingWriter, &mut err);
        assert_eq!(code, 2);
    }

    #[test]
    fn run_from_environment_when_test_binary_args_returns_usage_error() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_from_environment(&mut out, &mut err);
        assert_ne!(code, 0);
    }
}
