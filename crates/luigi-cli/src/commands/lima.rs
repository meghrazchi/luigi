//! `luigi lima status | start | stop | delete`: the Lima VM that runs sandboxes on macOS
//! (ADR-0080 i).
//!
//! Required roles: `viewer` for `status`, `runner` for the others. `status` changes nothing.
//! `start` creates the `luigi-sandbox` VM from the bundled template when it is missing and
//! starts it; `stop` and `delete` do nothing when there is nothing to do. Luigi never installs
//! Lima: when `limactl` is missing, the command says to run `brew install lima`. CLI only, like
//! `doctor`: it manages a VM on the machine where the CLI runs.

use std::io::Write;

use luigi_core::{
    execution::sandbox_backend::SANDBOX_BACKEND_VARIABLE, ports::host_command::HostCommandPort,
};
use luigi_sandbox::lima::{
    instance::{LifecycleAction, LifecycleOutcome, perform},
    settings::LimaSettings,
    status::LimaStatus,
    system_command::SystemHostCommand,
};
use serde_json::json;

use crate::{
    arguments::{LimaCommand, OutputFormat},
    commands::{CHECK_FAILED, CliContext, Environment, ExitStatusCode, SUCCESS},
    output::OutputError,
};

/// The width of the labels in the table.
const LABEL_WIDTH: usize = 8;

/// Where a `luigi lima` command runs: the host's system, its programs and its environment.
pub struct LimaHost<'host> {
    /// The operating system, as in `std::env::consts::OS`.
    pub os: &'host str,
    /// Runs `limactl`, `sw_vers` and `sysctl`.
    pub runner: &'host dyn HostCommandPort,
    /// Reads `LUIGI_LIMACTL_BIN`, `LUIGI_LIMA_HOME`, `HOME` and `LUIGI_SANDBOX_BACKEND`.
    pub environment: Environment<'host>,
}

/// Writes the status as a table or as JSON, with the outcome of a lifecycle command first.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
///
/// # Examples
///
/// ```
/// use luigi_cli::{arguments::OutputFormat, commands::lima::render_status};
/// use luigi_sandbox::lima::{settings::LimaSettings, status::LimaStatus};
/// use luigi_test_support::fakes::host_command::ScriptedHostCommand;
///
/// let status = LimaStatus::gather(&ScriptedHostCommand::new(), &LimaSettings::from_environment(&|_| None), None);
/// let mut out = Vec::new();
/// render_status(&status, None, OutputFormat::Table, &mut out)?;
/// assert!(String::from_utf8(out)?.starts_with("Lima     not installed"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn render_status(
    status: &LimaStatus,
    outcome: Option<LifecycleOutcome>,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    if format == OutputFormat::Json {
        let value = outcome.map_or_else(
            || serde_json::to_value(status),
            |outcome| Ok(json!({ "outcome": outcome.message(), "status": status })),
        );
        // The status always serializes; the error is still passed on, not unwrapped.
        return value
            .map_err(OutputError::from)
            .and_then(|value| write_json(&value, out));
    }
    if let Some(outcome) = outcome {
        writeln!(out, "{}", capitalized(outcome.message()))?;
    }
    for (label, line) in status.rows() {
        writeln!(out, "{label:<LABEL_WIDTH$} {line}")?;
    }
    Ok(())
}

/// Writes `value` as pretty JSON.
fn write_json(value: &serde_json::Value, out: &mut dyn Write) -> Result<(), OutputError> {
    serde_json::to_writer_pretty(&mut *out, value)?;
    writeln!(out)?;
    Ok(())
}

/// `message` with its first letter in upper case.
fn capitalized(message: &str) -> String {
    let mut characters = message.chars();
    characters.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(characters).collect()
    })
}

/// Runs a `luigi lima` command on `host`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or a message cannot be written.
///
/// # Examples
///
/// ```
/// use luigi_cli::{
///     arguments::{LimaCommand, LimaFormatArguments, OutputFormat},
///     commands::lima::{LimaHost, run_lima_on},
/// };
/// use luigi_test_support::fakes::host_command::ScriptedHostCommand;
///
/// let fake = ScriptedHostCommand::new();
/// let host = LimaHost { os: "linux", runner: &fake, environment: &|_| None };
/// let command = LimaCommand::Start(LimaFormatArguments { format: OutputFormat::Table });
/// let (mut out, mut err) = (Vec::new(), Vec::new());
/// assert_eq!(run_lima_on(command, &host, &mut out, &mut err)?, 1);
/// assert!(String::from_utf8(err)?.contains("only used on macOS"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_lima_on(
    command: LimaCommand,
    host: &LimaHost<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let settings = LimaSettings::from_environment(host.environment);
    let action = match command {
        LimaCommand::Status(_) => None,
        LimaCommand::Start(_) => Some(LifecycleAction::Start),
        LimaCommand::Stop(_) => Some(LifecycleAction::Stop),
        LimaCommand::Delete(_) => Some(LifecycleAction::Delete),
    };
    let outcome = match action.map(|action| perform(action, host.runner, &settings, host.os)) {
        Some(Err(error)) => {
            writeln!(err, "error: {error}")?;
            return Ok(CHECK_FAILED);
        }
        Some(Ok(outcome)) => Some(outcome),
        None if host.os != "macos" => {
            writeln!(
                err,
                "error: Lima is only used on macOS; on {} Luigi runs sandboxes directly, so run \
                 `luigi doctor` to check this host",
                host.os
            )?;
            return Ok(CHECK_FAILED);
        }
        None => None,
    };
    let backend_value = (host.environment)(SANDBOX_BACKEND_VARIABLE);
    let status = LimaStatus::gather(host.runner, &settings, backend_value.as_deref());
    render_status(&status, outcome, command.format(), out)?;
    Ok(SUCCESS)
}

/// Runs a `luigi lima` command on this host, with the real `limactl`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or a message cannot be written.
pub fn run_lima(
    command: LimaCommand,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let host = LimaHost {
        os: std::env::consts::OS,
        runner: &SystemHostCommand,
        environment: context.environment,
    };
    run_lima_on(command, &host, out, err)
}

#[cfg(test)]
mod tests {
    use luigi_core::ports::host_command::HostCommandOutput;
    use luigi_test_support::fakes::host_command::ScriptedHostCommand;

    use super::*;
    use crate::{
        arguments::LimaFormatArguments,
        test_harness::{FailAfter, SharedBuffer, assert_fails_at_every_offset, with_context},
    };

    /// What `luigi lima` says on this host when `limactl` is missing.
    #[cfg(target_os = "macos")]
    const MISSING_LIMACTL_HINT: &str = "brew install lima";
    #[cfg(not(target_os = "macos"))]
    const MISSING_LIMACTL_HINT: &str = "only used on macOS";

    const TABLE: LimaFormatArguments = LimaFormatArguments {
        format: OutputFormat::Table,
    };
    const JSON: LimaFormatArguments = LimaFormatArguments {
        format: OutputFormat::Json,
    };

    fn home(name: &str) -> Option<String> {
        (name == "HOME").then(|| "/Users/someone".to_owned())
    }

    fn mac_with_lima(listed: &str) -> ScriptedHostCommand {
        let fake = ScriptedHostCommand::new();
        fake.answer(&["sw_vers"], Ok(HostCommandOutput::success("26.2")));
        fake.answer(&["sysctl"], Ok(HostCommandOutput::success("Apple M4")));
        fake.answer(
            &["limactl", "--version"],
            Ok(HostCommandOutput::success("limactl version 2.3.1")),
        );
        fake.answer(&["limactl", "list"], Ok(HostCommandOutput::success(listed)));
        fake
    }

    fn run_on(command: LimaCommand, fake: &ScriptedHostCommand) -> (u8, String, String) {
        let host = LimaHost {
            os: "macos",
            runner: fake,
            environment: &home,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_lima_on(command, &host, &mut out, &mut err).unwrap();
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn run_lima_status_on_a_mac_with_the_vm_running_shows_every_row() {
        let fake = mac_with_lima("{\"name\":\"luigi-sandbox\",\"status\":\"Running\"}");
        fake.answer(&["limactl", "shell"], Ok(HostCommandOutput::success("")));

        let (code, out, err) = run_on(LimaCommand::Status(TABLE), &fake);

        assert_eq!(code, SUCCESS);
        assert_eq!(err, "");
        assert_eq!(
            out,
            "Lima     limactl 2.3.1 (limactl)\n\
             Mac      macOS 26.2 on Apple M4: nested virtualization available\n\
             VM       luigi-sandbox running (Lima home /Users/someone/.luigi/lima)\n\
             Backend  Firecracker inside the Lima VM, microVM isolation\n"
        );
    }

    #[test]
    fn run_lima_start_when_stopped_starts_and_prints_the_outcome_then_the_status() {
        let fake = mac_with_lima("{\"name\":\"luigi-sandbox\",\"status\":\"Stopped\"}");
        fake.answer(&["limactl", "start"], Ok(HostCommandOutput::success("")));

        let (code, out, _) = run_on(LimaCommand::Start(TABLE), &fake);

        assert_eq!(code, SUCCESS);
        assert!(out.starts_with("Started the Lima VM luigi-sandbox\nLima "));
        assert!(
            fake.call_lines()
                .contains(&"limactl start --tty=false luigi-sandbox".to_owned())
        );
    }

    #[test]
    fn run_lima_stop_and_delete_in_json_carry_the_outcome_and_the_status() {
        let missing = mac_with_lima("");

        let (stop_code, stop_out, _) = run_on(LimaCommand::Stop(JSON), &missing);
        let (delete_code, delete_out, _) = run_on(LimaCommand::Delete(JSON), &missing);
        let (_, status_out, _) = run_on(LimaCommand::Status(JSON), &missing);

        let stopped: serde_json::Value = serde_json::from_str(&stop_out).unwrap();
        let deleted: serde_json::Value = serde_json::from_str(&delete_out).unwrap();
        let status: serde_json::Value = serde_json::from_str(&status_out).unwrap();
        assert_eq!((stop_code, delete_code), (SUCCESS, SUCCESS));
        assert_eq!(
            stopped["outcome"],
            "the Lima VM luigi-sandbox was not running"
        );
        assert_eq!(deleted["status"]["instance"]["state"], "missing");
        assert_eq!(status["lima"]["version"], "2.3.1");
    }

    #[test]
    fn run_lima_when_lima_is_missing_says_to_install_it_with_homebrew() {
        let fake = ScriptedHostCommand::new();

        let (code, out, err) = run_on(LimaCommand::Start(TABLE), &fake);

        assert_eq!(code, CHECK_FAILED);
        assert_eq!(out, "");
        assert!(err.contains("brew install lima"));
        assert!(
            fake.call_lines()
                .iter()
                .all(|line| line == "limactl --version")
        );
    }

    #[test]
    fn run_lima_status_outside_macos_refuses_without_running_anything() {
        let fake = ScriptedHostCommand::new();
        let host = LimaHost {
            os: "linux",
            runner: &fake,
            environment: &home,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());

        let code = run_lima_on(LimaCommand::Status(TABLE), &host, &mut out, &mut err).unwrap();

        assert_eq!(code, CHECK_FAILED);
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("on linux Luigi runs sandboxes directly")
        );
        assert_eq!(fake.calls(), Vec::new());
    }

    #[test]
    fn run_lima_on_this_host_with_a_missing_limactl_fails_with_a_hint() {
        let environment =
            |name: &str| (name == "LUIGI_LIMACTL_BIN").then(|| "/nonexistent/limactl".to_owned());
        let (mut out, mut err) = (Vec::new(), Vec::new());

        let code = with_context(&environment, &SharedBuffer::default(), |context| {
            run_lima(LimaCommand::Start(TABLE), context, &mut out, &mut err)
        })
        .unwrap();

        let message = String::from_utf8(err).unwrap();
        assert_eq!(code, CHECK_FAILED);
        assert!(message.contains(MISSING_LIMACTL_HINT), "{message}");
    }

    #[test]
    fn run_lima_when_writing_fails_returns_the_output_error() {
        let fake = mac_with_lima("");
        let host = LimaHost {
            os: "macos",
            runner: &fake,
            environment: &home,
        };
        let linux = LimaHost {
            os: "linux",
            runner: &fake,
            environment: &home,
        };
        let missing_lima = ScriptedHostCommand::new();
        let no_lima = LimaHost {
            os: "macos",
            runner: &missing_lima,
            environment: &home,
        };

        let status = run_lima_on(
            LimaCommand::Status(TABLE),
            &host,
            &mut FailAfter { remaining: 0 },
            &mut Vec::new(),
        );
        let refused = run_lima_on(
            LimaCommand::Status(TABLE),
            &linux,
            &mut Vec::new(),
            &mut FailAfter { remaining: 0 },
        );
        let failed = run_lima_on(
            LimaCommand::Stop(TABLE),
            &no_lima,
            &mut Vec::new(),
            &mut FailAfter { remaining: 0 },
        );

        assert!(status.is_err());
        assert!(refused.is_err());
        assert!(failed.is_err());
    }

    #[test]
    fn render_status_fails_at_every_offset_of_a_broken_output() {
        let fake = mac_with_lima("");
        let status = LimaStatus::gather(&fake, &LimaSettings::from_environment(&home), None);

        assert_fails_at_every_offset(|out| {
            render_status(
                &status,
                Some(LifecycleOutcome::Deleted),
                OutputFormat::Table,
                out,
            )
        });
        assert_fails_at_every_offset(|out| {
            render_status(
                &status,
                Some(LifecycleOutcome::Deleted),
                OutputFormat::Json,
                out,
            )
        });
        assert_eq!(capitalized(""), "");
    }
}
