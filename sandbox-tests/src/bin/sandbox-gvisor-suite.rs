//! Runs the gVisor sandbox suite (ADR-0079 h): `canaries`, `contract` and `fixture-contract`.
//!
//! Exit codes: 0 when every check passes, 1 when a check fails, 2 on a usage or setup error.

use std::{io::Write, process::ExitCode};

use luigi_sandbox_tests::suite_config::{Command, SuiteConfig, parse_command};

const USAGE: &str = "usage: sandbox-gvisor-suite canaries | contract | fixture-contract";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match parse_command(&args) {
        Ok(Command::BootBenchmark { .. }) => {
            return setup_error(&format!(
                "boot-benchmark measures snapshot restores, which gVisor does not have\n{USAGE}"
            ));
        }
        Ok(command) => command,
        Err(error) => return setup_error(&format!("{error}\n{USAGE}")),
    };
    let config = match SuiteConfig::from_environment() {
        Ok(config) => config,
        Err(error) => return setup_error(&error.to_string()),
    };
    run(&command, &config)
}

fn setup_error(message: &str) -> ExitCode {
    let _written = writeln!(std::io::stderr().lock(), "{message}");
    ExitCode::from(2)
}

#[cfg(not(target_os = "linux"))]
fn run(_command: &Command, _config: &SuiteConfig) -> ExitCode {
    setup_error("sandbox-gvisor-suite needs Linux with the pinned runsc: this is not a Linux host")
}

#[cfg(target_os = "linux")]
fn run(command: &Command, config: &SuiteConfig) -> ExitCode {
    use std::time::Duration;

    use luigi_sandbox::gvisor::adapter::GvisorTarget;
    use luigi_sandbox_tests::{
        fixture_contract::run_fixture_contract, gvisor_canaries, kvm_contract::run_contract,
    };

    let target = match GvisorTarget::from_environment() {
        Ok(target) => match &config.failed_console_dir {
            Some(directory) => target.keep_failed_logs_in(directory.clone()),
            None => target,
        },
        Err(error) => {
            return setup_error(&format!(
                "sandbox-gvisor-suite needs Linux with the pinned runsc: {error}"
            ));
        }
    };
    match command {
        Command::Canaries => {
            let _written = write!(
                std::io::stdout().lock(),
                "{}",
                gvisor_canaries::render_not_applicable()
            );
            report(&gvisor_canaries::run_all(&target))
        }
        Command::Contract => report(&[run_contract(&target)]),
        // Every gVisor sandbox starts fresh, so there is no restored clock to jump.
        Command::FixtureContract => report(&run_fixture_contract(&target, Duration::ZERO)),
        Command::BootBenchmark { .. } => setup_error(USAGE),
    }
}

#[cfg(target_os = "linux")]
fn report(results: &[luigi_sandbox_tests::canaries::CanaryResult]) -> ExitCode {
    use luigi_sandbox_tests::canaries::{all_passed, render_results};

    let _written = write!(std::io::stdout().lock(), "{}", render_results(results));
    if all_passed(results) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
