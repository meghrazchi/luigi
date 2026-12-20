//! Runs the KVM-only sandbox suite: `canaries`, `contract`, `fixture-contract` and
//! `boot-benchmark`.
//!
//! Exit codes: 0 when every check passes, 1 when a check fails, 2 on a usage or setup error.

use std::{io::Write, process::ExitCode};

use luigi_sandbox_tests::suite_config::{Command, SuiteConfig, parse_command};

const USAGE: &str = "usage: sandbox-kvm-suite canaries | contract | fixture-contract | boot-benchmark [--report-json PATH] [--report-markdown PATH]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match parse_command(&args) {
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
    setup_error("sandbox-kvm-suite needs Linux with KVM: this is not a Linux host")
}

#[cfg(target_os = "linux")]
fn run(command: &Command, config: &SuiteConfig) -> ExitCode {
    use luigi_core::ports::execution_target::ExecutionTargetError;
    use luigi_sandbox::firecracker::adapter::FirecrackerTarget;

    let target = match FirecrackerTarget::from_environment() {
        Ok(target) => match &config.failed_console_dir {
            Some(directory) => target.keep_failed_consoles_in(directory.clone()),
            None => target,
        },
        Err(ExecutionTargetError::Unavailable { reason }) => {
            return setup_error(&format!("sandbox-kvm-suite needs Linux with KVM: {reason}"));
        }
        Err(error) => {
            return setup_error(&format!("sandbox-kvm-suite needs Linux with KVM: {error}"));
        }
    };
    match command {
        Command::Canaries => report(&luigi_sandbox_tests::canaries::run_all(&target)),
        Command::Contract => report(&[luigi_sandbox_tests::kvm_contract::run_contract(&target)]),
        Command::FixtureContract => report(
            &luigi_sandbox_tests::fixture_contract::run_fixture_contract(
                &target,
                luigi_sandbox_tests::fixture_contract::CLOCK_JUMP,
            ),
        ),
        Command::BootBenchmark {
            report_json,
            report_markdown,
        } => benchmark(
            &target,
            config,
            report_json.as_deref(),
            report_markdown.as_deref(),
        ),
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

#[cfg(target_os = "linux")]
fn benchmark(
    target: &luigi_sandbox::firecracker::adapter::FirecrackerTarget,
    config: &SuiteConfig,
    json_path: Option<&std::path::Path>,
    markdown_path: Option<&std::path::Path>,
) -> ExitCode {
    use luigi_sandbox_tests::{boot_benchmark::run_boot_benchmark, canaries::CanaryResult};

    let outcome = match run_boot_benchmark(target, config) {
        Ok(outcome) => outcome,
        Err(error) => return setup_error(&format!("boot-benchmark could not run: {error}")),
    };
    let json = match outcome.to_json() {
        Ok(json) => json,
        Err(error) => return setup_error(&format!("cannot render the JSON report: {error}")),
    };
    let writes = [(json_path, json), (markdown_path, outcome.to_markdown())];
    for (path, text) in writes {
        if let Some(path) = path
            && let Err(error) = std::fs::write(path, text)
        {
            return setup_error(&format!("cannot write {}: {error}", path.display()));
        }
    }
    let detail = format!(
        "p95={} ms budget={} ms samples={}",
        outcome.p95_ms, outcome.budget_ms, outcome.samples
    );
    let result = if outcome.passed {
        CanaryResult::pass("snapshot-boot-p95", detail)
    } else {
        CanaryResult::fail("snapshot-boot-p95", detail)
    };
    report(&[result])
}
