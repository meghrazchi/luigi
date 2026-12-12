//! Thin entry point for luigi-cli; logic lives in the library crate.
#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    let (mut out, mut err) = (std::io::stdout().lock(), std::io::stderr().lock());
    std::process::ExitCode::from(luigi_cli::run_from_environment(&mut out, &mut err))
}
