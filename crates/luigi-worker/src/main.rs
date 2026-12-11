//! Thin entry point for luigi-worker; logic lives in the library crate.
#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(luigi_worker::execute())
}
