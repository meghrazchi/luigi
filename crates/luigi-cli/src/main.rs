//! Thin entry point for luigi-cli; logic lives in the library crate.
#![forbid(unsafe_code)]

use std::io::Write;

/// Exit code when the process cannot even start its async runtime.
const RUNTIME_FAILED: u8 = 2;

fn main() -> std::process::ExitCode {
    // Not locked for the whole process: `luigi mcp` writes MCP messages to standard output
    // from the async runtime, which would wait forever on a lock held here.
    let (mut out, mut err) = (std::io::stdout(), std::io::stderr());
    // One single-threaded runtime for the whole process: database work is short and sequential.
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => std::process::ExitCode::from(luigi_cli::run_from_environment(
            &runtime, &mut out, &mut err,
        )),
        Err(error) => {
            let _ = writeln!(
                err,
                "error: could not start the async runtime: {error}; check the process limits \
                 (threads and open files) and try again"
            );
            std::process::ExitCode::from(RUNTIME_FAILED)
        }
    }
}
