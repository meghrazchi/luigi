//! CLI commands, the context they run in, and the process exit codes.

pub mod abort;
pub mod compare;
pub mod database;
pub mod demo;
pub mod doctor;
pub mod evidence;
pub mod findings;
pub mod init;
pub mod lima;
pub mod mcp;
pub mod plans;
pub mod reading;
pub mod report;
pub mod run;
pub mod runs;
pub mod serve;
pub mod stats;
pub mod target;
pub mod triage;

use luigi_sandbox::preflight::host_probe::HostProbe;
use tokio::runtime::Runtime;

use crate::{live::LiveContext, progress::ProgressSink};

/// Builds the host probe for a run. The flag says whether `--boot-canary` was given.
pub type ProbeFactory<'factory> = &'factory dyn Fn(bool) -> Box<dyn HostProbe>;

/// A future that resolves when the user presses Ctrl-C. An error means no handler could be
/// installed, so the run goes on without one.
pub use luigi_app::running::session::InterruptFuture;
/// Looks up an environment variable by name. Pass `&|name| std::env::var(name).ok()` for the
/// process environment.
pub use luigi_app::setup::Environment;

/// Makes the Ctrl-C future for one run. Pass [`ctrl_c`] for the real signal.
pub type InterruptSource<'source> = &'source dyn Fn() -> InterruptFuture;

/// The real Ctrl-C signal, through [`tokio::signal::ctrl_c`]. Call it inside the runtime.
///
/// # Examples
///
/// ```
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// let _pending = runtime.block_on(async { luigi_cli::commands::ctrl_c() });
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn ctrl_c() -> InterruptFuture {
    Box::pin(tokio::signal::ctrl_c())
}

/// Process exit codes.
pub type ExitStatusCode = u8;

/// Everything worked.
pub const SUCCESS: ExitStatusCode = 0;
/// At least one check failed, or the command could not do its work: something needs fixing.
pub const CHECK_FAILED: ExitStatusCode = 1;
/// Invalid usage or an output failure.
pub const USAGE_ERROR: ExitStatusCode = 2;

/// What a command may use from the outside world. Tests pass fakes for every part.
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
/// assert!((context.environment)("LUIGI_DATABASE_URL").is_none());
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct CliContext<'context> {
    /// Builds the host probe for `luigi doctor`.
    pub make_probe: ProbeFactory<'context>,
    /// Reads environment variables such as `LUIGI_DATABASE_URL`.
    pub environment: Environment<'context>,
    /// The async runtime that database work runs on. The binary builds it once in `main`.
    pub runtime: &'context Runtime,
    /// Ctrl-C, which aborts a running `luigi run` or `luigi demo`.
    pub interrupt: InterruptSource<'context>,
    /// Where run progress goes. Pass [`ProgressSink::stderr`] for standard error.
    pub progress_sink: &'context dyn Fn() -> ProgressSink,
    /// The keychain, resolver and terminal of live commands. Pass [`LiveContext::system`].
    pub live: &'context LiveContext,
}
