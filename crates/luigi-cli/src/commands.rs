//! CLI commands, the context they run in, and the process exit codes.

pub mod database;
pub mod doctor;

use luigi_sandbox::preflight::host_probe::HostProbe;
use tokio::runtime::Runtime;

/// Builds the host probe for a run. The flag says whether `--boot-canary` was given.
pub type ProbeFactory<'factory> = &'factory dyn Fn(bool) -> Box<dyn HostProbe>;

/// Looks up an environment variable by name. Pass `&|name| std::env::var(name).ok()` for the
/// process environment.
pub type Environment<'environment> = &'environment dyn Fn(&str) -> Option<String>;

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
/// let context = CliContext { make_probe: &make_probe, environment: &|_| None, runtime: &runtime };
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
}
