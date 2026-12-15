//! Run control: abort and graceful shutdown (ADR-0034, ADR-0047).
//!
//! - **Abort** (`luigi abort`) stops admission at once and cancels the attempts in flight. Every
//!   attempt that was scheduled but not finished, running or not, is recorded as `Interrupted`, and
//!   the run ends as `Aborted`.
//! - **Graceful shutdown** (SIGTERM) stops admission at once and records the attempts that have not
//!   started as `Interrupted`. Attempts in flight may finish until the grace period runs out; the
//!   rest are then cancelled and recorded as `Interrupted`. The run ends as `Interrupted`, so it can
//!   be resumed.

use std::time::Duration;

use tokio_util::sync::CancellationToken;

/// The default time that attempts in flight get to finish during a graceful shutdown.
pub const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(30);

/// Abort and shutdown signals for one or more runs.
///
/// Clones share the same signals, so one clone can be given to the executor and another to a
/// signal handler or an API endpoint.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
///
/// use luigi_engine::control::RunControl;
///
/// let control = RunControl::new(Duration::from_secs(5));
/// let signal_handler_copy = control.clone();
/// signal_handler_copy.begin_shutdown();
/// assert!(control.is_shutting_down());
/// assert!(!control.is_aborted());
/// ```
#[derive(Clone, Debug)]
pub struct RunControl {
    abort: CancellationToken,
    shutdown: CancellationToken,
    shutdown_grace: Duration,
}

impl RunControl {
    /// Makes a control with the given shutdown grace period.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use luigi_engine::control::RunControl;
    ///
    /// assert_eq!(RunControl::new(Duration::from_secs(2)).shutdown_grace(), Duration::from_secs(2));
    /// ```
    #[must_use]
    pub fn new(shutdown_grace: Duration) -> Self {
        Self {
            abort: CancellationToken::new(),
            shutdown: CancellationToken::new(),
            shutdown_grace,
        }
    }

    /// Aborts: no more attempts are admitted and the attempts in flight are cancelled.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_engine::control::RunControl;
    ///
    /// let control = RunControl::default();
    /// control.abort();
    /// assert!(control.is_aborted());
    /// ```
    pub fn abort(&self) {
        self.abort.cancel();
    }

    /// Begins a graceful shutdown: no more attempts are admitted, and the attempts in flight get
    /// the grace period to finish.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_engine::control::RunControl;
    ///
    /// let control = RunControl::default();
    /// control.begin_shutdown();
    /// assert!(control.is_shutting_down());
    /// ```
    pub fn begin_shutdown(&self) {
        self.shutdown.cancel();
    }

    /// Whether the run was aborted.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_engine::control::RunControl;
    ///
    /// assert!(!RunControl::default().is_aborted());
    /// ```
    #[must_use]
    pub fn is_aborted(&self) -> bool {
        self.abort.is_cancelled()
    }

    /// Whether a graceful shutdown has begun.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_engine::control::RunControl;
    ///
    /// assert!(!RunControl::default().is_shutting_down());
    /// ```
    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        self.shutdown.is_cancelled()
    }

    /// The time attempts in flight get to finish during a graceful shutdown.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_engine::control::{DEFAULT_SHUTDOWN_GRACE, RunControl};
    ///
    /// assert_eq!(RunControl::default().shutdown_grace(), DEFAULT_SHUTDOWN_GRACE);
    /// ```
    #[must_use]
    pub const fn shutdown_grace(&self) -> Duration {
        self.shutdown_grace
    }

    /// The abort token.
    pub(crate) const fn abort_token(&self) -> &CancellationToken {
        &self.abort
    }

    /// The shutdown token.
    pub(crate) const fn shutdown_token(&self) -> &CancellationToken {
        &self.shutdown
    }
}

impl Default for RunControl {
    fn default() -> Self {
        Self::new(DEFAULT_SHUTDOWN_GRACE)
    }
}
