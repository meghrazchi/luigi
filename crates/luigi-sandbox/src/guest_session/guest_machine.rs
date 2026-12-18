//! The backend-specific half of a guest: what Firecracker does now and gVisor will do in 2c-3.
//!
//! A [`GuestBackend`] prepares one [`GuestMachine`] per instance. The machine boots the guest,
//! opens the agent transport, stops a guest whose session broke, reports its evidence and tears
//! everything down. The rest of the lifecycle (stages, sessions, model brokers, watchdogs and
//! reaping) is shared in [`super::guest_target::GuestTarget`].

use std::time::{Duration, Instant};

use luigi_core::{
    ports::{
        execution_target::{CapturedOutput, TargetSpec},
        os_family::OsFamily,
    },
    primitives::ids::TargetInstanceId,
};

use super::{guest_transport::GuestTransport, step_error::StepError};

/// One guest of a backend, from preparation to teardown.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::guest_session::guest_machine::GuestMachine;
///
/// fn budget_of(machine: &impl GuestMachine) -> std::time::Duration {
///     machine.action_budget()
/// }
/// ```
pub trait GuestMachine: Send {
    /// The agent transport of this backend.
    type Transport: GuestTransport;

    /// Starts the guest (a cold boot or a snapshot restore) and waits until it can be reached.
    ///
    /// # Errors
    ///
    /// Returns a [`StepError`]; the shared code then tears the machine down.
    fn boot(&mut self) -> Result<(), StepError>;

    /// The time the agent may take to accept the first connection.
    fn connect_timeout(&self) -> Duration;

    /// Opens the agent transport before `deadline` (no hello yet).
    ///
    /// # Errors
    ///
    /// Returns a [`StepError`]; the shared code then tears the machine down.
    fn open_transport(&mut self, deadline: Instant) -> Result<Self::Transport, StepError>;

    /// Records how long the start (transport and hello) took.
    fn record_start(&mut self, elapsed: Duration);

    /// The time left for the next action: the action timeout, capped by the attempt budget.
    fn action_budget(&self) -> Duration;

    /// Stops a guest whose session can no longer be trusted (after a timeout or a broken
    /// session). The instance stays known until it is destroyed.
    fn halt(&mut self);

    /// The evidence the guest leaves when it is collected (console, timings, limits).
    fn outputs(&self) -> Vec<CapturedOutput>;

    /// Keeps whatever helps to diagnose a failed boot or start (best effort).
    fn keep_failure_evidence(&self);

    /// Stops the guest and removes everything it owns. Must be safe to call from any stage.
    ///
    /// # Errors
    ///
    /// Returns a [`StepError`] when something could not be removed.
    fn teardown(&mut self) -> Result<(), StepError>;
}

/// A sandbox backend: it prepares one machine per instance.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::os_family::OsFamily;
/// use luigi_sandbox::guest_session::guest_machine::GuestBackend;
///
/// fn linux_only(backend: &impl GuestBackend) -> bool {
///     backend.supported_os_families() == [OsFamily::Linux]
/// }
/// ```
pub trait GuestBackend: Send + Sync {
    /// The machine of one instance.
    type Machine: GuestMachine;

    /// The operating-system families this backend runs.
    fn supported_os_families(&self) -> &[OsFamily];

    /// Routes `spec` and prepares its machine without starting anything (`create`).
    ///
    /// # Errors
    ///
    /// Returns a [`StepError`] when the target cannot be routed or its files are missing; the
    /// backend has removed what it prepared.
    fn prepare(
        &self,
        instance_id: TargetInstanceId,
        spec: &TargetSpec,
    ) -> Result<Self::Machine, StepError>;
}
