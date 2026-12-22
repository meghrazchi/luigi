//! The backend-neutral guest session: boot a guest, open the agent session with a model broker,
//! run actions within a hard time limit, collect the evidence and destroy it (ADR-0068 e, f).
//!
//! Firecracker implements [`guest_machine::GuestMachine`] now and gVisor will in 2c-3; the
//! lifecycle, the session, the broker wiring, the watchdog and the reaping are shared in
//! [`guest_target::GuestTarget`]. Guests refuse every model call unless a
//! [`model_brokers::ModelBrokerSource`] is wired in. Guest frames are only read on confined
//! [`guest_io_thread`] threads (a thread-scoped seccomp filter on Linux, ADR-0076).

pub mod action_watchdog;
pub mod brokered_session;
pub mod guest_io_thread;
pub mod guest_machine;
pub mod guest_target;
pub mod guest_transport;
pub mod model_brokers;
pub mod model_guest;
pub mod step_error;

#[cfg(test)]
mod testing;
