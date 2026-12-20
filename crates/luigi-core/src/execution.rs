//! How a run executes.
//!
//! Execution mode, runs, attempts, attempt coordinates, attempt-matrix expansion, outcomes, the
//! run event log, the sandbox backend, guest routing and limits profiles, and the scheduling
//! policy.

pub mod attempt;
pub mod attempt_coordinates;
pub mod attempt_matrix;
pub mod events;
pub mod guest_routing;
pub mod mode;
pub mod outcome;
pub mod run;
pub mod run_model;
pub mod sandbox_backend;
pub mod scheduling;
