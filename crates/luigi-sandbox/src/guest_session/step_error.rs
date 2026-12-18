//! The error of one guest lifecycle step, before it is tied to a lifecycle stage.
//!
//! Every backend (Firecracker now, gVisor in 2c-3) reports its step failures with it. The text
//! never contains bytes from the guest (ADR-0029): session errors become fixed text.

use luigi_core::ports::{execution_target::ExecutionTargetError, target_lifecycle::LifecycleStage};
use luigi_guest_agent::{
    session::agent_session::SessionError, transport::frame_transport::TransportError,
};

/// Why one lifecycle step failed, before it is tied to a lifecycle stage.
///
/// The text never contains bytes from the guest (ADR-0029).
///
/// # Examples
///
/// ```
/// use luigi_core::ports::{execution_target::ExecutionTargetError, target_lifecycle::LifecycleStage};
/// use luigi_sandbox::guest_session::step_error::StepError;
///
/// let error = StepError::Failed("disk full".to_owned()).into_booted();
/// assert!(matches!(error, ExecutionTargetError::AdapterFailure { operation: LifecycleStage::Booted, .. }));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StepError {
    /// The step ran out of time.
    #[error("the step timed out")]
    TimedOut,
    /// The step failed.
    #[error("{0}")]
    Failed(String),
}

impl StepError {
    /// Ties the error to the lifecycle stage it happened in.
    #[must_use]
    pub fn at_stage(self, operation: LifecycleStage) -> ExecutionTargetError {
        match self {
            Self::TimedOut => ExecutionTargetError::TimedOut { operation },
            Self::Failed(message) => ExecutionTargetError::AdapterFailure { operation, message },
        }
    }

    /// The error as seen by `create`.
    #[must_use]
    pub fn into_created(self) -> ExecutionTargetError {
        self.at_stage(LifecycleStage::Created)
    }

    /// The error as seen by `boot`.
    #[must_use]
    pub fn into_booted(self) -> ExecutionTargetError {
        self.at_stage(LifecycleStage::Booted)
    }

    /// The error as seen by `start`, `execute` and `collect`.
    #[must_use]
    pub fn into_running(self) -> ExecutionTargetError {
        self.at_stage(LifecycleStage::Running)
    }

    /// The error as seen by `destroy`.
    #[must_use]
    pub fn into_destroyed(self) -> ExecutionTargetError {
        self.at_stage(LifecycleStage::Destroyed)
    }
}

/// The fixed text of a session error, or `None` when it is a timeout.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::session::agent_session::SessionError;
/// use luigi_sandbox::guest_session::step_error::session_failure_reason;
///
/// assert_eq!(
///     session_failure_reason(&SessionError::PeerClosed),
///     Some("the connection to the guest agent failed")
/// );
/// ```
#[must_use]
pub const fn session_failure_reason(error: &SessionError) -> Option<&'static str> {
    match error {
        SessionError::Transport(TransportError::TimedOut) | SessionError::ActionTimedOut => None,
        SessionError::VersionMismatch { .. } => {
            Some("the guest agent speaks another protocol version")
        }
        SessionError::OsFamilyMismatch { .. } => {
            Some("the guest agent runs another operating system family")
        }
        SessionError::Transport(_) | SessionError::PeerClosed => {
            Some("the connection to the guest agent failed")
        }
        _ => Some("the guest agent sent an unexpected message"),
    }
}

impl From<SessionError> for StepError {
    fn from(error: SessionError) -> Self {
        session_failure_reason(&error)
            .map_or(Self::TimedOut, |reason| Self::Failed(reason.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use luigi_guest_agent::protocol::messages::PROTOCOL_VERSION;

    use super::*;

    #[test]
    fn step_error_at_every_stage_maps_to_the_matching_target_error() {
        let failed = StepError::Failed("x".to_owned());
        assert_eq!(
            failed.clone().into_created(),
            ExecutionTargetError::AdapterFailure {
                operation: LifecycleStage::Created,
                message: "x".to_owned()
            }
        );
        assert_eq!(
            StepError::TimedOut.into_booted(),
            ExecutionTargetError::TimedOut {
                operation: LifecycleStage::Booted
            }
        );
        assert_eq!(
            StepError::TimedOut.into_running(),
            ExecutionTargetError::TimedOut {
                operation: LifecycleStage::Running
            }
        );
        assert_eq!(
            failed.into_destroyed(),
            ExecutionTargetError::AdapterFailure {
                operation: LifecycleStage::Destroyed,
                message: "x".to_owned()
            }
        );
        assert_eq!(StepError::TimedOut.to_string(), "the step timed out");
    }

    #[test]
    fn step_error_from_session_errors_is_fixed_text_or_a_timeout() {
        let cases = [
            (
                SessionError::VersionMismatch {
                    expected: PROTOCOL_VERSION,
                    actual: 1,
                },
                StepError::Failed("the guest agent speaks another protocol version".to_owned()),
            ),
            (
                SessionError::OsFamilyMismatch {
                    expected: luigi_core::ports::os_family::OsFamily::Linux,
                    actual: luigi_core::ports::os_family::OsFamily::Windows,
                },
                StepError::Failed(
                    "the guest agent runs another operating system family".to_owned(),
                ),
            ),
            (
                SessionError::PeerClosed,
                StepError::Failed("the connection to the guest agent failed".to_owned()),
            ),
            (
                SessionError::Transport(TransportError::TimedOut),
                StepError::TimedOut,
            ),
            (SessionError::ActionTimedOut, StepError::TimedOut),
            (
                SessionError::Protocol {
                    message: "guest text".to_owned(),
                },
                StepError::Failed("the guest agent sent an unexpected message".to_owned()),
            ),
        ];

        for (error, expected) in cases {
            assert_eq!(StepError::from(error), expected);
        }
    }
}
