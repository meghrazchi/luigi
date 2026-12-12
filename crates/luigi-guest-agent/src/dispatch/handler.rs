//! The contract of an action handler.
//!
//! Phase 2b: real handlers (which touch the guest) arrive with the static guest binary. In
//! Phase 2a no handler executes commands, touches the filesystem or the network; handlers exist
//! only as test doubles.

use luigi_core::{
    ports::execution_target::{ActionExit, ActionRequest},
    results::evidence::EvidenceKind,
};

/// Why a dispatch or a handler failed.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::dispatch::handler::DispatchError;
///
/// let error = DispatchError::EvidenceLimit { limit: 10 };
/// assert_eq!(error.to_string(), "evidence exceeds the 10 byte limit");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DispatchError {
    /// The action is not on the allowlist.
    #[error("action `{action}` is not allowlisted")]
    NotAllowlisted {
        /// The refused action name.
        action: String,
    },
    /// The action produced more evidence than allowed.
    #[error("evidence exceeds the {limit} byte limit")]
    EvidenceLimit {
        /// The limit in bytes.
        limit: usize,
    },
    /// The evidence sink failed.
    #[error("evidence sink failed: {message}")]
    Sink {
        /// What went wrong.
        message: String,
    },
}

/// Receives the evidence a handler produces.
///
/// # Examples
///
/// ```
/// use luigi_core::results::evidence::EvidenceKind;
/// use luigi_guest_agent::dispatch::handler::{DispatchError, EvidenceSink};
///
/// struct Collector(Vec<u8>);
///
/// impl EvidenceSink for Collector {
///     fn emit(&mut self, _kind: EvidenceKind, content: &[u8]) -> Result<(), DispatchError> {
///         self.0.extend_from_slice(content);
///         Ok(())
///     }
/// }
///
/// let mut collector = Collector(Vec::new());
/// collector.emit(EvidenceKind::Log, b"ok")?;
/// assert_eq!(collector.0, b"ok");
/// # Ok::<(), DispatchError>(())
/// ```
pub trait EvidenceSink {
    /// Emits a piece of evidence.
    ///
    /// # Errors
    ///
    /// Returns [`DispatchError::EvidenceLimit`] when the action exceeds its evidence budget and
    /// [`DispatchError::Sink`] when the evidence cannot be delivered.
    fn emit(&mut self, kind: EvidenceKind, content: &[u8]) -> Result<(), DispatchError>;
}

/// Runs one allowlisted action.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::execution_target::{ActionExit, ActionRequest};
/// use luigi_guest_agent::dispatch::handler::{ActionHandler, DispatchError, EvidenceSink};
///
/// struct Succeeds;
///
/// impl ActionHandler for Succeeds {
///     fn run(
///         &self,
///         _request: &ActionRequest,
///         _sink: &mut dyn EvidenceSink,
///     ) -> Result<ActionExit, DispatchError> {
///         Ok(ActionExit::Succeeded)
///     }
/// }
/// ```
pub trait ActionHandler: Send + Sync {
    /// Runs the action and emits evidence through the sink.
    ///
    /// # Errors
    ///
    /// Returns a [`DispatchError`] when the action cannot complete.
    fn run(
        &self,
        request: &ActionRequest,
        sink: &mut dyn EvidenceSink,
    ) -> Result<ActionExit, DispatchError>;
}

#[cfg(test)]
mod tests {
    use super::DispatchError;

    #[test]
    fn dispatch_error_display_for_every_variant_names_the_cause() {
        assert_eq!(
            DispatchError::NotAllowlisted {
                action: "x_y_z".to_owned()
            }
            .to_string(),
            "action `x_y_z` is not allowlisted"
        );
        assert_eq!(
            DispatchError::EvidenceLimit { limit: 5 }.to_string(),
            "evidence exceeds the 5 byte limit"
        );
        assert_eq!(
            DispatchError::Sink {
                message: "gone".to_owned()
            }
            .to_string(),
            "evidence sink failed: gone"
        );
    }
}
