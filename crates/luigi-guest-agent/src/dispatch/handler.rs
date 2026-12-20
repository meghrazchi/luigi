//! The contract of an action handler.
//!
//! Phase 2b: real handlers (which touch the guest) arrive with the static guest binary. In
//! Phase 2a no handler executes commands, touches the filesystem or the network; handlers exist
//! only as test doubles.
//!
//! Protocol version 2 (ADR-0068 (d)) gives a handler an [`ActionContext`]: the evidence sink plus
//! a port for model calls that the host answers. A handler that needs no model implements only
//! [`ActionHandler::run`].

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
    /// A model call failed.
    #[error("model call failed: {0}")]
    Upcall(#[from] UpcallError),
}

/// Why a model call from a handler got no answer.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::dispatch::handler::UpcallError;
///
/// assert!(UpcallError::Unavailable.to_string().contains("not available"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UpcallError {
    /// This action runs without a model port (no session, or a dispatch without one).
    #[error(
        "model calls are not available to this action; run it through a guest session whose host \
         brokers model calls"
    )]
    Unavailable,
    /// The call or the reply body is larger than the protocol allows.
    #[error("the model call body of {length} bytes exceeds the {limit} byte limit; send less text")]
    BodyTooLarge {
        /// The body length.
        length: usize,
        /// The limit.
        limit: usize,
    },
    /// The host answered with an error instead of a body.
    #[error("the host refused the model call: {reason}")]
    Refused {
        /// The host's reason (fixed host text).
        reason: String,
    },
    /// The session ended or broke while the call was open; the action cannot continue.
    #[error("the session ended while the model call was open; the host must start a new session")]
    SessionEnded,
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

/// What a handler can use while it runs: the evidence sink and the model call port.
///
/// # Examples
///
/// ```
/// use luigi_core::results::evidence::EvidenceKind;
/// use luigi_guest_agent::dispatch::handler::{
///     ActionContext, DispatchError, EvidenceSink, UpcallError,
/// };
///
/// struct Echoing;
/// impl EvidenceSink for Echoing {
///     fn emit(&mut self, _kind: EvidenceKind, _content: &[u8]) -> Result<(), DispatchError> {
///         Ok(())
///     }
/// }
/// impl ActionContext for Echoing {
///     fn model_call(&mut self, body: &[u8]) -> Result<Vec<u8>, UpcallError> {
///         Ok(body.to_vec())
///     }
/// }
///
/// assert_eq!(Echoing.model_call(b"hi")?, b"hi");
/// # Ok::<(), UpcallError>(())
/// ```
pub trait ActionContext: EvidenceSink {
    /// Sends one model call to the host and blocks until it answers. The body and the answer are
    /// opaque bytes; the answer is untrusted data (ADR-0029).
    ///
    /// # Errors
    ///
    /// Returns [`UpcallError::Unavailable`] without a model port,
    /// [`UpcallError::BodyTooLarge`] for an oversized body or answer, [`UpcallError::Refused`]
    /// when the host answers with an error and [`UpcallError::SessionEnded`] when the session
    /// breaks.
    fn model_call(&mut self, body: &[u8]) -> Result<Vec<u8>, UpcallError>;
}

/// An [`ActionContext`] around a plain sink: evidence passes through and every model call is
/// refused with [`UpcallError::Unavailable`].
///
/// # Examples
///
/// ```
/// use luigi_core::results::evidence::EvidenceKind;
/// use luigi_guest_agent::dispatch::handler::{
///     ActionContext, DispatchError, EvidenceSink, NoModelCalls, UpcallError,
/// };
///
/// struct Discard;
/// impl EvidenceSink for Discard {
///     fn emit(&mut self, _kind: EvidenceKind, _content: &[u8]) -> Result<(), DispatchError> {
///         Ok(())
///     }
/// }
///
/// let mut sink = Discard;
/// let mut context = NoModelCalls::new(&mut sink);
/// assert_eq!(context.model_call(b"x"), Err(UpcallError::Unavailable));
/// assert!(context.emit(EvidenceKind::Log, b"ok").is_ok());
/// ```
pub struct NoModelCalls<'sink> {
    sink: &'sink mut dyn EvidenceSink,
}

impl<'sink> NoModelCalls<'sink> {
    /// Wraps a sink.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::evidence::EvidenceKind;
    /// use luigi_guest_agent::dispatch::handler::{DispatchError, EvidenceSink, NoModelCalls};
    ///
    /// struct Discard;
    /// impl EvidenceSink for Discard {
    ///     fn emit(&mut self, _: EvidenceKind, _: &[u8]) -> Result<(), DispatchError> {
    ///         Ok(())
    ///     }
    /// }
    /// let mut sink = Discard;
    /// let _context = NoModelCalls::new(&mut sink);
    /// ```
    #[must_use]
    pub fn new(sink: &'sink mut dyn EvidenceSink) -> Self {
        Self { sink }
    }
}

impl EvidenceSink for NoModelCalls<'_> {
    fn emit(&mut self, kind: EvidenceKind, content: &[u8]) -> Result<(), DispatchError> {
        self.sink.emit(kind, content)
    }
}

impl ActionContext for NoModelCalls<'_> {
    fn model_call(&mut self, _body: &[u8]) -> Result<Vec<u8>, UpcallError> {
        Err(UpcallError::Unavailable)
    }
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

    /// Runs the action with the full context. The dispatcher always calls this method; the
    /// default runs [`ActionHandler::run`] with the context as the sink. A handler that makes
    /// model calls overrides it, and its `run` is what happens without a model port.
    ///
    /// # Errors
    ///
    /// Returns a [`DispatchError`] when the action cannot complete.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::execution_target::{ActionExit, ActionRequest};
    /// use luigi_guest_agent::dispatch::handler::{
    ///     ActionContext, ActionHandler, DispatchError, EvidenceSink,
    /// };
    ///
    /// struct AsksModel;
    /// impl ActionHandler for AsksModel {
    ///     fn run(&self, _: &ActionRequest, _: &mut dyn EvidenceSink) -> Result<ActionExit, DispatchError> {
    ///         Ok(ActionExit::Failed { code: 3 })
    ///     }
    ///     fn run_in_context(
    ///         &self,
    ///         _: &ActionRequest,
    ///         context: &mut dyn ActionContext,
    ///     ) -> Result<ActionExit, DispatchError> {
    ///         let _answer = context.model_call(b"{}")?;
    ///         Ok(ActionExit::Succeeded)
    ///     }
    /// }
    /// ```
    fn run_in_context(
        &self,
        request: &ActionRequest,
        context: &mut dyn ActionContext,
    ) -> Result<ActionExit, DispatchError> {
        self.run(request, context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(
            DispatchError::from(UpcallError::SessionEnded).to_string(),
            format!("model call failed: {}", UpcallError::SessionEnded)
        );
    }

    #[test]
    fn upcall_error_display_for_every_variant_names_the_cause_and_a_next_step() {
        let errors = [
            UpcallError::Unavailable,
            UpcallError::BodyTooLarge {
                length: 9,
                limit: 8,
            },
            UpcallError::Refused {
                reason: "busy".to_owned(),
            },
            UpcallError::SessionEnded,
        ];
        let texts: Vec<String> = errors.iter().map(ToString::to_string).collect();
        assert!(texts[0].contains("not available"));
        assert!(texts[1].contains("9 bytes exceeds the 8 byte limit"));
        assert_eq!(texts[2], "the host refused the model call: busy");
        assert!(texts[3].contains("new session"));
    }

    struct Recording(Vec<u8>);

    impl EvidenceSink for Recording {
        fn emit(&mut self, _kind: EvidenceKind, content: &[u8]) -> Result<(), DispatchError> {
            self.0.extend_from_slice(content);
            Ok(())
        }
    }

    struct EmitsOnly;

    impl ActionHandler for EmitsOnly {
        fn run(
            &self,
            _request: &ActionRequest,
            sink: &mut dyn EvidenceSink,
        ) -> Result<ActionExit, DispatchError> {
            let _ = sink.emit(EvidenceKind::Log, b"plain");
            Ok(ActionExit::Succeeded)
        }
    }

    #[test]
    fn run_in_context_by_default_runs_run_with_the_context_as_sink() {
        let mut recording = Recording(Vec::new());
        let mut context = NoModelCalls::new(&mut recording);
        let request = ActionRequest {
            action: luigi_core::scenarios::actions::ActionName::new("send_chat_turns").unwrap(),
            parameters: std::collections::BTreeMap::new(),
            probe: None,
        };

        let exit = EmitsOnly.run_in_context(&request, &mut context).unwrap();

        assert_eq!(exit, ActionExit::Succeeded);
        assert_eq!(context.model_call(b"x"), Err(UpcallError::Unavailable));
        assert_eq!(recording.0, b"plain");
    }
}
