//! Allowlisted dispatch of action requests to handlers.

use std::collections::BTreeMap;

use luigi_core::{
    ports::execution_target::{ActionExit, ActionRequest, ensure_action_allowed},
    scenarios::actions::{ActionAllowlist, ActionName},
};

use super::handler::{ActionHandler, DispatchError, EvidenceSink};

/// The exit code reported when a handler fails.
const HANDLER_FAILURE_CODE: i32 = -1;

/// What dispatching one request produced.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::dispatch::dispatcher::DispatchOutcome;
///
/// let outcome = DispatchOutcome::Rejected { reason: "no".to_owned() };
/// assert!(matches!(outcome, DispatchOutcome::Rejected { .. }));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DispatchOutcome {
    /// The request was refused and no handler ran.
    Rejected {
        /// Why it was refused.
        reason: String,
    },
    /// A handler ran and the action ended this way.
    Finished(ActionExit),
}

/// Maps allowlisted action names to handlers. A request for any other action is rejected
/// before a handler is looked up (ADR-0004).
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::actions::ActionAllowlist;
/// use luigi_guest_agent::dispatch::dispatcher::ActionDispatcher;
///
/// let dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
/// assert_eq!(dispatcher.handler_count(), 0);
/// ```
pub struct ActionDispatcher {
    allowlist: ActionAllowlist,
    handlers: BTreeMap<String, Box<dyn ActionHandler>>,
}

impl ActionDispatcher {
    /// Creates a dispatcher without handlers.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::actions::ActionAllowlist;
    /// use luigi_guest_agent::dispatch::dispatcher::ActionDispatcher;
    ///
    /// let _dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
    /// ```
    #[must_use]
    pub const fn new(allowlist: ActionAllowlist) -> Self {
        Self {
            allowlist,
            handlers: BTreeMap::new(),
        }
    }

    /// Returns how many handlers are registered.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::actions::ActionAllowlist;
    /// use luigi_guest_agent::dispatch::dispatcher::ActionDispatcher;
    ///
    /// assert_eq!(ActionDispatcher::new(ActionAllowlist::standard()).handler_count(), 0);
    /// ```
    #[must_use]
    pub fn handler_count(&self) -> usize {
        self.handlers.len()
    }

    /// Registers the handler of an allowlisted action; a second registration replaces the first.
    ///
    /// # Errors
    ///
    /// Returns [`DispatchError::NotAllowlisted`] when the action is not on the allowlist.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::execution_target::{ActionExit, ActionRequest};
    /// use luigi_core::scenarios::actions::{ActionAllowlist, ActionName};
    /// use luigi_guest_agent::dispatch::dispatcher::ActionDispatcher;
    /// use luigi_guest_agent::dispatch::handler::{ActionHandler, DispatchError, EvidenceSink};
    ///
    /// struct Succeeds;
    /// impl ActionHandler for Succeeds {
    ///     fn run(&self, _: &ActionRequest, _: &mut dyn EvidenceSink) -> Result<ActionExit, DispatchError> {
    ///         Ok(ActionExit::Succeeded)
    ///     }
    /// }
    ///
    /// let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
    /// dispatcher.register(ActionName::new("send_chat_turns")?, Box::new(Succeeds))?;
    /// let refused = dispatcher.register(ActionName::new("run_shell_command")?, Box::new(Succeeds));
    /// assert!(refused.is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn register(
        &mut self,
        action: ActionName,
        handler: Box<dyn ActionHandler>,
    ) -> Result<(), DispatchError> {
        if !self.allowlist.contains(&action) {
            return Err(DispatchError::NotAllowlisted {
                action: action.to_string(),
            });
        }
        self.handlers.insert(String::from(action), handler);
        Ok(())
    }

    /// Dispatches a request. A non-allowlisted action or a missing handler yields
    /// [`DispatchOutcome::Rejected`]; a failing handler ends as `Failed { code: -1 }` and its
    /// error text is dropped.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::BTreeMap;
    /// use luigi_core::ports::execution_target::ActionRequest;
    /// use luigi_core::results::evidence::EvidenceKind;
    /// use luigi_core::scenarios::actions::{ActionAllowlist, ActionName};
    /// use luigi_guest_agent::dispatch::dispatcher::{ActionDispatcher, DispatchOutcome};
    /// use luigi_guest_agent::dispatch::handler::{DispatchError, EvidenceSink};
    ///
    /// struct Discard;
    /// impl EvidenceSink for Discard {
    ///     fn emit(&mut self, _: EvidenceKind, _: &[u8]) -> Result<(), DispatchError> {
    ///         Ok(())
    ///     }
    /// }
    ///
    /// let dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
    /// let request = ActionRequest {
    ///     action: ActionName::new("run_shell_command")?,
    ///     parameters: BTreeMap::new(),
    ///     probe: None,
    /// };
    /// let outcome = dispatcher.dispatch(&request, &mut Discard);
    /// assert!(matches!(outcome, DispatchOutcome::Rejected { .. }));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn dispatch(
        &self,
        request: &ActionRequest,
        sink: &mut dyn EvidenceSink,
    ) -> DispatchOutcome {
        if let Err(error) = ensure_action_allowed(&self.allowlist, request) {
            return DispatchOutcome::Rejected {
                reason: error.to_string(),
            };
        }
        let Some(handler) = self.handlers.get(request.action.as_str()) else {
            return DispatchOutcome::Rejected {
                reason: format!("no handler registered for action `{}`", request.action),
            };
        };
        let exit = handler.run(request, sink).unwrap_or(ActionExit::Failed {
            code: HANDLER_FAILURE_CODE,
        });
        DispatchOutcome::Finished(exit)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use luigi_core::results::evidence::EvidenceKind;

    use super::*;

    struct Discard;

    impl EvidenceSink for Discard {
        fn emit(&mut self, _kind: EvidenceKind, _content: &[u8]) -> Result<(), DispatchError> {
            Ok(())
        }
    }

    struct Counting(Arc<AtomicUsize>);

    impl ActionHandler for Counting {
        fn run(
            &self,
            _request: &ActionRequest,
            sink: &mut dyn EvidenceSink,
        ) -> Result<ActionExit, DispatchError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            let _ = sink.emit(EvidenceKind::Log, b"x");
            Ok(ActionExit::Succeeded)
        }
    }

    struct Failing;

    impl ActionHandler for Failing {
        fn run(
            &self,
            _request: &ActionRequest,
            _sink: &mut dyn EvidenceSink,
        ) -> Result<ActionExit, DispatchError> {
            Err(DispatchError::Sink {
                message: "boom".to_owned(),
            })
        }
    }

    fn request(action: &str) -> ActionRequest {
        ActionRequest {
            action: ActionName::new(action).unwrap(),
            parameters: BTreeMap::new(),
            probe: None,
        }
    }

    #[test]
    fn register_with_non_allowlisted_action_returns_not_allowlisted() {
        let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
        let error = dispatcher
            .register(
                ActionName::new("run_shell_command").unwrap(),
                Box::new(Failing),
            )
            .unwrap_err();
        assert_eq!(
            error,
            DispatchError::NotAllowlisted {
                action: "run_shell_command".to_owned()
            }
        );
        assert_eq!(dispatcher.handler_count(), 0);
    }

    #[test]
    fn dispatch_with_registered_handler_returns_its_exit() {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
        dispatcher
            .register(
                ActionName::new("send_chat_turns").unwrap(),
                Box::new(Counting(calls.clone())),
            )
            .unwrap();
        let outcome = dispatcher.dispatch(&request("send_chat_turns"), &mut Discard);
        assert_eq!(outcome, DispatchOutcome::Finished(ActionExit::Succeeded));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn dispatch_with_non_allowlisted_action_rejects_without_running_a_handler() {
        let dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
        let outcome = dispatcher.dispatch(&request("run_shell_command"), &mut Discard);
        assert_eq!(
            outcome,
            DispatchOutcome::Rejected {
                reason: "action `run_shell_command` is not allowlisted".to_owned()
            }
        );
    }

    #[test]
    fn dispatch_without_handler_for_allowlisted_action_rejects() {
        let dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
        let outcome = dispatcher.dispatch(&request("send_chat_turns"), &mut Discard);
        assert_eq!(
            outcome,
            DispatchOutcome::Rejected {
                reason: "no handler registered for action `send_chat_turns`".to_owned()
            }
        );
    }

    #[test]
    fn dispatch_with_failing_handler_finishes_failed_minus_one() {
        let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
        dispatcher
            .register(
                ActionName::new("send_chat_turns").unwrap(),
                Box::new(Failing),
            )
            .unwrap();
        let outcome = dispatcher.dispatch(&request("send_chat_turns"), &mut Discard);
        assert_eq!(
            outcome,
            DispatchOutcome::Finished(ActionExit::Failed { code: -1 })
        );
    }
}
