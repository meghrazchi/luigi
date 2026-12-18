//! Where a guest's model calls go (protocol v2, ADR-0068 d).
//!
//! Every guest gets its own [`ModelBroker`] when it is created, chosen by its target. The default
//! source refuses every call, so a guest can make model calls only when the run wires a broker
//! in (the model guest of a local-model run, 2c-2). Call bodies are untrusted (ADR-0029).

use luigi_core::primitives::ids::TargetId;
use luigi_guest_agent::session::model_broker::{ModelBroker, RefusingBroker};

/// Gives each new guest the broker that answers its model calls.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::TargetId;
/// use luigi_sandbox::guest_session::model_brokers::{ModelBrokerSource, RefusingBrokers};
///
/// let _broker = RefusingBrokers.broker_for(&TargetId::new("fixture-chatbot")?);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait ModelBrokerSource: Send + Sync {
    /// The broker of one new guest of `target_id`.
    fn broker_for(&self, target_id: &TargetId) -> Box<dyn ModelBroker + Send>;
}

/// The default source: every broker refuses every call.
#[derive(Clone, Copy, Debug, Default)]
pub struct RefusingBrokers;

impl ModelBrokerSource for RefusingBrokers {
    fn broker_for(&self, _target_id: &TargetId) -> Box<dyn ModelBroker + Send> {
        Box::new(RefusingBroker)
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::scenarios::actions::ActionName;
    use luigi_guest_agent::{
        protocol::messages::CallId,
        session::model_broker::{NO_BROKER_REASON, UpcallRequest},
    };

    use super::*;

    #[test]
    fn refusing_brokers_give_a_broker_that_refuses_with_the_fixed_reason() {
        let mut broker = RefusingBrokers.broker_for(&TargetId::new("fixture-rag").unwrap());
        let action = ActionName::new("send_chat_turns").unwrap();
        let call = UpcallRequest {
            action: &action,
            call_id: CallId::FIRST,
            body: b"{}",
            deadline: None,
        };

        let refusal = broker.answer(&call).unwrap_err();

        assert_eq!(refusal.reason, NO_BROKER_REASON);
    }
}
