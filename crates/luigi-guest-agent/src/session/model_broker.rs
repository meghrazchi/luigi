//! The host port that answers the model calls of a running action (protocol version 2,
//! ADR-0068 (d)).
//!
//! The call body comes from the guest and is untrusted data (ADR-0029): a broker passes it on to
//! a model as data and never reads instructions from it. In Phase 2c-2 the broker hands each call
//! to the per-run model guest.

use std::time::Instant;

use luigi_core::scenarios::actions::ActionName;

use crate::protocol::messages::CallId;

/// The fixed text a [`RefusingBroker`] answers with.
pub const NO_BROKER_REASON: &str = "this host session brokers no model calls";

/// One model call the host is asked to answer.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::actions::ActionName;
/// use luigi_guest_agent::protocol::messages::CallId;
/// use luigi_guest_agent::session::model_broker::UpcallRequest;
///
/// let action = ActionName::new("send_chat_turns")?;
/// let call = UpcallRequest { action: &action, call_id: CallId::FIRST, body: b"{}", deadline: None };
/// assert_eq!(call.body, b"{}");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpcallRequest<'call> {
    /// The running action.
    pub action: &'call ActionName,
    /// The call id within the action.
    pub call_id: CallId,
    /// The opaque request body, untrusted (ADR-0029).
    pub body: &'call [u8],
    /// When the action's time runs out; the broker must answer before it.
    pub deadline: Option<Instant>,
}

/// Why a broker did not answer a call. The reason is sent to the guest, so it must be fixed host
/// text and never contain model output or secrets.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::session::model_broker::BrokerRefusal;
///
/// assert_eq!(BrokerRefusal::new("busy").to_string(), "busy");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{reason}")]
pub struct BrokerRefusal {
    /// The fixed reason.
    pub reason: String,
}

impl BrokerRefusal {
    /// Builds a refusal.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::session::model_broker::BrokerRefusal;
    ///
    /// assert_eq!(BrokerRefusal::new("no model").reason, "no model");
    /// ```
    #[must_use]
    pub fn new(reason: &str) -> Self {
        Self {
            reason: reason.to_owned(),
        }
    }
}

/// Answers model calls for the host session.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::session::model_broker::{BrokerRefusal, ModelBroker, UpcallRequest};
///
/// struct Echo;
/// impl ModelBroker for Echo {
///     fn answer(&mut self, call: &UpcallRequest<'_>) -> Result<Vec<u8>, BrokerRefusal> {
///         Ok(call.body.to_vec())
///     }
/// }
/// ```
pub trait ModelBroker {
    /// Answers one call with opaque bytes.
    ///
    /// # Errors
    ///
    /// Returns a [`BrokerRefusal`] with fixed text when the call cannot be answered.
    fn answer(&mut self, call: &UpcallRequest<'_>) -> Result<Vec<u8>, BrokerRefusal>;
}

/// A broker that refuses every call: the behaviour of
/// [`crate::session::host_session::HostSession::run_action`].
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::actions::ActionName;
/// use luigi_guest_agent::protocol::messages::CallId;
/// use luigi_guest_agent::session::model_broker::{ModelBroker, RefusingBroker, UpcallRequest};
///
/// let action = ActionName::new("send_chat_turns")?;
/// let call = UpcallRequest { action: &action, call_id: CallId::FIRST, body: b"", deadline: None };
/// assert!(RefusingBroker.answer(&call).is_err());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct RefusingBroker;

impl ModelBroker for RefusingBroker {
    fn answer(&mut self, _call: &UpcallRequest<'_>) -> Result<Vec<u8>, BrokerRefusal> {
        Err(BrokerRefusal::new(NO_BROKER_REASON))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusing_broker_answer_returns_the_fixed_reason() {
        let action = ActionName::new("send_chat_turns").unwrap();
        let call = UpcallRequest {
            action: &action,
            call_id: CallId::new(7),
            body: b"{}",
            deadline: None,
        };

        let refusal = RefusingBroker.answer(&call).unwrap_err();

        assert_eq!(refusal, BrokerRefusal::new(NO_BROKER_REASON));
        assert_eq!(refusal.to_string(), NO_BROKER_REASON);
    }
}
