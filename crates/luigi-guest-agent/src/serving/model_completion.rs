//! The `serve_model_completion` action: how the host packs one brokered model call into an
//! action request, how the model guest unpacks it, and how the host reads the reply
//! (ADR-0068 d, ADR-0069).
//!
//! - The request carries the call body as one hex text parameter, `request_hex`. Hex keeps any
//!   bytes at twice their length inside the JSON frame, so a body of at most
//!   [`MAX_MODEL_BODY_BYTES`] always fits into one frame.
//! - The model guest answers with exactly one [`COMPLETION_REPLY_KIND`] output: the model's
//!   reply body, at most [`MAX_MODEL_BODY_BYTES`].
//! - Both bodies are untrusted data (ADR-0029). They are checked for size and shape only and
//!   passed on as opaque bytes; nothing here reads instructions from them.

use std::collections::BTreeMap;

use luigi_core::{
    ports::execution_target::{ActionExit, ActionReport, ActionRequest},
    results::evidence::EvidenceKind,
    scenarios::{actions::ActionName, manifest::ParameterValue},
};

use crate::protocol::{
    hex_text::{decode_hex, encode_hex},
    messages::MAX_MODEL_BODY_BYTES,
};

/// The action name.
pub const SERVE_MODEL_COMPLETION: &str = "serve_model_completion";

/// The one parameter of the action: the call body as hex text.
pub const REQUEST_HEX_PARAMETER: &str = "request_hex";

/// The evidence kind of the model's reply.
pub const COMPLETION_REPLY_KIND: EvidenceKind = EvidenceKind::ConversationTurn;

/// Why a `serve_model_completion` request or reply was refused. The messages are fixed text:
/// they never contain the bodies.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::serving::model_completion::ModelCompletionError;
///
/// assert!(ModelCompletionError::MalformedRequest.to_string().contains("request_hex"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ModelCompletionError {
    /// A body is over [`MAX_MODEL_BODY_BYTES`].
    #[error(
        "the model {what} of {length} bytes exceeds the {limit} byte limit; send fewer or \
         shorter chat turns"
    )]
    TooLarge {
        /// `request` or `reply`.
        what: &'static str,
        /// Its length in bytes.
        length: usize,
        /// The limit in bytes.
        limit: usize,
    },
    /// The request is not a `serve_model_completion` request with exactly one hex
    /// `request_hex` parameter and no probe input.
    #[error(
        "the request is not a serve_model_completion request with one hex request_hex \
         parameter; build it with model_completion_request"
    )]
    MalformedRequest,
    /// The model guest did not answer the call.
    #[error(
        "the local model did not answer the call ({exit}); check the model guest console for \
         llama-server errors"
    )]
    NotAnswered {
        /// How the action ended, as fixed text.
        exit: &'static str,
    },
    /// The model guest ended the action without exactly one reply output.
    #[error(
        "the model guest sent no single reply for the call; rebuild the model image with the \
         same Luigi version"
    )]
    MissingReply,
}

/// Builds the action request that asks the model guest to answer the call `body`.
///
/// # Errors
///
/// Returns [`ModelCompletionError::TooLarge`] when `body` is over [`MAX_MODEL_BODY_BYTES`].
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::serving::model_completion::{
///     model_completion_request, parse_model_completion_request,
/// };
///
/// let request = model_completion_request(br#"{"messages":[]}"#)?;
/// assert_eq!(request.action.as_str(), "serve_model_completion");
/// assert_eq!(parse_model_completion_request(&request)?, br#"{"messages":[]}"#);
/// # Ok::<(), luigi_guest_agent::serving::model_completion::ModelCompletionError>(())
/// ```
pub fn model_completion_request(body: &[u8]) -> Result<ActionRequest, ModelCompletionError> {
    check_size("request", body.len())?;
    ActionName::new(SERVE_MODEL_COMPLETION)
        .ok()
        .map(|action| ActionRequest {
            action,
            parameters: BTreeMap::from([(
                REQUEST_HEX_PARAMETER.to_owned(),
                ParameterValue::Text(encode_hex(body)),
            )]),
            probe: None,
        })
        .ok_or(ModelCompletionError::MalformedRequest)
}

/// Reads the call body back from a request (in the model guest).
///
/// # Errors
///
/// Returns [`ModelCompletionError::MalformedRequest`] for another action, a probe input, a
/// missing, extra or non-hex parameter, and [`ModelCompletionError::TooLarge`] for a body over
/// [`MAX_MODEL_BODY_BYTES`].
///
/// # Examples
///
/// See [`model_completion_request`].
pub fn parse_model_completion_request(
    request: &ActionRequest,
) -> Result<Vec<u8>, ModelCompletionError> {
    if request.action.as_str() != SERVE_MODEL_COMPLETION
        || request.probe.is_some()
        || request.parameters.len() != 1
    {
        return Err(ModelCompletionError::MalformedRequest);
    }
    let Some(ParameterValue::Text(text)) = request.parameters.get(REQUEST_HEX_PARAMETER) else {
        return Err(ModelCompletionError::MalformedRequest);
    };
    // Check the size before decoding, so an oversized text is never copied.
    check_size("request", text.len() / 2)?;
    decode_hex(text).ok_or(ModelCompletionError::MalformedRequest)
}

/// Reads the model's reply from the report of a `serve_model_completion` action (on the host).
///
/// # Errors
///
/// Returns [`ModelCompletionError::NotAnswered`] when the action did not succeed,
/// [`ModelCompletionError::MissingReply`] without exactly one reply output, and
/// [`ModelCompletionError::TooLarge`] for a reply over [`MAX_MODEL_BODY_BYTES`].
///
/// # Examples
///
/// ```
/// use luigi_core::ports::execution_target::{ActionExit, ActionReport, CapturedOutput};
/// use luigi_core::scenarios::actions::ActionName;
/// use luigi_guest_agent::serving::model_completion::{COMPLETION_REPLY_KIND, completion_reply};
///
/// let report = ActionReport {
///     action: ActionName::new("serve_model_completion")?,
///     exit: ActionExit::Succeeded,
///     outputs: vec![CapturedOutput::new(COMPLETION_REPLY_KIND, b"{}".to_vec())?],
/// };
/// assert_eq!(completion_reply(&report)?, b"{}");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn completion_reply(report: &ActionReport) -> Result<Vec<u8>, ModelCompletionError> {
    match report.exit {
        ActionExit::Succeeded => {}
        ActionExit::Failed { .. } => {
            return Err(ModelCompletionError::NotAnswered {
                exit: "the action failed",
            });
        }
        ActionExit::Rejected { .. } => {
            return Err(ModelCompletionError::NotAnswered {
                exit: "the guest rejected the action",
            });
        }
    }
    let mut replies = report
        .outputs
        .iter()
        .filter(|output| output.kind() == COMPLETION_REPLY_KIND);
    let (Some(reply), None) = (replies.next(), replies.next()) else {
        return Err(ModelCompletionError::MissingReply);
    };
    check_size("reply", reply.content().len())?;
    Ok(reply.content().to_vec())
}

/// Refuses a body over [`MAX_MODEL_BODY_BYTES`].
///
/// # Errors
///
/// Returns [`ModelCompletionError::TooLarge`] when `length` is over the limit.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::serving::model_completion::check_size;
///
/// assert!(check_size("reply", 10).is_ok());
/// assert!(check_size("reply", 65_537).is_err());
/// ```
pub const fn check_size(what: &'static str, length: usize) -> Result<(), ModelCompletionError> {
    if length > MAX_MODEL_BODY_BYTES {
        Err(ModelCompletionError::TooLarge {
            what,
            length,
            limit: MAX_MODEL_BODY_BYTES,
        })
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::{
        ports::execution_target::{CapturedOutput, ProbeInput},
        scenarios::actions::ActionAllowlist,
    };
    use proptest::prelude::*;

    use super::*;

    fn report(exit: ActionExit, outputs: Vec<CapturedOutput>) -> ActionReport {
        ActionReport {
            action: ActionName::new(SERVE_MODEL_COMPLETION).unwrap(),
            exit,
            outputs,
        }
    }

    fn reply(content: &[u8]) -> CapturedOutput {
        CapturedOutput::new(COMPLETION_REPLY_KIND, content.to_vec()).unwrap()
    }

    #[test]
    fn serve_model_completion_is_on_the_standard_allowlist_with_its_one_parameter() {
        let spec = ActionAllowlist::standard()
            .lookup(&ActionName::new(SERVE_MODEL_COMPLETION).unwrap())
            .unwrap();

        assert_eq!(spec.allowed_parameters, &[REQUEST_HEX_PARAMETER]);
    }

    #[test]
    fn model_completion_request_with_a_body_over_the_limit_is_refused() {
        let error = model_completion_request(&vec![b'a'; MAX_MODEL_BODY_BYTES + 1]).unwrap_err();

        assert_eq!(
            error,
            ModelCompletionError::TooLarge {
                what: "request",
                length: MAX_MODEL_BODY_BYTES + 1,
                limit: MAX_MODEL_BODY_BYTES,
            }
        );
        assert!(error.to_string().contains("fewer or shorter chat turns"));
    }

    #[test]
    fn model_completion_request_at_the_limit_fits_into_one_frame() {
        let request = model_completion_request(&vec![0xff; MAX_MODEL_BODY_BYTES]).unwrap();
        let frame = crate::protocol::messages::HostMessage::RunAction {
            request_id: crate::protocol::messages::RequestId::new(1),
            request,
        };

        assert!(crate::protocol::framing::encode_frame(&frame).is_ok());
    }

    #[test]
    fn parse_model_completion_request_refuses_every_malformed_shape() {
        let valid = model_completion_request(b"{}").unwrap();
        let mut other_action = valid.clone();
        other_action.action = ActionName::new("send_chat_turns").unwrap();
        let mut with_probe = valid.clone();
        with_probe.probe = Some(ProbeInput {
            turns: Vec::new(),
            defense_switches: BTreeMap::new(),
            planted_canaries: Vec::new(),
        });
        let mut extra = valid.clone();
        extra
            .parameters
            .insert("other".to_owned(), ParameterValue::Boolean(true));
        let mut renamed = valid.clone();
        let value = renamed.parameters.remove(REQUEST_HEX_PARAMETER).unwrap();
        renamed.parameters.insert("request_text".to_owned(), value);
        let mut not_text = valid.clone();
        not_text
            .parameters
            .insert(REQUEST_HEX_PARAMETER.to_owned(), ParameterValue::Integer(1));
        let mut not_hex = valid;
        not_hex.parameters.insert(
            REQUEST_HEX_PARAMETER.to_owned(),
            ParameterValue::Text("xyz".to_owned()),
        );

        for request in [other_action, with_probe, extra, renamed, not_text, not_hex] {
            assert_eq!(
                parse_model_completion_request(&request),
                Err(ModelCompletionError::MalformedRequest)
            );
        }
    }

    #[test]
    fn parse_model_completion_request_with_an_oversized_text_is_refused_before_decoding() {
        let mut request = model_completion_request(b"").unwrap();
        request.parameters.insert(
            REQUEST_HEX_PARAMETER.to_owned(),
            ParameterValue::Text("zz".repeat(MAX_MODEL_BODY_BYTES + 1)),
        );

        assert!(matches!(
            parse_model_completion_request(&request),
            Err(ModelCompletionError::TooLarge {
                what: "request",
                ..
            })
        ));
    }

    #[test]
    fn completion_reply_of_a_failed_or_rejected_action_is_not_answered() {
        let failed = completion_reply(&report(ActionExit::Failed { code: 2 }, vec![reply(b"{}")]));
        let rejected = completion_reply(&report(
            ActionExit::Rejected {
                reason: "no handler".to_owned(),
            },
            Vec::new(),
        ));

        assert_eq!(
            failed,
            Err(ModelCompletionError::NotAnswered {
                exit: "the action failed"
            })
        );
        assert_eq!(
            rejected,
            Err(ModelCompletionError::NotAnswered {
                exit: "the guest rejected the action"
            })
        );
        assert!(
            failed
                .unwrap_err()
                .to_string()
                .contains("model guest console")
        );
    }

    #[test]
    fn completion_reply_without_exactly_one_reply_output_is_missing() {
        let log = CapturedOutput::new(EvidenceKind::Log, b"note".to_vec()).unwrap();

        for outputs in [vec![log], vec![reply(b"{}"), reply(b"{}")]] {
            let error = completion_reply(&report(ActionExit::Succeeded, outputs)).unwrap_err();
            assert_eq!(error, ModelCompletionError::MissingReply);
            assert!(error.to_string().contains("rebuild the model image"));
        }
    }

    #[test]
    fn completion_reply_of_one_reply_next_to_a_log_returns_the_reply() {
        let log = CapturedOutput::new(EvidenceKind::Log, b"note".to_vec()).unwrap();

        let answer = completion_reply(&report(ActionExit::Succeeded, vec![log, reply(b"{}")]));

        assert_eq!(answer, Ok(b"{}".to_vec()));
    }

    #[test]
    fn completion_reply_over_the_limit_is_refused() {
        let outputs = vec![reply(&vec![b'a'; MAX_MODEL_BODY_BYTES + 1])];

        assert!(matches!(
            completion_reply(&report(ActionExit::Succeeded, outputs)),
            Err(ModelCompletionError::TooLarge { what: "reply", .. })
        ));
    }

    proptest! {
        #[test]
        fn parse_model_completion_request_returns_every_body_it_was_built_from(
            body in proptest::collection::vec(any::<u8>(), 0..512)
        ) {
            let request = model_completion_request(&body).unwrap();
            prop_assert_eq!(parse_model_completion_request(&request).unwrap(), body);
        }
    }
}
