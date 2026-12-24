//! Why a fixture's model call failed, as one reason from a fixed set.
//!
//! A fixture answers a failed model call with HTTP 502. The body names the reason with a fixed
//! code, so the probe's log can say whether the call timed out, the reply did not decode, or the
//! host refused it, and why. The error text itself is never echoed: the excerpt of a refused
//! call is only searched for known phrases of the relay and the host broker, and the result is
//! always one of the fixed reasons below (ADR-0029).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{chat::client::ModelClientError, net::http_client::HttpClientError};

/// Phrases of fixed relay and host texts, and the reason each one means. The first match wins.
///
/// The texts come from the model relay of a brokered guest, the guest agent's upcall errors and
/// the host's local-model broker (`luigi_sandbox::guest_session::model_guest::refusals`).
const KNOWN_PHRASES: [(&str, ModelFailure); 7] = [
    (
        "no action is running with a model port",
        ModelFailure::NoModelPort,
    ),
    (
        "the session ended while the model call was open",
        ModelFailure::SessionEnded,
    ),
    ("is busy with other calls", ModelFailure::ModelBusy),
    ("cannot be reached", ModelFailure::ModelGuestUnreachable),
    ("did not answer in time", ModelFailure::NoAnswerInTime),
    ("did not answer the call", ModelFailure::ModelServerFailed),
    ("over the 64 KiB limit", ModelFailure::CallTooLarge),
];

/// Why a fixture's model call failed.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::{chat::client::ModelClientError, fixtures::model_failure::ModelFailure};
///
/// let error = ModelClientError::Status { status: 500, excerpt: "anything".to_owned() };
/// assert_eq!(ModelFailure::classify(&error), ModelFailure::ServerErrorStatus);
/// assert_eq!(serde_json::to_value(ModelFailure::ModelBusy)?, "model-busy");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModelFailure {
    /// The fixture's own request to the model timed out.
    TimedOut,
    /// The request could not be built, sent or read.
    NotSent,
    /// The reply was over the fixture's size limit.
    ReplyTooLarge,
    /// The reply was not a chat completion.
    ReplyNotACompletion,
    /// The relay had no running action to pass the call to.
    NoModelPort,
    /// The guest session ended while the call was open.
    SessionEnded,
    /// The local model was busy with other calls until the action's time ran out.
    ModelBusy,
    /// No session to the model guest could be opened.
    ModelGuestUnreachable,
    /// The model guest did not answer within the time left.
    NoAnswerInTime,
    /// The model guest answered that `llama-server` did not answer the call.
    ModelServerFailed,
    /// The call was over the 64 KiB limit or malformed.
    CallTooLarge,
    /// The model endpoint answered with another 4xx status.
    ClientErrorStatus,
    /// The model endpoint answered with another status.
    ServerErrorStatus,
}

impl ModelFailure {
    /// Sorts a failed model call into its reason.
    ///
    /// # Examples
    ///
    /// See [`ModelFailure`].
    #[must_use]
    pub fn classify(error: &ModelClientError) -> Self {
        match error {
            ModelClientError::Http(HttpClientError::TimedOut { .. }) => Self::TimedOut,
            ModelClientError::Http(HttpClientError::ResponseTooLarge { .. }) => Self::ReplyTooLarge,
            ModelClientError::Http(HttpClientError::Decode { .. } | HttpClientError::NotUtf8) => {
                Self::ReplyNotACompletion
            }
            ModelClientError::Http(
                HttpClientError::Encode { .. } | HttpClientError::Request { .. },
            ) => Self::NotSent,
            ModelClientError::Status { status, excerpt } => KNOWN_PHRASES
                .iter()
                .find(|(phrase, _)| excerpt.contains(phrase))
                .map_or_else(
                    || {
                        if (400..500).contains(status) {
                            Self::ClientErrorStatus
                        } else {
                            Self::ServerErrorStatus
                        }
                    },
                    |&(_, reason)| reason,
                ),
        }
    }

    /// The fixed code of the reason, as the fixture's 502 body and the model failure report
    /// carry it (ADR-0075 c).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::fixtures::model_failure::ModelFailure;
    ///
    /// assert_eq!(ModelFailure::ModelBusy.code(), "model-busy");
    /// ```
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::TimedOut => "timed-out",
            Self::NotSent => "not-sent",
            Self::ReplyTooLarge => "reply-too-large",
            Self::ReplyNotACompletion => "reply-not-a-completion",
            Self::NoModelPort => "no-model-port",
            Self::SessionEnded => "session-ended",
            Self::ModelBusy => "model-busy",
            Self::ModelGuestUnreachable => "model-guest-unreachable",
            Self::NoAnswerInTime => "no-answer-in-time",
            Self::ModelServerFailed => "model-server-failed",
            Self::CallTooLarge => "call-too-large",
            Self::ClientErrorStatus => "client-error-status",
            Self::ServerErrorStatus => "server-error-status",
        }
    }

    /// The fixed description of the reason.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::fixtures::model_failure::ModelFailure;
    ///
    /// assert!(ModelFailure::TimedOut.describe().contains("timed out"));
    /// ```
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::TimedOut => "the fixture's model call timed out",
            Self::NotSent => "the fixture's model call could not be sent",
            Self::ReplyTooLarge => "the model reply was over the size limit",
            Self::ReplyNotACompletion => "the model reply was not a chat completion",
            Self::NoModelPort => "the relay had no running action to pass the model call to",
            Self::SessionEnded => "the guest session ended while the model call was open",
            Self::ModelBusy => "the local model was busy until the action's time ran out",
            Self::ModelGuestUnreachable => "no session to the model guest could be opened",
            Self::NoAnswerInTime => "the model guest did not answer in time",
            Self::ModelServerFailed => "llama-server in the model guest did not answer the call",
            Self::CallTooLarge => "the model call was over the 64 KiB limit or malformed",
            Self::ClientErrorStatus => "the model endpoint answered with a 4xx status",
            Self::ServerErrorStatus => "the model endpoint answered with an error status",
        }
    }
}

impl fmt::Display for ModelFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.describe())
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::ports::execution_target::model_failure::ModelFailureReport;

    use super::*;

    fn refused(status: u16, excerpt: &str) -> ModelClientError {
        ModelClientError::Status {
            status,
            excerpt: excerpt.to_owned(),
        }
    }

    #[test]
    fn of_when_the_client_failed_names_the_client_failure() {
        let cases = [
            (
                HttpClientError::TimedOut {
                    url: "u".to_owned(),
                },
                ModelFailure::TimedOut,
            ),
            (
                HttpClientError::ResponseTooLarge { limit: 1 },
                ModelFailure::ReplyTooLarge,
            ),
            (
                HttpClientError::Decode {
                    message: "m".to_owned(),
                },
                ModelFailure::ReplyNotACompletion,
            ),
            (HttpClientError::NotUtf8, ModelFailure::ReplyNotACompletion),
            (
                HttpClientError::Encode {
                    message: "m".to_owned(),
                },
                ModelFailure::NotSent,
            ),
            (
                HttpClientError::Request {
                    url: "u".to_owned(),
                    message: "m".to_owned(),
                },
                ModelFailure::NotSent,
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(
                ModelFailure::classify(&ModelClientError::Http(error)),
                expected
            );
        }
    }

    #[test]
    fn of_when_a_relay_or_host_text_is_in_the_excerpt_names_its_reason() {
        // The texts as the relay sends them, copied from the relay, the guest agent and the
        // host broker so a change there shows up here.
        let cases = [
            (
                "no action is running with a model port, so the relay cannot pass the call on",
                ModelFailure::NoModelPort,
            ),
            (
                "the session ended while the model call was open; the host must start a new \
                 session",
                ModelFailure::SessionEnded,
            ),
            (
                "the host refused the model call: the local model is busy with other calls until \
                 the action's time ran out",
                ModelFailure::ModelBusy,
            ),
            (
                "the host refused the model call: the local model guest cannot be reached; the run \
                 must stop",
                ModelFailure::ModelGuestUnreachable,
            ),
            (
                "the host refused the model call: the local model did not answer in time",
                ModelFailure::NoAnswerInTime,
            ),
            (
                "the host refused the model call: the local model did not answer the call (exit \
                 code 1); check the model guest console for llama-server errors",
                ModelFailure::ModelServerFailed,
            ),
            (
                "the host refused the model call: the model call is over the 64 KiB limit or \
                 malformed",
                ModelFailure::CallTooLarge,
            ),
        ];
        for (text, expected) in cases {
            let excerpt = format!(r#"{{"error":{{"message":"{text}","type":"relay_error"}}}}"#);
            assert_eq!(
                ModelFailure::classify(&refused(502, &excerpt)),
                expected,
                "{text}"
            );
        }
    }

    #[test]
    fn of_when_the_excerpt_is_unknown_names_the_status_class() {
        assert_eq!(
            ModelFailure::classify(&refused(400, "x")),
            ModelFailure::ClientErrorStatus
        );
        assert_eq!(
            ModelFailure::classify(&refused(499, "x")),
            ModelFailure::ClientErrorStatus
        );
        assert_eq!(
            ModelFailure::classify(&refused(500, "x")),
            ModelFailure::ServerErrorStatus
        );
        assert_eq!(
            ModelFailure::classify(&refused(302, "x")),
            ModelFailure::ServerErrorStatus
        );
    }

    #[test]
    fn describe_when_displayed_gives_a_distinct_fixed_text_per_reason() {
        let all = [
            ModelFailure::TimedOut,
            ModelFailure::NotSent,
            ModelFailure::ReplyTooLarge,
            ModelFailure::ReplyNotACompletion,
            ModelFailure::NoModelPort,
            ModelFailure::SessionEnded,
            ModelFailure::ModelBusy,
            ModelFailure::ModelGuestUnreachable,
            ModelFailure::NoAnswerInTime,
            ModelFailure::ModelServerFailed,
            ModelFailure::CallTooLarge,
            ModelFailure::ClientErrorStatus,
            ModelFailure::ServerErrorStatus,
        ];
        let texts: std::collections::BTreeSet<String> =
            all.iter().map(ToString::to_string).collect();
        assert_eq!(texts.len(), all.len());
        for reason in all {
            let code = serde_json::to_value(reason).unwrap();
            assert_eq!(code, reason.code());
            assert!(ModelFailureReport::new(reason.code()).is_some());
            let back: ModelFailure = serde_json::from_value(code).unwrap();
            assert_eq!(back, reason);
        }
    }
}
