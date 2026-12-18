//! The model relay of a brokered AI guest: a chat-completions endpoint on the guest's own
//! `127.0.0.1` that passes every request body to the running action's model port.
//!
//! The fixtures call it like any model. The relay never answers by itself: it hands the body
//! to the action thread over a bounded queue, which sends it to the host as a protocol v2 model
//! call, and returns the host's answer unchanged. Bodies and answers are opaque, untrusted bytes
//! (ADR-0029); the relay neither parses nor changes them.

use std::sync::{
    Arc, Mutex, PoisonError, Weak,
    mpsc::{Receiver, SyncSender, sync_channel},
};

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use luigi_guest_agent::{dispatch::handler::UpcallError, protocol::messages::MAX_MODEL_BODY_BYTES};
use serde_json::json;
use tokio::sync::oneshot;

use crate::{
    chat::wire::CHAT_COMPLETIONS_PATH,
    net::{
        loopback::{RunningServer, ServerError, serve_on_loopback},
        loopback_url::LoopbackUrl,
    },
};

/// How many relayed calls may wait for the action thread at once.
pub(super) const RELAY_QUEUE_CALLS: usize = 16;

/// The text of a relay answer when no action can take the call.
pub(super) const NO_MODEL_PORT_TEXT: &str =
    "no action is running with a model port, so the relay cannot pass the call on";

/// The answer of a relayed call: the model's body, or why the model port refused it.
type RelayAnswer = Result<Vec<u8>, UpcallError>;

/// One model call waiting for the action thread.
pub(super) struct RelayCall {
    /// The request body, untrusted bytes from a fixture.
    pub(super) body: Vec<u8>,
    reply: oneshot::Sender<RelayAnswer>,
}

impl RelayCall {
    /// Sends the answer back to the waiting fixture. A fixture that gave up is not an error.
    pub(super) fn answer(self, answer: RelayAnswer) {
        drop(self.reply.send(answer));
    }
}

/// The queue end the relay sends calls into.
pub(super) type RelaySender = Arc<SyncSender<RelayCall>>;

/// Opens the queue of one action: the action keeps the sender alive while it runs and reads
/// the calls from the receiver.
pub(super) fn relay_queue() -> (RelaySender, Receiver<RelayCall>) {
    let (sender, receiver) = sync_channel(RELAY_QUEUE_CALLS);
    (Arc::new(sender), receiver)
}

/// Where the relay finds the queue of the running action. It only holds a weak reference, so
/// the queue closes as soon as the action drops its sender.
#[derive(Clone, Default)]
pub(super) struct RelaySlot {
    current: Arc<Mutex<Weak<SyncSender<RelayCall>>>>,
}

impl RelaySlot {
    /// Points the relay at the queue of the action that starts now.
    pub(super) fn install(&self, sender: &RelaySender) {
        *self.current.lock().unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(sender);
    }

    /// Queues a call for the running action; `None` when no action takes calls or its queue is
    /// full.
    fn offer(&self, call: RelayCall) -> Option<()> {
        let sender = self
            .current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade();
        sender.and_then(|queue| queue.try_send(call).ok())
    }
}

/// An error answer in the OpenAI-compatible shape. The text is fixed host or guest text.
fn error_answer(status: StatusCode, message: &str) -> Response {
    let body = json!({"error": {"message": message, "type": "relay_error"}});
    (status, axum::Json(body)).into_response()
}

/// Passes one chat-completions body to the running action and returns its answer.
async fn relay_completion(State(slot): State<RelaySlot>, body: Bytes) -> Response {
    let (reply, answer) = oneshot::channel();
    let call = RelayCall {
        body: body.to_vec(),
        reply,
    };
    if slot.offer(call).is_none() {
        return error_answer(StatusCode::SERVICE_UNAVAILABLE, NO_MODEL_PORT_TEXT);
    }
    match answer.await {
        Ok(Ok(model_body)) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            model_body,
        )
            .into_response(),
        Ok(Err(refusal)) => error_answer(StatusCode::BAD_GATEWAY, &refusal.to_string()),
        Err(_) => error_answer(StatusCode::SERVICE_UNAVAILABLE, NO_MODEL_PORT_TEXT),
    }
}

/// A running model relay on `127.0.0.1`.
pub(super) struct RunningRelay {
    server: RunningServer,
    slot: RelaySlot,
}

impl RunningRelay {
    /// Returns the base URL the fixtures call. It is always on `127.0.0.1`.
    pub(super) fn base_url(&self) -> LoopbackUrl {
        self.server.base_url()
    }

    /// Returns the slot the actions install their queue in.
    pub(super) fn slot(&self) -> RelaySlot {
        self.slot.clone()
    }
}

/// Starts the relay on `127.0.0.1` with an OS-assigned port. Bodies over
/// [`MAX_MODEL_BODY_BYTES`] are refused before they reach the action.
pub(super) async fn start_model_relay() -> Result<RunningRelay, ServerError> {
    let slot = RelaySlot::default();
    let router = Router::new()
        .route(CHAT_COMPLETIONS_PATH, post(relay_completion))
        .layer(DefaultBodyLimit::max(MAX_MODEL_BODY_BYTES))
        .with_state(slot.clone());
    serve_on_loopback(router)
        .await
        .map(|server| RunningRelay { server, slot })
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;
    use crate::{net::http_client::HttpResponse, test_harness::http_client};

    async fn post(relay: &RunningRelay, body: &str) -> HttpResponse {
        let url = relay.base_url().join(CHAT_COMPLETIONS_PATH);
        let value: serde_json::Value = serde_json::from_str(body).unwrap();
        http_client().post_json(&url, &value).await.unwrap()
    }

    /// Serves the calls of one queue on a plain thread with `answer` and returns the bodies.
    fn serve_calls(
        receiver: Receiver<RelayCall>,
        answer: fn(&[u8]) -> Option<RelayAnswer>,
    ) -> thread::JoinHandle<Vec<Vec<u8>>> {
        thread::spawn(move || {
            receiver
                .iter()
                .map(|call| {
                    let body = call.body.clone();
                    if let Some(reply) = answer(&body) {
                        call.answer(reply);
                    }
                    body
                })
                .collect()
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_when_an_action_answers_returns_the_body_unchanged() {
        // Arrange
        let relay = start_model_relay().await.unwrap();
        let (sender, receiver) = relay_queue();
        relay.slot().install(&sender);
        let server = serve_calls(receiver, |body| Some(Ok([b"echo:", body].concat())));

        // Act
        let response = post(&relay, r#"{"model":"m"}"#).await;
        drop(sender);

        // Assert
        assert_eq!(response.status(), 200);
        assert_eq!(response.content_type(), Some("application/json"));
        assert_eq!(response.text().unwrap(), r#"echo:{"model":"m"}"#);
        assert_eq!(server.join().unwrap(), vec![br#"{"model":"m"}"#.to_vec()]);
        relay.server.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_when_the_model_port_refuses_returns_bad_gateway_with_the_reason() {
        // Arrange
        let relay = start_model_relay().await.unwrap();
        let (sender, receiver) = relay_queue();
        relay.slot().install(&sender);
        let server = serve_calls(receiver, |_| Some(Err(UpcallError::Unavailable)));

        // Act
        let response = post(&relay, "{}").await;
        drop(sender);

        // Assert
        assert_eq!(response.status(), 502);
        assert!(response.text().unwrap().contains("not available"));
        server.join().unwrap();
        relay.server.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_when_the_action_drops_the_call_returns_service_unavailable() {
        // Arrange
        let relay = start_model_relay().await.unwrap();
        let (sender, receiver) = relay_queue();
        relay.slot().install(&sender);
        let server = serve_calls(receiver, |_| None);

        // Act
        let response = post(&relay, "{}").await;
        drop(sender);

        // Assert
        assert_eq!(response.status(), 503);
        assert!(response.text().unwrap().contains(NO_MODEL_PORT_TEXT));
        server.join().unwrap();
        relay.server.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_when_no_action_runs_returns_service_unavailable() {
        // Arrange
        let relay = start_model_relay().await.unwrap();
        let (sender, receiver) = relay_queue();
        relay.slot().install(&sender);
        // The action ended: its sender is gone, and so is its queue.
        drop(sender);
        drop(receiver);

        // Act
        let response = post(&relay, "{}").await;

        // Assert
        assert_eq!(response.status(), 503);
        relay.server.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn relay_when_the_body_is_over_the_model_body_limit_refuses_it() {
        // Arrange
        let relay = start_model_relay().await.unwrap();
        let oversized = format!("{{\"text\":\"{}\"}}", "a".repeat(MAX_MODEL_BODY_BYTES));

        // Act
        let response = post(&relay, &oversized).await;

        // Assert
        assert_eq!(response.status(), 413);
        relay.server.shutdown().await.unwrap();
    }
}
