//! Fuzz target for protocol version 2 frames (ADR-0068 (d)).
//!
//! The input is read as a stream of frames. Every frame that decodes must encode and decode back
//! to the same message. The decoded guest messages then drive a host session that answers model
//! calls, and the decoded host messages drive an agent session whose handler makes model calls:
//! neither end may panic, whatever the peer sends.
#![no_main]

use std::collections::{BTreeMap, VecDeque};

use luigi_core::{
    ports::{
        execution_target::{ActionExit, ActionRequest},
        os_family::OsFamily,
    },
    results::evidence::EvidenceKind,
    scenarios::actions::{ActionAllowlist, ActionName},
};
use luigi_guest_agent::{
    dispatch::{
        dispatcher::ActionDispatcher,
        handler::{ActionContext, ActionHandler, DispatchError, EvidenceSink},
    },
    protocol::{
        framing::{decode_frame, encode_frame},
        messages::{GuestMessage, HostMessage, PROTOCOL_VERSION},
    },
    session::{
        agent_session::serve_agent,
        host_session::HostSession,
        model_broker::{BrokerRefusal, ModelBroker, UpcallRequest},
    },
    transport::frame_transport::{FrameTransport, TransportError},
};
use serde::{Serialize, de::DeserializeOwned};

/// The most frames taken from one input, so a run stays short.
const MAX_FRAMES: usize = 256;

/// Decodes frames until the input ends or a frame is malformed, checking the round trip.
fn frames<Message>(mut input: &[u8]) -> Vec<Message>
where
    Message: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let mut messages = Vec::new();
    while messages.len() < MAX_FRAMES {
        let Ok((message, consumed)) = decode_frame::<Message>(input) else {
            break;
        };
        let encoded = encode_frame(&message).expect("a decoded message encodes");
        let (again, _) = decode_frame::<Message>(&encoded).expect("an encoded message decodes");
        assert_eq!(again, message);
        input = input.get(consumed..).unwrap_or_default();
        messages.push(message);
    }
    messages
}

/// Replays scripted messages and accepts every send; the script ending is a closed peer.
struct Replay<Outgoing, Incoming> {
    incoming: VecDeque<Incoming>,
    sent: usize,
    outgoing: std::marker::PhantomData<Outgoing>,
}

impl<Outgoing, Incoming> Replay<Outgoing, Incoming> {
    fn new(incoming: Vec<Incoming>) -> Self {
        Self {
            incoming: incoming.into(),
            sent: 0,
            outgoing: std::marker::PhantomData,
        }
    }
}

impl<Outgoing, Incoming> FrameTransport<Outgoing, Incoming> for Replay<Outgoing, Incoming> {
    fn send(&mut self, _message: &Outgoing) -> Result<(), TransportError> {
        self.sent = self.sent.saturating_add(1);
        Ok(())
    }

    fn receive(&mut self) -> Result<Option<Incoming>, TransportError> {
        Ok(self.incoming.pop_front())
    }
}

struct EchoBroker;

impl ModelBroker for EchoBroker {
    fn answer(&mut self, call: &UpcallRequest<'_>) -> Result<Vec<u8>, BrokerRefusal> {
        Ok(call.body.to_vec())
    }
}

/// Makes model calls until one fails, and records the answers.
struct CallsModel;

impl ActionHandler for CallsModel {
    fn run(
        &self,
        _request: &ActionRequest,
        _sink: &mut dyn EvidenceSink,
    ) -> Result<ActionExit, DispatchError> {
        Ok(ActionExit::Succeeded)
    }

    fn run_in_context(
        &self,
        _request: &ActionRequest,
        context: &mut dyn ActionContext,
    ) -> Result<ActionExit, DispatchError> {
        while let Ok(answer) = context.model_call(b"{}") {
            let _ = context.emit(EvidenceKind::Log, &answer);
        }
        Ok(ActionExit::Succeeded)
    }
}

fn request() -> ActionRequest {
    ActionRequest {
        action: ActionName::new("send_chat_turns").expect("a valid name"),
        parameters: BTreeMap::new(),
        probe: None,
    }
}

fn drive_host(guest_messages: Vec<GuestMessage>) {
    let mut script = vec![GuestMessage::HelloAck {
        protocol_version: PROTOCOL_VERSION,
        os_family: OsFamily::Linux,
        agent_version: "fuzz".to_owned(),
    }];
    script.extend(guest_messages);
    let transport = Replay::<HostMessage, GuestMessage>::new(script);
    let Ok(mut session) = HostSession::connect(transport, OsFamily::Linux) else {
        return;
    };
    while session.run_action_with(&request(), &mut EchoBroker).is_ok() {}
}

fn drive_agent(host_messages: Vec<HostMessage>) {
    let mut script = vec![HostMessage::Hello {
        protocol_version: PROTOCOL_VERSION,
        os_family: OsFamily::Linux,
    }];
    script.extend(host_messages);
    let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
    dispatcher
        .register(
            ActionName::new("send_chat_turns").expect("a valid name"),
            Box::new(CallsModel),
        )
        .expect("an allowlisted action");
    let mut transport = Replay::<GuestMessage, HostMessage>::new(script);
    let _ = serve_agent(&mut transport, &dispatcher, OsFamily::Linux);
}

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    drive_host(frames::<GuestMessage>(input));
    drive_agent(frames::<HostMessage>(input));
});
