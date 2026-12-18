//! Fuzz target: decoding a guest-agent frame from arbitrary bytes must never panic, and neither
//! must the parsers of what a frame carries for the model guest (ADR-0068 d): the request of
//! `serve_model_completion` and the `llama-server` launch file its init reads.
#![no_main]

use luigi_guest_agent::{
    protocol::{
        framing::decode_frame,
        messages::{GuestMessage, HostMessage},
    },
    runtime::{command_line::SessionLimit, model_launch::parse_model_launch},
    serving::model_completion::parse_model_completion_request,
};

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    if let Ok((HostMessage::RunAction { request, .. }, _)) = decode_frame::<HostMessage>(input) {
        let _ = parse_model_completion_request(&request);
    }
    let _ = decode_frame::<GuestMessage>(input);
    let _ = parse_model_launch(input, SessionLimit::ONE);
});
