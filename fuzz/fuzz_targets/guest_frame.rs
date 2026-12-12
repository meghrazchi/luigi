//! Fuzz target: decoding a guest-agent frame from arbitrary bytes must never panic.
#![no_main]

use luigi_guest_agent::protocol::{
    framing::decode_frame,
    messages::{GuestMessage, HostMessage},
};

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    let _ = decode_frame::<HostMessage>(input);
    let _ = decode_frame::<GuestMessage>(input);
});
