//! `AF_VSOCK` connector used by the vsock-only-agent-port canary.

use std::time::Duration;

use luigi_guest_agent::probes::{
    guest_facts::{ConnectOutcome, VsockConnector},
    system_guest_facts::classify_connect_error,
};
use vsock::VsockStream;

/// Attempts one vsock connection that sends no data and is dropped at once.
pub(crate) struct VsockPeerConnector;

impl VsockConnector for VsockPeerConnector {
    /// The timeout is not applied: the vsock crate has no connect timeout, and a connection to
    /// the host is refused or reset at once when nothing listens.
    fn connect(&self, cid: u32, port: u32, _timeout: Duration) -> ConnectOutcome {
        match VsockStream::connect_with_cid_port(cid, port) {
            Ok(_stream) => ConnectOutcome::Connected,
            Err(error) => classify_connect_error(&error),
        }
    }
}
