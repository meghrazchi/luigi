//! `AF_VSOCK` listener for `serve` through the `vsock` crate.

use std::io;

use luigi_guest_agent::runtime::agent_server::AgentListener;
use vsock::{VMADDR_CID_ANY, VsockListener, VsockStream};

/// Listens on a vsock port for the host.
pub(crate) struct VsockAgentListener(VsockListener);

impl VsockAgentListener {
    /// Binds the port on any CID.
    pub(crate) fn bind(port: u32) -> io::Result<Self> {
        VsockListener::bind_with_cid_port(VMADDR_CID_ANY, port).map(Self)
    }
}

impl AgentListener for VsockAgentListener {
    type Stream = VsockStream;

    fn accept(&self) -> io::Result<Self::Stream> {
        self.0.accept().map(|(stream, _peer)| stream)
    }
}
