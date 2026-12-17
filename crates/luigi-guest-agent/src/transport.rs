//! Frame transports and the fixed vsock addressing of the guest agent (ADR-0054).

pub mod frame_transport;
#[cfg(unix)]
pub mod hybrid_vsock;
pub mod in_memory;
pub mod joined_stream;
pub mod stream_transport;

/// The vsock port the guest agent listens on. It is at least 1024, so the unprivileged agent
/// may bind it.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::transport::AGENT_VSOCK_PORT;
///
/// assert_eq!(AGENT_VSOCK_PORT, 10_052);
/// ```
pub const AGENT_VSOCK_PORT: u32 = 10_052;

/// The vsock context id Luigi assigns to the guest.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::transport::GUEST_CID;
///
/// assert_eq!(GUEST_CID, 3);
/// ```
pub const GUEST_CID: u32 = 3;
