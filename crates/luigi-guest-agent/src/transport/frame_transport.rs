//! The transport abstraction between the two ends of a session.
//!
//! Phase 2b: a vsock stream implements [`FrameTransport`] on top of
//! [`crate::protocol::framing::read_frame`] and [`crate::protocol::framing::write_frame`].

use crate::protocol::framing::FramingError;

/// Why a message could not be sent or received.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::transport::frame_transport::TransportError;
///
/// assert_eq!(TransportError::Closed.to_string(), "the peer closed the transport");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// A frame could not be encoded or decoded.
    #[error("framing failed: {0}")]
    Framing(#[from] FramingError),
    /// The peer is gone.
    #[error("the peer closed the transport")]
    Closed,
}

/// Sends messages of one type and receives messages of another.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::protocol::messages::{GuestMessage, HostMessage};
/// use luigi_guest_agent::transport::frame_transport::FrameTransport;
/// use luigi_guest_agent::transport::in_memory::in_memory_pair;
///
/// let (mut host, mut guest) = in_memory_pair();
/// host.send(&HostMessage::Shutdown)?;
/// assert_eq!(guest.receive()?, Some(HostMessage::Shutdown));
/// # Ok::<(), luigi_guest_agent::transport::frame_transport::TransportError>(())
/// ```
pub trait FrameTransport<Outgoing, Incoming> {
    /// Sends one message.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Closed`] when the peer is gone and
    /// [`TransportError::Framing`] when the message cannot be encoded.
    fn send(&mut self, message: &Outgoing) -> Result<(), TransportError>;

    /// Receives the next message; `Ok(None)` means the peer closed the transport cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Framing`] for a malformed frame.
    fn receive(&mut self) -> Result<Option<Incoming>, TransportError>;
}
