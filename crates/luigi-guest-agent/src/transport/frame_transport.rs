//! The transport abstraction between the two ends of a session.
//!
//! A stream implements [`FrameTransport`] on top of [`crate::protocol::framing::read_frame`] and
//! [`crate::protocol::framing::write_frame`] (see
//! [`crate::transport::stream_transport::StreamTransport`]).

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
    Framing(FramingError),
    /// The peer is gone.
    #[error("the peer closed the transport")]
    Closed,
    /// A send or receive did not finish within the transport's timeout.
    #[error("the transport timed out")]
    TimedOut,
}

impl From<FramingError> for TransportError {
    /// Maps a framing timeout to [`TransportError::TimedOut`], a gone peer to
    /// [`TransportError::Closed`] and every other error to [`TransportError::Framing`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::protocol::framing::FramingError;
    /// use luigi_guest_agent::transport::frame_transport::TransportError;
    ///
    /// assert_eq!(TransportError::from(FramingError::TimedOut), TransportError::TimedOut);
    /// assert_eq!(TransportError::from(FramingError::Closed), TransportError::Closed);
    /// ```
    fn from(error: FramingError) -> Self {
        match error {
            FramingError::TimedOut => Self::TimedOut,
            FramingError::Closed => Self::Closed,
            other => Self::Framing(other),
        }
    }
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
    /// Returns [`TransportError::Closed`] when the peer is gone, [`TransportError::TimedOut`]
    /// when the send times out and [`TransportError::Framing`] when the message cannot be
    /// encoded.
    fn send(&mut self, message: &Outgoing) -> Result<(), TransportError>;

    /// Receives the next message; `Ok(None)` means the peer closed the transport cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Framing`] for a malformed frame, [`TransportError::TimedOut`]
    /// when no message arrives in time and [`TransportError::Closed`] when the peer is gone.
    fn receive(&mut self) -> Result<Option<Incoming>, TransportError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_framing_error_for_each_class_returns_matching_transport_error() {
        assert_eq!(
            TransportError::from(FramingError::TimedOut),
            TransportError::TimedOut
        );
        assert_eq!(
            TransportError::from(FramingError::Closed),
            TransportError::Closed
        );
        let other = FramingError::Incomplete { needed: 1 };
        assert_eq!(
            TransportError::from(other.clone()),
            TransportError::Framing(other)
        );
    }

    #[test]
    fn transport_error_display_for_timeout_describes_cause() {
        assert_eq!(
            TransportError::TimedOut.to_string(),
            "the transport timed out"
        );
    }
}
