//! A transport over in-process channels that carry encoded frames, so tests exercise the real
//! codec without a socket.

use std::{
    sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel},
    time::Duration,
};

use serde::{Serialize, de::DeserializeOwned};

use super::frame_transport::{FrameTransport, TransportError};
use crate::protocol::{
    framing::{decode_frame, encode_frame},
    messages::{GuestMessage, HostMessage},
};

/// One end of an in-memory transport.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::transport::in_memory::in_memory_pair;
///
/// let (_host, _guest) = in_memory_pair();
/// ```
#[derive(Debug)]
pub struct InMemoryEnd<Outgoing, Incoming> {
    sender: Sender<Vec<u8>>,
    receiver: Receiver<Vec<u8>>,
    receive_timeout: Option<Duration>,
    message_types: std::marker::PhantomData<fn(Outgoing) -> Incoming>,
}

impl<Outgoing, Incoming> InMemoryEnd<Outgoing, Incoming> {
    /// Makes [`FrameTransport::receive`] return [`TransportError::TimedOut`] when no message
    /// arrives within `timeout`, like a socket read timeout.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use luigi_guest_agent::transport::frame_transport::{FrameTransport, TransportError};
    /// use luigi_guest_agent::transport::in_memory::in_memory_pair;
    ///
    /// let (host, _guest) = in_memory_pair();
    /// let mut host = host.with_receive_timeout(Duration::from_millis(1));
    /// assert_eq!(host.receive(), Err(TransportError::TimedOut));
    /// ```
    #[must_use]
    pub const fn with_receive_timeout(mut self, timeout: Duration) -> Self {
        self.receive_timeout = Some(timeout);
        self
    }
}

/// The host end: sends [`HostMessage`] and receives [`GuestMessage`].
pub type InMemoryHostEnd = InMemoryEnd<HostMessage, GuestMessage>;

/// The guest end: sends [`GuestMessage`] and receives [`HostMessage`].
pub type InMemoryGuestEnd = InMemoryEnd<GuestMessage, HostMessage>;

/// Creates a connected host and guest end. Dropping one end makes the other see a closed peer.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::protocol::messages::HostMessage;
/// use luigi_guest_agent::transport::frame_transport::FrameTransport;
/// use luigi_guest_agent::transport::in_memory::in_memory_pair;
///
/// let (mut host, guest) = in_memory_pair();
/// drop(guest);
/// assert!(host.send(&HostMessage::Shutdown).is_err());
/// ```
#[must_use]
pub fn in_memory_pair() -> (InMemoryHostEnd, InMemoryGuestEnd) {
    let (to_guest, guest_inbox) = channel();
    let (to_host, host_inbox) = channel();
    (
        InMemoryEnd {
            sender: to_guest,
            receiver: host_inbox,
            receive_timeout: None,
            message_types: std::marker::PhantomData,
        },
        InMemoryEnd {
            sender: to_host,
            receiver: guest_inbox,
            receive_timeout: None,
            message_types: std::marker::PhantomData,
        },
    )
}

impl<Outgoing: Serialize, Incoming: DeserializeOwned> FrameTransport<Outgoing, Incoming>
    for InMemoryEnd<Outgoing, Incoming>
{
    fn send(&mut self, message: &Outgoing) -> Result<(), TransportError> {
        let frame = encode_frame(message)?;
        self.sender.send(frame).map_err(|_| TransportError::Closed)
    }

    fn receive(&mut self) -> Result<Option<Incoming>, TransportError> {
        let received = match self.receive_timeout {
            Some(timeout) => self.receiver.recv_timeout(timeout),
            None => self
                .receiver
                .recv()
                .map_err(|_| RecvTimeoutError::Disconnected),
        };
        match received {
            Ok(frame) => Ok(Some(decode_frame(&frame)?.0)),
            Err(RecvTimeoutError::Timeout) => Err(TransportError::TimedOut),
            Err(RecvTimeoutError::Disconnected) => Ok(None),
        }
    }
}

/// Sends a message of any type as a frame, so tests can inject a message the peer cannot decode.
#[cfg(test)]
pub(crate) fn send_raw_for_tests<Outgoing, Incoming, Message: Serialize>(
    end: &InMemoryEnd<Outgoing, Incoming>,
    message: &Message,
) {
    end.sender.send(encode_frame(message).unwrap()).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::messages::RequestId;

    #[test]
    fn host_end_send_delivers_message_to_guest_end() {
        let (mut host, mut guest) = in_memory_pair();
        let message = HostMessage::Cancel {
            request_id: RequestId::new(2),
        };
        host.send(&message).unwrap();
        assert_eq!(guest.receive().unwrap(), Some(message));
    }

    #[test]
    fn guest_end_send_delivers_message_to_host_end() {
        let (mut host, mut guest) = in_memory_pair();
        let message = GuestMessage::ProtocolError {
            message: "oops".to_owned(),
        };
        guest.send(&message).unwrap();
        assert_eq!(host.receive().unwrap(), Some(message));
    }

    #[test]
    fn host_end_with_dropped_guest_receives_none_and_send_returns_closed() {
        let (mut host, guest) = in_memory_pair();
        drop(guest);
        assert_eq!(host.receive().unwrap(), None);
        assert_eq!(
            host.send(&HostMessage::Shutdown),
            Err(TransportError::Closed)
        );
    }

    #[test]
    fn guest_end_with_dropped_host_receives_none_and_send_returns_closed() {
        let (host, mut guest) = in_memory_pair();
        drop(host);
        assert_eq!(guest.receive().unwrap(), None);
        let message = GuestMessage::ProtocolError {
            message: String::new(),
        };
        assert_eq!(guest.send(&message), Err(TransportError::Closed));
    }

    #[test]
    fn receive_with_timeout_returns_message_timed_out_or_closed() {
        let (host, mut guest) = in_memory_pair();
        let mut host = host.with_receive_timeout(std::time::Duration::from_millis(5));
        guest
            .send(&GuestMessage::ProtocolError {
                message: String::new(),
            })
            .unwrap();
        assert!(host.receive().unwrap().is_some());
        assert_eq!(host.receive(), Err(TransportError::TimedOut));
        drop(guest);
        assert_eq!(host.receive(), Ok(None));
    }

    #[test]
    fn receive_with_malformed_frame_returns_framing_error() {
        let (mut host, guest) = in_memory_pair();
        guest
            .sender
            .send(vec![0, 0, 0, 3, b'a', b'b', b'c'])
            .unwrap();
        assert!(matches!(host.receive(), Err(TransportError::Framing(_))));
    }

    #[test]
    fn send_with_oversized_message_returns_framing_error_on_both_ends() {
        let (mut host, mut guest) = in_memory_pair();
        let huge = "x".repeat(crate::protocol::framing::MAX_FRAME_BYTES);
        let reply = GuestMessage::ProtocolError { message: huge };
        assert!(matches!(
            guest.send(&reply),
            Err(TransportError::Framing(_))
        ));
        let request = HostMessage::RunAction {
            request_id: RequestId::new(1),
            request: luigi_core::ports::execution_target::ActionRequest {
                action: luigi_core::scenarios::actions::ActionName::new("send_chat_turns").unwrap(),
                parameters: std::collections::BTreeMap::from([(
                    "text".to_owned(),
                    luigi_core::scenarios::manifest::ParameterValue::Text(
                        "y".repeat(crate::protocol::framing::MAX_FRAME_BYTES),
                    ),
                )]),
                probe: None,
            },
        };
        assert!(matches!(
            host.send(&request),
            Err(TransportError::Framing(_))
        ));
    }
}
