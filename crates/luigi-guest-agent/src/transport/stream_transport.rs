//! Generic [`FrameTransport`] over any byte stream: the host Unix socket and the guest vsock.
//!
//! Messages use the length-prefixed JSON framing of [`crate::protocol::framing`]. The stream
//! decides the timeouts: set them on the underlying socket through [`StreamTransport::stream`],
//! and a timed-out read or write surfaces as [`TransportError::TimedOut`].

use std::{
    io::{Read, Write},
    marker::PhantomData,
};

use serde::{Serialize, de::DeserializeOwned};

use super::frame_transport::{FrameTransport, TransportError};
use crate::protocol::framing::{read_frame, write_frame};

/// A frame transport over a byte stream.
///
/// `Outgoing` is the message type this end sends and `Incoming` the type it receives. The
/// transport is `Send` whenever the stream is.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::protocol::messages::HostMessage;
/// use luigi_guest_agent::transport::frame_transport::FrameTransport;
/// use luigi_guest_agent::transport::stream_transport::StreamTransport;
///
/// let mut sender: StreamTransport<std::io::Cursor<Vec<u8>>, HostMessage, HostMessage> =
///     StreamTransport::new(std::io::Cursor::new(Vec::new()));
/// sender.send(&HostMessage::Shutdown)?;
/// let bytes = sender.into_inner().into_inner();
///
/// let mut receiver: StreamTransport<std::io::Cursor<Vec<u8>>, HostMessage, HostMessage> =
///     StreamTransport::new(std::io::Cursor::new(bytes));
/// assert_eq!(receiver.receive()?, Some(HostMessage::Shutdown));
/// assert_eq!(receiver.receive()?, None);
/// # Ok::<(), luigi_guest_agent::transport::frame_transport::TransportError>(())
/// ```
#[derive(Debug)]
pub struct StreamTransport<Stream, Outgoing, Incoming> {
    stream: Stream,
    message_types: PhantomData<fn(Outgoing) -> Incoming>,
}

impl<Stream, Outgoing, Incoming> StreamTransport<Stream, Outgoing, Incoming> {
    /// Wraps a stream.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::protocol::messages::{GuestMessage, HostMessage};
    /// use luigi_guest_agent::transport::stream_transport::StreamTransport;
    ///
    /// let _transport: StreamTransport<Vec<u8>, HostMessage, GuestMessage> =
    ///     StreamTransport::new(Vec::new());
    /// ```
    #[must_use]
    pub const fn new(stream: Stream) -> Self {
        Self {
            stream,
            message_types: PhantomData,
        }
    }

    /// The underlying stream; callers set socket timeouts through it.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::protocol::messages::HostMessage;
    /// use luigi_guest_agent::transport::stream_transport::StreamTransport;
    ///
    /// let transport: StreamTransport<Vec<u8>, HostMessage, HostMessage> =
    ///     StreamTransport::new(vec![1]);
    /// assert_eq!(transport.stream(), &vec![1]);
    /// ```
    #[must_use]
    pub const fn stream(&self) -> &Stream {
        &self.stream
    }

    /// The underlying stream, mutably.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::protocol::messages::HostMessage;
    /// use luigi_guest_agent::transport::stream_transport::StreamTransport;
    ///
    /// let mut transport: StreamTransport<Vec<u8>, HostMessage, HostMessage> =
    ///     StreamTransport::new(Vec::new());
    /// transport.stream_mut().push(7);
    /// assert_eq!(transport.into_inner(), vec![7]);
    /// ```
    #[must_use]
    pub const fn stream_mut(&mut self) -> &mut Stream {
        &mut self.stream
    }

    /// Returns the underlying stream.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::protocol::messages::HostMessage;
    /// use luigi_guest_agent::transport::stream_transport::StreamTransport;
    ///
    /// let transport: StreamTransport<Vec<u8>, HostMessage, HostMessage> =
    ///     StreamTransport::new(vec![3]);
    /// assert_eq!(transport.into_inner(), vec![3]);
    /// ```
    #[must_use]
    pub fn into_inner(self) -> Stream {
        self.stream
    }
}

impl<Stream, Outgoing, Incoming> FrameTransport<Outgoing, Incoming>
    for StreamTransport<Stream, Outgoing, Incoming>
where
    Stream: Read + Write,
    Outgoing: Serialize,
    Incoming: DeserializeOwned,
{
    fn send(&mut self, message: &Outgoing) -> Result<(), TransportError> {
        write_frame(&mut self.stream, message)?;
        Ok(())
    }

    fn receive(&mut self) -> Result<Option<Incoming>, TransportError> {
        Ok(read_frame(&mut self.stream)?)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::protocol::{
        framing::{FramingError, MAX_FRAME_BYTES},
        messages::{GuestMessage, HostMessage},
    };

    type Pure = StreamTransport<Cursor<Vec<u8>>, HostMessage, HostMessage>;

    fn assert_send<T: Send>() {}

    #[test]
    fn stream_transport_over_send_stream_is_send() {
        assert_send::<StreamTransport<Cursor<Vec<u8>>, HostMessage, GuestMessage>>();
    }

    #[test]
    fn send_then_receive_over_vec_round_trips_and_ends_with_none() {
        let mut writer: Pure = StreamTransport::new(Cursor::new(Vec::new()));
        writer.send(&HostMessage::Shutdown).unwrap();
        let mut reader: Pure = StreamTransport::new(Cursor::new(writer.into_inner().into_inner()));
        assert_eq!(reader.receive().unwrap(), Some(HostMessage::Shutdown));
        assert_eq!(reader.receive().unwrap(), None);
    }

    #[test]
    fn receive_with_oversized_length_returns_framing_too_large() {
        let length = u32::try_from(MAX_FRAME_BYTES + 1).unwrap();
        let mut reader: Pure = StreamTransport::new(Cursor::new(length.to_be_bytes().to_vec()));
        assert!(matches!(
            reader.receive(),
            Err(TransportError::Framing(FramingError::TooLarge { .. }))
        ));
    }

    #[test]
    fn accessors_for_wrapped_stream_expose_it() {
        let mut transport: Pure = StreamTransport::new(Cursor::new(vec![1]));
        assert_eq!(transport.stream().get_ref(), &vec![1]);
        transport.stream_mut().get_mut().push(2);
        assert_eq!(transport.into_inner().into_inner(), vec![1, 2]);
    }
    #[cfg(unix)]
    use std::{os::unix::net::UnixStream, time::Duration};

    #[cfg(unix)]
    type Host = StreamTransport<UnixStream, HostMessage, GuestMessage>;
    #[cfg(unix)]
    type Guest = StreamTransport<UnixStream, GuestMessage, HostMessage>;

    #[cfg(unix)]
    fn pair() -> (Host, Guest) {
        let (left, right) = UnixStream::pair().unwrap();
        (StreamTransport::new(left), StreamTransport::new(right))
    }

    #[cfg(unix)]
    #[test]
    fn send_and_receive_over_duplex_deliver_both_directions() {
        let (mut host, mut guest) = pair();
        host.send(&HostMessage::Shutdown).unwrap();
        assert_eq!(guest.receive().unwrap(), Some(HostMessage::Shutdown));
        let reply = GuestMessage::ProtocolError {
            message: "x".to_owned(),
        };
        guest.send(&reply).unwrap();
        assert_eq!(host.receive().unwrap(), Some(reply));
    }

    #[cfg(unix)]
    #[test]
    fn receive_with_peer_closed_cleanly_returns_none() {
        let (mut host, guest) = pair();
        drop(guest);
        assert_eq!(host.receive().unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn receive_with_no_data_and_read_timeout_returns_timed_out() {
        let (mut host, _guest) = pair();
        host.stream()
            .set_read_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        assert_eq!(host.receive(), Err(TransportError::TimedOut));
    }

    #[cfg(unix)]
    #[test]
    fn send_to_closed_peer_returns_closed() {
        let (mut host, guest) = pair();
        drop(guest);
        assert_eq!(
            host.send(&HostMessage::Shutdown),
            Err(TransportError::Closed)
        );
    }

    #[cfg(unix)]
    #[test]
    fn receive_with_oversized_length_over_duplex_returns_framing_error() {
        let (mut host, guest) = pair();
        let length = u32::try_from(MAX_FRAME_BYTES + 1).unwrap();
        let mut raw = guest.into_inner();
        std::io::Write::write_all(&mut raw, &length.to_be_bytes()).unwrap();
        assert!(matches!(host.receive(), Err(TransportError::Framing(_))));
    }
}
