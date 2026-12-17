//! One byte stream made of a separate reader and writer, such as stdin and stdout.
//!
//! `serve --stdio` runs the agent over the process's standard input and output (for the gVisor
//! backend, ADR-0070); [`JoinedStream`] lets the frame transport treat the pair as one stream.

use std::io::{self, Read, Write};

/// A byte stream an agent session can run over: readable, writable and movable to the thread
/// that serves the session.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::transport::joined_stream::AgentStream;
///
/// let stream: Box<dyn AgentStream> = Box::new(std::io::Cursor::new(Vec::new()));
/// drop(stream);
/// ```
pub trait AgentStream: Read + Write + Send {}

impl<Stream: Read + Write + Send> AgentStream for Stream {}

/// Reads from one stream and writes to another.
///
/// # Examples
///
/// ```
/// use std::io::{Read, Write};
/// use luigi_guest_agent::transport::joined_stream::JoinedStream;
///
/// let mut stream = JoinedStream::new(&b"in"[..], Vec::new());
/// let mut text = String::new();
/// stream.read_to_string(&mut text)?;
/// stream.write_all(b"out")?;
/// stream.flush()?;
/// assert_eq!(text, "in");
/// assert_eq!(stream.into_parts().1, b"out");
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct JoinedStream<Reader, Writer> {
    reader: Reader,
    writer: Writer,
}

impl<Reader, Writer> JoinedStream<Reader, Writer> {
    /// Joins a reader and a writer.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::transport::joined_stream::JoinedStream;
    ///
    /// let _stream = JoinedStream::new(std::io::empty(), std::io::sink());
    /// ```
    #[must_use]
    pub const fn new(reader: Reader, writer: Writer) -> Self {
        Self { reader, writer }
    }

    /// Returns the reader and the writer.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::transport::joined_stream::JoinedStream;
    ///
    /// let (reader, writer) = JoinedStream::new(1, 2).into_parts();
    /// assert_eq!((reader, writer), (1, 2));
    /// ```
    #[must_use]
    pub fn into_parts(self) -> (Reader, Writer) {
        (self.reader, self.writer)
    }
}

impl<Reader: Read, Writer> Read for JoinedStream<Reader, Writer> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.reader.read(buffer)
    }
}

impl<Reader, Writer: Write> Write for JoinedStream<Reader, Writer> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.writer.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        protocol::messages::{GuestMessage, HostMessage},
        transport::{frame_transport::FrameTransport, stream_transport::StreamTransport},
    };

    #[test]
    fn joined_stream_carries_frames_in_from_the_reader_and_out_to_the_writer() {
        let mut sender =
            StreamTransport::<_, HostMessage, HostMessage>::new(io::Cursor::new(Vec::new()));
        sender.send(&HostMessage::Shutdown).unwrap();
        let incoming = sender.into_inner().into_inner();
        let joined = JoinedStream::new(io::Cursor::new(incoming), Vec::new());
        let mut transport = StreamTransport::<_, GuestMessage, HostMessage>::new(joined);

        assert_eq!(transport.receive(), Ok(Some(HostMessage::Shutdown)));
        transport
            .send(&GuestMessage::ProtocolError {
                message: String::new(),
            })
            .unwrap();

        let (_reader, written) = transport.into_inner().into_parts();
        assert_ne!(written, Vec::<u8>::new());
    }
}
