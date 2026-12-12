//! Length-prefixed JSON framing.
//!
//! A frame is a `u32` big-endian length followed by that many JSON bytes. The functions work on
//! byte slices and on [`std::io::Read`] and [`std::io::Write`] streams, so the in-memory
//! transport and the Phase 2b vsock stream share one codec.
//!
//! Phase 2b: a vsock stream passes its `Read` and `Write` halves to [`read_frame`] and
//! [`write_frame`].

use std::io::{Read, Write};

use serde::{Serialize, de::DeserializeOwned};

/// The largest frame body in bytes; larger frames are refused before they are allocated.
pub const MAX_FRAME_BYTES: usize = 262_144;

const LENGTH_PREFIX_BYTES: usize = 4;

/// Why a frame could not be encoded or decoded.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::protocol::framing::FramingError;
///
/// let error = FramingError::Incomplete { needed: 2 };
/// assert_eq!(error.to_string(), "incomplete frame: 2 more bytes needed");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FramingError {
    /// The bytes end before the frame does.
    #[error("incomplete frame: {needed} more bytes needed")]
    Incomplete {
        /// How many more bytes are needed.
        needed: usize,
    },
    /// The frame is larger than the limit.
    #[error("frame of {length} bytes exceeds the {limit} byte limit")]
    TooLarge {
        /// The frame length.
        length: usize,
        /// The limit.
        limit: usize,
    },
    /// The frame body is not valid JSON for the expected message.
    #[error("invalid frame JSON: {message}")]
    Json {
        /// The decoder message.
        message: String,
    },
    /// The message could not be serialized.
    #[error("cannot encode message: {message}")]
    Encode {
        /// The encoder message.
        message: String,
    },
    /// The underlying stream failed.
    #[error("stream error: {message}")]
    Stream {
        /// The I/O error message.
        message: String,
    },
}

fn json_error(error: &serde_json::Error) -> FramingError {
    FramingError::Json {
        message: error.to_string(),
    }
}

fn stream_error(error: &std::io::Error) -> FramingError {
    FramingError::Stream {
        message: error.to_string(),
    }
}

fn frame_length(header: [u8; LENGTH_PREFIX_BYTES]) -> Result<usize, FramingError> {
    let length = usize::try_from(u32::from_be_bytes(header)).unwrap_or(usize::MAX);
    if length > MAX_FRAME_BYTES {
        return Err(FramingError::TooLarge {
            length,
            limit: MAX_FRAME_BYTES,
        });
    }
    Ok(length)
}

/// Encodes a message as one frame.
///
/// # Errors
///
/// Returns [`FramingError::Encode`] when serialization fails and [`FramingError::TooLarge`]
/// when the body exceeds [`MAX_FRAME_BYTES`].
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::protocol::framing::{decode_frame, encode_frame};
/// use luigi_guest_agent::protocol::messages::HostMessage;
///
/// let frame = encode_frame(&HostMessage::Shutdown)?;
/// let (message, consumed): (HostMessage, usize) = decode_frame(&frame)?;
/// assert_eq!(message, HostMessage::Shutdown);
/// assert_eq!(consumed, frame.len());
/// # Ok::<(), luigi_guest_agent::protocol::framing::FramingError>(())
/// ```
pub fn encode_frame<T: Serialize>(message: &T) -> Result<Vec<u8>, FramingError> {
    let body = serde_json::to_vec(message).map_err(|error| FramingError::Encode {
        message: error.to_string(),
    })?;
    prefix_body(&body)
}

/// Adds the length prefix to an encoded body.
fn prefix_body(body: &[u8]) -> Result<Vec<u8>, FramingError> {
    if body.len() > MAX_FRAME_BYTES {
        return Err(FramingError::TooLarge {
            length: body.len(),
            limit: MAX_FRAME_BYTES,
        });
    }
    let length = u32::try_from(body.len()).unwrap_or(u32::MAX);
    let mut frame = Vec::with_capacity(LENGTH_PREFIX_BYTES.saturating_add(body.len()));
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(body);
    Ok(frame)
}

/// Decodes the first frame of `bytes` and returns the message and the bytes consumed.
///
/// # Errors
///
/// Returns [`FramingError::Incomplete`] when more bytes are needed, [`FramingError::TooLarge`]
/// for an oversized length and [`FramingError::Json`] for a malformed body.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::protocol::framing::{decode_frame, FramingError};
/// use luigi_guest_agent::protocol::messages::HostMessage;
///
/// let result = decode_frame::<HostMessage>(&[0, 0]);
/// assert_eq!(result, Err(FramingError::Incomplete { needed: 2 }));
/// ```
pub fn decode_frame<T: DeserializeOwned>(bytes: &[u8]) -> Result<(T, usize), FramingError> {
    let Some((header, rest)) = bytes.split_first_chunk::<LENGTH_PREFIX_BYTES>() else {
        return Err(FramingError::Incomplete {
            needed: LENGTH_PREFIX_BYTES.saturating_sub(bytes.len()),
        });
    };
    let length = frame_length(*header)?;
    let Some((body, _)) = rest.split_at_checked(length) else {
        return Err(FramingError::Incomplete {
            needed: length.saturating_sub(rest.len()),
        });
    };
    let message = serde_json::from_slice(body).map_err(|error| json_error(&error))?;
    Ok((message, LENGTH_PREFIX_BYTES.saturating_add(length)))
}

/// Writes one frame to a stream and flushes it.
///
/// # Errors
///
/// Returns the encoding errors of [`encode_frame`] and [`FramingError::Stream`] when the
/// write fails.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::protocol::framing::write_frame;
/// use luigi_guest_agent::protocol::messages::HostMessage;
///
/// let mut buffer = Vec::new();
/// write_frame(&mut buffer, &HostMessage::Shutdown)?;
/// assert!(!buffer.is_empty());
/// # Ok::<(), luigi_guest_agent::protocol::framing::FramingError>(())
/// ```
pub fn write_frame<T: Serialize>(writer: &mut dyn Write, message: &T) -> Result<(), FramingError> {
    let frame = encode_frame(message)?;
    writer
        .write_all(&frame)
        .map_err(|error| stream_error(&error))?;
    writer.flush().map_err(|error| stream_error(&error))
}

fn read_bytes(
    reader: &mut dyn Read,
    count: usize,
    buffer: &mut Vec<u8>,
) -> Result<(), FramingError> {
    let limit = u64::try_from(count).unwrap_or(u64::MAX);
    reader
        .take(limit)
        .read_to_end(buffer)
        .map(|_| ())
        .map_err(|error| stream_error(&error))
}

/// Reads one frame from a stream. A clean end of stream before a frame returns `Ok(None)`.
///
/// # Errors
///
/// Returns [`FramingError::Incomplete`] when the stream ends inside a frame,
/// [`FramingError::TooLarge`] before allocating an oversized body, [`FramingError::Json`] for a
/// malformed body and [`FramingError::Stream`] when the read fails.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::protocol::framing::{read_frame, write_frame};
/// use luigi_guest_agent::protocol::messages::HostMessage;
///
/// let mut buffer = Vec::new();
/// write_frame(&mut buffer, &HostMessage::Shutdown)?;
/// let mut reader = buffer.as_slice();
/// assert_eq!(read_frame::<HostMessage>(&mut reader)?, Some(HostMessage::Shutdown));
/// assert_eq!(read_frame::<HostMessage>(&mut reader)?, None);
/// # Ok::<(), luigi_guest_agent::protocol::framing::FramingError>(())
/// ```
pub fn read_frame<T: DeserializeOwned>(reader: &mut dyn Read) -> Result<Option<T>, FramingError> {
    let mut header = Vec::with_capacity(LENGTH_PREFIX_BYTES);
    read_bytes(reader, LENGTH_PREFIX_BYTES, &mut header)?;
    if header.is_empty() {
        return Ok(None);
    }
    let Ok(prefix) = <[u8; LENGTH_PREFIX_BYTES]>::try_from(header.as_slice()) else {
        return Err(FramingError::Incomplete {
            needed: LENGTH_PREFIX_BYTES.saturating_sub(header.len()),
        });
    };
    let length = frame_length(prefix)?;
    let mut body = Vec::with_capacity(length);
    read_bytes(reader, length, &mut body)?;
    if body.len() < length {
        return Err(FramingError::Incomplete {
            needed: length.saturating_sub(body.len()),
        });
    }
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|error| json_error(&error))
}

#[cfg(test)]
mod tests {
    use std::io;

    use proptest::prelude::*;
    use serde::Serializer;

    use super::*;
    use crate::protocol::messages::{GuestMessage, HostMessage, RequestId};

    /// Serializes as unit when the flag is set and fails otherwise.
    struct Flaky(bool);

    impl Serialize for Flaky {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            if self.0 {
                serializer.serialize_unit()
            } else {
                Err(serde::ser::Error::custom("refused"))
            }
        }
    }

    struct FailingStream;

    impl Read for FailingStream {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("read failed"))
        }
    }

    struct FlushFailsStream;

    impl Write for FlushFailsStream {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("flush failed"))
        }
    }

    fn frame_bytes(length: u32, body: &[u8]) -> Vec<u8> {
        let mut bytes = length.to_be_bytes().to_vec();
        bytes.extend_from_slice(body);
        bytes
    }

    #[test]
    fn encode_frame_for_message_prefixes_big_endian_length() {
        let frame = encode_frame(&HostMessage::Shutdown).unwrap();
        let body = br#"{"type":"shutdown"}"#;
        assert_eq!(frame, frame_bytes(u32::try_from(body.len()).unwrap(), body));
    }

    #[test]
    fn encode_frame_with_unserializable_message_returns_encode_error() {
        let error = encode_frame(&Flaky(false)).unwrap_err();
        assert!(encode_frame(&Flaky(true)).is_ok());
        assert!(matches!(error, FramingError::Encode { .. }));
    }

    #[test]
    fn encode_frame_with_oversized_body_returns_too_large() {
        let message = GuestMessage::ProtocolError {
            message: "x".repeat(MAX_FRAME_BYTES),
        };
        let error = encode_frame(&message).unwrap_err();
        assert!(matches!(
            error,
            FramingError::TooLarge {
                limit: MAX_FRAME_BYTES,
                ..
            }
        ));
    }

    #[test]
    fn decode_frame_with_short_header_returns_incomplete() {
        let error = decode_frame::<HostMessage>(&[0]).unwrap_err();
        assert_eq!(error, FramingError::Incomplete { needed: 3 });
    }

    #[test]
    fn decode_frame_with_short_body_returns_incomplete() {
        let error = decode_frame::<HostMessage>(&frame_bytes(10, b"abc")).unwrap_err();
        assert_eq!(error, FramingError::Incomplete { needed: 7 });
    }

    #[test]
    fn decode_frame_with_oversized_length_returns_too_large() {
        let length = u32::try_from(MAX_FRAME_BYTES + 1).unwrap();
        let error = decode_frame::<HostMessage>(&frame_bytes(length, b"")).unwrap_err();
        assert_eq!(
            error,
            FramingError::TooLarge {
                length: MAX_FRAME_BYTES + 1,
                limit: MAX_FRAME_BYTES
            }
        );
    }

    #[test]
    fn decode_frame_with_invalid_json_returns_json_error() {
        let error = decode_frame::<HostMessage>(&frame_bytes(3, b"abc")).unwrap_err();
        assert!(matches!(error, FramingError::Json { .. }));
    }

    #[test]
    fn decode_frame_with_trailing_bytes_reports_only_the_frame_as_consumed() {
        let mut bytes = encode_frame(&HostMessage::Shutdown).unwrap();
        let frame_length = bytes.len();
        bytes.extend_from_slice(b"next");
        let (message, consumed) = decode_frame::<HostMessage>(&bytes).unwrap();
        assert_eq!(message, HostMessage::Shutdown);
        assert_eq!(consumed, frame_length);
    }

    #[test]
    fn write_frame_then_read_frame_returns_messages_then_none() {
        let mut buffer = Vec::new();
        let first = HostMessage::Cancel {
            request_id: RequestId::new(4),
        };
        write_frame(&mut buffer, &first).unwrap();
        write_frame(&mut buffer, &HostMessage::Shutdown).unwrap();
        let mut reader = buffer.as_slice();
        assert_eq!(read_frame::<HostMessage>(&mut reader).unwrap(), Some(first));
        assert_eq!(
            read_frame::<HostMessage>(&mut reader).unwrap(),
            Some(HostMessage::Shutdown)
        );
        assert_eq!(read_frame::<HostMessage>(&mut reader).unwrap(), None);
    }

    #[test]
    fn write_frame_with_failing_write_returns_stream_error() {
        let mut full: &mut [u8] = &mut [];
        let error = write_frame(&mut full, &HostMessage::Shutdown).unwrap_err();
        assert!(matches!(error, FramingError::Stream { .. }));
    }

    #[test]
    fn write_frame_with_failing_flush_returns_stream_error() {
        let error = write_frame(&mut FlushFailsStream, &HostMessage::Shutdown).unwrap_err();
        assert_eq!(
            error,
            FramingError::Stream {
                message: "flush failed".to_owned()
            }
        );
    }

    #[test]
    fn write_frame_with_oversized_message_returns_too_large_and_writes_nothing() {
        let mut buffer = Vec::new();
        let request = HostMessage::RunAction {
            request_id: RequestId::new(1),
            request: luigi_core::ports::execution_target::ActionRequest {
                action: luigi_core::scenarios::actions::ActionName::new("send_chat_turns").unwrap(),
                parameters: std::collections::BTreeMap::from([(
                    "text".to_owned(),
                    luigi_core::scenarios::manifest::ParameterValue::Text(
                        "y".repeat(MAX_FRAME_BYTES),
                    ),
                )]),
            },
        };
        let error = write_frame(&mut buffer, &request).unwrap_err();
        assert!(matches!(error, FramingError::TooLarge { .. }));
        assert_eq!(buffer.len(), 0);
    }

    #[test]
    fn read_frame_with_failing_stream_returns_stream_error() {
        let error = read_frame::<HostMessage>(&mut FailingStream).unwrap_err();
        assert_eq!(
            error,
            FramingError::Stream {
                message: "read failed".to_owned()
            }
        );
    }

    #[test]
    fn read_frame_with_partial_header_returns_incomplete() {
        let mut reader: &[u8] = &[0, 0];
        let error = read_frame::<HostMessage>(&mut reader).unwrap_err();
        assert_eq!(error, FramingError::Incomplete { needed: 2 });
    }

    #[test]
    fn read_frame_with_partial_body_returns_incomplete() {
        let bytes = frame_bytes(10, b"abc");
        let mut reader = bytes.as_slice();
        let error = read_frame::<HostMessage>(&mut reader).unwrap_err();
        assert_eq!(error, FramingError::Incomplete { needed: 7 });
    }

    #[test]
    fn read_frame_with_oversized_length_returns_too_large_without_reading_body() {
        let length = u32::try_from(MAX_FRAME_BYTES + 1).unwrap();
        let bytes = frame_bytes(length, b"");
        let mut reader = bytes.as_slice();
        let error = read_frame::<HostMessage>(&mut reader).unwrap_err();
        assert!(matches!(error, FramingError::TooLarge { .. }));
    }

    #[test]
    fn read_frame_with_invalid_json_returns_json_error() {
        let bytes = frame_bytes(3, b"abc");
        let mut reader = bytes.as_slice();
        let error = read_frame::<HostMessage>(&mut reader).unwrap_err();
        assert!(matches!(error, FramingError::Json { .. }));
    }

    #[test]
    fn read_frame_with_failing_body_read_returns_stream_error() {
        let header = frame_bytes(5, b"");
        let mut reader = header.as_slice().chain(FailingStream);
        let error = read_frame::<HostMessage>(&mut reader).unwrap_err();
        assert_eq!(
            error,
            FramingError::Stream {
                message: "read failed".to_owned()
            }
        );
    }

    proptest! {
        #[test]
        fn decode_frame_with_arbitrary_bytes_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
            let _ = decode_frame::<HostMessage>(&bytes);
            let _ = decode_frame::<GuestMessage>(&bytes);
        }

        #[test]
        fn frame_round_trip_for_guest_message_returns_same_message(
            sequence in any::<u32>(),
            content in prop::collection::vec(any::<u8>(), 0..2048),
        ) {
            let message = GuestMessage::EvidenceChunk {
                request_id: RequestId::new(9),
                sequence,
                kind: luigi_core::results::evidence::EvidenceKind::Log,
                content,
            };
            let frame = encode_frame(&message).unwrap();
            let (decoded, consumed): (GuestMessage, usize) = decode_frame(&frame).unwrap();
            prop_assert_eq!(decoded, message);
            prop_assert_eq!(consumed, frame.len());
        }
    }
}
