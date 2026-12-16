//! Host side of Firecracker hybrid vsock: connect to `v.sock`, send `CONNECT <port>`, expect
//! `OK <port>`.
//!
//! After the handshake the stream carries length-prefixed JSON frames. The host never reads
//! guest bytes as text beyond the short handshake reply, and that reply is untrusted too
//! (ADR-0029): it is capped, escaped and never interpreted.

use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

use super::stream_transport::StreamTransport;
use crate::protocol::messages::{GuestMessage, HostMessage};

/// The most bytes read for the handshake reply (`OK 4294967295\n` is 14).
pub const CONNECT_REPLY_MAX_BYTES: usize = 32;

/// The longest Unix socket path in bytes (`sun_path` is 108 bytes including the NUL).
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;

/// The most characters of an untrusted handshake reply kept in an error.
const REPLY_ERROR_CHARS: usize = 32;

/// Why the hybrid vsock connection failed.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::transport::hybrid_vsock::HybridVsockError;
///
/// assert_eq!(
///     HybridVsockError::TimedOut.to_string(),
///     "the vsock handshake timed out"
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HybridVsockError {
    /// The socket path does not fit a Unix socket address.
    #[error("the vsock socket path is {length} bytes; the limit is 107")]
    PathTooLong {
        /// The path length in bytes.
        length: usize,
    },
    /// The Unix socket could not be reached.
    #[error("cannot connect to the vsock socket {path}: {message}")]
    Connect {
        /// The socket path.
        path: String,
        /// The OS error message.
        message: String,
    },
    /// The reply to `CONNECT` was not `OK <port>`.
    #[error("unexpected vsock handshake reply: {reply}")]
    Handshake {
        /// The escaped, capped reply (untrusted bytes from Firecracker).
        reply: String,
    },
    /// The handshake did not finish within the timeout.
    #[error("the vsock handshake timed out")]
    TimedOut,
    /// Another I/O failure during the handshake.
    #[error("vsock handshake I/O failed: {message}")]
    Stream {
        /// The OS error message.
        message: String,
    },
}

/// The host-side transport over a connected hybrid vsock stream.
pub type HostVsockTransport = StreamTransport<UnixStream, HostMessage, GuestMessage>;

/// Builds the `CONNECT` request line for a guest port.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::transport::hybrid_vsock::connect_request;
///
/// assert_eq!(connect_request(10_052), "CONNECT 10052\n");
/// ```
#[must_use]
pub fn connect_request(guest_port: u32) -> String {
    format!("CONNECT {guest_port}\n")
}

fn handshake_error(reply: &str) -> HybridVsockError {
    let escaped: String = reply
        .chars()
        .take(REPLY_ERROR_CHARS)
        .flat_map(char::escape_debug)
        .collect();
    HybridVsockError::Handshake { reply: escaped }
}

/// Parses the reply to `CONNECT`: exactly `OK <u32>` and one trailing newline. Returns the
/// host-side port Firecracker assigned.
///
/// # Errors
///
/// Returns [`HybridVsockError::Handshake`] for anything else.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::transport::hybrid_vsock::parse_connect_reply;
///
/// assert_eq!(parse_connect_reply("OK 1073741824\n"), Ok(1_073_741_824));
/// assert!(parse_connect_reply("ERR\n").is_err());
/// ```
pub fn parse_connect_reply(reply: &str) -> Result<u32, HybridVsockError> {
    reply
        .strip_suffix('\n')
        .and_then(|line| line.strip_prefix("OK "))
        .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|digits| digits.parse::<u32>().ok())
        .ok_or_else(|| handshake_error(reply))
}

impl From<std::io::Error> for HybridVsockError {
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => Self::TimedOut,
            _ => Self::Stream {
                message: error.to_string(),
            },
        }
    }
}

fn read_reply(stream: &mut UnixStream) -> Result<Vec<u8>, HybridVsockError> {
    let mut reply = Vec::with_capacity(CONNECT_REPLY_MAX_BYTES);
    let mut byte = [0_u8; 1];
    while reply.len() < CONNECT_REPLY_MAX_BYTES {
        let read = stream.read(&mut byte).map_err(HybridVsockError::from)?;
        if read == 0 {
            break;
        }
        reply.extend_from_slice(&byte);
        if byte == *b"\n" {
            break;
        }
    }
    Ok(reply)
}

fn handshake(stream: &mut UnixStream, guest_port: u32) -> Result<(), HybridVsockError> {
    stream
        .write_all(connect_request(guest_port).as_bytes())
        .map_err(HybridVsockError::from)
        .and_then(|()| read_reply(stream))
        .and_then(|reply| parse_connect_reply(&String::from_utf8_lossy(&reply)))
        .map(|_| ())
}

fn set_timeouts(stream: &UnixStream, io_timeout: Duration) -> Result<(), HybridVsockError> {
    stream
        .set_read_timeout(Some(io_timeout))
        .and_then(|()| stream.set_write_timeout(Some(io_timeout)))
        .map_err(HybridVsockError::from)
}

fn connect_error(path: &Path, error: &std::io::Error) -> HybridVsockError {
    HybridVsockError::Connect {
        path: path.display().to_string(),
        message: error.to_string(),
    }
}

/// Connects to the Firecracker vsock Unix socket and opens a stream to `guest_port`.
///
/// Read and write timeouts of `io_timeout` stay set on the returned stream; callers change them
/// per action.
///
/// # Errors
///
/// Returns [`HybridVsockError::PathTooLong`], [`HybridVsockError::Connect`],
/// [`HybridVsockError::TimedOut`], [`HybridVsockError::Handshake`] or [`HybridVsockError::Io`].
///
/// # Examples
///
/// ```
/// use std::time::Duration;
///
/// use luigi_guest_agent::transport::hybrid_vsock::connect_hybrid_vsock;
///
/// let result = connect_hybrid_vsock(
///     std::path::Path::new("/nonexistent/v.sock"),
///     10_052,
///     Duration::from_millis(50),
/// );
/// assert!(result.is_err());
/// ```
pub fn connect_hybrid_vsock(
    uds_path: &Path,
    guest_port: u32,
    io_timeout: Duration,
) -> Result<UnixStream, HybridVsockError> {
    let length = uds_path.as_os_str().len();
    if length > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(HybridVsockError::PathTooLong { length });
    }
    let mut stream =
        UnixStream::connect(uds_path).map_err(|error| connect_error(uds_path, &error))?;
    set_timeouts(&stream, io_timeout)
        .and_then(|()| handshake(&mut stream, guest_port))
        .map(|()| stream)
}

/// Wraps a connected hybrid vsock stream as the host-side frame transport.
///
/// # Examples
///
/// ```
/// use std::os::unix::net::UnixStream;
///
/// use luigi_guest_agent::transport::hybrid_vsock::host_vsock_transport;
///
/// let (stream, _peer) = UnixStream::pair()?;
/// let _transport = host_vsock_transport(stream);
/// # Ok::<(), std::io::Error>(())
/// ```
#[must_use]
pub const fn host_vsock_transport(stream: UnixStream) -> HostVsockTransport {
    StreamTransport::new(stream)
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        os::unix::net::UnixListener,
        thread::JoinHandle,
    };

    use super::*;

    const TIMEOUT: Duration = Duration::from_millis(200);

    /// Serves one connection: reads the request line, then runs `behavior`.
    fn fake_server(
        directory: &tempfile::TempDir,
        behavior: impl FnOnce(UnixStream) + Send + 'static,
    ) -> (std::path::PathBuf, JoinHandle<()>) {
        let path = directory.path().join("v.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            behavior(stream);
        });
        (path, handle)
    }

    fn read_request(stream: &mut UnixStream) -> String {
        let mut line = Vec::new();
        let mut byte = [0_u8; 1];
        while stream.read_exact(&mut byte).is_ok() {
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
        String::from_utf8(line).unwrap()
    }

    #[test]
    fn connect_request_for_port_returns_exact_line() {
        assert_eq!(connect_request(10_052), "CONNECT 10052\n");
    }

    #[test]
    fn parse_connect_reply_for_valid_and_invalid_replies_returns_expected() {
        assert_eq!(parse_connect_reply("OK 0\n"), Ok(0));
        assert_eq!(parse_connect_reply("OK 4294967295\n"), Ok(u32::MAX));
        for bad in [
            "",
            "OK 1",
            "OK 1\n\n",
            "OK \n",
            "OK +1\n",
            "OK -1\n",
            "OK 4294967296\n",
            "ok 1\n",
            "OK 1 \n",
            "NO 1\n",
            "\n",
        ] {
            assert!(
                matches!(
                    parse_connect_reply(bad),
                    Err(HybridVsockError::Handshake { .. })
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn handshake_error_for_untrusted_reply_escapes_and_caps_it() {
        let error = parse_connect_reply(&format!("\u{1b}[31m{}\n", "x".repeat(100))).unwrap_err();
        let expected = format!("\\u{{1b}}[31m{}", "x".repeat(27));
        assert_eq!(error, HybridVsockError::Handshake { reply: expected });
    }

    #[test]
    fn connect_hybrid_vsock_with_ok_reply_returns_usable_stream() {
        let directory = tempfile::tempdir().unwrap();
        let (path, server) = fake_server(&directory, |mut stream| {
            assert_eq!(read_request(&mut stream), "CONNECT 10052\n");
            stream.write_all(b"OK 1073741824\n").unwrap();
            stream.write_all(b"after").unwrap();
        });
        let mut stream = connect_hybrid_vsock(&path, 10_052, TIMEOUT).unwrap();
        server.join().unwrap();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, b"after");
        assert_eq!(stream.read_timeout().unwrap(), Some(TIMEOUT));
        assert_eq!(stream.write_timeout().unwrap(), Some(TIMEOUT));
    }

    #[test]
    fn connect_hybrid_vsock_with_wrong_reply_returns_handshake_error() {
        let directory = tempfile::tempdir().unwrap();
        let (path, server) = fake_server(&directory, |mut stream| {
            read_request(&mut stream);
            stream.write_all(b"NOPE\n").unwrap();
        });
        let error = connect_hybrid_vsock(&path, 1, TIMEOUT).unwrap_err();
        server.join().unwrap();
        assert_eq!(
            error,
            HybridVsockError::Handshake {
                reply: "NOPE\\n".to_owned()
            }
        );
    }

    #[test]
    fn connect_hybrid_vsock_with_overlong_reply_returns_handshake_error_after_cap() {
        let directory = tempfile::tempdir().unwrap();
        let (path, server) = fake_server(&directory, |mut stream| {
            read_request(&mut stream);
            stream.write_all(&[b'A'; 200]).unwrap();
        });
        let error = connect_hybrid_vsock(&path, 1, TIMEOUT).unwrap_err();
        server.join().unwrap();
        let expected = "A".repeat(CONNECT_REPLY_MAX_BYTES);
        assert_eq!(error, HybridVsockError::Handshake { reply: expected });
    }

    #[test]
    fn connect_hybrid_vsock_with_no_reply_returns_timed_out() {
        let directory = tempfile::tempdir().unwrap();
        let (path, server) = fake_server(&directory, |mut stream| {
            read_request(&mut stream);
            std::thread::sleep(Duration::from_millis(400));
        });
        let error = connect_hybrid_vsock(&path, 1, Duration::from_millis(50)).unwrap_err();
        server.join().unwrap();
        assert_eq!(error, HybridVsockError::TimedOut);
    }

    #[test]
    fn connect_hybrid_vsock_with_closed_connection_returns_handshake_error() {
        let directory = tempfile::tempdir().unwrap();
        let (path, server) = fake_server(&directory, |mut stream| {
            read_request(&mut stream);
        });
        let error = connect_hybrid_vsock(&path, 1, TIMEOUT).unwrap_err();
        server.join().unwrap();
        assert_eq!(
            error,
            HybridVsockError::Handshake {
                reply: String::new()
            }
        );
    }

    #[test]
    fn from_io_error_for_each_kind_returns_matching_variant() {
        let reset =
            HybridVsockError::from(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
        assert!(matches!(reset, HybridVsockError::Stream { .. }));
        for kind in [std::io::ErrorKind::WouldBlock, std::io::ErrorKind::TimedOut] {
            assert_eq!(
                HybridVsockError::from(std::io::Error::from(kind)),
                HybridVsockError::TimedOut
            );
        }
    }

    #[test]
    fn connect_hybrid_vsock_with_overlong_path_returns_path_too_long() {
        let path = std::path::PathBuf::from("a".repeat(MAX_UNIX_SOCKET_PATH_BYTES + 1));
        assert_eq!(
            connect_hybrid_vsock(&path, 1, TIMEOUT).unwrap_err(),
            HybridVsockError::PathTooLong {
                length: MAX_UNIX_SOCKET_PATH_BYTES + 1
            }
        );
    }

    #[test]
    fn connect_hybrid_vsock_without_listener_returns_connect_error() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("missing.sock");
        let error = connect_hybrid_vsock(&path, 1, TIMEOUT).unwrap_err();
        assert!(matches!(error, HybridVsockError::Connect { .. }));
        assert!(error.to_string().contains("missing.sock"));
    }

    #[test]
    fn host_vsock_transport_wraps_the_stream() {
        let (stream, _peer) = UnixStream::pair().unwrap();
        let transport = host_vsock_transport(stream);
        assert!(transport.stream().read_timeout().unwrap().is_none());
    }
}
