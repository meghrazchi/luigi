//! Synchronous HTTP/1.1 client for the Firecracker API socket (httparse).
//!
//! One short connection per request (`Connection: close`). Responses are capped at
//! [`MAX_RESPONSE_BYTES`] and the fault message of a rejected request is escaped and truncated
//! before it can reach a log or an error message (ADR-0029, ADR-0054).

use std::{
    fmt::Write as _,
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use serde::Deserialize;

/// Largest response (head and body) the client accepts.
pub const MAX_RESPONSE_BYTES: usize = 65_536;
/// Longest fault message kept in an error, in characters.
const MAX_FAULT_CHARS: usize = 512;
/// Pause between connection attempts in [`FirecrackerApiClient::wait_until_ready`].
const READY_POLL_INTERVAL: Duration = Duration::from_millis(5);
/// Maximum number of response headers parsed.
const MAX_HEADERS: usize = 32;
/// Size of one socket read.
const READ_CHUNK_BYTES: usize = 4096;

/// Errors from the Firecracker API client.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::api_client::ApiError;
///
/// assert!(ApiError::TooLarge.to_string().contains("larger"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApiError {
    /// The API socket could not be connected to.
    #[error("cannot connect to the Firecracker API socket {path}: {message}")]
    Connect {
        /// Socket path.
        path: String,
        /// Operating system message.
        message: String,
    },
    /// Reading from or writing to the socket failed.
    #[error("Firecracker API socket I/O failed: {message}")]
    IoFailed {
        /// Operating system message.
        message: String,
    },
    /// The socket did not answer in time.
    #[error("Firecracker API socket {path} did not answer in time")]
    TimedOut {
        /// Socket path.
        path: String,
    },
    /// The response is not valid HTTP.
    #[error("malformed Firecracker API response: {message}")]
    Malformed {
        /// What is wrong with the response.
        message: String,
    },
    /// The response is larger than the cap.
    #[error("Firecracker API response is larger than the {MAX_RESPONSE_BYTES} byte cap")]
    TooLarge,
    /// Firecracker answered with a non-2xx status.
    #[error("Firecracker rejected {request_path} with status {status}: {fault_message}")]
    Rejected {
        /// Path of the rejected request.
        request_path: String,
        /// HTTP status.
        status: u16,
        /// Escaped, truncated fault message.
        fault_message: String,
    },
    /// The request could not be encoded.
    #[error("cannot encode the Firecracker API request: {message}")]
    Encode {
        /// What is wrong with the request.
        message: String,
    },
}

impl From<serde_json::Error> for ApiError {
    fn from(error: serde_json::Error) -> Self {
        Self::Encode {
            message: error.to_string(),
        }
    }
}

impl ApiError {
    /// Turns an I/O error into [`ApiError::IoFailed`].
    fn io_failed(error: &io::Error) -> Self {
        Self::IoFailed {
            message: error.to_string(),
        }
    }

    /// Turns a read error into a timeout (with the socket path) or [`ApiError::IoFailed`].
    fn read(path: &Path, error: &io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Self::TimedOut {
                path: path.display().to_string(),
            },
            _ => Self::io_failed(error),
        }
    }

    /// Names the failing request path in errors that do not carry it yet.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::firecracker::api_client::ApiError;
    ///
    /// let error = ApiError::IoFailed { message: "reset".to_owned() }.with_request_path("/vsock");
    /// assert!(error.to_string().contains("/vsock"));
    /// ```
    #[must_use]
    pub fn with_request_path(self, request_path: &str) -> Self {
        match self {
            Self::IoFailed { message } => Self::IoFailed {
                message: format!("{request_path}: {message}"),
            },
            Self::Malformed { message } => Self::Malformed {
                message: format!("{request_path}: {message}"),
            },
            Self::Encode { message } => Self::Encode {
                message: format!("{request_path}: {message}"),
            },
            other => other,
        }
    }
}

/// HTTP methods the Firecracker API needs.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::api_client::ApiMethod;
///
/// assert_eq!(ApiMethod::Patch.as_str(), "PATCH");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiMethod {
    /// `GET`.
    Get,
    /// `PUT`.
    Put,
    /// `PATCH`.
    Patch,
}

impl ApiMethod {
    /// The method token on the request line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
        }
    }
}

/// One request to the Firecracker API.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::api_client::{ApiMethod, ApiRequest};
///
/// let request = ApiRequest::json(ApiMethod::Put, "/actions", &serde_json::json!({})).unwrap();
/// assert_eq!(request.path, "/actions");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiRequest {
    /// HTTP method.
    pub method: ApiMethod,
    /// Request path, starting with `/`.
    pub path: String,
    /// JSON body, if any.
    pub body: Option<serde_json::Value>,
}

impl ApiRequest {
    /// Builds a request whose body is the JSON form of `body`.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Encode`] when `body` cannot be serialised.
    pub fn json<T: serde::Serialize>(
        method: ApiMethod,
        path: &str,
        body: &T,
    ) -> Result<Self, ApiError> {
        Ok(Self {
            method,
            path: path.to_owned(),
            body: Some(serde_json::to_value(body)?),
        })
    }
}

/// A complete response from the API.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::api_client::parse_response;
///
/// let response = parse_response(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap().unwrap();
/// assert_eq!(response.status, 204);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiResponse {
    /// HTTP status.
    pub status: u16,
    /// Response body.
    pub body: Vec<u8>,
}

/// Encodes a request as HTTP/1.1 bytes.
///
/// # Errors
///
/// Returns [`ApiError::Encode`] when the path is empty, does not start with `/` or contains
/// whitespace or control characters, or when the body cannot be serialised.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::api_client::{encode_request, ApiMethod, ApiRequest};
///
/// let request = ApiRequest { method: ApiMethod::Get, path: "/".to_owned(), body: None };
/// let bytes = encode_request(&request).unwrap();
/// assert!(bytes.starts_with(b"GET / HTTP/1.1\r\n"));
/// ```
pub fn encode_request(request: &ApiRequest) -> Result<Vec<u8>, ApiError> {
    let valid_path =
        request.path.starts_with('/') && request.path.bytes().all(|byte| byte.is_ascii_graphic());
    if !valid_path {
        return Err(ApiError::Encode {
            message: format!("invalid request path {:?}", request.path),
        });
    }
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\n",
        request.method.as_str(),
        request.path
    );
    let body = request
        .body
        .as_ref()
        .map_or_else(Vec::new, |value| value.to_string().into_bytes());
    if request.body.is_some() {
        let _ = write!(
            head,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
    }
    head.push_str("Connection: close\r\n\r\n");
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(&body);
    Ok(bytes)
}

/// Reads one chunk, retrying reads that a signal interrupted (`EINTR`).
///
/// A signal (for example from reaping a child process) can interrupt a blocking read before
/// any byte arrives. That is not a socket failure, so the read is tried again; the socket's read
/// timeout still bounds each attempt.
fn read_retrying_interrupts(source: &mut impl Read, chunk: &mut [u8]) -> io::Result<usize> {
    loop {
        match source.read(chunk) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// Parses a response from the bytes read so far.
///
/// Returns `Ok(None)` while the head or the announced body is incomplete. Without a
/// `Content-Length` header the body is empty.
///
/// # Errors
///
/// Returns [`ApiError::Malformed`] for invalid HTTP or an invalid `Content-Length`, and
/// [`ApiError::TooLarge`] when the announced body exceeds [`MAX_RESPONSE_BYTES`].
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::api_client::parse_response;
///
/// assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Le").unwrap().is_none());
/// let done = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").unwrap();
/// assert_eq!(done.unwrap().body, b"{}");
/// ```
pub fn parse_response(bytes: &[u8]) -> Result<Option<ApiResponse>, ApiError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut response = httparse::Response::new(&mut headers);
    let head_length = match response.parse(bytes) {
        Ok(httparse::Status::Complete(length)) => length,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(error) => {
            return Err(ApiError::Malformed {
                message: error.to_string(),
            });
        }
    };
    let status = response.code.unwrap_or_default();
    let announced = response
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case("content-length"))
        .map(|header| {
            std::str::from_utf8(header.value)
                .ok()
                .and_then(|text| text.trim().parse::<usize>().ok())
                .ok_or_else(|| ApiError::Malformed {
                    message: "invalid Content-Length header".to_owned(),
                })
        })
        .transpose()?
        .unwrap_or_default();
    if announced > MAX_RESPONSE_BYTES {
        return Err(ApiError::TooLarge);
    }
    let rest = bytes.get(head_length..).unwrap_or_default();
    Ok(rest.get(..announced).map(|body| ApiResponse {
        status,
        body: body.to_vec(),
    }))
}

/// The JSON shape of a Firecracker error body.
#[derive(Deserialize)]
struct FaultBody {
    /// Human-readable fault.
    fault_message: String,
}

/// Escapes and truncates the fault message of a rejected request.
fn fault_message(body: &[u8]) -> String {
    let message = serde_json::from_slice::<FaultBody>(body)
        .map_or_else(|_| String::new(), |fault| fault.fault_message);
    message
        .chars()
        .take(MAX_FAULT_CHARS)
        .flat_map(char::escape_debug)
        .collect()
}

/// Client for one Firecracker API socket.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use luigi_sandbox::firecracker::api_client::FirecrackerApiClient;
///
/// let client = FirecrackerApiClient::new("/nonexistent/api.sock".into(), Duration::from_secs(1));
/// assert!(client.wait_until_ready(std::time::Instant::now()).is_err());
/// ```
#[derive(Debug, Clone)]
pub struct FirecrackerApiClient {
    /// Path of the API Unix socket.
    socket_path: PathBuf,
    /// Read and write timeout for one request.
    io_timeout: Duration,
}

impl FirecrackerApiClient {
    /// Creates a client for `socket_path`.
    #[must_use]
    pub const fn new(socket_path: PathBuf, io_timeout: Duration) -> Self {
        Self {
            socket_path,
            io_timeout,
        }
    }

    /// Sends one request on a fresh connection and returns the 2xx response.
    ///
    /// # Errors
    ///
    /// Returns an [`ApiError`] for connection, I/O, timeout, parse and size problems, and
    /// [`ApiError::Rejected`] for a non-2xx status.
    pub fn send(&self, request: &ApiRequest) -> Result<ApiResponse, ApiError> {
        let payload = encode_request(request)?;
        let mut stream = self.connect()?;
        stream
            .set_read_timeout(Some(self.io_timeout))
            .and_then(|()| stream.set_write_timeout(Some(self.io_timeout)))
            .and_then(|()| stream.write_all(&payload))
            .map_err(|error| ApiError::io_failed(&error))?;
        let response = self.read_response(&mut stream)?;
        if (200..300).contains(&response.status) {
            Ok(response)
        } else {
            Err(ApiError::Rejected {
                request_path: request.path.clone(),
                status: response.status,
                fault_message: fault_message(&response.body),
            })
        }
    }

    /// Sends the requests in order and stops at the first error.
    ///
    /// # Errors
    ///
    /// Returns the first [`ApiError`], with the failing request path in its message.
    pub fn send_all(&self, requests: &[ApiRequest]) -> Result<(), ApiError> {
        for request in requests {
            self.send(request)
                .map_err(|error| error.with_request_path(&request.path))?;
        }
        Ok(())
    }

    /// Polls every 5 ms until the socket accepts a connection.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::TimedOut`] when `deadline` passes first.
    pub fn wait_until_ready(&self, deadline: Instant) -> Result<(), ApiError> {
        loop {
            if UnixStream::connect(&self.socket_path).is_ok() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(ApiError::TimedOut {
                    path: self.socket_path.display().to_string(),
                });
            }
            thread::sleep(READY_POLL_INTERVAL);
        }
    }

    /// Opens a connection to the API socket.
    fn connect(&self) -> Result<UnixStream, ApiError> {
        UnixStream::connect(&self.socket_path).map_err(|error| ApiError::Connect {
            path: self.socket_path.display().to_string(),
            message: error.to_string(),
        })
    }

    /// Reads until a full response arrives, the cap is hit or the peer closes.
    fn read_response(&self, stream: &mut UnixStream) -> Result<ApiResponse, ApiError> {
        let mut received = Vec::new();
        let mut chunk = [0_u8; READ_CHUNK_BYTES];
        loop {
            let count = read_retrying_interrupts(stream, &mut chunk)
                .map_err(|error| ApiError::read(&self.socket_path, &error))?;
            received.extend_from_slice(chunk.get(..count).unwrap_or_default());
            if received.len() > MAX_RESPONSE_BYTES {
                return Err(ApiError::TooLarge);
            }
            if let Some(response) = parse_response(&received)? {
                return Ok(response);
            }
            if count == 0 {
                return Err(ApiError::Malformed {
                    message: "connection closed before a complete response".to_owned(),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{os::unix::net::UnixListener, thread::JoinHandle};

    use super::*;

    const OK_EMPTY: &[u8] = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";

    /// Serves each scripted reply to one connection, in order.
    fn serve(socket: &Path, replies: Vec<Vec<Vec<u8>>>, pause: Duration) -> JoinHandle<()> {
        let listener = UnixListener::bind(socket).unwrap();
        thread::spawn(move || {
            for parts in replies {
                let (mut stream, _) = listener.accept().unwrap();
                let mut sink = [0_u8; 4096];
                let _ = stream.read(&mut sink);
                for part in parts {
                    let _ = stream.write_all(&part);
                    let _ = stream.flush();
                    thread::sleep(pause);
                }
            }
        })
    }

    fn client(socket: &Path, timeout: Duration) -> FirecrackerApiClient {
        FirecrackerApiClient::new(socket.to_path_buf(), timeout)
    }

    fn get(path: &str) -> ApiRequest {
        ApiRequest {
            method: ApiMethod::Get,
            path: path.to_owned(),
            body: None,
        }
    }

    #[test]
    fn encode_request_with_body_sets_length_and_content_type() {
        let request = ApiRequest {
            method: ApiMethod::Put,
            path: "/vsock".to_owned(),
            body: Some(serde_json::json!({"a": 1})),
        };
        let text = String::from_utf8(encode_request(&request).unwrap()).unwrap();
        assert!(text.starts_with("PUT /vsock HTTP/1.1\r\nHost: localhost\r\n"));
        assert!(text.contains("Content-Type: application/json\r\nContent-Length: 7\r\n"));
        assert!(text.ends_with("Connection: close\r\n\r\n{\"a\":1}"));
    }

    #[test]
    fn encode_request_without_body_omits_content_headers() {
        let text = String::from_utf8(encode_request(&get("/")).unwrap()).unwrap();
        assert!(!text.contains("Content-"));
        assert!(text.contains("Accept: application/json"));
    }

    #[test]
    fn encode_request_bad_path_is_rejected() {
        for path in ["", "vm", "/a b", "/a\r\nX: y"] {
            assert!(matches!(
                encode_request(&get(path)),
                Err(ApiError::Encode { .. })
            ));
        }
    }

    #[test]
    fn method_tokens_match_http() {
        assert_eq!(ApiMethod::Get.as_str(), "GET");
        assert_eq!(ApiMethod::Put.as_str(), "PUT");
        assert_eq!(ApiMethod::Patch.as_str(), "PATCH");
    }

    struct FailingBody;

    impl serde::Serialize for FailingBody {
        fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("refused"))
        }
    }

    #[test]
    fn request_json_unserialisable_body_is_encode_error() {
        let error = ApiRequest::json(ApiMethod::Put, "/x", &FailingBody).unwrap_err();
        assert!(matches!(error, ApiError::Encode { message } if message.contains("refused")));
    }

    #[test]
    fn request_json_valid_body_is_kept() {
        let request = ApiRequest::json(ApiMethod::Patch, "/vm", &serde_json::json!(1)).unwrap();
        assert_eq!(request.body, Some(serde_json::json!(1)));
    }

    #[test]
    fn with_request_path_prefixes_message_errors_only() {
        let io = ApiError::IoFailed {
            message: "m".to_owned(),
        }
        .with_request_path("/p");
        assert_eq!(
            io,
            ApiError::IoFailed {
                message: "/p: m".to_owned()
            }
        );
        let malformed = ApiError::Malformed {
            message: "m".to_owned(),
        }
        .with_request_path("/p");
        assert_eq!(
            malformed,
            ApiError::Malformed {
                message: "/p: m".to_owned()
            }
        );
        let encode = ApiError::Encode {
            message: "m".to_owned(),
        }
        .with_request_path("/p");
        assert_eq!(
            encode,
            ApiError::Encode {
                message: "/p: m".to_owned()
            }
        );
        assert_eq!(
            ApiError::TooLarge.with_request_path("/p"),
            ApiError::TooLarge
        );
    }

    /// Reader that fails with `Interrupted` a set number of times, then yields its bytes.
    struct InterruptedReader {
        interruptions_left: usize,
        bytes: &'static [u8],
    }

    impl Read for InterruptedReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.interruptions_left > 0 {
                self.interruptions_left = self.interruptions_left.saturating_sub(1);
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            let count = self.bytes.len().min(buffer.len());
            buffer[..count].copy_from_slice(&self.bytes[..count]);
            Ok(count)
        }
    }

    #[test]
    fn read_retrying_interrupts_when_a_signal_interrupts_reads_returns_the_bytes() {
        let mut reader = InterruptedReader {
            interruptions_left: 3,
            bytes: b"HTTP",
        };
        let mut chunk = [0_u8; 8];

        let count = read_retrying_interrupts(&mut reader, &mut chunk).unwrap();

        assert_eq!(&chunk[..count], b"HTTP");
        assert_eq!(reader.interruptions_left, 0);
    }

    #[test]
    fn read_retrying_interrupts_when_the_read_fails_otherwise_returns_the_error() {
        let mut source = FailingReader;
        let mut chunk = [0_u8; 8];

        let error = read_retrying_interrupts(&mut source, &mut chunk).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    /// Reader that always fails with a reset connection.
    struct FailingReader;

    impl Read for FailingReader {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::ConnectionReset))
        }
    }

    #[test]
    fn read_error_kinds_map_to_timeout_or_io() {
        let path = Path::new("/s");
        for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut] {
            assert!(matches!(
                ApiError::read(path, &io::Error::from(kind)),
                ApiError::TimedOut { .. }
            ));
        }
        let reset = io::Error::from(io::ErrorKind::ConnectionReset);
        assert!(matches!(
            ApiError::read(path, &reset),
            ApiError::IoFailed { .. }
        ));
    }

    #[test]
    fn parse_response_incomplete_head_or_body_is_none() {
        assert_eq!(parse_response(b"HTTP/1.1 200").unwrap(), None);
        let partial = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab";
        assert_eq!(parse_response(partial).unwrap(), None);
    }

    #[test]
    fn parse_response_complete_body_is_returned_without_extra_bytes() {
        let full = b"HTTP/1.1 400 Bad\r\ncontent-length: 2\r\n\r\n{}EXTRA";
        let response = parse_response(full).unwrap().unwrap();
        assert_eq!(
            response,
            ApiResponse {
                status: 400,
                body: b"{}".to_vec()
            }
        );
    }

    #[test]
    fn parse_response_without_length_has_empty_body() {
        let response = parse_response(b"HTTP/1.1 200 OK\r\n\r\n").unwrap().unwrap();
        assert_eq!(response.body, Vec::<u8>::new());
    }

    #[test]
    fn parse_response_invalid_input_is_malformed() {
        assert!(matches!(
            parse_response(b"garbage\r\n\r\n"),
            Err(ApiError::Malformed { .. })
        ));
        assert!(matches!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n"),
            Err(ApiError::Malformed { .. })
        ));
        assert!(matches!(
            parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: \xff\r\n\r\n"),
            Err(ApiError::Malformed { .. })
        ));
    }

    #[test]
    fn parse_response_announced_oversize_is_too_large() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 70000\r\n\r\n";
        assert_eq!(parse_response(head), Err(ApiError::TooLarge));
    }

    #[test]
    fn fault_message_is_escaped_and_truncated() {
        let long = "a".repeat(600);
        let body = serde_json::json!({ "fault_message": format!("x\n{long}") }).to_string();
        let message = fault_message(body.as_bytes());
        assert!(message.starts_with("x\\n"));
        assert_eq!(message.chars().count(), 512 + 1);
        assert_eq!(fault_message(b"not json"), "");
    }

    #[test]
    fn send_success_returns_response() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let server = serve(&socket, vec![vec![OK_EMPTY.to_vec()]], Duration::ZERO);
        let response = client(&socket, Duration::from_secs(5))
            .send(&get("/"))
            .unwrap();
        assert_eq!(response.status, 204);
        server.join().unwrap();
    }

    #[test]
    fn send_rejected_carries_fault_message() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let body = r#"{"fault_message":"bad\tconfig"}"#;
        let reply = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let server = serve(&socket, vec![vec![reply.into_bytes()]], Duration::ZERO);
        let error = client(&socket, Duration::from_secs(5))
            .send(&get("/vm"))
            .unwrap_err();
        assert_eq!(
            error,
            ApiError::Rejected {
                request_path: "/vm".to_owned(),
                status: 400,
                fault_message: "bad\\tconfig".to_owned(),
            }
        );
        server.join().unwrap();
    }

    #[test]
    fn send_partial_then_complete_response_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let parts = vec![
            b"HTTP/1.1 200 OK\r\nContent-Len".to_vec(),
            b"gth: 2\r\n\r\n{".to_vec(),
            b"}".to_vec(),
        ];
        let server = serve(&socket, vec![parts], Duration::from_millis(20));
        let response = client(&socket, Duration::from_secs(5))
            .send(&get("/"))
            .unwrap();
        assert_eq!(response.body, b"{}");
        server.join().unwrap();
    }

    #[test]
    fn send_oversized_head_is_too_large() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let mut flood = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
        flood.extend(std::iter::repeat_n(b'a', MAX_RESPONSE_BYTES));
        let server = serve(&socket, vec![vec![flood]], Duration::ZERO);
        let error = client(&socket, Duration::from_secs(5))
            .send(&get("/"))
            .unwrap_err();
        assert_eq!(error, ApiError::TooLarge);
        server.join().unwrap();
    }

    #[test]
    fn send_garbage_is_malformed() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let server = serve(
            &socket,
            vec![vec![b"nonsense\r\n\r\n".to_vec()]],
            Duration::ZERO,
        );
        let error = client(&socket, Duration::from_secs(5))
            .send(&get("/"))
            .unwrap_err();
        assert!(matches!(error, ApiError::Malformed { .. }));
        server.join().unwrap();
    }

    #[test]
    fn send_slow_server_times_out() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let server = serve(&socket, vec![vec![Vec::new()]], Duration::from_millis(400));
        let error = client(&socket, Duration::from_millis(50))
            .send(&get("/"))
            .unwrap_err();
        assert!(matches!(error, ApiError::TimedOut { .. }));
        server.join().unwrap();
    }

    #[test]
    fn send_close_without_response_is_malformed() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let server = serve(&socket, vec![Vec::new()], Duration::ZERO);
        let error = client(&socket, Duration::from_secs(5))
            .send(&get("/"))
            .unwrap_err();
        assert!(matches!(error, ApiError::Malformed { .. }));
        server.join().unwrap();
    }

    #[test]
    fn send_missing_socket_is_connect_error() {
        let dir = tempfile::tempdir().unwrap();
        let error = client(&dir.path().join("none.sock"), Duration::from_secs(1))
            .send(&get("/"))
            .unwrap_err();
        assert!(matches!(error, ApiError::Connect { .. }));
    }

    #[test]
    fn send_zero_timeout_is_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let _listener = UnixListener::bind(&socket).unwrap();
        let error = client(&socket, Duration::ZERO).send(&get("/")).unwrap_err();
        assert!(matches!(error, ApiError::IoFailed { .. }));
    }

    #[test]
    fn send_invalid_path_is_encode_error() {
        let error = client(Path::new("/none"), Duration::from_secs(1))
            .send(&get("bad"))
            .unwrap_err();
        assert!(matches!(error, ApiError::Encode { .. }));
    }

    #[test]
    fn send_all_stops_at_first_error_and_names_path() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let replies = vec![vec![OK_EMPTY.to_vec()], vec![b"nonsense\r\n\r\n".to_vec()]];
        let server = serve(&socket, replies, Duration::ZERO);
        let requests = [get("/one"), get("/two"), get("/three")];
        let error = client(&socket, Duration::from_secs(5))
            .send_all(&requests)
            .unwrap_err();
        assert!(matches!(error, ApiError::Malformed { message } if message.starts_with("/two")));
        server.join().unwrap();
    }

    #[test]
    fn send_all_all_succeed_is_ok() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let server = serve(
            &socket,
            vec![vec![OK_EMPTY.to_vec()], vec![OK_EMPTY.to_vec()]],
            Duration::ZERO,
        );
        let requests = [get("/one"), get("/two")];
        client(&socket, Duration::from_secs(5))
            .send_all(&requests)
            .unwrap();
        server.join().unwrap();
    }

    #[test]
    fn wait_until_ready_socket_created_late_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("late.sock");
        let late = socket.clone();
        let creator = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            UnixListener::bind(late).unwrap()
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        client(&socket, Duration::from_secs(1))
            .wait_until_ready(deadline)
            .unwrap();
        let _listener = creator.join().unwrap();
    }

    #[test]
    fn wait_until_ready_socket_never_created_times_out() {
        let dir = tempfile::tempdir().unwrap();
        let deadline = Instant::now() + Duration::from_millis(30);
        let error = client(&dir.path().join("never.sock"), Duration::from_secs(1))
            .wait_until_ready(deadline)
            .unwrap_err();
        assert!(matches!(error, ApiError::TimedOut { .. }));
    }
}
