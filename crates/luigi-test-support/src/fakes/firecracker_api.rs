//! Fake Firecracker API server on a Unix socket for adapter unit tests.
//!
//! Each connection carries one HTTP/1.1 request and gets one reply, like the real API socket
//! with `Connection: close`. Requests are recorded, failures and delays can be scripted per
//! path prefix, and hooks run before the reply so a test can react (start a fake agent on
//! `InstanceStart`, write snapshot files on `/snapshot/create`).

use std::{
    io::{Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};

use serde_json::{Value, json};

/// The most bytes a request may have (headers and body).
const MAX_REQUEST_BYTES: usize = 1024 * 1024;

/// The most headers a request may have.
const MAX_HEADERS: usize = 32;

/// How long a client may stall before its connection is dropped.
const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// One request the fake received.
///
/// # Examples
///
/// ```
/// use luigi_test_support::fakes::firecracker_api::RecordedRequest;
///
/// let request = RecordedRequest {
///     method: "PUT".to_owned(),
///     path: "/actions".to_owned(),
///     body: None,
/// };
/// assert_eq!(request.path, "/actions");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedRequest {
    /// The HTTP method.
    pub method: String,
    /// The request path.
    pub path: String,
    /// The JSON body, when there was one and it parsed.
    pub body: Option<Value>,
}

type Hook = Arc<dyn Fn(&RecordedRequest) + Send + Sync>;

struct ScriptedFailure {
    prefix: String,
    status: u16,
    fault_message: String,
}

struct ScriptedDelay {
    prefix: String,
    delay: Duration,
}

struct Shared {
    stop: AtomicBool,
    requests: Mutex<Vec<RecordedRequest>>,
    failures: Mutex<Vec<ScriptedFailure>>,
    delays: Mutex<Vec<ScriptedDelay>>,
    hooks: Mutex<Vec<Hook>>,
    vm_config: Mutex<Value>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A fake Firecracker API server.
///
/// Replies: 204 for every method except GET, 200 with JSON for GET (`/vm/config` answers the
/// configured value, other paths `{}`), and a scripted status with
/// `{"fault_message": ...}` for failures.
///
/// # Examples
///
/// ```
/// use std::{io::{Read, Write}, os::unix::net::UnixStream};
/// use luigi_test_support::fakes::firecracker_api::FakeFirecrackerApi;
///
/// let socket = std::env::temp_dir().join(format!("lg{}-fi1.sock", std::process::id()));
/// let api = FakeFirecrackerApi::start(&socket)?;
/// let mut stream = UnixStream::connect(&socket)?;
/// stream.write_all(b"PUT /actions HTTP/1.1\r\nContent-Length: 0\r\n\r\n")?;
/// let mut reply = String::new();
/// stream.read_to_string(&mut reply)?;
/// assert!(reply.starts_with("HTTP/1.1 204"));
/// assert_eq!(api.requests().len(), 1);
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct FakeFirecrackerApi {
    socket_path: PathBuf,
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
}

impl FakeFirecrackerApi {
    /// Binds `socket_path` and serves requests on a background thread.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when the socket cannot be bound or the thread cannot start.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::fakes::firecracker_api::FakeFirecrackerApi;
    ///
    /// let socket = std::env::temp_dir().join(format!("lg{}-fi2.sock", std::process::id()));
    /// let api = FakeFirecrackerApi::start(&socket)?;
    /// assert!(api.requests().is_empty());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn start(socket_path: &Path) -> std::io::Result<Self> {
        let listener = UnixListener::bind(socket_path)?;
        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            requests: Mutex::new(Vec::new()),
            failures: Mutex::new(Vec::new()),
            delays: Mutex::new(Vec::new()),
            hooks: Mutex::new(Vec::new()),
            vm_config: Mutex::new(json!({ "network-interfaces": [] })),
        });
        let worker_shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("fake-firecracker-api".to_owned())
            .spawn(move || serve(&listener, &worker_shared))
            .map(|worker| Self {
                socket_path: socket_path.to_path_buf(),
                shared,
                worker: Some(worker),
            })
    }

    /// Every request received so far, in order.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::fakes::firecracker_api::FakeFirecrackerApi;
    ///
    /// let socket = std::env::temp_dir().join(format!("lg{}-fi3.sock", std::process::id()));
    /// assert!(FakeFirecrackerApi::start(&socket)?.requests().is_empty());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn requests(&self) -> Vec<RecordedRequest> {
        locked(&self.shared.requests).clone()
    }

    /// Makes requests whose path starts with `path_prefix` fail with `status` and
    /// `{"fault_message": fault_message}`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::fakes::firecracker_api::FakeFirecrackerApi;
    ///
    /// let socket = std::env::temp_dir().join(format!("lg{}-fi4.sock", std::process::id()));
    /// let api = FakeFirecrackerApi::start(&socket)?;
    /// api.fail_path("/drives", 400, "no such drive");
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn fail_path(&self, path_prefix: &str, status: u16, fault_message: &str) {
        locked(&self.shared.failures).push(ScriptedFailure {
            prefix: path_prefix.to_owned(),
            status,
            fault_message: fault_message.to_owned(),
        });
    }

    /// Delays the reply to requests whose path starts with `path_prefix`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use luigi_test_support::fakes::firecracker_api::FakeFirecrackerApi;
    ///
    /// let socket = std::env::temp_dir().join(format!("lg{}-fi5.sock", std::process::id()));
    /// let api = FakeFirecrackerApi::start(&socket)?;
    /// api.delay_path("/actions", Duration::from_millis(10));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn delay_path(&self, path_prefix: &str, delay: Duration) {
        locked(&self.shared.delays).push(ScriptedDelay {
            prefix: path_prefix.to_owned(),
            delay,
        });
    }

    /// Registers a hook that runs for every request after the reply is decided and before it
    /// is sent. The request is already recorded.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::fakes::firecracker_api::FakeFirecrackerApi;
    ///
    /// let socket = std::env::temp_dir().join(format!("lg{}-fi6.sock", std::process::id()));
    /// let api = FakeFirecrackerApi::start(&socket)?;
    /// api.on_request(Box::new(|request| assert!(!request.method.is_empty())));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn on_request(&self, hook: Box<dyn Fn(&RecordedRequest) + Send + Sync>) {
        locked(&self.shared.hooks).push(Arc::from(hook));
    }

    /// Sets the answer for `GET /vm/config`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::fakes::firecracker_api::FakeFirecrackerApi;
    ///
    /// let socket = std::env::temp_dir().join(format!("lg{}-fi7.sock", std::process::id()));
    /// let api = FakeFirecrackerApi::start(&socket)?;
    /// api.set_vm_config(serde_json::json!({ "network-interfaces": [{ "iface_id": "eth0" }] }));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn set_vm_config(&self, value: Value) {
        *locked(&self.shared.vm_config) = value;
    }
}

impl Drop for FakeFirecrackerApi {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        // Unblocks `accept`; the connection carries nothing.
        let _unblock = UnixStream::connect(&self.socket_path);
        let _joined = self.worker.take().map(JoinHandle::join);
        let _removed = std::fs::remove_file(&self.socket_path);
    }
}

fn serve(listener: &UnixListener, shared: &Shared) {
    for stream in listener.incoming().flatten() {
        if shared.stop.load(Ordering::SeqCst) {
            break;
        }
        let _outcome = handle_connection(stream, shared);
    }
}

fn invalid(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message.to_owned())
}

/// Reads one request: the head parsed by `httparse`, then `Content-Length` body bytes.
fn read_request(stream: &mut UnixStream) -> std::io::Result<RecordedRequest> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut parsed = httparse::Request::new(&mut headers);
        let status = parsed
            .parse(&buffer)
            .map_err(|error| invalid(&error.to_string()))?;
        if let httparse::Status::Complete(head_len) = status {
            let body_len = parsed
                .headers
                .iter()
                .find(|header| header.name.eq_ignore_ascii_case("content-length"))
                .and_then(|header| std::str::from_utf8(header.value).ok())
                .and_then(|text| text.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let total = head_len.saturating_add(body_len);
            if total > MAX_REQUEST_BYTES {
                return Err(invalid("request too large"));
            }
            if buffer.len() >= total {
                let body = buffer.get(head_len..total).unwrap_or_default();
                return Ok(RecordedRequest {
                    method: parsed.method.unwrap_or_default().to_owned(),
                    path: parsed.path.unwrap_or_default().to_owned(),
                    body: serde_json::from_slice(body).ok(),
                });
            }
        }
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        buffer.extend_from_slice(chunk.get(..read).unwrap_or_default());
    }
}

const fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        _ => "Error",
    }
}

fn decide_reply(request: &RecordedRequest, shared: &Shared) -> (u16, Option<Value>) {
    let failure = locked(&shared.failures)
        .iter()
        .find(|scripted| request.path.starts_with(&scripted.prefix))
        .map(|scripted| {
            (
                scripted.status,
                Some(json!({ "fault_message": scripted.fault_message })),
            )
        });
    failure.unwrap_or_else(|| match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/vm/config") => (200, Some(locked(&shared.vm_config).clone())),
        ("GET", _) => (200, Some(json!({}))),
        _ => (204, None),
    })
}

fn handle_connection(mut stream: UnixStream, shared: &Shared) -> std::io::Result<()> {
    // A failure here only means the read below fails sooner.
    let _timeout = stream.set_read_timeout(Some(READ_TIMEOUT));
    let request = read_request(&mut stream)?;
    locked(&shared.requests).push(request.clone());
    let (status, body) = decide_reply(&request, shared);
    let delay = locked(&shared.delays)
        .iter()
        .find(|scripted| request.path.starts_with(&scripted.prefix))
        .map(|scripted| scripted.delay);
    if let Some(pause) = delay {
        std::thread::sleep(pause);
    }
    let hooks: Vec<Hook> = locked(&shared.hooks).clone();
    for hook in hooks {
        hook(&request);
    }
    let payload = body.map_or_else(String::new, |value| value.to_string());
    let reply = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{payload}",
        reason(status),
        payload.len()
    );
    stream.write_all(reply.as_bytes())
}

#[cfg(test)]
mod tests {
    use std::{sync::atomic::AtomicU32, time::Instant};

    use super::*;

    static NEXT: AtomicU32 = AtomicU32::new(0);

    /// A unique socket path that is removed with the guard.
    struct SocketGuard(PathBuf);

    impl SocketGuard {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!(
                "lg{}-{}.sock",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::SeqCst)
            )))
        }
    }

    impl Drop for SocketGuard {
        fn drop(&mut self) {
            let _removed = std::fs::remove_file(&self.0);
        }
    }

    fn exchange(path: &Path, raw: &str) -> String {
        let mut stream = UnixStream::connect(path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(raw.as_bytes()).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).unwrap();
        reply
    }

    fn put(path: &Path, target: &str, body: &str) -> String {
        exchange(
            path,
            &format!(
                "PUT {target} HTTP/1.1\r\nContent-Type: application/json\r\n\
                 content-length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
    }

    fn get(path: &Path, target: &str) -> String {
        exchange(
            path,
            &format!("GET {target} HTTP/1.1\r\nAccept: */*\r\n\r\n"),
        )
    }

    #[test]
    fn put_with_json_body_replies_204_and_records_the_request() {
        let guard = SocketGuard::new();
        let api = FakeFirecrackerApi::start(&guard.0).unwrap();

        let reply = put(&guard.0, "/machine-config", r#"{"vcpu_count":1}"#);

        assert!(reply.starts_with("HTTP/1.1 204 No Content"));
        assert_eq!(
            api.requests(),
            [RecordedRequest {
                method: "PUT".to_owned(),
                path: "/machine-config".to_owned(),
                body: Some(json!({ "vcpu_count": 1 })),
            }]
        );
    }

    #[test]
    fn put_without_body_or_with_text_body_records_none() {
        let guard = SocketGuard::new();
        let api = FakeFirecrackerApi::start(&guard.0).unwrap();

        put(&guard.0, "/a", "");
        put(&guard.0, "/b", "not json");

        let bodies: Vec<Option<Value>> = api
            .requests()
            .into_iter()
            .map(|request| request.body)
            .collect();
        assert_eq!(bodies, [None, None]);
    }

    #[test]
    fn get_vm_config_defaults_to_an_empty_network_interface_list() {
        let guard = SocketGuard::new();
        let api = FakeFirecrackerApi::start(&guard.0).unwrap();

        let reply = get(&guard.0, "/vm/config");

        assert!(reply.starts_with("HTTP/1.1 200 OK"));
        assert!(reply.ends_with(r#"{"network-interfaces":[]}"#));
        assert_eq!(api.requests().len(), 1);
    }

    #[test]
    fn get_vm_config_after_set_vm_config_returns_the_value() {
        let guard = SocketGuard::new();
        let api = FakeFirecrackerApi::start(&guard.0).unwrap();
        api.set_vm_config(json!({ "network-interfaces": [{ "iface_id": "eth0" }] }));

        let reply = get(&guard.0, "/vm/config");

        assert!(reply.ends_with(r#"{"network-interfaces":[{"iface_id":"eth0"}]}"#));
    }

    #[test]
    fn get_other_path_replies_an_empty_object() {
        let guard = SocketGuard::new();
        let _api = FakeFirecrackerApi::start(&guard.0).unwrap();

        let reply = get(&guard.0, "/");

        assert!(reply.starts_with("HTTP/1.1 200 OK"));
        assert!(reply.ends_with("{}"));
    }

    #[test]
    fn fail_path_for_matching_prefix_replies_the_status_and_fault_message() {
        let guard = SocketGuard::new();
        let api = FakeFirecrackerApi::start(&guard.0).unwrap();
        api.fail_path("/snapshot", 400, "no snapshot");
        api.fail_path("/drives", 500, "disk broke");

        let failed = put(&guard.0, "/snapshot/load", "{}");
        let broken = put(&guard.0, "/drives/rootfs", "{}");
        let fine = put(&guard.0, "/actions", "{}");

        assert!(failed.starts_with("HTTP/1.1 400 Error"));
        assert!(failed.ends_with(r#"{"fault_message":"no snapshot"}"#));
        assert!(broken.starts_with("HTTP/1.1 500 Error"));
        assert!(fine.starts_with("HTTP/1.1 204"));
        assert_eq!(api.requests().len(), 3);
    }

    #[test]
    fn delay_path_for_matching_prefix_delays_only_that_reply() {
        let guard = SocketGuard::new();
        let api = FakeFirecrackerApi::start(&guard.0).unwrap();
        api.delay_path("/actions", Duration::from_millis(150));

        let started = Instant::now();
        put(&guard.0, "/actions", "{}");
        let delayed = started.elapsed();

        assert!(delayed >= Duration::from_millis(150));
        let other_started = Instant::now();
        put(&guard.0, "/drives/rootfs", "{}");
        assert!(other_started.elapsed() < Duration::from_millis(150));
    }

    #[test]
    fn on_request_hook_runs_before_the_reply_and_sees_the_recorded_request() {
        let guard = SocketGuard::new();
        let api = FakeFirecrackerApi::start(&guard.0).unwrap();
        let seen = Arc::new(AtomicU32::new(0));
        let hook_seen = Arc::clone(&seen);
        api.on_request(Box::new(move |request| {
            if request.path == "/actions" {
                hook_seen.fetch_add(1, Ordering::SeqCst);
            }
        }));

        put(&guard.0, "/other", "{}");
        put(&guard.0, "/actions", r#"{"action_type":"InstanceStart"}"#);

        assert_eq!(seen.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn request_with_body_split_across_writes_is_read_completely() {
        let guard = SocketGuard::new();
        let api = FakeFirecrackerApi::start(&guard.0).unwrap();
        let mut stream = UnixStream::connect(&guard.0).unwrap();
        stream.write_all(b"PUT /x HTTP/1.1\r\nContent-Le").unwrap();
        std::thread::sleep(Duration::from_millis(30));
        stream.write_all(b"ngth: 7\r\n\r\n{\"a\":").unwrap();
        std::thread::sleep(Duration::from_millis(30));
        stream.write_all(b"1}").unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).unwrap();

        assert!(reply.starts_with("HTTP/1.1 204"));
        assert_eq!(api.requests()[0].body, Some(json!({ "a": 1 })));
    }

    #[test]
    fn malformed_oversized_and_empty_requests_are_dropped_without_a_record() {
        let guard = SocketGuard::new();
        let api = FakeFirecrackerApi::start(&guard.0).unwrap();

        let garbage = exchange(&guard.0, "\u{1}\u{2}\u{3} nonsense\r\n\r\n");
        let huge = exchange(
            &guard.0,
            "PUT /x HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n",
        );
        let empty = exchange(&guard.0, "");
        let after = put(&guard.0, "/still-works", "{}");

        assert_eq!(
            (garbage.as_str(), huge.as_str(), empty.as_str()),
            ("", "", "")
        );
        assert!(after.starts_with("HTTP/1.1 204"));
        assert_eq!(api.requests().len(), 1);
    }

    #[test]
    fn non_numeric_content_length_is_treated_as_no_body() {
        let guard = SocketGuard::new();
        let api = FakeFirecrackerApi::start(&guard.0).unwrap();

        let reply = exchange(&guard.0, "PUT /x HTTP/1.1\r\nContent-Length: many\r\n\r\n");

        assert!(reply.starts_with("HTTP/1.1 204"));
        assert_eq!(api.requests()[0].body, None);
    }

    #[test]
    fn read_request_when_the_client_stalls_returns_a_timeout_error() {
        let (mut server, _client) = UnixStream::pair().unwrap();
        server
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();

        let error = read_request(&mut server).unwrap_err();

        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));
    }

    #[test]
    fn start_when_socket_path_is_unusable_returns_an_error() {
        let result = FakeFirecrackerApi::start(Path::new("/nonexistent-directory/api.sock"));

        assert!(result.is_err());
    }

    #[test]
    fn drop_stops_the_thread_and_removes_the_socket() {
        let guard = SocketGuard::new();
        let api = FakeFirecrackerApi::start(&guard.0).unwrap();
        assert!(guard.0.exists());

        drop(api);

        assert!(!guard.0.exists());
        assert!(UnixStream::connect(&guard.0).is_err());
    }
}
