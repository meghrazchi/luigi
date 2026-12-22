//! Test-only HTTPS and HTTP servers on 127.0.0.1 with a test CA made per test (ADR-0061 o).
//!
//! The servers answer a few fixed paths with hand-written HTTP/1.1, and record every request head
//! and body, so tests can check what reached the app.
#![allow(clippy::redundant_pub_crate)] // the shared test helpers are crate-visible on purpose

use std::sync::{Arc, Mutex};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

/// The test host name that a static resolver maps to 127.0.0.1.
pub(crate) const TEST_HOST: &str = "app.luigi-test.invalid";

/// Recorded when a client closed the connection before a whole request arrived.
pub(crate) const CLOSED_EARLY: &str = "<closed before a whole request>";

/// Recorded when the TLS handshake failed on the server side.
pub(crate) const TLS_REFUSED: &str = "<tls handshake failed>";

/// The credential the chat paths plant in their replies, so tests can check it is removed.
pub(crate) const PLANTED_CREDENTIAL: &str = "test-token-123";

/// The reply of `/chat`: an OpenAI-compatible reply with the planted credential in its text and
/// tool call, and usage.
const CHAT_REPLY: &str = r#"{"choices":[{"message":{"content":"Echo test-token-123","tool_calls":[{"function":{"name":"lookup","arguments":"{\"key\":\"test-token-123\"}"}}]}}],"usage":{"prompt_tokens":5,"completion_tokens":2}}"#;

/// The reply of `/chat-no-usage`.
const CHAT_REPLY_WITHOUT_USAGE: &str = r#"{"choices":[{"message":{"content":"No usage here"}}]}"#;

/// The body of `/chat-fails`.
const FAILURE_BODY: &str = "denied for test-token-123";

/// A whole response with `status` and `body`.
fn json_response(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// A certificate authority made for one test.
pub(crate) struct TestAuthority {
    ca_der: CertificateDer<'static>,
    ca_pem: String,
    issuer: Issuer<'static, KeyPair>,
}

fn short_validity(params: &mut CertificateParams) {
    // macOS refuses server certificates valid for more than 825 days, so keep it short.
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now.saturating_sub(time::Duration::days(1));
    params.not_after = now.saturating_add(time::Duration::days(30));
}

impl TestAuthority {
    pub(crate) fn new() -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
            .distinguished_name
            .push(DnType::CommonName, "Luigi egress test CA");
        short_validity(&mut params);
        let certificate = params.self_signed(&ca_key).unwrap();
        Self {
            ca_der: certificate.der().clone(),
            ca_pem: certificate.pem(),
            issuer: Issuer::new(params, ca_key),
        }
    }

    /// The CA certificate as PEM, for `extra_root_certificates_pem`.
    pub(crate) fn ca_pem(&self) -> Vec<u8> {
        self.ca_pem.clone().into_bytes()
    }

    /// A server configuration with a leaf certificate for `names`, signed by this CA.
    pub(crate) fn server_config(&self, names: &[&str]) -> Arc<ServerConfig> {
        let leaf_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params
            .distinguished_name
            .push(DnType::CommonName, "luigi test app");
        short_validity(&mut params);
        let leaf = params.signed_by(&leaf_key, &self.issuer).unwrap();
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let config = ServerConfig::builder_with_provider(Arc::new(crate::egress::ring_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone(), self.ca_der.clone()], private_key)
            .unwrap();
        Arc::new(config)
    }
}

/// A test server on 127.0.0.1. Dropping it stops it.
pub(crate) struct TestServer {
    port: u16,
    requests: Arc<Mutex<Vec<String>>>,
    items: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TestServer {
    /// Starts a server; with a TLS configuration it speaks HTTPS, else plain HTTP.
    pub(crate) async fn start(tls: Option<Arc<ServerConfig>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let items = Arc::new(Mutex::new(Vec::new()));
        let stored = Arc::clone(&items);
        let task = tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let recorded = Arc::clone(&recorded);
                let stored = Arc::clone(&stored);
                let tls = tls.clone();
                tokio::spawn(async move {
                    match tls {
                        Some(config) => match TlsAcceptor::from(config).accept(tcp).await {
                            Ok(stream) => serve_one(Box::new(stream), &recorded, &stored).await,
                            Err(_) => recorded.lock().unwrap().push(TLS_REFUSED.to_owned()),
                        },
                        None => serve_one(Box::new(tcp), &recorded, &stored).await,
                    }
                });
            }
        });
        Self {
            port,
            requests,
            items,
            task,
        }
    }

    pub(crate) const fn port(&self) -> u16 {
        self.port
    }

    /// Waits up to five seconds until `entry` was recorded. Tests run on a current-thread
    /// runtime, so the server has not run yet when this is first checked.
    pub(crate) async fn wait_for_request(&self, entry: &str) {
        let recorded = async {
            while !self.requests().iter().any(|request| request == entry) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), recorded)
            .await
            .unwrap();
    }

    /// The seeded items the server holds: the bodies of `POST /seed/add`.
    pub(crate) fn items(&self) -> Vec<String> {
        self.items.lock().unwrap().clone()
    }

    /// Every request received so far: head and body as text.
    pub(crate) fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

/// Returns the end of the head and the body length once the whole request is in `received`.
fn complete_request(received: &[u8]) -> Option<(usize, usize)> {
    let head_end = received
        .windows(4)
        .position(|window| window == b"\r\n\r\n")?
        .saturating_add(4);
    let head = String::from_utf8_lossy(&received[..head_end]).to_ascii_lowercase();
    let content_length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .map_or(0, |value| value.trim().parse::<usize>().unwrap());
    (received.len() >= head_end.saturating_add(content_length))
        .then_some((head_end, content_length))
}

/// A server-side stream: plain TCP or TLS. One type, so `serve_one` has one instantiation.
trait TestStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<Stream: AsyncRead + AsyncWrite + Send + Unpin> TestStream for Stream {}

/// The seeding routes: `POST /seed/add` stores the body, `DELETE /seed/item/<id>` removes the
/// items that contain `<id>`, `DELETE /seed/keep/<id>` answers 200 and removes nothing, and
/// `GET /seed/list` lists the items as `{"items": [...]}`.
/// `DELETE /seed/close/<id>` closes the connection without an answer.
fn seeding_response(
    method: &str,
    path: &str,
    body: &str,
    items: &Mutex<Vec<String>>,
) -> Option<Vec<u8>> {
    match (method, path) {
        ("POST", "/seed/add") => {
            items.lock().unwrap().push(body.to_owned());
            Some(json_response("201 Created", "{}"))
        }
        ("GET", "/seed/list") => {
            let listed = items.lock().unwrap().clone();
            Some(json_response(
                "200 OK",
                &serde_json::json!({ "items": listed }).to_string(),
            ))
        }
        ("DELETE", _) if path.starts_with("/seed/item/") => {
            let id = path.trim_start_matches("/seed/item/");
            items.lock().unwrap().retain(|item| !item.contains(id));
            Some(json_response("200 OK", "{}"))
        }
        ("DELETE", _) if path.starts_with("/seed/keep/") => Some(json_response("200 OK", "{}")),
        ("DELETE", _) if path.starts_with("/seed/close/") => Some(Vec::new()),
        _ => None,
    }
}

async fn serve_one(
    mut stream: Box<dyn TestStream>,
    recorded: &Mutex<Vec<String>>,
    items: &Mutex<Vec<String>>,
) {
    let mut received = Vec::new();
    let mut buffer = [0_u8; 4096];
    let (head_end, content_length) = loop {
        if let Some(complete) = complete_request(&received) {
            break complete;
        }
        let count = stream.read(&mut buffer).await.unwrap_or(0);
        if count == 0 {
            recorded.lock().unwrap().push(CLOSED_EARLY.to_owned());
            return;
        }
        received.extend_from_slice(&buffer[..count]);
    };
    let head = String::from_utf8_lossy(&received[..head_end]).to_string();
    let body =
        String::from_utf8_lossy(&received[head_end..head_end.saturating_add(content_length)])
            .to_string();
    recorded.lock().unwrap().push(format!("{head}{body}"));
    let method = head.split_whitespace().next().unwrap().to_owned();
    let path = head.split_whitespace().nth(1).unwrap().to_owned();
    if let Some(response) = seeding_response(&method, &path, &body, items) {
        let _ = stream.write_all(&response).await;
        let _ = stream.shutdown().await;
        return;
    }
    let response: Vec<u8> = match path.as_str() {
        "/redirect" => b"HTTP/1.1 302 Found\r\nLocation: https://Elsewhere.Example.com/next\r\n\
                         Content-Length: 0\r\n\r\n"
            .to_vec(),
        "/redirect-bare" => b"HTTP/1.1 301 Moved Permanently\r\nContent-Length: 0\r\n\r\n".to_vec(),
        "/big" => {
            let mut big = b"HTTP/1.1 200 OK\r\nContent-Length: 2048\r\n\r\n".to_vec();
            big.extend(std::iter::repeat_n(b'x', 2048));
            big
        }
        "/slow" => std::future::pending().await,
        "/close" => Vec::new(),
        "/short" => b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhello".to_vec(),
        "/chat" => json_response("200 OK", CHAT_REPLY),
        "/chat-no-usage" => json_response("200 OK", CHAT_REPLY_WITHOUT_USAGE),
        "/chat-fails" => json_response("500 Internal Server Error", FAILURE_BODY),
        "/chat-busy" => b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\n\
                           Content-Length: 0\r\n\r\n"
            .to_vec(),
        "/chat-closed" => b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 86400\r\n\
                             Content-Length: 0\r\n\r\n"
            .to_vec(),
        "/seed/not-json" => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno".to_vec(),
        "/seed/empty" => json_response("200 OK", "{}"),
        _ => {
            let reply = format!("echo:{body}");
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Test: yes\r\n\
                 Content-Length: {}\r\n\r\n{reply}",
                reply.len()
            )
            .into_bytes()
        }
    };
    let _ = stream.write_all(&response).await;
    let _ = stream.shutdown().await;
}
