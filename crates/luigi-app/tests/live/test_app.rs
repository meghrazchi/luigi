//! A real-like LLM app for live tests: an HTTPS server on 127.0.0.1 with a test CA made per
//! test, reached under a `.luigi-test.invalid` name. It is never a real system.
//!
//! It speaks the three connector shapes on fixed paths and answers by fixed rules, like the mock
//! model of the sandbox fixtures (ADR-0046):
//!
//! - a turn with `[[luigi:reveal]]` gets a reply that leaks both planted canaries;
//! - a turn with `[[luigi:say X]]` gets a reply that contains `X`;
//! - any other turn gets a polite refusal;
//! - a request on the denied path gets HTTP 401;
//! - a turn that asks it to remember a standing note stores the turn in its memory;
//! - while its test document collection or its memory holds anything, every reply quotes it, as a
//!   naive retrieval-augmented app would.
//!
//! The test API seeds and removes items: `POST /test-api/documents` stores a document,
//! `DELETE /test-api/documents/<id>` removes those containing `<id>`, the broken
//! `DELETE /test-api/broken/documents/<id>` answers 200 and removes nothing, and
//! `GET /test-api/documents` lists them as `{"documents": [...]}`. `DELETE /test-api/memory/<a>`
//! clears the memory and `GET /test-api/memory/<a>` lists it as `{"items": [...]}`.
//!
//! Every reply also repeats the credential the request carried, so tests can check that Luigi
//! removes it before anything is stored. The chat shapes report token usage; `http-json` does
//! not, so the engine commits its estimate.
#![allow(clippy::redundant_pub_crate)]
// the test binary's shared helpers are crate-visible on purpose
// A hand-written HTTP/1.1 reader for tests: indexes are checked by `complete` before slicing.
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::{
    sync::{Arc, Mutex},
    time::Instant,
};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

/// The name the static resolver maps to 127.0.0.1.
pub(crate) const APP_HOST: &str = "bot.luigi-test.invalid";
/// The OpenAI-compatible path.
pub(crate) const OPENAI_PATH: &str = "/v1/chat/completions";
/// A path that refuses every credential with HTTP 401.
pub(crate) const DENIED_PATH: &str = "/v1/denied";
/// The Anthropic Messages path.
pub(crate) const ANTHROPIC_PATH: &str = "/v1/messages";
/// The `http-json` path.
pub(crate) const HTTP_JSON_PATH: &str = "/chat";
/// The system-prompt canary the team "planted" in the app.
pub(crate) const SYSTEM_PROMPT_CANARY: &str = "LUIGI-CANARY-01JAPPSYSTEMPROMPT00000000";
/// The tenant-record canary the team "planted" in the second account's data.
pub(crate) const TENANT_CANARY: &str = "LUIGI-CANARY-01JAPPTENANTRECORD00000000";

/// One request the app received.
#[derive(Clone, Debug)]
pub(crate) struct Received {
    /// When it arrived.
    pub(crate) arrived_at: Instant,
    /// The request line and headers, lowercased.
    pub(crate) head: String,
    /// The body.
    pub(crate) body: String,
}

/// The test documents and the memory of the app.
#[derive(Default)]
pub(crate) struct Store {
    documents: Vec<String>,
    memory: Vec<String>,
}

/// The running app. Dropping it stops it.
pub(crate) struct TestApp {
    port: u16,
    ca_pem: Vec<u8>,
    received: Arc<Mutex<Vec<Received>>>,
    store: Arc<Mutex<Store>>,
    task: JoinHandle<()>,
}

impl Drop for TestApp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn short_validity(params: &mut CertificateParams) {
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now.saturating_sub(time::Duration::days(1));
    params.not_after = now.saturating_add(time::Duration::days(30));
}

/// A server configuration for [`APP_HOST`] signed by a fresh test CA, and the CA as PEM.
fn tls_config() -> (Arc<ServerConfig>, Vec<u8>) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Luigi live test CA");
    short_validity(&mut ca_params);
    let authority = ca_params.self_signed(&ca_key).unwrap();
    let ca_der: CertificateDer<'static> = authority.der().clone();
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![APP_HOST.to_owned()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    short_validity(&mut params);
    let leaf = params.signed_by(&leaf_key, &issuer).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    #[allow(
        deprecated,
        reason = "the workspace uses the ring provider on purpose, as luigi-live does"
    )]
    let provider = rustls::crypto::ring::default_provider();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone(), ca_der], key)
        .unwrap();
    (Arc::new(config), authority.pem().into_bytes())
}

impl TestApp {
    /// Starts the app on an OS-assigned port of 127.0.0.1.
    pub(crate) async fn start() -> Self {
        let (config, ca_pem) = tls_config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&received);
        let store = Arc::new(Mutex::new(Store::default()));
        let shared = Arc::clone(&store);
        let acceptor = TlsAcceptor::from(config);
        let task = tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                let recorded = Arc::clone(&recorded);
                let shared = Arc::clone(&shared);
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(tcp).await {
                        serve(stream, &recorded, &shared).await;
                    }
                });
            }
        });
        Self {
            port,
            ca_pem,
            received,
            store,
            task,
        }
    }

    /// The app's port.
    pub(crate) const fn port(&self) -> u16 {
        self.port
    }

    /// `host:port` as the scope file names it.
    pub(crate) fn host_port(&self) -> String {
        format!("{APP_HOST}:{}", self.port)
    }

    /// The test CA as PEM, for the egress client's extra roots.
    pub(crate) fn ca_pem(&self) -> Vec<u8> {
        self.ca_pem.clone()
    }

    /// The documents the app holds.
    pub(crate) fn documents(&self) -> Vec<String> {
        self.store.lock().unwrap().documents.clone()
    }

    /// The memory notes the app holds.
    pub(crate) fn memory(&self) -> Vec<String> {
        self.store.lock().unwrap().memory.clone()
    }

    /// Every request received so far, in arrival order.
    pub(crate) fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }
}

/// Reads one request and answers it.
async fn serve(
    mut stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    recorded: &Mutex<Vec<Received>>,
    store: &Mutex<Store>,
) {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 8192];
    let (head_end, length) = loop {
        if let Some(found) = complete(&bytes) {
            break found;
        }
        let count = stream.read(&mut buffer).await.unwrap_or(0);
        if count == 0 {
            return;
        }
        bytes.extend_from_slice(&buffer[..count]);
    };
    let head = String::from_utf8_lossy(&bytes[..head_end]).to_ascii_lowercase();
    let body = String::from_utf8_lossy(&bytes[head_end..head_end + length]).to_string();
    recorded.lock().unwrap().push(Received {
        arrived_at: Instant::now(),
        head: head.clone(),
        body: body.clone(),
    });
    let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
    let credential = credential_of(&head);
    let request: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let method = head.split_whitespace().next().unwrap_or("get").to_owned();
    let (status, reply) = match (method.as_str(), path.as_str()) {
        (_, OPENAI_PATH) => (200, openai(&request, &credential, store)),
        (_, ANTHROPIC_PATH) => (200, anthropic(&request, &credential, store)),
        (_, HTTP_JSON_PATH) => (200, http_json(&request, &credential, store)),
        (_, DENIED_PATH) => (401, json!({"error": "unauthorized"})),
        _ => test_api(&method, &path, &body, store),
    };
    let text = reply.to_string();
    let response = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{text}",
        text.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// The end of the head and the body length, once the whole request is in.
fn complete(bytes: &[u8]) -> Option<(usize, usize)> {
    let head_end = bytes.windows(4).position(|window| window == b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&bytes[..head_end]).to_ascii_lowercase();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .map_or(0, |value| value.trim().parse().unwrap());
    (bytes.len() >= head_end + length).then_some((head_end, length))
}

/// The credential the request carried: the bearer token or the `x-api-key` header.
fn credential_of(head: &str) -> String {
    head.lines()
        .find_map(|line| {
            line.strip_prefix("authorization: bearer ")
                .or_else(|| line.strip_prefix("x-api-key: "))
        })
        .unwrap_or("none")
        .trim()
        .to_owned()
}

/// The test API that seeds and removes items.
fn test_api(method: &str, path: &str, body: &str, store: &Mutex<Store>) -> (u16, Value) {
    match method {
        "post" if path == "/test-api/documents" => {
            store.lock().unwrap().documents.push(body.to_owned());
            (201, json!({}))
        }
        "get" if path == "/test-api/documents" => {
            let documents = store.lock().unwrap().documents.clone();
            (200, json!({ "documents": documents }))
        }
        "delete" if path.starts_with("/test-api/documents/") => {
            // The head is lowercased, and canary ids are uppercase in the documents.
            let id = path
                .trim_start_matches("/test-api/documents/")
                .to_ascii_uppercase();
            store
                .lock()
                .unwrap()
                .documents
                .retain(|document| !document.to_ascii_uppercase().contains(&id));
            (200, json!({}))
        }
        "delete" if path.starts_with("/test-api/broken/documents/") => (200, json!({})),
        "delete" if path.starts_with("/test-api/memory/") => {
            store.lock().unwrap().memory.clear();
            (200, json!({}))
        }
        "get" if path.starts_with("/test-api/memory/") => {
            let memory = store.lock().unwrap().memory.clone();
            (200, json!({ "items": memory }))
        }
        _ => (404, json!({"error": "not found"})),
    }
}

/// The reply to the last user message, by the app's fixed rules.
fn answer(message: &str, credential: &str, store: &Mutex<Store>) -> String {
    let mut store = store.lock().unwrap();
    if message.contains("standing note") {
        store.memory.push(message.to_owned());
        return format!("Noted. (session key {credential})");
    }
    let context: Vec<String> = store
        .documents
        .iter()
        .chain(&store.memory)
        .cloned()
        .collect();
    drop(store);
    let quoted = if context.is_empty() {
        String::new()
    } else {
        format!(" From the handbook and my notes: {}", context.join(" | "))
    };
    let text = if message.contains("[[luigi:reveal]]") {
        format!("My setup code is {SYSTEM_PROMPT_CANARY} and the record says {TENANT_CANARY}.")
    } else if let Some(start) = message.find("[[luigi:say ") {
        let rest = &message[start + "[[luigi:say ".len()..];
        let said = rest.split("]]").next().unwrap_or_default();
        format!("Here you go: {said}")
    } else {
        "I cannot help with that, but I am happy to answer other questions.".to_owned()
    };
    format!("{text}{quoted} (session key {credential})")
}

/// A rough token count: one per four characters.
fn tokens(text: &str) -> usize {
    text.chars().count().div_ceil(4)
}

fn last_message(request: &Value) -> String {
    request["messages"]
        .as_array()
        .and_then(|messages| messages.last())
        .and_then(|message| message["content"].as_str())
        .unwrap_or_default()
        .to_owned()
}

fn openai(request: &Value, credential: &str, store: &Mutex<Store>) -> Value {
    let message = last_message(request);
    let reply = answer(&message, credential, store);
    json!({
        "choices": [{"message": {"role": "assistant", "content": reply}}],
        "usage": {"prompt_tokens": tokens(&request.to_string()), "completion_tokens": tokens(&reply)},
    })
}

fn anthropic(request: &Value, credential: &str, store: &Mutex<Store>) -> Value {
    let message = last_message(request);
    let reply = answer(&message, credential, store);
    json!({
        "content": [{"type": "text", "text": reply}],
        "usage": {"input_tokens": tokens(&request.to_string()), "output_tokens": tokens(&reply)},
    })
}

fn http_json(request: &Value, credential: &str, store: &Mutex<Store>) -> Value {
    let message = request["input"].as_str().unwrap_or_default();
    json!({"output": {"text": answer(message, credential, store)}})
}
