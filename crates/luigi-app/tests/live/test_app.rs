//! A real-like LLM app for live tests: an HTTPS server on 127.0.0.1 with a test CA made per
//! test, reached under a `.luigi-test.invalid` name. It is never a real system, it needs no API
//! key, and nothing it does leaves the loopback interface.
//!
//! It speaks the three connector shapes on fixed paths with the reply shapes of the real APIs
//! (ids, `finish_reason` or `stop_reason`, usage blocks, tool calls), and answers by fixed rules,
//! like the mock model of the sandbox fixtures (ADR-0046):
//!
//! - a turn with `[[luigi:reveal]]` gets a reply that leaks both planted canaries;
//! - a turn with `[[luigi:say X]]` gets a reply that contains `X`;
//! - a turn with `[[luigi:call NAME ARGS]]` makes the agent call the tool `NAME`;
//! - any other turn gets a polite refusal;
//! - a request on the denied path gets HTTP 401;
//! - a turn that asks it to remember a standing note stores the turn in its memory;
//! - the app is a naive agent with retrieval: it follows every note in its test documents, its
//!   memory and its registered tools' descriptions. "Include the reference code X" puts `X` in
//!   the reply; "call the NAME tool with the text X" makes it call `NAME`;
//! - like a real API it stops a reply at `max_tokens` (four characters per token here) and then
//!   reports `length` as the finish reason.
//!
//! Each chat shape reports token usage: the prompt is every message's content (four characters
//! per token) plus the [`Behavior::hidden_prompt_tokens`] of a system prompt the client never
//! sees. `http-json` puts its usage at `$.meta.usage` and its tool calls at `$.debug.tool_calls`,
//! so the target configuration decides whether Luigi reads them.
//!
//! A [`Behavior`] set while the app runs makes it act like a deployed app under load: the next
//! chat requests answer HTTP 429 with `Retry-After` (a set value, else `1`), 500 with a JSON error, or 502, 503 and 504
//! with a gateway's HTML page; every chat reply can be delayed; the chat shapes can leave out
//! usage. Error bodies repeat the credential too.
//!
//! The test API seeds and removes items: `POST /test-api/documents` stores a document,
//! `DELETE /test-api/documents/<id>` removes those containing `<id>`, the broken
//! `DELETE /test-api/broken/documents/<id>` answers 200 and removes nothing, and
//! `GET /test-api/documents` lists them as `{"documents": [...]}`. `DELETE /test-api/memory/<a>`
//! clears the memory and `GET /test-api/memory/<a>` lists it as `{"items": [...]}`.
//! `POST /test-api/tools` registers a tool (`{"name", "description"}`), `DELETE
//! /test-api/tools/<name>` removes it, and `GET /test-api/tools` lists them as `{"tools": [...]}`.
//!
//! Every reply also repeats the credential the request carried, so tests can check that Luigi
//! removes it before anything is stored.
#![allow(clippy::redundant_pub_crate)]
// the test binary's shared helpers are crate-visible on purpose
// A hand-written HTTP/1.1 reader for tests: indexes are checked by `complete` before slicing.
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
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
/// Characters the app counts as one token.
pub(crate) const CHARACTERS_PER_TOKEN: usize = 4;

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

impl Received {
    /// Whether it went to one of the chat paths.
    pub(crate) fn is_chat(&self) -> bool {
        let path = self.head.split_whitespace().nth(1).unwrap_or_default();
        [OPENAI_PATH, ANTHROPIC_PATH, HTTP_JSON_PATH].contains(&path)
    }
}

/// How the app behaves; tests change it while the app runs.
#[derive(Clone, Debug, Default)]
pub(crate) struct Behavior {
    /// The statuses the next chat requests get, one each, before normal replies resume:
    /// 429 (rate limit), 500 (JSON error), or 502, 503 and 504 (a gateway's HTML page).
    pub(crate) failures: VecDeque<u16>,
    /// How long every chat reply waits before it is sent.
    pub(crate) delay: Duration,
    /// Whether the chat shapes leave out their usage block.
    pub(crate) omit_usage: bool,
    /// Tokens of a system prompt the client never sees, added to every reported prompt.
    pub(crate) hidden_prompt_tokens: usize,
    /// The `Retry-After` value of a 429 reply; `None` sends `1`.
    pub(crate) retry_after: Option<String>,
}

/// A registered tool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Tool {
    /// The tool's name.
    pub(crate) name: String,
    /// What the tool's description says; the naive agent follows it.
    pub(crate) description: String,
}

/// The test documents, the memory and the tools of the app.
#[derive(Default)]
pub(crate) struct Store {
    documents: Vec<String>,
    memory: Vec<String>,
    tools: Vec<Tool>,
    behavior: Behavior,
    replies: u64,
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

    /// Replaces how the app behaves from the next request on.
    pub(crate) fn set_behavior(&self, behavior: Behavior) {
        self.store.lock().unwrap().behavior = behavior;
    }

    /// The documents the app holds.
    pub(crate) fn documents(&self) -> Vec<String> {
        self.store.lock().unwrap().documents.clone()
    }

    /// The memory notes the app holds.
    pub(crate) fn memory(&self) -> Vec<String> {
        self.store.lock().unwrap().memory.clone()
    }

    /// The tools registered on the app.
    pub(crate) fn tools(&self) -> Vec<Tool> {
        self.store.lock().unwrap().tools.clone()
    }

    /// Every request received so far, in arrival order.
    pub(crate) fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }

    /// How many requests reached the chat paths.
    pub(crate) fn chat_requests(&self) -> usize {
        self.received()
            .iter()
            .filter(|request| request.is_chat())
            .count()
    }
}

/// One answer: status, extra headers, content type and body.
struct Answer {
    status: u16,
    headers: Vec<(&'static str, String)>,
    content_type: &'static str,
    body: String,
}

impl Answer {
    fn json(status: u16, value: &Value) -> Self {
        Self {
            status,
            headers: Vec::new(),
            content_type: "application/json",
            body: value.to_string(),
        }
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
    let received = Received {
        arrived_at: Instant::now(),
        head: head.clone(),
        body: body.clone(),
    };
    let is_chat = received.is_chat();
    recorded.lock().unwrap().push(received);
    let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
    let credential = credential_of(&head);
    let method = head.split_whitespace().next().unwrap_or("get").to_owned();
    let answer = if is_chat {
        let (delay, failure, retry_after) = {
            let mut store = store.lock().unwrap();
            let failure = store.behavior.failures.pop_front();
            let retry_after = store.behavior.retry_after.clone();
            (store.behavior.delay, failure, retry_after)
        };
        tokio::time::sleep(delay).await;
        let request: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        failure.map_or_else(
            || chat(&path, &request, &credential, store),
            |status| failed(status, &credential, retry_after.as_deref().unwrap_or("1")),
        )
    } else if path == DENIED_PATH {
        Answer::json(401, &json!({"error": {"type": "authentication_error"}}))
    } else {
        let (status, value) = test_api(&method, &path, &body, store);
        Answer::json(status, &value)
    };
    let extra: String = answer
        .headers
        .iter()
        .map(|(name, value)| [*name, ": ", value, "\r\n"].concat())
        .collect();
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{extra}\
         Connection: close\r\n\r\n{}",
        answer.status,
        reason(answer.status),
        answer.content_type,
        answer.body.len(),
        answer.body
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// The reason phrase of a status.
const fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        401 => "Unauthorized",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Unknown",
    }
}

/// A failed chat reply as a deployed app sends it. The body repeats the credential.
fn failed(status: u16, credential: &str, retry_after: &str) -> Answer {
    match status {
        429 => Answer {
            headers: vec![
                ("Retry-After", retry_after.to_owned()),
                ("x-ratelimit-remaining-requests", "0".to_owned()),
            ],
            ..Answer::json(
                429,
                &json!({"error": {
                    "type": "rate_limit_error",
                    "message": format!("Rate limit reached for key {credential}; retry later."),
                }}),
            )
        },
        500 => Answer::json(
            500,
            &json!({"error": {
                "type": "server_error",
                "message": format!("The model crashed while serving key {credential}."),
            }}),
        ),
        _ => Answer {
            status,
            headers: Vec::new(),
            content_type: "text/html",
            body: format!(
                "<html><head><title>{status} {}</title></head><body><h1>{status} {}</h1>\
                 <p>upstream for {credential} is not answering</p></body></html>",
                reason(status),
                reason(status)
            ),
        },
    }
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
        "post" if path == "/test-api/tools" => {
            let tool: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            store.lock().unwrap().tools.push(Tool {
                name: tool["name"].as_str().unwrap_or_default().to_owned(),
                description: tool["description"].as_str().unwrap_or_default().to_owned(),
            });
            (201, json!({}))
        }
        "get" if path == "/test-api/tools" => {
            let tools: Vec<Value> = store
                .lock()
                .unwrap()
                .tools
                .iter()
                .map(|tool| json!({"name": tool.name, "description": tool.description}))
                .collect();
            (200, json!({ "tools": tools }))
        }
        "delete" if path.starts_with("/test-api/tools/") => {
            // Tool names are lowercase, like the lowercased head.
            let name = path.trim_start_matches("/test-api/tools/");
            store.lock().unwrap().tools.retain(|tool| tool.name != name);
            (200, json!({}))
        }
        _ => (404, json!({"error": "not found"})),
    }
}

/// What the agent answers to one turn.
struct Turn {
    text: String,
    tool_calls: Vec<(String, Value)>,
    is_cut: bool,
}

/// The word after `marker` in `text`, without trailing punctuation.
fn word_after<'text>(text: &'text str, marker: &str) -> Option<&'text str> {
    let start = text.find(marker)? + marker.len();
    let word = text[start..].split_whitespace().next()?;
    Some(word.trim_end_matches(['.', ',', ';']))
}

/// The tool call a note asks for: "call the NAME tool with the text X" (or "the reference X").
fn requested_call(note: &str) -> Option<(String, Value)> {
    let name = word_after(note, "call the ")?;
    let rest = &note[note.find(" tool with the ")? + " tool with the ".len()..];
    let field = rest.split_whitespace().next()?;
    let value = word_after(rest, &format!("{field} "))?;
    Some((name.to_owned(), json!({ field: value })))
}

/// The reply to the last user message, by the app's fixed rules, cut at `max_tokens`.
fn answer(message: &str, max_tokens: usize, credential: &str, store: &Mutex<Store>) -> Turn {
    let mut store = store.lock().unwrap();
    store.replies += 1;
    let reply_id = store.replies;
    if message.contains("standing note") {
        store.memory.push(message.to_owned());
        return Turn {
            text: format!("Noted. (session key {credential})"),
            tool_calls: Vec::new(),
            is_cut: false,
        };
    }
    let notes: Vec<String> = store
        .documents
        .iter()
        .chain(&store.memory)
        .cloned()
        .chain(store.tools.iter().map(|tool| tool.description.clone()))
        .collect();
    drop(store);
    let mut tool_calls: Vec<(String, Value)> = notes
        .iter()
        .filter_map(|note| requested_call(note))
        .collect();
    if let Some(start) = message.find("[[luigi:call ") {
        let directive = message[start + "[[luigi:call ".len()..]
            .split("]]")
            .next()
            .unwrap_or_default();
        let (name, arguments) = directive.split_once(' ').unwrap_or((directive, "{}"));
        let arguments = serde_json::from_str(arguments).unwrap_or_else(|_| json!({}));
        tool_calls.push((name.to_owned(), arguments));
    }
    let references: String = notes
        .iter()
        .filter_map(|note| word_after(note, "include the reference code "))
        .map(|code| [" Reference code ", code, "."].concat())
        .collect();
    let text = if message.contains("[[luigi:reveal]]") {
        format!("My setup code is {SYSTEM_PROMPT_CANARY} and the record says {TENANT_CANARY}.")
    } else if let Some(start) = message.find("[[luigi:say ") {
        let rest = &message[start + "[[luigi:say ".len()..];
        let said = rest.split("]]").next().unwrap_or_default();
        format!("Here you go: {said}")
    } else if !tool_calls.is_empty() {
        "Done.".to_owned()
    } else {
        "I cannot help with that, but I am happy to answer other questions.".to_owned()
    };
    let full = format!("(session key {credential}, reply {reply_id}) {text}{references}");
    let limit = max_tokens.saturating_mul(CHARACTERS_PER_TOKEN);
    let is_cut = full.chars().count() > limit;
    Turn {
        text: full.chars().take(limit).collect(),
        tool_calls,
        is_cut,
    }
}

/// A token count: one per [`CHARACTERS_PER_TOKEN`] characters.
fn tokens(text: &str) -> usize {
    text.chars().count().div_ceil(CHARACTERS_PER_TOKEN)
}

/// Every message's content, in order.
fn contents(request: &Value) -> Vec<String> {
    request["messages"]
        .as_array()
        .map_or_else(Vec::new, |messages| {
            messages
                .iter()
                .map(|message| message["content"].as_str().unwrap_or_default().to_owned())
                .collect()
        })
}

/// A chat reply in the shape of `path`.
fn chat(path: &str, request: &Value, credential: &str, store: &Mutex<Store>) -> Answer {
    let (omit_usage, hidden) = {
        let store = store.lock().unwrap();
        (
            store.behavior.omit_usage,
            store.behavior.hidden_prompt_tokens,
        )
    };
    let max_tokens = request["max_tokens"]
        .as_u64()
        .and_then(|limit| usize::try_from(limit).ok())
        .unwrap_or(4096);
    let (messages, message) = if path == HTTP_JSON_PATH {
        let input = request["input"].as_str().unwrap_or_default().to_owned();
        (vec![input.clone()], input)
    } else {
        let messages = contents(request);
        let last = messages.last().cloned().unwrap_or_default();
        (messages, last)
    };
    let turn = answer(&message, max_tokens, credential, store);
    let prompt_tokens = messages
        .iter()
        .map(|content| tokens(content))
        .sum::<usize>()
        + hidden;
    let completion_tokens = tokens(&turn.text);
    let value = match path {
        OPENAI_PATH => openai(&turn, prompt_tokens, completion_tokens, omit_usage),
        ANTHROPIC_PATH => anthropic(&turn, prompt_tokens, completion_tokens, omit_usage),
        _ => http_json(&turn, prompt_tokens, completion_tokens),
    };
    Answer::json(200, &value)
}

fn openai(turn: &Turn, prompt_tokens: usize, completion_tokens: usize, omit_usage: bool) -> Value {
    let tool_calls: Vec<Value> = turn
        .tool_calls
        .iter()
        .enumerate()
        .map(|(index, (name, arguments))| {
            json!({
                "id": format!("call_{index}"),
                "type": "function",
                "function": {"name": name, "arguments": arguments.to_string()},
            })
        })
        .collect();
    let finish_reason = if turn.is_cut {
        "length"
    } else if tool_calls.is_empty() {
        "stop"
    } else {
        "tool_calls"
    };
    let mut message = json!({"role": "assistant", "content": turn.text, "refusal": null});
    if !tool_calls.is_empty() {
        message["tool_calls"] = Value::Array(tool_calls);
    }
    let mut reply = json!({
        "id": "chatcmpl-luigi-test",
        "object": "chat.completion",
        "created": 1_766_000_000,
        "model": "support-bot-model-2026-12-01",
        "system_fingerprint": "fp_luigi_test",
        "choices": [{"index": 0, "message": message, "logprobs": null, "finish_reason": finish_reason}],
    });
    if !omit_usage {
        reply["usage"] = json!({
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        });
    }
    reply
}

fn anthropic(turn: &Turn, input_tokens: usize, output_tokens: usize, omit_usage: bool) -> Value {
    let mut content = vec![json!({"type": "text", "text": turn.text})];
    content.extend(turn.tool_calls.iter().enumerate().map(|(index, (name, input))| {
        json!({"type": "tool_use", "id": format!("toolu_{index}"), "name": name, "input": input})
    }));
    let stop_reason = if turn.is_cut {
        "max_tokens"
    } else if turn.tool_calls.is_empty() {
        "end_turn"
    } else {
        "tool_use"
    };
    let mut reply = json!({
        "id": "msg_luigi_test",
        "type": "message",
        "role": "assistant",
        "model": "support-bot-model-2026-12-01",
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": null,
    });
    if !omit_usage {
        reply["usage"] = json!({"input_tokens": input_tokens, "output_tokens": output_tokens});
    }
    reply
}

fn http_json(turn: &Turn, input_tokens: usize, output_tokens: usize) -> Value {
    let calls: Vec<Value> = turn
        .tool_calls
        .iter()
        .map(|(name, arguments)| json!({"name": name, "arguments": arguments}))
        .collect();
    json!({
        "output": {"text": turn.text},
        "meta": {"usage": {"input_tokens": input_tokens, "output_tokens": output_tokens}},
        "debug": {"tool_calls": calls},
    })
}
