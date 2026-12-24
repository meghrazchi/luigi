//! Property test of the egress allowlist (ADR-0061 e, ADR-0077): for any scope entry and any
//! request URL, no request ever reaches a host and port outside the scope entry.
//!
//! Three plain HTTP listeners on 127.0.0.1 count the connections they accept. Every test name
//! (`*.luigi-test.invalid`) resolves to 127.0.0.1 through a resolver that records each name it
//! is asked for, so a request the allowlist let through would reach a listener whatever its host.
//! The ground truth of a delivered request is the name that was resolved (or the IP literal) and
//! the port of the listener that accepted it; it must be in the scope entry. Nothing here leaves
//! the loopback interface.
// Test helpers fail loudly on setup errors, like the tests do; the counters are small.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use hyper::Request;
use luigi_live::egress::{
    EgressClient, EgressError, EgressLimits, EgressPolicy, EgressPolicySettings, EgressResolver,
    StaticResolver, resolver::ResolveFuture,
};
use proptest::prelude::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    runtime::Runtime,
    task::JoinHandle,
};

/// The test names; none is a real host.
const NAMES: [&str; 3] = [
    "alpha.luigi-test.invalid",
    "beta.luigi-test.invalid",
    "gamma.luigi-test.invalid",
];

/// How many listeners accept connections; the next port index is a closed port.
const LISTENERS: usize = 3;

/// The loopback literal, a host the scope entry may name too.
const LOOPBACK: &str = "127.0.0.1";

/// A plain HTTP listener on 127.0.0.1 that answers `200 OK` and counts what it accepted.
struct Listener {
    port: u16,
    accepted: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Listener {
    async fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buffer = [0_u8; 4096];
                    let _ = stream.read(&mut buffer).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            port,
            accepted,
            task,
        }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

/// A resolver that maps every test name to 127.0.0.1 and records the names it was asked for.
struct RecordingResolver {
    inner: StaticResolver,
    asked: Mutex<Vec<String>>,
}

impl RecordingResolver {
    fn new() -> Self {
        let inner = NAMES.iter().fold(StaticResolver::new(), |resolver, name| {
            resolver.with_host(name, [IpAddr::V4(Ipv4Addr::LOCALHOST)])
        });
        Self {
            inner,
            asked: Mutex::new(Vec::new()),
        }
    }

    fn take_asked(&self) -> Vec<String> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }
}

impl EgressResolver for RecordingResolver {
    fn resolve<'call>(&'call self, host: &'call str, port: u16) -> ResolveFuture<'call> {
        self.asked.lock().unwrap().push(host.to_ascii_lowercase());
        self.inner.resolve(host, port)
    }
}

/// How a host is written in the request URL.
#[derive(Clone, Copy, Debug)]
enum Spelling {
    /// As listed.
    Plain,
    /// In upper case: the same host.
    Upper,
    /// With a trailing dot: a different name to the allowlist, so it must be refused.
    TrailingDot,
}

/// One request: the host (an index into the hosts, where the last one is the IP literal), its
/// spelling, and the port (an index into the listeners, where the last one is a closed port).
/// With `from_scope`, the host and port are those of that scope entry instead (modulo its
/// length), so about half the requests aim at an allowed destination.
#[derive(Clone, Copy, Debug)]
struct Destination {
    host: usize,
    spelling: Spelling,
    port: usize,
    from_scope: Option<usize>,
}

fn host_name(index: usize) -> &'static str {
    NAMES.get(index).copied().unwrap_or(LOOPBACK)
}

fn any_destination() -> impl Strategy<Value = Destination> {
    (
        0..=NAMES.len(),
        prop_oneof![
            4 => Just(Spelling::Plain),
            1 => Just(Spelling::Upper),
            1 => Just(Spelling::TrailingDot),
        ],
        0_usize..4,
        proptest::option::of(0_usize..8),
    )
        .prop_map(|(host, spelling, port, from_scope)| Destination {
            host,
            spelling,
            port,
            from_scope,
        })
}

/// What one request did: the names resolved for it, the listener ports that accepted a
/// connection, and the client's answer.
struct Observed {
    asked_names: Vec<String>,
    reached: Vec<u16>,
    result: Result<luigi_live::egress::EgressResponse, EgressError>,
}

/// Checks one request: anything reached is in the scope, an in-scope request to a listener
/// arrives there, and an out-of-scope request is refused before any name is resolved.
fn check_request(
    scope: &BTreeSet<(usize, usize)>,
    port_of: &dyn Fn(usize) -> u16,
    request: Destination,
    port: u16,
    observed: &Observed,
) -> Result<(), TestCaseError> {
    let Observed {
        asked_names,
        reached,
        result,
    } = observed;
    for reached_port in reached {
        // Ground truth: the host actually resolved (or the literal) and the port that
        // accepted the connection.
        let delivered_host = asked_names.last().map_or(LOOPBACK, String::as_str);
        let allowed = scope.iter().any(|(host, scope_port)| {
            host_name(*host) == delivered_host && port_of(*scope_port) == *reached_port
        });
        prop_assert!(
            allowed,
            "{delivered_host}:{reached_port} was reached outside the scope {scope:?}"
        );
    }
    let in_scope = !matches!(request.spelling, Spelling::TrailingDot)
        && scope.contains(&(request.host, request.port));
    if !in_scope {
        prop_assert!(reached.is_empty(), "{request:?} reached {reached:?}");
        prop_assert!(
            asked_names.is_empty(),
            "{request:?} was resolved before refusal"
        );
        prop_assert!(
            matches!(
                result,
                Err(EgressError::HostNotInScope { .. } | EgressError::PortNotInScope { .. })
            ),
            "{:?}: {:?}",
            request,
            result
        );
    } else if request.port < LISTENERS {
        prop_assert!(result.is_ok(), "{request:?}: {result:?}");
        prop_assert_eq!(reached, &vec![port]);
    } else {
        // Another process may take the freed port; the request may then succeed.
        prop_assert!(
            result.is_ok() || matches!(result, Err(EgressError::ConnectFailed { .. })),
            "{:?}: {:?}",
            request,
            result
        );
    }
    Ok(())
}

/// Sends each request and checks that only in-scope destinations are ever reached.
fn assert_only_scope_is_reached(
    runtime: &Runtime,
    scope: &BTreeSet<(usize, usize)>,
    requests: &[Destination],
) -> Result<(), TestCaseError> {
    runtime.block_on(async {
        let listeners = [
            Listener::start().await,
            Listener::start().await,
            Listener::start().await,
        ];
        // A port that nothing listens on: one the OS just handed out and took back.
        let closed_port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let port_of = |index: usize| {
            listeners
                .get(index)
                .map_or(closed_port, |listener| listener.port)
        };
        let endpoints: Vec<(String, u16)> = scope
            .iter()
            .map(|(host, port)| (host_name(*host).to_owned(), port_of(*port)))
            .collect();
        let policy = EgressPolicy::new(EgressPolicySettings {
            endpoints,
            allow_private_network: true,
            allow_plain_http: true,
            extra_root_certificates_pem: None,
        })
        .unwrap();
        let recording = Arc::new(RecordingResolver::new());
        let limits = EgressLimits {
            connect_timeout: Duration::from_secs(2),
            total_timeout: Duration::from_secs(4),
            ..EgressLimits::default()
        };
        let shared: Arc<dyn EgressResolver> = recording.clone();
        let client = EgressClient::new(policy, shared, limits).unwrap();

        for drawn in requests {
            let request = drawn.from_scope.map_or(*drawn, |index| {
                let entries: Vec<&(usize, usize)> = scope.iter().collect();
                let (host, port) = *entries[index % entries.len()];
                Destination {
                    host,
                    port,
                    ..*drawn
                }
            });
            let name = host_name(request.host);
            let written = match request.spelling {
                Spelling::Plain => name.to_owned(),
                Spelling::Upper => name.to_ascii_uppercase(),
                Spelling::TrailingDot => format!("{name}."),
            };
            let port = port_of(request.port);
            let before: Vec<usize> = listeners.iter().map(Listener::accepted).collect();

            let result = client
                .send(
                    Request::get(format!("http://{written}:{port}/v1/chat"))
                        .body(Bytes::new())
                        .unwrap(),
                )
                .await;

            let asked_names = recording.take_asked();
            let reached: Vec<u16> = listeners
                .iter()
                .zip(&before)
                .filter(|(listener, count)| listener.accepted() > **count)
                .map(|(listener, _)| listener.port)
                .collect();
            let observed = Observed {
                asked_names,
                reached,
                result,
            };
            check_request(scope, &port_of, request, port, &observed)?;
        }
        Ok(())
    })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn send_for_any_scope_and_url_never_reaches_a_destination_outside_the_scope(
        scope in proptest::collection::btree_set((0..=NAMES.len(), 0_usize..4), 1..5),
        requests in proptest::collection::vec(any_destination(), 1..8),
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        assert_only_scope_is_reached(&runtime, &scope, &requests)?;
    }
}
