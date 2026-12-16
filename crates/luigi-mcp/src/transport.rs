//! The local transports: stdio, and streamable HTTP on `127.0.0.1` with a bearer token
//! (ADR-0060 f).
//!
//! Both act as the local user, who holds every role (local mode, ADR-0027). When a transport
//! stops, every background run is aborted and has recorded its end before the function
//! returns.

use std::{
    future::Future,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
};

use axum::{
    Router,
    extract::{Request, State},
    http::{
        StatusCode,
        header::{AUTHORIZATION, WWW_AUTHENTICATE},
    },
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Response},
};
use rmcp::{
    ServiceExt,
    service::ServerInitializeError,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
};
use tokio_util::sync::CancellationToken;

use crate::{
    authorization::Caller,
    server::{LuigiServer, ServerState},
    stores::Stores,
    token::McpToken,
};

/// The path MCP is served at over HTTP.
pub const MCP_PATH: &str = "/mcp";

/// Why a transport could not serve. Every message says what to do next.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// The client did not start an MCP session.
    #[error(
        "no MCP session started ({0}); `luigi mcp` is meant to be started by an MCP client such \
         as Claude Code, which talks to it on standard input and output"
    )]
    Start(#[source] Box<ServerInitializeError>),
    /// The HTTP port could not be bound.
    #[error(
        "could not listen on 127.0.0.1:{port} ({source}); choose another --port, or omit it to \
         use a free one"
    )]
    Bind {
        /// The port asked for; 0 for any free one.
        port: u16,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The bound address is not a loopback address.
    #[error("refusing to serve MCP on {0}: only 127.0.0.1 is allowed in local mode")]
    NotLoopback(SocketAddr),
}

/// Serves one MCP session on `read` and `write` until the client ends it, then aborts the
/// background runs.
///
/// # Errors
///
/// [`TransportError::Start`] when the client does not start a session.
pub async fn serve_io<S, R, W>(
    state: Arc<ServerState<S>>,
    caller: Caller,
    read: R,
    write: W,
) -> Result<(), TransportError>
where
    S: Stores,
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    let served = match LuigiServer::new(Arc::clone(&state), caller)
        .serve((read, write))
        .await
    {
        Ok(running) => {
            // The session ends when the client closes it; how it ended changes nothing here.
            running.waiting().await.ok();
            Ok(())
        }
        Err(error) => Err(TransportError::Start(Box::new(error))),
    };
    state.shut_down().await;
    served
}

/// Refuses an address that is not a loopback address.
///
/// # Errors
///
/// [`TransportError::NotLoopback`] for any other address.
///
/// # Examples
///
/// ```
/// use luigi_mcp::transport::require_loopback;
///
/// assert!(require_loopback("127.0.0.1:7000".parse()?).is_ok());
/// assert!(require_loopback("0.0.0.0:7000".parse()?).is_err());
/// # Ok::<(), std::net::AddrParseError>(())
/// ```
pub const fn require_loopback(address: SocketAddr) -> Result<SocketAddr, TransportError> {
    if address.ip().is_loopback() {
        Ok(address)
    } else {
        Err(TransportError::NotLoopback(address))
    }
}

/// The bearer token of an `Authorization` header value, if it has one.
fn bearer_token(header: &str) -> Option<&str> {
    header
        .split_once(' ')
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim())
}

/// Lets a request through only with the server's bearer token; every other request gets 401.
async fn require_bearer(
    State(token): State<Arc<McpToken>>,
    request: Request,
    next: Next,
) -> Response {
    let is_authorized = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(bearer_token)
        .is_some_and(|presented| token.matches(presented));
    if is_authorized {
        next.run(request).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            [(WWW_AUTHENTICATE, "Bearer")],
            "a bearer token is required: send `Authorization: Bearer <token>` with the token from \
             the mcp-token file that `luigi mcp --http` named\n",
        )
            .into_response()
    }
}

/// Answers a path other than [`MCP_PATH`].
async fn not_found() -> StatusCode {
    StatusCode::NOT_FOUND
}

/// The HTTP listener of `luigi mcp --http`, on `127.0.0.1` only.
#[derive(Debug)]
pub struct LocalHttpServer {
    listener: TcpListener,
    address: SocketAddr,
}

impl LocalHttpServer {
    /// Listens on `127.0.0.1:port`; port 0 picks a free port. There is no other address.
    ///
    /// # Errors
    ///
    /// [`TransportError::Bind`] when the port cannot be bound.
    pub async fn bind(port: u16) -> Result<Self, TransportError> {
        let bound = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
            .await
            .and_then(|listener| listener.local_addr().map(|address| (listener, address)));
        bound
            .map_err(|source| TransportError::Bind { port, source })
            .and_then(|(listener, address)| {
                require_loopback(address).map(|address| Self { listener, address })
            })
    }

    /// The address it listens on.
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// The URL of the MCP endpoint, such as `http://127.0.0.1:7000/mcp`.
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}{MCP_PATH}", self.address)
    }

    /// Serves MCP over streamable HTTP as the local user until `shutdown` resolves, then aborts
    /// the background runs. Every request needs `Authorization: Bearer <token>`; browser
    /// requests from another origin are refused.
    pub async fn serve<S: Stores>(
        self,
        state: Arc<ServerState<S>>,
        token: McpToken,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) {
        let sessions = CancellationToken::new();
        let port = self.address.port();
        let config = StreamableHttpServerConfig::default()
            .with_allowed_origins([
                format!("http://127.0.0.1:{port}"),
                format!("http://localhost:{port}"),
            ])
            .with_cancellation_token(sessions.child_token());
        let session_state = Arc::clone(&state);
        let service = StreamableHttpService::new(
            move || {
                Ok(LuigiServer::new(
                    Arc::clone(&session_state),
                    Caller::local_user(),
                ))
            },
            Arc::new(LocalSessionManager::default()),
            config,
        );
        let router = Router::new()
            .route_service(MCP_PATH, service)
            .fallback(not_found)
            .layer(from_fn_with_state(Arc::new(token), require_bearer));
        let stopped = async move {
            shutdown.await;
            sessions.cancel();
        };
        // `axum::serve` does not fail: it retries failed accepts itself.
        axum::serve(self.listener, router)
            .with_graceful_shutdown(stopped)
            .await
            .ok();
        state.shut_down().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_token_when_the_scheme_is_bearer_in_any_case_returns_the_token() {
        assert_eq!(bearer_token("Bearer abc"), Some("abc"));
        assert_eq!(bearer_token("bearer  abc "), Some("abc"));
        assert_eq!(bearer_token("Basic abc"), None);
        assert_eq!(bearer_token("Bearer"), None);
    }

    #[test]
    fn require_loopback_when_the_address_is_not_loopback_refuses_it_and_keeps_loopback() {
        // Act
        let refused = require_loopback("192.0.2.1:80".parse().unwrap()).unwrap_err();
        let allowed = require_loopback("127.0.0.1:80".parse().unwrap());

        // Assert
        assert!(allowed.is_ok());
        assert_eq!(
            refused.to_string(),
            "refusing to serve MCP on 192.0.2.1:80: only 127.0.0.1 is allowed in local mode"
        );
    }
}
