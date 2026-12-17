//! The router and the listener of `luigi serve`: `127.0.0.1` only (ADR-0065).
//!
//! When the server stops, every background run it started is aborted and has recorded its
//! end before [`LocalApiServer::serve`] returns.

use std::{
    future::Future,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
};

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request},
    http::Method,
    middleware::{from_fn, from_fn_with_state},
    response::{IntoResponse, Response},
};
use luigi_app::{local_token::LocalToken, stores::Stores};
use tokio::net::TcpListener;

use crate::{
    handlers::method_router,
    problem::{METHOD_NOT_ALLOWED, NOT_FOUND, Problem},
    routes::{API_PREFIX, Route},
    security::{Guarded, LocalOrigins, check_origin, guard, require_bearer, security_headers},
    state::ApiState,
    ui::{AssetLookup, serve_ui},
};

/// The largest request body: 64 KiB.
pub const MAX_BODY_BYTES: usize = 64 * 1024;

/// Why the server could not serve. Every message says what to do next.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// The port could not be bound.
    #[error(
        "could not listen on 127.0.0.1:{port} ({source}); choose another --port, or pass \
         --port 0 to use a free one"
    )]
    Bind {
        /// The port asked for; 0 for any free one.
        port: u16,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// What the router needs besides the state.
#[derive(Clone)]
pub struct RouterParts {
    /// The bearer token every API request must carry.
    pub token: Arc<LocalToken>,
    /// The hosts and origins of the server.
    pub origins: Arc<LocalOrigins>,
    /// Where the UI's files are.
    pub ui: AssetLookup,
}

/// The answer to an unknown API path.
async fn api_not_found(request: Request) -> Response {
    Problem::new(
        NOT_FOUND,
        format!(
            "no API route at {} {}",
            request.method(),
            request.uri().path()
        ),
    )
    .into_response()
}

/// The answer to a known API path with another method.
async fn api_method_not_allowed(method: Method) -> Response {
    Problem::new(
        METHOD_NOT_ALLOWED,
        format!("{method} is not allowed on this route"),
    )
    .into_response()
}

/// The router of the API and the UI.
pub fn router<S: Stores>(state: Arc<ApiState<S>>, parts: RouterParts) -> Router {
    let mut api = Router::new();
    for route in Route::ALL {
        let guarded = Guarded {
            route,
            state: Arc::clone(&state),
        };
        api = api.route(
            route.path(),
            method_router::<S>(route).route_layer(from_fn_with_state(guarded, guard::<S>)),
        );
    }
    let api = api
        .fallback(api_not_found)
        .method_not_allowed_fallback(api_method_not_allowed)
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(from_fn_with_state(parts.token, require_bearer));
    let ui = parts.ui;
    Router::new()
        .nest(API_PREFIX, api)
        .fallback(move |request: Request| serve_ui(ui, request))
        .layer(from_fn_with_state(parts.origins, check_origin))
        .layer(from_fn(security_headers))
}

/// The listener of `luigi serve`, on `127.0.0.1` only.
#[derive(Debug)]
pub struct LocalApiServer {
    listener: TcpListener,
    address: SocketAddr,
}

impl LocalApiServer {
    /// Listens on `127.0.0.1:port`; port 0 picks a free port. There is no other address.
    ///
    /// # Errors
    ///
    /// [`ServeError::Bind`] when the port cannot be bound.
    pub async fn bind(port: u16) -> Result<Self, ServeError> {
        TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
            .await
            .and_then(|listener| listener.local_addr().map(|address| (listener, address)))
            .map(|(listener, address)| Self { listener, address })
            .map_err(|source| ServeError::Bind { port, source })
    }

    /// The address it listens on.
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// The URL of the UI, such as `http://127.0.0.1:7000/`.
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}/", self.address)
    }

    /// Serves the API and the UI as the local user until `shutdown` resolves, then aborts the
    /// background runs.
    pub async fn serve<S: Stores>(
        self,
        state: Arc<ApiState<S>>,
        token: LocalToken,
        ui: AssetLookup,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) {
        let parts = RouterParts {
            token: Arc::new(token),
            origins: Arc::new(LocalOrigins::for_port(self.address.port())),
            ui,
        };
        let app = router(Arc::clone(&state), parts);
        let stopping = state.stopping.clone();
        let stopped = async move {
            shutdown.await;
            // Open event streams end, so the graceful shutdown does not wait for them.
            stopping.cancel();
        };
        // `axum::serve` does not fail: it retries failed accepts itself.
        axum::serve(self.listener, app)
            .with_graceful_shutdown(stopped)
            .await
            .ok();
        state.shut_down().await;
    }
}
