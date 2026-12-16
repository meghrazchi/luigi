//! Loopback-only HTTP server for fixtures and the mock model (ADR-0003, ADR-0019).
//!
//! The bind address is not configurable: it is always `127.0.0.1` with an
//! OS-assigned port, so a served router can never be reached off-host.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
};

use axum::Router;
use tokio::{
    net::TcpListener,
    sync::oneshot,
    task::{JoinError, JoinHandle},
};

use super::loopback_url::LoopbackUrl;

/// Errors raised while serving on loopback.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    /// Binding the loopback listener failed.
    #[error("failed to bind the loopback listener: {source}")]
    Bind {
        /// The underlying I/O error.
        source: io::Error,
    },
    /// The server loop stopped with an I/O error.
    #[error("the loopback server failed: {source}")]
    Serve {
        /// The underlying I/O error.
        source: io::Error,
    },
    /// The server task could not be joined.
    #[error("the loopback server task could not be joined: {message}")]
    Join {
        /// The join failure description.
        message: String,
    },
}

/// A router served on `127.0.0.1`. Dropping the handle shuts the server down.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::net::loopback::serve_on_loopback;
///
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
/// runtime.block_on(async {
///     let server = serve_on_loopback(axum::Router::new()).await.unwrap();
///     assert_eq!(server.address().ip().to_string(), "127.0.0.1");
///     server.shutdown().await.unwrap();
/// });
/// ```
#[derive(Debug)]
pub struct RunningServer {
    address: SocketAddr,
    shutdown_signal: oneshot::Sender<()>,
    task: JoinHandle<io::Result<()>>,
}

impl RunningServer {
    /// Returns the bound socket address.
    ///
    /// # Examples
    ///
    /// ```
    /// # let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    /// # runtime.block_on(async {
    /// let server = luigi_ai_targets::net::loopback::serve_on_loopback(axum::Router::new()).await.unwrap();
    /// assert_ne!(server.address().port(), 0);
    /// # });
    /// ```
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// Returns the base URL with path `/`.
    ///
    /// # Examples
    ///
    /// ```
    /// # let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    /// # runtime.block_on(async {
    /// let server = luigi_ai_targets::net::loopback::serve_on_loopback(axum::Router::new()).await.unwrap();
    /// assert_eq!(server.base_url().port(), server.address().port());
    /// # });
    /// ```
    #[must_use]
    pub fn base_url(&self) -> LoopbackUrl {
        LoopbackUrl::for_bound_port(self.address.port())
    }

    /// Signals shutdown and waits for the server task to finish.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Serve`] when the server loop failed and
    /// [`ServerError::Join`] when the task could not be joined.
    ///
    /// # Examples
    ///
    /// ```
    /// # let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    /// # runtime.block_on(async {
    /// let server = luigi_ai_targets::net::loopback::serve_on_loopback(axum::Router::new()).await.unwrap();
    /// server.shutdown().await.unwrap();
    /// # });
    /// ```
    pub async fn shutdown(self) -> Result<(), ServerError> {
        let Self {
            shutdown_signal,
            task,
            ..
        } = self;
        // A closed receiver means the server already stopped; joining reports the outcome.
        shutdown_signal.send(()).ok();
        finish(task.await)
    }
}

/// Binds `127.0.0.1` on an OS-assigned port and serves `router` until shutdown.
///
/// # Errors
///
/// Returns [`ServerError::Bind`] when the listener cannot be bound.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::net::loopback::serve_on_loopback;
///
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
/// runtime.block_on(async {
///     let server = serve_on_loopback(axum::Router::new()).await.unwrap();
///     assert!(server.base_url().to_string().starts_with("http://127.0.0.1:"));
/// });
/// ```
pub async fn serve_on_loopback(router: Router) -> Result<RunningServer, ServerError> {
    serve_at(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), router).await
}

/// Binds `address` and serves. Private so the public API cannot choose a bind address.
async fn serve_at(address: SocketAddr, router: Router) -> Result<RunningServer, ServerError> {
    let (listener, bound) = TcpListener::bind(address)
        .await
        .and_then(|listener| listener.local_addr().map(|bound| (listener, bound)))
        .map_err(|source| ServerError::Bind { source })?;
    let (shutdown_signal, shutdown_receiver) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                // Both a sent signal and a dropped sender mean "shut down".
                drop(shutdown_receiver.await);
            })
            .await
    });
    Ok(RunningServer {
        address: bound,
        shutdown_signal,
        task,
    })
}

/// Maps the join outcome of the server task to a result.
fn finish(joined: Result<io::Result<()>, JoinError>) -> Result<(), ServerError> {
    match joined {
        Ok(Ok(())) => Ok(()),
        Ok(Err(source)) => Err(ServerError::Serve { source }),
        Err(error) => Err(ServerError::Join {
            message: error.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use axum::{Router, routing::get};

    use super::*;
    use crate::net::http_client::LoopbackHttpClient;

    fn hello_router() -> Router {
        Router::new().route("/hello", get(|| async { "hello" }))
    }

    #[tokio::test]
    async fn serve_on_loopback_when_started_serves_requests_on_loopback() {
        let server = serve_on_loopback(hello_router()).await.unwrap();
        assert_eq!(server.address().ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(server.address().port(), 0);
        let client = LoopbackHttpClient::new();
        let response = client.get(&server.base_url().join("/hello")).await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.text().unwrap(), "hello");
        server.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn shutdown_when_called_refuses_new_connections() {
        let server = serve_on_loopback(hello_router()).await.unwrap();
        let url = server.base_url().join("/hello");
        server.shutdown().await.unwrap();
        let result = LoopbackHttpClient::new().get(&url).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn drop_when_handle_dropped_stops_server_and_releases_router() {
        let (sender, receiver) = oneshot::channel::<()>();
        let router = Router::new().with_state(std::sync::Arc::new(sender));
        let server = serve_on_loopback(router).await.unwrap();
        drop(server);
        let released = tokio::time::timeout(std::time::Duration::from_secs(5), receiver).await;
        assert!(matches!(released, Ok(Err(_))));
    }

    #[tokio::test]
    async fn serve_at_when_address_in_use_returns_bind_error() {
        let first = serve_on_loopback(hello_router()).await.unwrap();
        let second = serve_at(first.address(), hello_router()).await;
        assert!(matches!(second, Err(ServerError::Bind { .. })));
        first.shutdown().await.unwrap();
    }

    #[test]
    fn finish_when_serve_failed_returns_serve_error() {
        let result = finish(Ok(Err(io::Error::other("boom"))));
        assert!(matches!(result, Err(ServerError::Serve { .. })));
        assert!(result.err().unwrap().to_string().contains("boom"));
    }

    #[test]
    fn finish_when_clean_returns_ok() {
        assert!(finish(Ok(Ok(()))).is_ok());
    }

    #[tokio::test]
    async fn finish_when_task_cancelled_returns_join_error() {
        let handle = tokio::spawn(std::future::pending::<io::Result<()>>());
        handle.abort();
        let result = finish(handle.await);
        assert!(matches!(result, Err(ServerError::Join { .. })));
        assert!(result.err().unwrap().to_string().contains("cancel"));
    }

    #[test]
    fn bind_error_display_when_formatted_mentions_bind() {
        let error = ServerError::Bind {
            source: io::Error::other("nope"),
        };
        assert!(error.to_string().contains("bind"));
    }
}
