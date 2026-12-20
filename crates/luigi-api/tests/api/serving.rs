//! The listener: `127.0.0.1` only, a real HTTP request, the port in use, and the shutdown
//! that ends open streams (ADR-0065).

use std::sync::Arc;

use luigi_api::server::LocalApiServer;
use luigi_test_support::fakes::stats_repository::InMemoryStatsRepository;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::oneshot,
};

use crate::{FakeStores, state, token, token_text};

/// Sends one raw HTTP/1.1 request to `address` and reads the whole answer.
async fn raw_request(address: std::net::SocketAddr, path: &str, host: &str) -> String {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {}\r\nConnection: \
         close\r\n\r\n",
        token_text()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    answer
}

#[tokio::test]
async fn serve_when_bound_answers_on_loopback_and_stops_on_shutdown() {
    // Arrange
    let server = LocalApiServer::bind(0).await.unwrap();
    let address = server.address();
    let (stop, stopped) = oneshot::channel::<()>();
    let state = Arc::new(state(FakeStores::holding(InMemoryStatsRepository::new())));
    let serving = tokio::spawn(
        server.serve(Arc::clone(&state), token(), crate::NO_UI, async {
            stopped.await.ok();
        }),
    );
    let host = format!("127.0.0.1:{}", address.port());

    // Act
    let health = raw_request(address, "/api/v1/health", &host).await;
    let page = raw_request(address, "/", &host).await;
    stop.send(()).unwrap();
    serving.await.unwrap();

    // Assert
    assert!(address.ip().is_loopback());
    assert!(health.starts_with("HTTP/1.1 200"), "{health}");
    assert!(health.contains("{\"status\":\"ok\"}"), "{health}");
    assert!(page.contains("not built"), "{page}");
    assert!(state.stopping.is_cancelled());
}

#[tokio::test]
async fn bind_when_the_port_is_taken_says_how_to_choose_another() {
    // Arrange
    let taken = LocalApiServer::bind(0).await.unwrap();

    // Act
    let error = LocalApiServer::bind(taken.address().port())
        .await
        .unwrap_err();

    // Assert
    assert!(
        error.to_string().contains("choose another --port"),
        "{error}"
    );
    assert!(taken.url().starts_with("http://127.0.0.1:"));
}
