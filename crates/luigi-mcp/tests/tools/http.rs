//! `luigi mcp --http`: 127.0.0.1 only, and every request needs the bearer token (ADR-0060 f).

use std::{net::SocketAddr, sync::Arc};

use luigi_mcp::{server::ServerState, token::McpToken, transport::LocalHttpServer};
use luigi_test_support::fakes::stats_repository::InMemoryStatsRepository;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::oneshot,
};

use crate::{FakeStores, environment, real_sources};

/// The JSON-RPC `initialize` request of a client.
const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#;

/// Sends one HTTP/1.1 request and returns the response head and body.
async fn send(
    address: SocketAddr,
    method: &str,
    path: &str,
    headers: &[String],
    body: &str,
) -> String {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\n",
        body.len()
    );
    for header in headers {
        request.push_str(header);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    // An SSE answer stays open, so read only what arrives first.
    let mut buffer = [0_u8; 4096];
    loop {
        let read = stream.read(&mut buffer).await.unwrap();
        response.extend_from_slice(&buffer[..read]);
        let text = String::from_utf8_lossy(&response);
        if read == 0
            || text.contains("\r\n\r\n")
                && (text.contains("401")
                    || text.contains("404")
                    || text.contains("403")
                    || text.contains("result"))
        {
            break;
        }
    }
    String::from_utf8_lossy(&response).into_owned()
}

fn token() -> McpToken {
    McpToken::from_random(|bytes| {
        bytes.fill(7);
        Ok(())
    })
    .unwrap()
}

#[tokio::test]
async fn http_when_a_request_lacks_the_token_answers_401_and_with_it_serves_mcp() {
    // Arrange
    let server = LocalHttpServer::bind(0).await.unwrap();
    let address = server.address();
    let url = server.url();
    let state = Arc::new(ServerState::new(
        FakeStores::holding(InMemoryStatsRepository::new()),
        real_sources(),
        environment(None),
    ));
    let (stop, stopped) = oneshot::channel::<()>();
    let serving = tokio::spawn(server.serve(state, token(), async {
        stopped.await.ok();
    }));
    let bearer = format!("Authorization: Bearer {}", "07".repeat(32));

    // Act
    let missing = send(address, "POST", "/mcp", &[], INITIALIZE).await;
    let wrong = send(
        address,
        "POST",
        "/mcp",
        &["Authorization: Bearer 0707".to_owned()],
        INITIALIZE,
    )
    .await;
    let basic = send(
        address,
        "POST",
        "/mcp",
        &[format!("Authorization: Basic {}", "07".repeat(32))],
        INITIALIZE,
    )
    .await;
    let elsewhere = send(address, "GET", "/", std::slice::from_ref(&bearer), "").await;
    let foreign = send(
        address,
        "POST",
        "/mcp",
        &[bearer.clone(), "Origin: http://example.test".to_owned()],
        INITIALIZE,
    )
    .await;
    let answered = send(address, "POST", "/mcp", &[bearer], INITIALIZE).await;
    stop.send(()).unwrap();
    serving.await.unwrap();

    // Assert
    assert!(address.ip().is_loopback());
    assert_eq!(url, format!("http://{address}/mcp"));
    for refused in [&missing, &wrong, &basic] {
        assert!(refused.starts_with("HTTP/1.1 401"), "{refused}");
        assert!(
            refused.to_lowercase().contains("www-authenticate: bearer"),
            "{refused}"
        );
        assert!(!refused.contains(&"07".repeat(32)), "the token leaked");
    }
    assert!(elsewhere.starts_with("HTTP/1.1 404"), "{elsewhere}");
    assert!(foreign.starts_with("HTTP/1.1 403"), "{foreign}");
    assert!(answered.starts_with("HTTP/1.1 200"), "{answered}");
    assert!(answered.contains("\"serverInfo\""), "{answered}");
}

#[tokio::test]
async fn bind_when_the_port_is_taken_says_to_choose_another() {
    // Arrange
    let taken = LocalHttpServer::bind(0).await.unwrap();

    // Act
    let refused = LocalHttpServer::bind(taken.address().port())
        .await
        .unwrap_err();

    // Assert
    assert!(
        refused.to_string().contains("choose another --port"),
        "{refused}"
    );
}
