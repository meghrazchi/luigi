//! Positive and negative tests of the egress client against local test servers (ADR-0061 e, o).
//! No test contacts a real system: test names end in `.invalid` and resolve through a
//! [`StaticResolver`], and the metadata and public addresses are refused before any connection.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use hyper::{Request, StatusCode};

use super::*;
use crate::{
    egress::{
        address::AddressClass,
        policy::EgressPolicySettings,
        resolver::{EgressResolver, StaticResolver},
    },
    test_tls::{CLOSED_EARLY, TEST_HOST, TLS_REFUSED, TestAuthority, TestServer},
};

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

struct Setup {
    endpoints: Vec<(String, u16)>,
    allow_private_network: bool,
    allow_plain_http: bool,
    extra_roots: Option<Vec<u8>>,
    resolver: StaticResolver,
    limits: EgressLimits,
}

impl Setup {
    fn new(port: u16) -> Self {
        Self {
            endpoints: vec![(TEST_HOST.to_owned(), port)],
            allow_private_network: true,
            allow_plain_http: false,
            extra_roots: None,
            resolver: StaticResolver::new().with_host(TEST_HOST, [LOCALHOST]),
            limits: EgressLimits::default(),
        }
    }

    fn client(self) -> EgressClient {
        let policy = EgressPolicy::new(EgressPolicySettings {
            endpoints: self.endpoints,
            allow_private_network: self.allow_private_network,
            allow_plain_http: self.allow_plain_http,
            extra_root_certificates_pem: self.extra_roots,
        })
        .unwrap();
        EgressClient::new(policy, Arc::new(self.resolver), self.limits).unwrap()
    }
}

fn get(url: &str) -> Request<Bytes> {
    Request::get(url).body(Bytes::new()).unwrap()
}

async fn https_server(authority: &TestAuthority) -> TestServer {
    TestServer::start(Some(authority.server_config(&[TEST_HOST]))).await
}

fn https_client(authority: &TestAuthority, port: u16) -> EgressClient {
    Setup {
        extra_roots: Some(authority.ca_pem()),
        ..Setup::new(port)
    }
    .client()
}

#[tokio::test]
async fn send_https_with_test_ca_and_private_network_returns_response() {
    let authority = TestAuthority::new();
    let server = https_server(&authority).await;
    let client = https_client(&authority, server.port());

    let url = format!("https://{TEST_HOST}:{}/chat?turn=1", server.port());
    let response = client.send(get(&url)).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.body().as_ref(), b"echo:");
    assert_eq!(response.headers()["x-test"], "yes");
    let (status, headers, body) = response.into_parts();
    assert_eq!((status, headers.len(), body.len()), (StatusCode::OK, 3, 5));
    assert!(client.policy().allows(TEST_HOST, server.port()));
}

#[tokio::test]
async fn send_https_when_sent_goes_direct_in_origin_form_with_url_host() {
    let authority = TestAuthority::new();
    let server = https_server(&authority).await;
    let client = https_client(&authority, server.port());

    // A request that goes through a proxy is sent in absolute form or as CONNECT; a direct one
    // in origin form. The `Host` the caller set is replaced by the URL's.
    let url = format!("https://{TEST_HOST}:{}/chat?turn=1", server.port());
    let request = Request::post(&url)
        .header("host", "spoofed.example.com")
        .body(Bytes::from_static(b"{\"message\":\"hi\"}"))
        .unwrap();
    let response = client.send(request).await.unwrap();

    assert_eq!(response.body().as_ref(), b"echo:{\"message\":\"hi\"}");
    let received = server.requests();
    assert_eq!(received.len(), 1);
    let head = received[0].to_ascii_lowercase();
    assert!(head.starts_with("post /chat?turn=1 http/1.1\r\n"), "{head}");
    assert!(head.contains(&format!("\r\nhost: {TEST_HOST}:{}\r\n", server.port())));
    assert!(!head.contains("spoofed"));
}

#[tokio::test]
async fn send_plain_http_with_allow_plain_http_returns_response() {
    let server = TestServer::start(None).await;
    let client = Setup {
        allow_plain_http: true,
        ..Setup::new(server.port())
    }
    .client();

    let url = format!("http://{TEST_HOST}:{}/", server.port());
    let response = client.send(get(&url)).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(client.limits(), EgressLimits::default());
}

#[tokio::test]
async fn send_plain_http_to_ip_literal_in_scope_skips_resolver() {
    let server = TestServer::start(None).await;
    let client = Setup {
        endpoints: vec![("127.0.0.1".to_owned(), server.port())],
        allow_plain_http: true,
        resolver: StaticResolver::new(),
        ..Setup::new(server.port())
    }
    .client();

    let url = format!("http://127.0.0.1:{}/", server.port());
    let response = client.send(get(&url)).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn send_plain_http_without_allow_flag_is_refused_before_connecting() {
    let server = TestServer::start(None).await;
    let client = Setup::new(server.port()).client();

    let url = format!("http://{TEST_HOST}:{}/", server.port());
    let error = client.send(get(&url)).await.unwrap_err();

    assert_eq!(
        error,
        EgressError::PlainHttpRefused {
            host: TEST_HOST.to_owned(),
            port: server.port()
        }
    );
    assert!(error.to_string().contains("allow_plain_http = true"));
    assert_eq!(server.requests(), Vec::<String>::new());
}

#[tokio::test]
async fn send_to_host_outside_scope_is_refused_naming_destination() {
    let client = Setup::new(443).client();

    let error = client
        .send(get("https://elsewhere.luigi-test.invalid/"))
        .await
        .unwrap_err();

    assert_eq!(
        error,
        EgressError::HostNotInScope {
            host: "elsewhere.luigi-test.invalid".to_owned(),
            port: 443
        }
    );
    assert!(
        error
            .to_string()
            .contains("elsewhere.luigi-test.invalid:443")
    );
}

#[tokio::test]
async fn send_to_port_outside_scope_is_refused_naming_destination() {
    let client = Setup::new(443).client();

    let error = client
        .send(get(&format!("https://{TEST_HOST}:8443/")))
        .await
        .unwrap_err();

    assert_eq!(
        error,
        EgressError::PortNotInScope {
            host: TEST_HOST.to_owned(),
            port: 8443
        }
    );
    assert!(error.to_string().contains("not with port 8443"));
}

#[tokio::test]
async fn send_when_name_rebinds_to_loopback_without_private_flag_is_refused() {
    let server = TestServer::start(None).await;
    let client = Setup {
        allow_private_network: false,
        ..Setup::new(server.port())
    }
    .client();

    let url = format!("https://{TEST_HOST}:{}/", server.port());
    let error = client.send(get(&url)).await.unwrap_err();

    assert_eq!(
        error,
        EgressError::AddressRefused {
            host: TEST_HOST.to_owned(),
            address: LOCALHOST,
            class: AddressClass::Loopback
        }
    );
    assert_eq!(server.requests(), Vec::<String>::new());
}

#[tokio::test]
async fn send_to_private_addresses_without_private_flag_is_refused() {
    for private in [
        "10.0.0.7",
        "172.20.0.1",
        "192.168.1.10",
        "100.64.0.1",
        "fd12::1",
        "fe80::1",
    ] {
        let address: IpAddr = private.parse().unwrap();
        let client = Setup {
            allow_private_network: false,
            resolver: StaticResolver::new().with_host(TEST_HOST, [address]),
            ..Setup::new(443)
        }
        .client();

        let error = client
            .send(get(&format!("https://{TEST_HOST}/")))
            .await
            .unwrap_err();

        assert!(
            matches!(error, EgressError::AddressRefused { address: refused, .. } if refused == address),
            "{private}: {error}"
        );
    }
}

#[tokio::test]
async fn send_to_metadata_address_with_private_flag_is_still_refused() {
    let ipv4_metadata = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
    let ipv6_metadata = IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254));
    for metadata in [ipv4_metadata, ipv6_metadata] {
        let client = Setup {
            resolver: StaticResolver::new().with_host(TEST_HOST, [metadata]),
            ..Setup::new(443)
        }
        .client();

        let error = client
            .send(get(&format!("https://{TEST_HOST}/")))
            .await
            .unwrap_err();

        assert_eq!(
            error,
            EgressError::AddressRefused {
                host: TEST_HOST.to_owned(),
                address: metadata,
                class: AddressClass::CloudMetadata
            }
        );
    }
}

#[tokio::test]
async fn send_to_metadata_ip_literal_in_scope_is_still_refused() {
    let client = Setup {
        endpoints: vec![("169.254.169.254".to_owned(), 80)],
        allow_plain_http: true,
        ..Setup::new(80)
    }
    .client();

    let error = client
        .send(get("http://169.254.169.254/latest/meta-data/"))
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        EgressError::AddressRefused {
            class: AddressClass::CloudMetadata,
            ..
        }
    ));
}

#[tokio::test]
async fn send_when_one_resolved_address_is_refused_refuses_the_request() {
    let server = TestServer::start(None).await;
    let mixed = [LOCALHOST, IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))];
    let client = Setup {
        allow_plain_http: true,
        resolver: StaticResolver::new().with_host(TEST_HOST, mixed),
        ..Setup::new(server.port())
    }
    .client();

    let url = format!("http://{TEST_HOST}:{}/", server.port());
    let error = client.send(get(&url)).await.unwrap_err();

    assert!(matches!(
        error,
        EgressError::AddressRefused {
            class: AddressClass::CloudMetadata,
            ..
        }
    ));
    assert_eq!(server.requests(), Vec::<String>::new());
}

#[tokio::test]
async fn send_when_public_answer_hides_private_address_is_refused() {
    let mixed = [
        IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
    ];
    let client = Setup {
        allow_private_network: false,
        resolver: StaticResolver::new().with_host(TEST_HOST, mixed),
        ..Setup::new(443)
    }
    .client();

    let error = client
        .send(get(&format!("https://{TEST_HOST}/")))
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        EgressError::AddressRefused {
            class: AddressClass::PrivateRange,
            ..
        }
    ));
}

#[tokio::test]
async fn send_when_resolver_fails_returns_resolve_error() {
    let client = Setup {
        resolver: StaticResolver::new(),
        ..Setup::new(443)
    }
    .client();

    let error = client
        .send(get(&format!("https://{TEST_HOST}/")))
        .await
        .unwrap_err();

    assert!(matches!(error, EgressError::Resolve(_)));
}

#[tokio::test]
async fn send_when_name_has_no_address_returns_no_addresses() {
    let client = Setup {
        resolver: StaticResolver::new().with_host(TEST_HOST, []),
        ..Setup::new(443)
    }
    .client();

    let error = client
        .send(get(&format!("https://{TEST_HOST}/")))
        .await
        .unwrap_err();

    assert_eq!(
        error,
        EgressError::NoAddresses {
            host: TEST_HOST.to_owned()
        }
    );
    assert!(error.to_string().contains("DNS record"));
}

#[tokio::test]
async fn send_when_app_redirects_returns_redirect_with_location_host() {
    let authority = TestAuthority::new();
    let server = https_server(&authority).await;
    let client = https_client(&authority, server.port());

    let url = format!("https://{TEST_HOST}:{}/redirect", server.port());
    let error = client.send(get(&url)).await.unwrap_err();

    assert_eq!(
        error,
        EgressError::Redirect {
            status: 302,
            location_host: Some("elsewhere.example.com".to_owned())
        }
    );
    assert!(error.to_string().contains("elsewhere.example.com"));
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn send_when_redirect_has_no_location_returns_redirect_without_host() {
    let server = TestServer::start(None).await;
    let client = Setup {
        allow_plain_http: true,
        ..Setup::new(server.port())
    }
    .client();

    let url = format!("http://{TEST_HOST}:{}/redirect-bare", server.port());
    let error = client.send(get(&url)).await.unwrap_err();

    assert_eq!(
        error,
        EgressError::Redirect {
            status: 301,
            location_host: None
        }
    );
}

#[tokio::test]
async fn send_when_body_exceeds_limit_returns_response_too_large() {
    let server = TestServer::start(None).await;
    let client = Setup {
        allow_plain_http: true,
        limits: EgressLimits {
            max_response_body_bytes: 1024,
            ..EgressLimits::default()
        },
        ..Setup::new(server.port())
    }
    .client();

    let url = format!("http://{TEST_HOST}:{}/big", server.port());
    let error = client.send(get(&url)).await.unwrap_err();

    assert_eq!(error, EgressError::ResponseTooLarge { limit_bytes: 1024 });
    assert!(error.to_string().contains("1024 bytes"));
}

#[tokio::test]
async fn send_when_app_is_slow_returns_total_timeout() {
    let server = TestServer::start(None).await;
    let client = Setup {
        allow_plain_http: true,
        limits: EgressLimits {
            total_timeout: Duration::from_millis(200),
            ..EgressLimits::default()
        },
        ..Setup::new(server.port())
    }
    .client();

    let url = format!("http://{TEST_HOST}:{}/slow", server.port());
    let error = client.send(get(&url)).await.unwrap_err();

    assert_eq!(
        error,
        EgressError::TotalTimeout {
            host: TEST_HOST.to_owned(),
            timeout: Duration::from_millis(200)
        }
    );
    assert!(error.to_string().contains("total timeout"));
}

#[tokio::test]
async fn send_when_tls_handshake_stalls_returns_connect_timeout() {
    // A plain server never answers the TLS client hello.
    let server = TestServer::start(None).await;
    let client = Setup {
        limits: EgressLimits {
            connect_timeout: Duration::from_millis(200),
            ..EgressLimits::default()
        },
        ..Setup::new(server.port())
    }
    .client();

    let url = format!("https://{TEST_HOST}:{}/", server.port());
    let error = client.send(get(&url)).await.unwrap_err();

    assert!(matches!(error, EgressError::ConnectTimeout { .. }));
    assert!(error.to_string().contains("connect timeout"));
    server.wait_for_request(CLOSED_EARLY).await;
}

#[tokio::test]
async fn send_when_certificate_is_not_trusted_fails_tls_handshake() {
    let authority = TestAuthority::new();
    let server = https_server(&authority).await;
    let client = Setup::new(server.port()).client();

    let url = format!("https://{TEST_HOST}:{}/", server.port());
    let error = client.send(get(&url)).await.unwrap_err();

    assert!(matches!(error, EgressError::TlsHandshake { .. }), "{error}");
    assert!(error.to_string().contains("tls.ca_file"));
    server.wait_for_request(TLS_REFUSED).await;
    assert_eq!(server.requests(), vec![TLS_REFUSED.to_owned()]);
}

#[tokio::test]
async fn send_when_certificate_names_another_host_fails_tls_handshake() {
    let authority = TestAuthority::new();
    let server =
        TestServer::start(Some(authority.server_config(&["other.luigi-test.invalid"]))).await;
    let client = https_client(&authority, server.port());

    let url = format!("https://{TEST_HOST}:{}/", server.port());
    let error = client.send(get(&url)).await.unwrap_err();

    assert!(matches!(error, EgressError::TlsHandshake { .. }), "{error}");
    server.wait_for_request(TLS_REFUSED).await;
    assert_eq!(server.requests(), vec![TLS_REFUSED.to_owned()]);
}

#[tokio::test]
async fn send_when_nothing_listens_returns_connect_failed() {
    let port = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let client = Setup {
        allow_plain_http: true,
        ..Setup::new(port)
    }
    .client();

    let url = format!("http://{TEST_HOST}:{port}/");
    let error = client.send(get(&url)).await.unwrap_err();

    assert!(
        matches!(error, EgressError::ConnectFailed { .. }),
        "{error}"
    );
    assert!(error.to_string().contains("check that the app is running"));
}

#[tokio::test]
async fn send_when_first_address_refuses_connects_to_next_checked_address() {
    let server = TestServer::start(None).await;
    let client = Setup {
        allow_plain_http: true,
        resolver: StaticResolver::new()
            .with_host(TEST_HOST, [IpAddr::V6(Ipv6Addr::LOCALHOST), LOCALHOST]),
        ..Setup::new(server.port())
    }
    .client();

    let url = format!("http://{TEST_HOST}:{}/", server.port());
    let response = client.send(get(&url)).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn send_when_app_closes_without_reply_returns_exchange_error() {
    let server = TestServer::start(None).await;
    let client = Setup {
        allow_plain_http: true,
        ..Setup::new(server.port())
    }
    .client();

    let url = format!("http://{TEST_HOST}:{}/close", server.port());
    let error = client.send(get(&url)).await.unwrap_err();

    assert!(matches!(error, EgressError::Exchange { .. }), "{error}");
    assert!(error.to_string().contains("HTTP/1.1"));
}

#[tokio::test]
async fn send_when_body_is_cut_short_returns_exchange_error() {
    let server = TestServer::start(None).await;
    let client = Setup {
        allow_plain_http: true,
        ..Setup::new(server.port())
    }
    .client();

    let url = format!("http://{TEST_HOST}:{}/short", server.port());
    let error = client.send(get(&url)).await.unwrap_err();

    assert!(matches!(error, EgressError::Exchange { .. }), "{error}");
}

#[tokio::test]
async fn send_with_unusable_urls_is_refused_without_echoing_the_url() {
    let client = Setup::new(443).client();
    let cases = [
        ("/relative/path", "not absolute"),
        ("https://user:hunter2@app.luigi-test.invalid/", "user info"),
        ("ftp://app.luigi-test.invalid/", "neither https nor http"),
    ];
    for (url, problem) in cases {
        let error = client.send(get(url)).await.unwrap_err();
        let message = error.to_string();
        assert!(matches!(error, EgressError::InvalidUrl { .. }), "{url}");
        assert!(message.contains(problem), "{message}");
        assert!(!message.contains("hunter2"));
    }
}

#[test]
fn egress_client_new_with_unusable_extra_roots_returns_setup_error() {
    let policy = EgressPolicy::new(EgressPolicySettings {
        endpoints: vec![(TEST_HOST.to_owned(), 443)],
        extra_root_certificates_pem: Some(b"no certificate here".to_vec()),
        ..EgressPolicySettings::default()
    })
    .unwrap();
    let resolver: Arc<dyn EgressResolver> = Arc::new(StaticResolver::new());

    let result = EgressClient::new(policy, resolver, EgressLimits::default());

    assert!(matches!(
        result.err(),
        Some(EgressSetupError::InvalidExtraRoots { .. })
    ));
}
