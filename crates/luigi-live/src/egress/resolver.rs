//! Name resolution for the egress connector.
//!
//! The connector resolves each host once through an [`EgressResolver`], checks every address, and
//! connects to a checked address. [`SystemResolver`] asks the operating system; [`StaticResolver`]
//! answers from a fixed table, which tests use to map names such as `app.luigi-test.invalid` to
//! `127.0.0.1` (ADR-0061 o). Every answer still goes through the address checks.

use std::{
    collections::BTreeMap,
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
};

/// The future returned by [`EgressResolver::resolve`].
pub type ResolveFuture<'call> =
    Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, ResolveError>> + Send + 'call>>;

/// A failed name resolution. It names the host and never contains request content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "could not resolve `{host}`: {reason}; check the host name in the target configuration and \
     the DNS settings of this machine"
)]
pub struct ResolveError {
    /// The host that was looked up.
    pub host: String,
    /// What went wrong.
    pub reason: String,
}

/// Resolves a host name to addresses.
///
/// # Examples
///
/// ```
/// use std::net::{IpAddr, Ipv4Addr};
/// use luigi_live::egress::{EgressResolver, StaticResolver};
///
/// let resolver = StaticResolver::new().with_host("app.luigi-test.invalid", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
/// let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
/// let addresses = runtime.block_on(resolver.resolve("app.luigi-test.invalid", 443)).unwrap();
/// assert_eq!(addresses, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
/// ```
pub trait EgressResolver: Send + Sync {
    /// Returns every address of `host`. The port is passed for resolvers that need it.
    fn resolve<'call>(&'call self, host: &'call str, port: u16) -> ResolveFuture<'call>;
}

/// The operating system resolver (`getaddrinfo` through `tokio::net::lookup_host`).
///
/// # Examples
///
/// ```
/// use luigi_live::egress::{EgressResolver, SystemResolver};
///
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
/// let addresses = runtime.block_on(SystemResolver.resolve("127.0.0.1", 443)).unwrap();
/// assert_eq!(addresses.len(), 1);
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

impl EgressResolver for SystemResolver {
    fn resolve<'call>(&'call self, host: &'call str, port: u16) -> ResolveFuture<'call> {
        Box::pin(async move {
            let socket_addresses =
                tokio::net::lookup_host((host, port))
                    .await
                    .map_err(|error| ResolveError {
                        host: host.to_owned(),
                        reason: error.to_string(),
                    })?;
            Ok(socket_addresses
                .map(|address| SocketAddr::ip(&address))
                .collect())
        })
    }
}

/// A resolver that answers from a fixed table, for tests and real-like targets.
///
/// # Examples
///
/// ```
/// use std::net::{IpAddr, Ipv4Addr};
/// use luigi_live::egress::{EgressResolver, StaticResolver};
///
/// let resolver = StaticResolver::new();
/// let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
/// assert!(runtime.block_on(resolver.resolve("unknown.invalid", 443)).is_err());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StaticResolver {
    table: BTreeMap<String, Vec<IpAddr>>,
}

impl StaticResolver {
    /// Creates an empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a copy that resolves `host` (lowercased) to `addresses`.
    #[must_use]
    pub fn with_host(mut self, host: &str, addresses: impl IntoIterator<Item = IpAddr>) -> Self {
        self.table
            .insert(host.to_ascii_lowercase(), addresses.into_iter().collect());
        self
    }
}

impl EgressResolver for StaticResolver {
    fn resolve<'call>(&'call self, host: &'call str, _port: u16) -> ResolveFuture<'call> {
        let answer = self
            .table
            .get(&host.to_ascii_lowercase())
            .cloned()
            .ok_or_else(|| ResolveError {
                host: host.to_owned(),
                reason: "the name is not in the static resolver table".to_owned(),
            });
        Box::pin(std::future::ready(answer))
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[tokio::test]
    async fn system_resolver_with_unresolvable_name_returns_error_naming_host() {
        // A NUL byte fails before any DNS query, so the test never leaves the machine.
        let error = SystemResolver
            .resolve("app\0.luigi-test.invalid", 443)
            .await
            .unwrap_err();
        assert_eq!(error.host, "app\0.luigi-test.invalid");
        assert!(error.to_string().contains("check the host name"));
    }

    #[tokio::test]
    async fn system_resolver_with_ip_literal_returns_that_address() {
        let addresses = SystemResolver.resolve("127.0.0.1", 443).await.unwrap();
        assert_eq!(addresses, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    }

    #[tokio::test]
    async fn static_resolver_with_mixed_case_name_returns_addresses() {
        let resolver = StaticResolver::new()
            .with_host("App.Luigi-Test.invalid", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        let addresses = resolver
            .resolve("APP.luigi-test.INVALID", 443)
            .await
            .unwrap();
        assert_eq!(addresses, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    }
}
