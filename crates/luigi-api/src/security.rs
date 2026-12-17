//! The request checks of local mode (ADR-0060 f, ADR-0065).
//!
//! They are the `Host` and `Origin` of every request, the bearer token of every API request,
//! the role of every route, strict response headers, a request timeout and the metrics and
//! span of each request.
//!
//! The order is fixed by the router: headers on every answer, then the host and origin check,
//! then the token (so an unknown API path answers 401 before 404), then the route's role, and
//! only then the handler.
//!
//! A UI page may carry its own Content-Security-Policy from the UI build's `csp-manifest.json`
//! (ADR-0064) as a [`PagePolicy`]; every other answer gets the fixed policy.

use std::{sync::Arc, time::Instant};

use axum::{
    extract::{Request, State},
    http::{
        HeaderMap, HeaderName, HeaderValue,
        header::{
            AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, HOST, ORIGIN, REFERRER_POLICY,
            WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
        },
    },
    middleware::Next,
    response::{IntoResponse, Response},
};
use luigi_app::{local_token::LocalToken, stores::Stores};
use tracing::Instrument;

use crate::{
    problem::{FORBIDDEN, FOREIGN_ORIGIN, Problem, TIMEOUT, UNAUTHENTICATED},
    routes::Route,
    state::ApiState,
};

pub mod policy;

/// The name of the API's token file.
pub const API_TOKEN_FILE_NAME: &str = "api-token";

/// The content security policy of every answer without a [`PagePolicy`]: the UI loads only its
/// own scripts, styles, images and fonts, talks only to this server, and is never framed.
pub const CONTENT_SECURITY_POLICY_VALUE: &str = "default-src 'self'; script-src 'self'; \
     style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; \
     object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// A UI page's own Content-Security-Policy, sent instead of the fixed one.
///
/// [`security_headers`] sends it instead of [`CONTENT_SECURITY_POLICY_VALUE`]. Only a policy
/// that passes [`policy::policy_problem`] can be made: `'self'` and hashes for scripts, never
/// `'unsafe-inline'`, `'unsafe-eval'` or another host, and `frame-ancestors`, `base-uri` and
/// `object-src` `'none'`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PagePolicy(HeaderValue);

impl PagePolicy {
    /// `policy` as a page's policy when it is safe; otherwise none, and the page gets the fixed
    /// policy.
    #[must_use]
    pub fn checked(policy: &str) -> Option<Self> {
        if policy::policy_problem(policy).is_some() {
            return None;
        }
        HeaderValue::from_str(policy).ok().map(Self)
    }
}

/// The hosts and origins a request may name: `127.0.0.1` and `localhost` on the server's port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalOrigins {
    hosts: [String; 2],
    origins: [String; 2],
}

impl LocalOrigins {
    /// The hosts and origins of a server on `port`.
    #[must_use]
    pub fn for_port(port: u16) -> Self {
        Self {
            hosts: [format!("127.0.0.1:{port}"), format!("localhost:{port}")],
            origins: [
                format!("http://127.0.0.1:{port}"),
                format!("http://localhost:{port}"),
            ],
        }
    }

    /// Whether `host` is the server's.
    fn knows_host(&self, host: &str) -> bool {
        self.hosts
            .iter()
            .any(|known| known.eq_ignore_ascii_case(host))
    }

    /// Whether `origin` is the server's.
    fn knows_origin(&self, origin: &str) -> bool {
        self.origins
            .iter()
            .any(|known| known.eq_ignore_ascii_case(origin))
    }
}

/// The text of a header, when it is present and readable.
fn header_text<'headers>(headers: &'headers HeaderMap, name: &HeaderName) -> Option<&'headers str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// Refuses a request whose `Host` is not the server's (DNS rebinding) or whose `Origin` is
/// another site's: 403 either way.
pub async fn check_origin(
    State(origins): State<Arc<LocalOrigins>>,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let host_is_known = header_text(headers, &HOST).is_some_and(|host| origins.knows_host(host));
    let origin_is_known =
        header_text(headers, &ORIGIN).is_none_or(|origin| origins.knows_origin(origin));
    if host_is_known && origin_is_known {
        next.run(request).await
    } else {
        Problem::new(
            FOREIGN_ORIGIN,
            "the request's Host or Origin is not this server's 127.0.0.1 or localhost address",
        )
        .into_response()
    }
}

/// The bearer token of an `Authorization` header value, if it has one.
fn bearer_token(header: &str) -> Option<&str> {
    header
        .split_once(' ')
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim())
}

/// Lets an API request through only with the server's bearer token; every other one gets 401.
pub async fn require_bearer(
    State(token): State<Arc<LocalToken>>,
    request: Request,
    next: Next,
) -> Response {
    let is_authorized = header_text(request.headers(), &AUTHORIZATION)
        .and_then(bearer_token)
        .is_some_and(|presented| token.matches(presented));
    if is_authorized {
        next.run(request).await
    } else {
        let mut response = Problem::new(
            UNAUTHENTICATED,
            "the request has no valid bearer token; nothing was read or changed",
        )
        .into_response();
        response
            .headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        response
    }
}

/// Adds the strict headers to every answer. The Content-Security-Policy is the answer's
/// [`PagePolicy`] when it has one, and otherwise the fixed policy; a header set any other way is
/// replaced.
pub async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let content_security_policy = response
        .extensions_mut()
        .remove::<PagePolicy>()
        .map_or_else(
            || HeaderValue::from_static(CONTENT_SECURITY_POLICY_VALUE),
            |page_policy| page_policy.0,
        );
    let headers = response.headers_mut();
    headers.insert(CONTENT_SECURITY_POLICY, content_security_policy);
    for (name, value) in [
        (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (X_FRAME_OPTIONS, "DENY"),
        (REFERRER_POLICY, "no-referrer"),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers
        .entry(CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    response
}

/// One route and the state its guard reads.
pub struct Guarded<S> {
    /// The route.
    pub route: Route,
    /// The server's state.
    pub state: Arc<ApiState<S>>,
}

impl<S> Clone for Guarded<S> {
    fn clone(&self) -> Self {
        Self {
            route: self.route,
            state: Arc::clone(&self.state),
        }
    }
}

/// The refusal of a route whose role the caller lacks.
fn forbidden(route: Route) -> Response {
    Problem::new(
        FORBIDDEN,
        format!(
            "{} needs the role `{}` (ADR-0027), which this caller does not have; nothing was \
             read or changed",
            route.operation_id(),
            route.required_role().slug()
        ),
    )
    .into_response()
}

/// The answer of a request that ran out of time.
fn timed_out() -> Response {
    Problem::new(
        TIMEOUT,
        "the request did not finish in time and was stopped",
    )
    .into_response()
}

/// Checks the route's role, bounds the request's time (not a stream's), and records its span
/// and metrics. Every route goes through here before its handler.
pub async fn guard<S: Stores>(
    State(guarded): State<Guarded<S>>,
    request: Request,
    next: Next,
) -> Response {
    let Guarded { route, state } = guarded;
    let started = Instant::now();
    let span = tracing::info_span!(
        "api_request",
        operation = route.operation_id(),
        method = %route.method(),
        required_role = route.required_role().slug(),
        status = tracing::field::Empty,
    );
    let answered = async {
        if !state.caller.holds(route.required_role()) {
            return forbidden(route);
        }
        if route.is_stream() {
            return next.run(request).await;
        }
        tokio::time::timeout(state.timing.request_timeout, next.run(request))
            .await
            .unwrap_or_else(|_elapsed| timed_out())
    }
    .instrument(span.clone())
    .await;
    let status = answered.status().as_u16();
    span.record("status", status);
    state
        .metrics
        .record(route.operation_id(), status, started.elapsed());
    answered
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
    fn page_policy_checked_when_the_policy_is_safe_keeps_it_and_otherwise_refuses_it() {
        // Arrange
        let safe = "default-src 'none'; script-src 'self' 'sha256-Ab0='; object-src 'none'; \
             base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

        // Act / Assert
        assert_eq!(
            PagePolicy::checked(safe),
            Some(PagePolicy(HeaderValue::from_static(safe)))
        );
        assert_eq!(PagePolicy::checked(CONTENT_SECURITY_POLICY_VALUE), None);
        assert_eq!(
            PagePolicy::checked(&safe.replace("'self' 'sha", "'unsafe-inline' 'sha")),
            None
        );
    }

    #[test]
    fn local_origins_when_asked_knows_only_loopback_on_the_port() {
        // Arrange
        let origins = LocalOrigins::for_port(7000);

        // Act / Assert
        assert!(origins.knows_host("127.0.0.1:7000"));
        assert!(origins.knows_host("LOCALHOST:7000"));
        assert!(!origins.knows_host("127.0.0.1:7001"));
        assert!(!origins.knows_host("evil.example:7000"));
        assert!(origins.knows_origin("http://localhost:7000"));
        assert!(!origins.knows_origin("http://evil.example"));
        assert!(!origins.knows_origin("null"));
    }
}
