//! Egress-denial check seam. The real in-sandbox check arrives in Phase 2b.

use std::net::{Ipv4Addr, SocketAddrV4};

use super::report::{CheckId, CheckStatus, PreflightCheck};

/// A TEST-NET-1 address (RFC 5737) that is never routable.
pub const EGRESS_CANARY_DESTINATION: SocketAddrV4 =
    SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9);

/// Result of probing whether egress to a destination is blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressProbeResult {
    /// Traffic to the destination was blocked.
    Blocked,
    /// The destination was reachable.
    Reachable,
    /// The probe is not implemented yet.
    NotImplemented {
        /// Why the probe did not run.
        reason: String,
    },
}

/// Probes whether egress to a destination is denied.
pub trait EgressProbe: Send + Sync {
    /// Probes the destination.
    fn probe(&self, destination: SocketAddrV4) -> EgressProbeResult;
}

/// Phase 2a placeholder probe that never touches the network.
#[derive(Debug, Clone, Copy, Default)]
pub struct PendingNamespaceEgressProbe;

impl EgressProbe for PendingNamespaceEgressProbe {
    fn probe(&self, _destination: SocketAddrV4) -> EgressProbeResult {
        EgressProbeResult::NotImplemented {
            reason: "the network-namespace egress check runs inside the sandbox and arrives in \
                     Phase 2b"
                .to_owned(),
        }
    }
}

/// Runs the probe against the canary destination and builds a check.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::egress::{check_egress_denied, PendingNamespaceEgressProbe};
/// use luigi_sandbox::preflight::report::CheckStatus;
/// let check = check_egress_denied(&PendingNamespaceEgressProbe);
/// assert_eq!(check.status, CheckStatus::Warn);
/// ```
#[must_use]
pub fn check_egress_denied(probe: &dyn EgressProbe) -> PreflightCheck {
    let (status, summary, explanation) = match probe.probe(EGRESS_CANARY_DESTINATION) {
        EgressProbeResult::Blocked => (
            CheckStatus::Pass,
            "sandbox egress is denied".to_owned(),
            "Traffic to the canary destination was blocked.".to_owned(),
        ),
        EgressProbeResult::Reachable => (
            CheckStatus::Fail,
            "sandbox egress is not denied".to_owned(),
            "The canary destination was reachable. Sandboxes must have no network egress \
             (ADR-0004)."
                .to_owned(),
        ),
        EgressProbeResult::NotImplemented { reason } => (
            CheckStatus::Warn,
            "egress denial could not be verified".to_owned(),
            reason,
        ),
    };
    PreflightCheck {
        id: CheckId::EgressDeny,
        status,
        summary,
        explanation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeProbe(EgressProbeResult);

    impl EgressProbe for FakeProbe {
        fn probe(&self, destination: SocketAddrV4) -> EgressProbeResult {
            assert_eq!(destination, EGRESS_CANARY_DESTINATION);
            self.0.clone()
        }
    }

    #[test]
    fn check_egress_denied_when_blocked_passes() {
        let check = check_egress_denied(&FakeProbe(EgressProbeResult::Blocked));
        assert_eq!(check.status, CheckStatus::Pass);
    }

    #[test]
    fn check_egress_denied_when_reachable_fails() {
        let check = check_egress_denied(&FakeProbe(EgressProbeResult::Reachable));
        assert_eq!(check.status, CheckStatus::Fail);
    }

    #[test]
    fn check_egress_denied_when_not_implemented_warns_with_reason() {
        let result = EgressProbeResult::NotImplemented {
            reason: "why".to_owned(),
        };
        let check = check_egress_denied(&FakeProbe(result));
        assert_eq!(check.status, CheckStatus::Warn);
        assert_eq!(check.explanation, "why");
    }

    #[test]
    fn probe_when_pending_namespace_probe_returns_not_implemented() {
        let result = PendingNamespaceEgressProbe.probe(EGRESS_CANARY_DESTINATION);
        assert!(matches!(result, EgressProbeResult::NotImplemented { .. }));
    }
}
