//! Egress-denial check seam. The default probes never touch the network; the canary probe that
//! boots a sandbox is Linux-only and opt-in (`luigi doctor --boot-canary`).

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
    /// The probe did not run.
    NotChecked {
        /// Why the probe did not run.
        reason: String,
        /// What to do about it.
        fix: String,
    },
}

/// Probes whether egress to a destination is denied.
pub trait EgressProbe: Send + Sync {
    /// Probes the destination.
    fn probe(&self, destination: SocketAddrV4) -> EgressProbeResult;
}

/// A probe that does not run and says why. It never touches the network or starts a sandbox.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::egress::{
///     EGRESS_CANARY_DESTINATION, EgressProbe, EgressProbeResult, SkippedEgressProbe,
/// };
/// let result = SkippedEgressProbe::needs_boot_canary().probe(EGRESS_CANARY_DESTINATION);
/// assert!(matches!(result, EgressProbeResult::NotChecked { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedEgressProbe {
    reason: String,
    fix: String,
}

impl SkippedEgressProbe {
    /// The host is not Linux, so sandboxes cannot run here.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::preflight::egress::SkippedEgressProbe;
    /// let _probe = SkippedEgressProbe::needs_linux();
    /// ```
    #[must_use]
    pub fn needs_linux() -> Self {
        Self {
            reason: "sandbox runs need Linux".to_owned(),
            fix: "Nothing to do on this host. Use a Linux host for sandbox runs.".to_owned(),
        }
    }

    /// The check runs only when the person asks for the canary sandbox.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::preflight::egress::SkippedEgressProbe;
    /// let _probe = SkippedEgressProbe::needs_boot_canary();
    /// ```
    #[must_use]
    pub fn needs_boot_canary() -> Self {
        Self {
            reason: "run luigi doctor --boot-canary to check".to_owned(),
            fix: "Run luigi doctor --boot-canary on this host.".to_owned(),
        }
    }
}

impl EgressProbe for SkippedEgressProbe {
    fn probe(&self, _destination: SocketAddrV4) -> EgressProbeResult {
        EgressProbeResult::NotChecked {
            reason: self.reason.clone(),
            fix: self.fix.clone(),
        }
    }
}

/// Runs the probe against the canary destination and builds a check.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::egress::{check_egress_denied, SkippedEgressProbe};
/// use luigi_sandbox::preflight::report::CheckStatus;
/// let check = check_egress_denied(&SkippedEgressProbe::needs_linux());
/// assert_eq!(check.status, CheckStatus::Warn);
/// assert_eq!(check.summary, "not checked: sandbox runs need Linux");
/// ```
#[must_use]
pub fn check_egress_denied(probe: &dyn EgressProbe) -> PreflightCheck {
    const REQUIREMENT: &str = "Sandboxes must have no outbound network access.";
    match probe.probe(EGRESS_CANARY_DESTINATION) {
        EgressProbeResult::Blocked => {
            PreflightCheck::pass(CheckId::EgressDeny, "sandbox network access is blocked")
        }
        EgressProbeResult::Reachable => PreflightCheck::problem(
            CheckId::EgressDeny,
            CheckStatus::Fail,
            "sandboxes can reach the network",
            REQUIREMENT,
            "Do not run sandbox tests. Report this as a security bug (see SECURITY.md).",
        ),
        EgressProbeResult::NotChecked { reason, fix } => PreflightCheck::problem(
            CheckId::EgressDeny,
            CheckStatus::Warn,
            format!("not checked: {reason}"),
            REQUIREMENT,
            fix,
        ),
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
        assert!(check.fix.unwrap().contains("SECURITY.md"));
    }

    #[test]
    fn check_egress_denied_when_not_checked_warns_with_reason_and_fix() {
        let result = EgressProbeResult::NotChecked {
            reason: "why".to_owned(),
            fix: "do this".to_owned(),
        };
        let check = check_egress_denied(&FakeProbe(result));
        assert_eq!(check.status, CheckStatus::Warn);
        assert_eq!(check.summary, "not checked: why");
        assert_eq!(check.fix.as_deref(), Some("do this"));
    }

    #[test]
    fn check_egress_denied_when_skipped_for_non_linux_host_uses_the_linux_message() {
        let check = check_egress_denied(&SkippedEgressProbe::needs_linux());
        assert_eq!(check.status, CheckStatus::Warn);
        assert_eq!(check.summary, "not checked: sandbox runs need Linux");
        assert_eq!(
            check.fix.as_deref(),
            Some("Nothing to do on this host. Use a Linux host for sandbox runs.")
        );
    }

    #[test]
    fn check_egress_denied_when_skipped_without_the_flag_asks_for_boot_canary() {
        let check = check_egress_denied(&SkippedEgressProbe::needs_boot_canary());
        assert_eq!(check.status, CheckStatus::Warn);
        assert_eq!(
            check.summary,
            "not checked: run luigi doctor --boot-canary to check"
        );
        assert_eq!(
            check.fix.as_deref(),
            Some("Run luigi doctor --boot-canary on this host.")
        );
    }
}
