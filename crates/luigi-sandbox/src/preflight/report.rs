//! Preflight check results and the aggregate report.

use serde::Serialize;

/// Outcome of one preflight check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckStatus {
    /// The check passed.
    Pass,
    /// The check could not fully run or found a minor issue.
    Warn,
    /// The check failed; the host is not ready.
    Fail,
}

impl CheckStatus {
    /// Returns the stable lowercase slug of the status.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::preflight::report::CheckStatus;
    /// assert_eq!(CheckStatus::Warn.slug(), "warn");
    /// ```
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

/// Identifier of a preflight check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckId {
    /// The KVM device is usable.
    Kvm,
    /// Luigi is not running as root.
    NonRoot,
    /// Sandbox egress is denied.
    EgressDeny,
}

impl CheckId {
    /// Returns the stable kebab-case slug of the check.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::preflight::report::CheckId;
    /// assert_eq!(CheckId::EgressDeny.slug(), "egress-deny");
    /// ```
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Kvm => "kvm",
            Self::NonRoot => "non-root",
            Self::EgressDeny => "egress-deny",
        }
    }
}

/// The result of a single preflight check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreflightCheck {
    /// Which check this is.
    pub id: CheckId,
    /// The outcome.
    pub status: CheckStatus,
    /// One-line summary.
    pub summary: String,
    /// Longer explanation with remediation.
    pub explanation: String,
}

/// All preflight check results for a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreflightReport {
    checks: Vec<PreflightCheck>,
    has_failures: bool,
}

impl PreflightReport {
    /// Builds a report from check results.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::preflight::report::PreflightReport;
    /// assert!(!PreflightReport::new(Vec::new()).has_failures());
    /// ```
    #[must_use]
    pub fn new(checks: Vec<PreflightCheck>) -> Self {
        let has_failures = checks.iter().any(|check| check.status == CheckStatus::Fail);
        Self {
            checks,
            has_failures,
        }
    }

    /// Returns the checks in order.
    #[must_use]
    pub fn checks(&self) -> &[PreflightCheck] {
        &self.checks
    }

    /// Returns true when any check failed.
    #[must_use]
    pub const fn has_failures(&self) -> bool {
        self.has_failures
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(status: CheckStatus) -> PreflightCheck {
        PreflightCheck {
            id: CheckId::Kvm,
            status,
            summary: "s".to_owned(),
            explanation: "e".to_owned(),
        }
    }

    #[test]
    fn slug_when_each_variant_returns_kebab_case() {
        assert_eq!(CheckStatus::Pass.slug(), "pass");
        assert_eq!(CheckStatus::Warn.slug(), "warn");
        assert_eq!(CheckStatus::Fail.slug(), "fail");
        assert_eq!(CheckId::Kvm.slug(), "kvm");
        assert_eq!(CheckId::NonRoot.slug(), "non-root");
        assert_eq!(CheckId::EgressDeny.slug(), "egress-deny");
    }

    #[test]
    fn has_failures_when_any_check_fails_returns_true() {
        let report = PreflightReport::new(vec![check(CheckStatus::Pass), check(CheckStatus::Fail)]);
        assert!(report.has_failures());
        assert_eq!(report.checks().len(), 2);
    }

    #[test]
    fn has_failures_when_only_pass_and_warn_returns_false() {
        let report = PreflightReport::new(vec![check(CheckStatus::Pass), check(CheckStatus::Warn)]);
        assert!(!report.has_failures());
    }
}
