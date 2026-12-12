//! Least-privilege check (ADR-0019): Luigi must not run as root.

use super::report::{CheckId, CheckStatus, PreflightCheck};

/// Returns the effective user id of this process.
///
/// # Examples
///
/// ```
/// let _uid: u32 = luigi_sandbox::preflight::privileges::current_effective_uid();
/// ```
#[must_use]
pub fn current_effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Fails when the effective user id is root.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::privileges::evaluate_privileges;
/// use luigi_sandbox::preflight::report::CheckStatus;
/// assert_eq!(evaluate_privileges(1000).status, CheckStatus::Pass);
/// assert_eq!(evaluate_privileges(0).status, CheckStatus::Fail);
/// ```
#[must_use]
pub fn evaluate_privileges(effective_uid: u32) -> PreflightCheck {
    if effective_uid == 0 {
        PreflightCheck {
            id: CheckId::NonRoot,
            status: CheckStatus::Fail,
            summary: "Luigi must not run as root".to_owned(),
            explanation: "Run Luigi as an unprivileged user (least privilege, ADR-0019). Grant \
                          access to the kvm group instead of using root."
                .to_owned(),
        }
    } else {
        PreflightCheck {
            id: CheckId::NonRoot,
            status: CheckStatus::Pass,
            summary: format!("running as unprivileged user (uid {effective_uid})"),
            explanation: "Luigi runs without root privileges (ADR-0019).".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluate_privileges_when_root_fails() {
        let check = evaluate_privileges(0);
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.summary.contains("must not run as root"));
    }

    #[test]
    fn evaluate_privileges_when_unprivileged_passes_with_uid() {
        let check = evaluate_privileges(501);
        assert_eq!(check.status, CheckStatus::Pass);
        assert!(check.summary.contains("501"));
    }

    #[test]
    fn current_effective_uid_when_tests_run_is_not_root() {
        assert_ne!(current_effective_uid(), 0);
    }
}
