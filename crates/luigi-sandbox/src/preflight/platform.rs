//! Operating system and CPU architecture support (ADR-0028, ADR-0053).

use super::report::{CheckId, CheckStatus, PreflightCheck};

/// CPU architectures the sandbox supports (Firecracker runs on these two).
pub const SUPPORTED_ARCHITECTURES: [&str; 2] = ["x86_64", "aarch64"];

/// How much of Luigi a platform can run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformSupport {
    /// Linux on a supported architecture: everything, including sandbox runs.
    Full,
    /// macOS: the demo targets only; sandbox runs need Linux.
    DemoOnly,
    /// Windows: not supported yet (ADR-0028).
    WindowsNotYet,
    /// Linux on an architecture the sandbox does not support.
    UnsupportedArchitecture,
    /// Any other operating system.
    UnsupportedSystem,
}

/// Classifies an OS and architecture pair, as named in `std::env::consts`.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::platform::{classify_platform, PlatformSupport};
/// assert_eq!(classify_platform("linux", "aarch64"), PlatformSupport::Full);
/// assert_eq!(classify_platform("macos", "aarch64"), PlatformSupport::DemoOnly);
/// ```
#[must_use]
pub fn classify_platform(os: &str, arch: &str) -> PlatformSupport {
    match os {
        "linux" if SUPPORTED_ARCHITECTURES.contains(&arch) => PlatformSupport::Full,
        "linux" => PlatformSupport::UnsupportedArchitecture,
        "macos" => PlatformSupport::DemoOnly,
        "windows" => PlatformSupport::WindowsNotYet,
        _ => PlatformSupport::UnsupportedSystem,
    }
}

/// Returns the name people know the operating system by.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::platform::display_os_name;
/// assert_eq!(display_os_name("macos"), "macOS");
/// assert_eq!(display_os_name("freebsd"), "freebsd");
/// ```
#[must_use]
pub fn display_os_name(os: &str) -> &str {
    match os {
        "linux" => "Linux",
        "macos" => "macOS",
        "windows" => "Windows",
        other => other,
    }
}

/// Turns the platform into a check result.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::platform::evaluate_platform;
/// use luigi_sandbox::preflight::report::CheckStatus;
/// assert_eq!(evaluate_platform("linux", "x86_64").status, CheckStatus::Pass);
/// assert_eq!(evaluate_platform("macos", "aarch64").status, CheckStatus::Warn);
/// ```
#[must_use]
pub fn evaluate_platform(os: &str, arch: &str) -> PreflightCheck {
    let name = display_os_name(os);
    match classify_platform(os, arch) {
        PlatformSupport::Full => {
            PreflightCheck::pass(CheckId::Platform, format!("{name} {arch} is supported"))
        }
        PlatformSupport::DemoOnly => PreflightCheck::problem(
            CheckId::Platform,
            CheckStatus::Warn,
            format!("{name} {arch}: demo targets only"),
            "Linux (x86_64 or aarch64) with KVM, for sandbox runs.",
            "Use demo targets here, or run Luigi on a Linux host or VM for sandbox runs.",
        ),
        PlatformSupport::WindowsNotYet => PreflightCheck::problem(
            CheckId::Platform,
            CheckStatus::Fail,
            format!("{name} {arch} is not supported yet"),
            "Linux (x86_64 or aarch64), or macOS for demo targets.",
            "Run Luigi in WSL2 or on a Linux host. Windows support is planned.",
        ),
        PlatformSupport::UnsupportedArchitecture => PreflightCheck::problem(
            CheckId::Platform,
            CheckStatus::Fail,
            format!("{name} on {arch} is not supported"),
            "An x86_64 or aarch64 CPU.",
            "Run Luigi on an x86_64 or aarch64 machine.",
        ),
        PlatformSupport::UnsupportedSystem => PreflightCheck::problem(
            CheckId::Platform,
            CheckStatus::Fail,
            format!("{name} {arch} is not supported"),
            "Linux (x86_64 or aarch64), or macOS for demo targets.",
            "Run Luigi on a Linux host or VM.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_platform_when_each_kind_returns_expected_support() {
        assert_eq!(classify_platform("linux", "x86_64"), PlatformSupport::Full);
        assert_eq!(classify_platform("linux", "aarch64"), PlatformSupport::Full);
        assert_eq!(
            classify_platform("linux", "riscv64"),
            PlatformSupport::UnsupportedArchitecture
        );
        assert_eq!(
            classify_platform("macos", "x86_64"),
            PlatformSupport::DemoOnly
        );
        assert_eq!(
            classify_platform("windows", "x86_64"),
            PlatformSupport::WindowsNotYet
        );
        assert_eq!(
            classify_platform("freebsd", "x86_64"),
            PlatformSupport::UnsupportedSystem
        );
    }

    #[test]
    fn display_os_name_when_known_returns_brand_name() {
        assert_eq!(display_os_name("linux"), "Linux");
        assert_eq!(display_os_name("macos"), "macOS");
        assert_eq!(display_os_name("windows"), "Windows");
        assert_eq!(display_os_name("haiku"), "haiku");
    }

    #[test]
    fn evaluate_platform_when_linux_supported_passes_without_fix() {
        let check = evaluate_platform("linux", "x86_64");
        assert_eq!(check.status, CheckStatus::Pass);
        assert_eq!(check.summary, "Linux x86_64 is supported");
        assert_eq!(check.fix, None);
    }

    #[test]
    fn evaluate_platform_when_macos_warns_demo_only() {
        let check = evaluate_platform("macos", "aarch64");
        assert_eq!(check.status, CheckStatus::Warn);
        assert_eq!(check.summary, "macOS aarch64: demo targets only");
        assert!(check.requirement.unwrap().contains("KVM"));
    }

    #[test]
    fn evaluate_platform_when_windows_fails_and_suggests_wsl() {
        let check = evaluate_platform("windows", "x86_64");
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.fix.unwrap().contains("WSL2"));
    }

    #[test]
    fn evaluate_platform_when_unsupported_architecture_fails() {
        let check = evaluate_platform("linux", "riscv64");
        assert_eq!(check.status, CheckStatus::Fail);
        assert_eq!(check.summary, "Linux on riscv64 is not supported");
    }

    #[test]
    fn evaluate_platform_when_unknown_system_fails() {
        let check = evaluate_platform("freebsd", "x86_64");
        assert_eq!(check.status, CheckStatus::Fail);
        assert_eq!(check.summary, "freebsd x86_64 is not supported");
    }
}
