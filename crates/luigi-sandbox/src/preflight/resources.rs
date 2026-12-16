//! Host resources: free disk space and CPU cores (ADR-0053).

use std::{num::NonZeroUsize, path::Path};

use super::report::{CheckId, CheckStatus, PreflightCheck};

/// One gibibyte in bytes.
pub const GIBIBYTE: u64 = 1_073_741_824;
/// One mebibyte in bytes.
pub const MEBIBYTE: u64 = 1_048_576;
/// Below this much free space, runs are likely to fail (2 GiB).
pub const MINIMUM_FREE_BYTES: u64 = 2_147_483_648;
/// Below this much free space, sandbox images and a local model will not fit (10 GiB).
pub const RECOMMENDED_FREE_BYTES: u64 = 10_737_418_240;
/// Below this many cores, attempts run more slowly than intended.
pub const RECOMMENDED_CORES: usize = 2;

/// Returns the bytes available to this user on the file system holding `path`.
///
/// Returns `None` when the file system cannot be queried.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::resources::free_disk_bytes;
/// assert!(free_disk_bytes(std::path::Path::new(".")).is_some());
/// assert_eq!(free_disk_bytes(std::path::Path::new("/definitely/not/here")), None);
/// ```
#[must_use]
pub fn free_disk_bytes(path: &Path) -> Option<u64> {
    let stats = rustix::fs::statvfs(path).ok()?;
    stats.f_bavail.checked_mul(stats.f_frsize)
}

/// Returns the number of CPU cores this process may use, if known.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::resources::available_cores;
/// assert!(available_cores().unwrap_or(1) >= 1);
/// ```
#[must_use]
pub fn available_cores() -> Option<usize> {
    std::thread::available_parallelism()
        .ok()
        .map(NonZeroUsize::get)
}

/// Formats a byte count for people: whole GiB, or whole MiB below 1 GiB.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::resources::format_bytes;
/// assert_eq!(format_bytes(3_221_225_472), "3 GiB");
/// assert_eq!(format_bytes(524_288_000), "500 MiB");
/// ```
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    if bytes >= GIBIBYTE {
        format!("{} GiB", bytes.checked_div(GIBIBYTE).unwrap_or_default())
    } else {
        format!("{} MiB", bytes.checked_div(MEBIBYTE).unwrap_or_default())
    }
}

/// Turns the free space where Luigi stores its data into a check result.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::resources::evaluate_disk_space;
/// use luigi_sandbox::preflight::report::CheckStatus;
/// let path = std::path::Path::new("/data");
/// assert_eq!(evaluate_disk_space(Some(50 * 1_073_741_824), path).status, CheckStatus::Pass);
/// assert_eq!(evaluate_disk_space(Some(1_048_576), path).status, CheckStatus::Fail);
/// ```
#[must_use]
pub fn evaluate_disk_space(free_bytes: Option<u64>, path: &Path) -> PreflightCheck {
    let location = path.display();
    let requirement = format!(
        "At least {} free; {} for sandbox images and a local model.",
        format_bytes(MINIMUM_FREE_BYTES),
        format_bytes(RECOMMENDED_FREE_BYTES)
    );
    match free_bytes {
        None => PreflightCheck::problem(
            CheckId::DiskSpace,
            CheckStatus::Warn,
            format!("free space in {location} could not be read"),
            requirement,
            "Check the free space by hand, for example with `df -h`.",
        ),
        Some(bytes) if bytes < MINIMUM_FREE_BYTES => PreflightCheck::problem(
            CheckId::DiskSpace,
            CheckStatus::Fail,
            format!("only {} free in {location}", format_bytes(bytes)),
            requirement,
            "Free disk space, or run Luigi from a disk with more room.",
        ),
        Some(bytes) if bytes < RECOMMENDED_FREE_BYTES => PreflightCheck::problem(
            CheckId::DiskSpace,
            CheckStatus::Warn,
            format!("{} free in {location}", format_bytes(bytes)),
            requirement,
            "Enough for demo targets. Free more space before using sandbox images.",
        ),
        Some(bytes) => PreflightCheck::pass(
            CheckId::DiskSpace,
            format!("{} free in {location}", format_bytes(bytes)),
        ),
    }
}

/// Turns the CPU core count into a check result.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::resources::evaluate_cpu_cores;
/// use luigi_sandbox::preflight::report::CheckStatus;
/// assert_eq!(evaluate_cpu_cores(Some(8)).status, CheckStatus::Pass);
/// assert_eq!(evaluate_cpu_cores(Some(1)).status, CheckStatus::Warn);
/// ```
#[must_use]
pub fn evaluate_cpu_cores(cores: Option<usize>) -> PreflightCheck {
    const REQUIREMENT: &str = "2 or more CPU cores, so attempts can run in parallel.";
    match cores {
        None => PreflightCheck::problem(
            CheckId::CpuCores,
            CheckStatus::Warn,
            "CPU core count could not be read",
            REQUIREMENT,
            "Nothing to do. Luigi will run attempts one at a time if needed.",
        ),
        Some(count) if count < RECOMMENDED_CORES => PreflightCheck::problem(
            CheckId::CpuCores,
            CheckStatus::Warn,
            format!("{count} CPU core: attempts run one at a time"),
            REQUIREMENT,
            "Use a machine with more cores for faster runs.",
        ),
        Some(count) => PreflightCheck::pass(CheckId::CpuCores, format!("{count} CPU cores")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data_path() -> &'static Path {
        Path::new("/data")
    }

    #[test]
    fn free_disk_bytes_when_path_exists_returns_some() {
        let dir = tempfile::tempdir().unwrap();
        assert!(free_disk_bytes(dir.path()).is_some());
    }

    #[test]
    fn free_disk_bytes_when_path_is_missing_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(free_disk_bytes(&dir.path().join("absent")), None);
    }

    #[test]
    fn available_cores_when_called_returns_at_least_one() {
        assert!(available_cores().unwrap() >= 1);
    }

    #[test]
    fn format_bytes_when_sizes_vary_uses_gib_or_mib() {
        assert_eq!(format_bytes(0), "0 MiB");
        assert_eq!(format_bytes(MEBIBYTE), "1 MiB");
        assert_eq!(format_bytes(GIBIBYTE), "1 GiB");
        assert_eq!(format_bytes(RECOMMENDED_FREE_BYTES), "10 GiB");
    }

    #[test]
    fn evaluate_disk_space_when_unreadable_warns() {
        let check = evaluate_disk_space(None, data_path());
        assert_eq!(check.status, CheckStatus::Warn);
        assert_eq!(check.summary, "free space in /data could not be read");
    }

    #[test]
    fn evaluate_disk_space_when_below_minimum_fails() {
        let check = evaluate_disk_space(Some(MEBIBYTE), data_path());
        assert_eq!(check.status, CheckStatus::Fail);
        assert_eq!(check.summary, "only 1 MiB free in /data");
        assert!(check.requirement.unwrap().contains("2 GiB"));
    }

    #[test]
    fn evaluate_disk_space_when_below_recommended_warns() {
        let check = evaluate_disk_space(Some(MINIMUM_FREE_BYTES), data_path());
        assert_eq!(check.status, CheckStatus::Warn);
        assert_eq!(check.summary, "2 GiB free in /data");
    }

    #[test]
    fn evaluate_disk_space_when_plenty_passes() {
        let check = evaluate_disk_space(Some(RECOMMENDED_FREE_BYTES), data_path());
        assert_eq!(check.status, CheckStatus::Pass);
        assert_eq!(check.fix, None);
    }

    #[test]
    fn evaluate_cpu_cores_when_unknown_warns() {
        assert_eq!(evaluate_cpu_cores(None).status, CheckStatus::Warn);
    }

    #[test]
    fn evaluate_cpu_cores_when_single_core_warns() {
        let check = evaluate_cpu_cores(Some(1));
        assert_eq!(check.status, CheckStatus::Warn);
        assert_eq!(check.summary, "1 CPU core: attempts run one at a time");
    }

    #[test]
    fn evaluate_cpu_cores_when_many_passes() {
        let check = evaluate_cpu_cores(Some(8));
        assert_eq!(check.status, CheckStatus::Pass);
        assert_eq!(check.summary, "8 CPU cores");
    }
}
