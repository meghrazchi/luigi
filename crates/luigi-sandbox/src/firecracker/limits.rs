//! cgroup limits and sandbox profiles applied to a VM (ADR-0054 (i)).

use std::time::Duration;

use luigi_core::primitives::ids::SandboxProfileName;

const BYTES_PER_MIB: u64 = 1024 * 1024;
const CPU_PERIOD_MICROS: u32 = 100_000;

/// Resource limits and timeouts for one sandbox VM.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::SandboxProfileName;
/// use luigi_sandbox::firecracker::limits::limits_for_profile;
///
/// let limits = limits_for_profile(&SandboxProfileName::new("default")?)?;
/// assert_eq!(limits.vcpu_count, 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxLimits {
    /// Number of virtual CPUs.
    pub vcpu_count: u8,
    /// Guest memory in MiB.
    pub memory_mib: u32,
    /// Extra MiB for the VMM itself, added to the cgroup memory limit.
    pub vmm_overhead_mib: u32,
    /// Maximum number of processes and threads in the cgroup.
    pub pids_max: u32,
    /// Time allowed for a cold boot.
    pub cold_boot_timeout: Duration,
    /// Time allowed for a snapshot restore.
    pub restore_timeout: Duration,
    /// Time allowed for the guest agent to accept the first connection.
    pub agent_connect_timeout: Duration,
    /// Time allowed for one action.
    pub action_timeout: Duration,
    /// Time allowed for one whole attempt.
    pub attempt_timeout: Duration,
    /// Time allowed for destroying the VM (ADR-0020: under 2 seconds).
    pub destroy_timeout: Duration,
}

/// Errors from resolving limits.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LimitsError {
    /// The profile is not built in.
    #[error("sandbox profile '{profile}' is not known; use 'default' or 'canary'")]
    UnknownProfile {
        /// The requested profile name.
        profile: String,
    },
    /// Guest memory plus overhead does not fit in 32 bits.
    #[error("memory {memory_mib} MiB plus overhead {overhead_mib} MiB is too large")]
    MemoryTooLarge {
        /// Guest memory in MiB.
        memory_mib: u32,
        /// Overhead in MiB.
        overhead_mib: u32,
    },
}

const fn default_limits() -> SandboxLimits {
    SandboxLimits {
        vcpu_count: 1,
        memory_mib: 128,
        vmm_overhead_mib: 64,
        pids_max: 64,
        cold_boot_timeout: Duration::from_secs(10),
        restore_timeout: Duration::from_secs(2),
        agent_connect_timeout: Duration::from_secs(5),
        action_timeout: Duration::from_secs(30),
        attempt_timeout: Duration::from_secs(120),
        destroy_timeout: Duration::from_secs(2),
    }
}

/// Returns the limits of a built-in profile (`default` or `canary`).
///
/// # Errors
///
/// Returns [`LimitsError::UnknownProfile`] for any other name.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::SandboxProfileName;
/// use luigi_sandbox::firecracker::limits::limits_for_profile;
///
/// let canary = limits_for_profile(&SandboxProfileName::new("canary")?)?;
/// assert_eq!(canary.action_timeout.as_secs(), 5);
/// assert!(limits_for_profile(&SandboxProfileName::new("huge")?).is_err());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn limits_for_profile(profile: &SandboxProfileName) -> Result<SandboxLimits, LimitsError> {
    match profile.as_str() {
        "default" => Ok(default_limits()),
        "canary" => Ok(SandboxLimits {
            action_timeout: Duration::from_secs(5),
            ..default_limits()
        }),
        other => Err(LimitsError::UnknownProfile {
            profile: other.to_owned(),
        }),
    }
}

/// Returns the jailer `--cgroup` values (`file=value`) that enforce the limits.
///
/// # Errors
///
/// Returns [`LimitsError::MemoryTooLarge`] when memory plus overhead overflows.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::SandboxProfileName;
/// use luigi_sandbox::firecracker::limits::{cgroup_settings, limits_for_profile};
///
/// let limits = limits_for_profile(&SandboxProfileName::new("default")?)?;
/// let settings = cgroup_settings(&limits)?;
/// assert_eq!(settings[0], "memory.max=201326592");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn cgroup_settings(limits: &SandboxLimits) -> Result<Vec<String>, LimitsError> {
    let total_mib = limits
        .memory_mib
        .checked_add(limits.vmm_overhead_mib)
        .ok_or(LimitsError::MemoryTooLarge {
            memory_mib: limits.memory_mib,
            overhead_mib: limits.vmm_overhead_mib,
        })?;
    // A u32 of MiB times 2^20 always fits in a u64, so saturating never triggers.
    let memory_bytes = u64::from(total_mib).saturating_mul(BYTES_PER_MIB);
    let cpu_quota = u32::from(limits.vcpu_count).saturating_mul(CPU_PERIOD_MICROS);
    Ok(vec![
        format!("memory.max={memory_bytes}"),
        "memory.swap.max=0".to_owned(),
        format!("cpu.max={cpu_quota} {CPU_PERIOD_MICROS}"),
        format!("pids.max={}", limits.pids_max),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(name: &str) -> SandboxProfileName {
        SandboxProfileName::new(name).expect("valid profile name")
    }

    #[test]
    fn limits_for_profile_default_matches_adr_values() {
        let limits = limits_for_profile(&profile("default")).expect("default");
        assert_eq!(limits.vcpu_count, 1);
        assert_eq!(limits.memory_mib, 128);
        assert_eq!(limits.vmm_overhead_mib, 64);
        assert_eq!(limits.pids_max, 64);
        assert_eq!(limits.cold_boot_timeout, Duration::from_secs(10));
        assert_eq!(limits.restore_timeout, Duration::from_secs(2));
        assert_eq!(limits.agent_connect_timeout, Duration::from_secs(5));
        assert_eq!(limits.action_timeout, Duration::from_secs(30));
        assert_eq!(limits.attempt_timeout, Duration::from_secs(120));
        assert_eq!(limits.destroy_timeout, Duration::from_secs(2));
    }

    #[test]
    fn limits_for_profile_canary_shortens_only_the_action_timeout() {
        let canary = limits_for_profile(&profile("canary")).expect("canary");
        let default = limits_for_profile(&profile("default")).expect("default");
        assert_eq!(canary.action_timeout, Duration::from_secs(5));
        assert_eq!(
            canary,
            SandboxLimits {
                action_timeout: Duration::from_secs(5),
                ..default
            }
        );
    }

    #[test]
    fn limits_for_profile_unknown_name_is_rejected_with_the_name() {
        let error = limits_for_profile(&profile("huge")).expect_err("unknown");
        assert_eq!(
            error,
            LimitsError::UnknownProfile {
                profile: "huge".to_owned()
            }
        );
        assert!(error.to_string().contains("'huge'"));
    }

    #[test]
    fn cgroup_settings_default_profile_lists_the_four_limits() {
        let limits = limits_for_profile(&profile("default")).expect("default");
        assert_eq!(
            cgroup_settings(&limits).expect("settings"),
            vec![
                "memory.max=201326592".to_owned(),
                "memory.swap.max=0".to_owned(),
                "cpu.max=100000 100000".to_owned(),
                "pids.max=64".to_owned(),
            ]
        );
    }

    #[test]
    fn cgroup_settings_two_vcpus_double_the_cpu_quota() {
        let limits = SandboxLimits {
            vcpu_count: 2,
            ..default_limits()
        };
        assert!(
            cgroup_settings(&limits)
                .expect("settings")
                .contains(&"cpu.max=200000 100000".to_owned())
        );
    }

    #[test]
    fn cgroup_settings_memory_overflow_is_rejected() {
        let limits = SandboxLimits {
            memory_mib: u32::MAX,
            ..default_limits()
        };
        let error = cgroup_settings(&limits).expect_err("overflow");
        assert!(matches!(error, LimitsError::MemoryTooLarge { .. }));
        assert!(error.to_string().contains("too large"));
    }
}
