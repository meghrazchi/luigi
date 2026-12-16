//! Evidence of one sandbox instance: the console log tail and a JSON summary (ADR-0029).
//!
//! The console log is guest output and therefore untrusted. It is stored as evidence, capped, and
//! never copied into an error message.

use std::{path::Path, time::Duration};

use luigi_core::{
    ports::execution_target::CapturedOutput, primitives::ids::SandboxProfileName,
    results::evidence::EvidenceKind,
};

use super::{limits::SandboxLimits, snapshot_store::LinkMode};

/// Returns the last `limit` bytes of `bytes`, or all of them when they are shorter.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::evidence::tail_capped;
///
/// assert_eq!(tail_capped(b"abcdef", 3), b"def");
/// assert_eq!(tail_capped(b"ab", 3), b"ab");
/// assert_eq!(tail_capped(b"ab", 0), b"");
/// ```
#[must_use]
pub fn tail_capped(bytes: &[u8], limit: usize) -> &[u8] {
    let start = bytes.len().saturating_sub(limit);
    bytes.get(start..).unwrap_or_default()
}

/// Reads the tail of the console log. A missing or unreadable log yields empty evidence.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::evidence::read_console_tail;
///
/// assert!(read_console_tail(std::path::Path::new("/definitely/not/here"), 16).is_empty());
/// ```
#[must_use]
pub fn read_console_tail(path: &Path, limit: usize) -> Vec<u8> {
    std::fs::read(path).map_or_default(|bytes| tail_capped(&bytes, limit).to_vec())
}

/// Wall-clock durations of the lifecycle steps of one instance, in milliseconds.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::evidence::Timings;
///
/// assert_eq!(Timings::default().boot_ms, 0);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timings {
    /// Time spent in `create`.
    pub create_ms: u64,
    /// Time spent in `boot`.
    pub boot_ms: u64,
    /// Time spent in `start`.
    pub start_ms: u64,
}

/// The facts the summary event reports.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::SandboxProfileName;
/// use luigi_sandbox::firecracker::{
///     evidence::{EvidenceSummary, Timings},
///     limits::limits_for_profile,
///     snapshot_store::LinkMode,
/// };
///
/// let profile = SandboxProfileName::new("default")?;
/// let limits = limits_for_profile(&profile)?;
/// let summary = EvidenceSummary {
///     jail_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
///     profile: &profile,
///     timings: Timings::default(),
///     link_mode: LinkMode::HardLinked,
///     limits: &limits,
/// };
/// assert!(luigi_sandbox::firecracker::evidence::summary_event(&summary).len() > 2);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, Copy)]
pub struct EvidenceSummary<'summary> {
    /// The jail (and instance) identifier.
    pub jail_id: &'summary str,
    /// The sandbox profile name.
    pub profile: &'summary SandboxProfileName,
    /// Lifecycle timings.
    pub timings: Timings,
    /// How the image and snapshot files reached the jail.
    pub link_mode: LinkMode,
    /// The limits the instance ran under.
    pub limits: &'summary SandboxLimits,
}

/// Describes a link mode in the summary.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::{evidence::link_mode_label, snapshot_store::LinkMode};
///
/// assert_eq!(link_mode_label(LinkMode::Copied), "copied");
/// ```
#[must_use]
pub const fn link_mode_label(mode: LinkMode) -> &'static str {
    match mode {
        LinkMode::HardLinked => "hard-linked",
        LinkMode::Copied => "copied",
    }
}

/// Milliseconds of a duration, saturating at `u64::MAX`.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use luigi_sandbox::firecracker::evidence::duration_ms;
///
/// assert_eq!(duration_ms(Duration::from_secs(2)), 2000);
/// assert_eq!(duration_ms(Duration::MAX), u64::MAX);
/// ```
#[must_use]
pub fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Builds the JSON bytes of the summary event.
#[must_use]
pub fn summary_event(summary: &EvidenceSummary<'_>) -> Vec<u8> {
    let limits = summary.limits;
    let event = serde_json::json!({
        "jail_id": summary.jail_id,
        "profile": summary.profile.as_str(),
        "timings_ms": {
            "create": summary.timings.create_ms,
            "boot": summary.timings.boot_ms,
            "start": summary.timings.start_ms,
        },
        "link_mode": link_mode_label(summary.link_mode),
        "limits": {
            "vcpu_count": limits.vcpu_count,
            "memory_mib": limits.memory_mib,
            "vmm_overhead_mib": limits.vmm_overhead_mib,
            "pids_max": limits.pids_max,
            "cold_boot_timeout_ms": duration_ms(limits.cold_boot_timeout),
            "restore_timeout_ms": duration_ms(limits.restore_timeout),
            "agent_connect_timeout_ms": duration_ms(limits.agent_connect_timeout),
            "action_timeout_ms": duration_ms(limits.action_timeout),
            "attempt_timeout_ms": duration_ms(limits.attempt_timeout),
            "destroy_timeout_ms": duration_ms(limits.destroy_timeout),
        },
    });
    // A JSON value made of strings and numbers always serialises.
    serde_json::to_vec(&event).unwrap_or_default()
}

/// Wraps the console tail and the summary as the two evidence outputs of `collect`.
///
/// The log is capped at `limit` bytes first, so wrapping cannot exceed the port's limit.
#[must_use]
pub fn evidence_outputs(console: &[u8], summary: Vec<u8>, limit: usize) -> Vec<CapturedOutput> {
    [
        (EvidenceKind::Log, tail_capped(console, limit).to_vec()),
        (EvidenceKind::Event, summary),
    ]
    .into_iter()
    .filter_map(|(kind, content)| CapturedOutput::new(kind, content).ok())
    .collect()
}

#[cfg(test)]
mod tests {
    use luigi_core::ports::execution_target::MAX_CAPTURED_OUTPUT_BYTES;

    use super::*;
    use crate::firecracker::limits::limits_for_profile;

    #[test]
    fn tail_capped_when_longer_than_limit_returns_the_last_bytes() {
        assert_eq!(tail_capped(b"abcdef", 3), b"def");
    }

    #[test]
    fn tail_capped_when_shorter_or_zero_limit_returns_all_or_nothing() {
        assert_eq!(tail_capped(b"ab", 5), b"ab");
        assert_eq!(tail_capped(b"ab", 2), b"ab");
        assert_eq!(tail_capped(b"ab", 0), b"");
        assert_eq!(tail_capped(b"", 0), b"");
    }

    #[test]
    fn read_console_tail_when_log_is_missing_returns_empty_evidence() {
        let directory = tempfile::tempdir().unwrap();
        assert_eq!(
            read_console_tail(&directory.path().join("console.log"), 8).len(),
            0
        );
    }

    #[test]
    fn read_console_tail_when_log_is_longer_than_limit_returns_the_tail() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("console.log");
        std::fs::write(&path, b"0123456789").unwrap();
        assert_eq!(read_console_tail(&path, 4), b"6789");
    }

    #[test]
    fn link_mode_label_for_both_modes_returns_stable_words() {
        assert_eq!(link_mode_label(LinkMode::HardLinked), "hard-linked");
        assert_eq!(link_mode_label(LinkMode::Copied), "copied");
    }

    #[test]
    fn duration_ms_when_huge_saturates() {
        assert_eq!(duration_ms(Duration::from_millis(1500)), 1500);
        assert_eq!(duration_ms(Duration::MAX), u64::MAX);
    }

    #[test]
    fn summary_event_for_default_profile_reports_ids_timings_link_and_limits() {
        let profile = SandboxProfileName::new("default").unwrap();
        let limits = limits_for_profile(&profile).unwrap();
        let summary = EvidenceSummary {
            jail_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            profile: &profile,
            timings: Timings {
                create_ms: 1,
                boot_ms: 2,
                start_ms: 3,
            },
            link_mode: LinkMode::Copied,
            limits: &limits,
        };

        let event: serde_json::Value = serde_json::from_slice(&summary_event(&summary)).unwrap();

        assert_eq!(event["jail_id"], "01ARZ3NDEKTSV4RRFFQ69G5FAV");
        assert_eq!(event["profile"], "default");
        assert_eq!(event["timings_ms"]["boot"], 2);
        assert_eq!(event["link_mode"], "copied");
        assert_eq!(event["limits"]["memory_mib"], 128);
        assert_eq!(event["limits"]["action_timeout_ms"], 30_000);
    }

    #[test]
    fn evidence_outputs_with_oversized_console_caps_the_log_and_keeps_the_event() {
        let console = vec![b'x'; MAX_CAPTURED_OUTPUT_BYTES + 10];

        let outputs = evidence_outputs(&console, b"{}".to_vec(), MAX_CAPTURED_OUTPUT_BYTES);

        assert_eq!(outputs.len(), 2);
        assert_eq!(outputs[0].kind(), EvidenceKind::Log);
        assert_eq!(outputs[0].content().len(), MAX_CAPTURED_OUTPUT_BYTES);
        assert_eq!(outputs[1].kind(), EvidenceKind::Event);
    }

    #[test]
    fn evidence_outputs_with_oversized_summary_drops_only_that_output() {
        let summary = vec![b'y'; MAX_CAPTURED_OUTPUT_BYTES + 1];

        let outputs = evidence_outputs(b"log", summary, MAX_CAPTURED_OUTPUT_BYTES);

        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].kind(), EvidenceKind::Log);
    }
}
