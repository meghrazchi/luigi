//! The snapshot boot benchmark (p95 budget of 300 ms, ADR-0020; method in ADR-0054 (g)).
//!
//! Report rendering is pure and tested on every platform; the VM run is Linux only.

use std::time::Duration;

use serde::Serialize;

use crate::percentiles::BootStats;

/// How the sample is measured; part of every report.
pub const METHOD: &str = "create+boot(snapshot load, resume)+start(agent HelloAck)";

/// The result of one benchmark run (sample size included, ADR-0013).
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use luigi_sandbox_tests::{boot_benchmark::BootReport, percentiles::BootStats};
///
/// let stats = BootStats::from_samples(&[Duration::from_millis(80)]).unwrap();
/// let report = BootReport::new(&stats, 3, Duration::from_millis(300));
/// assert!(report.passed);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BootReport {
    /// Number of measured restores.
    pub samples: usize,
    /// Number of warm-up restores.
    pub warmup: usize,
    /// Median, in whole milliseconds.
    pub p50_ms: u64,
    /// 95th percentile, in whole milliseconds.
    pub p95_ms: u64,
    /// Fastest sample, in whole milliseconds.
    pub min_ms: u64,
    /// Slowest sample, in whole milliseconds.
    pub max_ms: u64,
    /// The p95 budget in milliseconds.
    pub budget_ms: u64,
    /// True when the p95 is below the budget.
    pub passed: bool,
    /// What one sample measures.
    pub method: &'static str,
}

fn whole_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

impl BootReport {
    /// Builds the report; it passes only when p95 is strictly below the budget.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use luigi_sandbox_tests::{boot_benchmark::BootReport, percentiles::BootStats};
    ///
    /// let stats = BootStats::from_samples(&[Duration::from_millis(300)]).unwrap();
    /// assert!(!BootReport::new(&stats, 0, Duration::from_millis(300)).passed);
    /// ```
    #[must_use]
    pub fn new(stats: &BootStats, warmup: usize, budget: Duration) -> Self {
        Self {
            samples: stats.samples,
            warmup,
            p50_ms: whole_millis(stats.p50),
            p95_ms: whole_millis(stats.p95),
            min_ms: whole_millis(stats.min),
            max_ms: whole_millis(stats.max),
            budget_ms: whole_millis(budget),
            passed: stats.p95 < budget,
            method: METHOD,
        }
    }

    /// The JSON report.
    ///
    /// # Errors
    ///
    /// Returns the serialisation error (not expected for this plain struct).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use luigi_sandbox_tests::{boot_benchmark::BootReport, percentiles::BootStats};
    ///
    /// let stats = BootStats::from_samples(&[Duration::from_millis(80)]).unwrap();
    /// let json = BootReport::new(&stats, 3, Duration::from_millis(300)).to_json().unwrap();
    /// assert!(json.contains("\"p95_ms\": 80"));
    /// ```
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// A markdown table for `$GITHUB_STEP_SUMMARY`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use luigi_sandbox_tests::{boot_benchmark::BootReport, percentiles::BootStats};
    ///
    /// let stats = BootStats::from_samples(&[Duration::from_millis(80)]).unwrap();
    /// let table = BootReport::new(&stats, 3, Duration::from_millis(300)).to_markdown();
    /// assert!(table.contains("| p95 | 80 ms |"));
    /// ```
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let verdict = if self.passed { "PASS" } else { "FAIL" };
        format!(
            "### Snapshot boot benchmark: {verdict}\n\n\
             | Metric | Value |\n| --- | --- |\n\
             | samples (n) | {} |\n| warm-up restores | {} |\n\
             | min | {} ms |\n| p50 | {} ms |\n| p95 | {} ms |\n| max | {} ms |\n\
             | budget (p95 below) | {} ms |\n\n\
             Method: {}. Percentiles use the nearest-rank method.\n",
            self.samples,
            self.warmup,
            self.min_ms,
            self.p50_ms,
            self.p95_ms,
            self.max_ms,
            self.budget_ms,
            self.method
        )
    }
}

/// Errors of a benchmark run.
#[derive(Debug, thiserror::Error)]
pub enum BenchmarkError {
    /// A lifecycle step failed.
    #[error("{step} failed: {message}")]
    Step {
        /// The step that failed.
        step: &'static str,
        /// The reason.
        message: String,
    },
    /// No sample was measured.
    #[error("no samples were measured")]
    NoSamples,
}

#[cfg(target_os = "linux")]
pub use restore_runs::run_boot_benchmark;

#[cfg(target_os = "linux")]
mod restore_runs {
    use std::time::{Duration, Instant};

    use luigi_core::{
        ports::{
            execution_target::{ExecutionTargetPort, TargetSpec},
            os_family::OsFamily,
        },
        primitives::{
            content_hash::ContentHash,
            ids::{SandboxProfileName, TargetId, TargetInstanceId},
        },
    };
    use luigi_sandbox::firecracker::adapter::FirecrackerTarget;

    use super::{BenchmarkError, BootReport};
    use crate::{percentiles::BootStats, suite_config::SuiteConfig};

    fn step(step: &'static str, error: impl std::fmt::Display) -> BenchmarkError {
        BenchmarkError::Step {
            step,
            message: error.to_string(),
        }
    }

    fn spec(snapshot: Option<ContentHash>) -> Result<TargetSpec, BenchmarkError> {
        Ok(TargetSpec {
            target_id: TargetId::new("boot-benchmark").map_err(|error| step("spec", error))?,
            os_family: OsFamily::Linux,
            sandbox_profile: SandboxProfileName::new("default")
                .map_err(|error| step("spec", error))?,
            snapshot,
        })
    }

    /// Cold-boots the golden VM, snapshots it and destroys it.
    fn golden_snapshot(target: &FirecrackerTarget) -> Result<ContentHash, BenchmarkError> {
        let created = target
            .create(&spec(None)?)
            .map_err(|error| step("golden create", error))?;
        let instance = created.instance_id();
        let outcome = target
            .boot(created)
            .and_then(|booted| target.start(booted))
            .map_err(|error| step("golden boot", error))
            .and_then(|running| {
                target
                    .create_snapshot(&running)
                    .map_err(|error| step("snapshot", error))
            });
        let destroyed = target.destroy(&instance);
        let snapshot = outcome?;
        destroyed.map_err(|error| step("golden destroy", error))?;
        Ok(snapshot)
    }

    /// One timed restore: create + boot + start. The VM is destroyed outside the timed region.
    fn timed_restore(
        target: &FirecrackerTarget,
        snapshot: &ContentHash,
    ) -> Result<Duration, BenchmarkError> {
        let restore_spec = spec(Some(*snapshot))?;
        let started = Instant::now();
        let created = target
            .create(&restore_spec)
            .map_err(|error| step("restore create", error))?;
        let instance: TargetInstanceId = created.instance_id();
        let booted = target.boot(created).and_then(|booted| target.start(booted));
        let elapsed = started.elapsed();
        let destroyed = target.destroy(&instance);
        booted.map_err(|error| step("restore boot", error))?;
        destroyed.map_err(|error| step("restore destroy", error))?;
        Ok(elapsed)
    }

    /// Runs the benchmark: one golden snapshot, `warmup` unmeasured restores and `samples` timed
    /// restores. Every VM is destroyed, also on failure.
    ///
    /// # Errors
    ///
    /// Returns [`BenchmarkError`] when a lifecycle step fails or nothing was measured.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use luigi_sandbox::firecracker::adapter::FirecrackerTarget;
    /// use luigi_sandbox_tests::{boot_benchmark::run_boot_benchmark, suite_config::SuiteConfig};
    ///
    /// let target = FirecrackerTarget::from_environment().expect("KVM host");
    /// let config = SuiteConfig::from_environment().expect("valid settings");
    /// let report = run_boot_benchmark(&target, &config).expect("benchmark ran");
    /// assert!(report.passed);
    /// ```
    pub fn run_boot_benchmark(
        target: &FirecrackerTarget,
        config: &SuiteConfig,
    ) -> Result<BootReport, BenchmarkError> {
        let snapshot = golden_snapshot(target)?;
        for _ in 0..config.warmup {
            timed_restore(target, &snapshot)?;
        }
        let samples = (0..config.samples)
            .map(|_| timed_restore(target, &snapshot))
            .collect::<Result<Vec<_>, _>>()?;
        let stats = BootStats::from_samples(&samples).ok_or(BenchmarkError::NoSamples)?;
        Ok(BootReport::new(&stats, config.warmup, config.budget))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(p95_ms: u64) -> BootStats {
        BootStats::from_samples(&[Duration::from_millis(p95_ms)]).unwrap()
    }

    #[test]
    fn new_when_p95_is_below_budget_passes_and_at_budget_fails() {
        let budget = Duration::from_millis(300);
        assert!(BootReport::new(&stats(299), 3, budget).passed);
        assert!(!BootReport::new(&stats(300), 3, budget).passed);
    }

    #[test]
    fn to_json_carries_sample_size_budget_and_method() {
        let report = BootReport::new(&stats(120), 3, Duration::from_millis(300));
        let value: serde_json::Value = serde_json::from_str(&report.to_json().unwrap()).unwrap();
        assert_eq!(value["samples"], 1);
        assert_eq!(value["warmup"], 3);
        assert_eq!(value["p95_ms"], 120);
        assert_eq!(value["budget_ms"], 300);
        assert_eq!(value["passed"], true);
        assert_eq!(value["method"], METHOD);
    }

    #[test]
    fn to_markdown_shows_the_verdict_and_the_sample_size() {
        let passing = BootReport::new(&stats(120), 3, Duration::from_millis(300)).to_markdown();
        assert!(passing.contains("PASS"));
        assert!(passing.contains("| samples (n) | 1 |"));
        let failing = BootReport::new(&stats(400), 3, Duration::from_millis(300)).to_markdown();
        assert!(failing.contains("FAIL"));
    }

    #[test]
    fn benchmark_error_messages_name_the_step() {
        let error = BenchmarkError::Step {
            step: "snapshot",
            message: "no space".to_owned(),
        };
        assert_eq!(error.to_string(), "snapshot failed: no space");
        assert!(BenchmarkError::NoSamples.to_string().contains("no samples"));
    }
}
