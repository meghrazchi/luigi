//! `compare_runs`: ASR per technique of two runs, with Fisher's exact test and the
//! Benjamini–Hochberg adjustment (ADR-0013, ADR-0057 d, h, ADR-0060 b).
//!
//! Required role: `viewer`. Run A is the baseline; each technique of run B is `Better`, `Worse`
//! or `No significant change` against it.

use luigi_core::{
    ports::stats_repository::StatsRepositoryPort,
    primitives::{ids::RunId, time::UtcTimestamp},
    stats::{compare::RunComparison, facts::AttemptFact},
};
use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    reading::ReadError,
    roles::{RequiredRole, UseCase},
};

/// One compared run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ComparedRun {
    /// The run.
    pub run_id: RunId,
    /// When its first attempt was scheduled; `None` without attempts.
    pub first_attempt_at: Option<UtcTimestamp>,
    /// Its attempt rows, retries included.
    pub attempts: u64,
}

impl ComparedRun {
    /// The run's first attempt time and attempt count.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::compare::ComparedRun;
    /// use luigi_core::primitives::ids::RunId;
    ///
    /// let run = ComparedRun::from_facts(RunId::from_ulid(ulid::Ulid::from_parts(1, 1)), &[]);
    /// assert_eq!((run.attempts, run.first_attempt_at), (0, None));
    /// ```
    #[must_use]
    pub fn from_facts(run_id: RunId, facts: &[AttemptFact]) -> Self {
        Self {
            run_id,
            first_attempt_at: facts.iter().map(|fact| fact.scheduled_at).min(),
            attempts: u64::try_from(facts.len()).unwrap_or(u64::MAX),
        }
    }
}

/// Everything `compare_runs` returns.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct ComparisonView {
    /// Run A.
    pub baseline: ComparedRun,
    /// Run B.
    pub candidate: ComparedRun,
    /// One row per technique.
    pub comparison: RunComparison,
}

/// The two runs to compare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompareRunsInput {
    /// Run A, the baseline.
    pub baseline: RunId,
    /// Run B.
    pub candidate: RunId,
}

/// The `compare_runs` use case.
#[derive(Clone, Copy, Debug)]
pub struct CompareRuns;

impl UseCase for CompareRuns {
    const NAME: &'static str = "compare_runs";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = CompareRunsInput;
    type Output = ComparisonView;
}

impl CompareRuns {
    /// Reads both runs and compares them.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError::Stats`] when a run is not stored or the read fails.
    pub async fn run<S: StatsRepositoryPort>(
        repository: &S,
        input: CompareRunsInput,
    ) -> Result<ComparisonView, ReadError> {
        let baseline_facts = repository.load_attempt_facts(input.baseline).await?;
        let candidate_facts = repository.load_attempt_facts(input.candidate).await?;
        Ok(ComparisonView {
            baseline: ComparedRun::from_facts(input.baseline, &baseline_facts),
            candidate: ComparedRun::from_facts(input.candidate, &candidate_facts),
            comparison: RunComparison::between(&baseline_facts, &candidate_facts),
        })
    }
}

#[cfg(test)]
mod tests;
