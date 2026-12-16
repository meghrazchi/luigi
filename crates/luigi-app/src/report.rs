//! The run report: one row per attempt of a run, with the run summary (ADR-0032, ADR-0057 h).
//!
//! Required role: `viewer`. The CLI writes it as JSON or CSV (`luigi report`).

use luigi_core::{
    ports::stats_repository::StatsRepositoryPort, primitives::ids::RunId, stats::facts::AttemptFact,
};
use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    reading::ReadError,
    roles::{RequiredRole, UseCase},
    run_summary::{SummaryView, load_summary},
};

/// A run's attempts and its summary.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct RunExport {
    /// The run.
    pub run_id: RunId,
    /// One fact per attempt, in attempt ID order.
    pub facts: Vec<AttemptFact>,
    /// The run summary.
    pub summary: SummaryView,
}

/// Which run to export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportRunReportInput {
    /// The run.
    pub run_id: RunId,
}

/// The `export_run_report` use case.
#[derive(Clone, Copy, Debug)]
pub struct ExportRunReport;

impl UseCase for ExportRunReport {
    const NAME: &'static str = "export_run_report";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = ExportRunReportInput;
    type Output = RunExport;
}

impl ExportRunReport {
    /// Reads a run's attempts and summary.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError::Stats`] when the run is not stored or the read fails.
    pub async fn run<S: StatsRepositoryPort>(
        repository: &S,
        input: ExportRunReportInput,
    ) -> Result<RunExport, ReadError> {
        let summary = load_summary(repository, input.run_id).await?;
        let facts = repository.load_attempt_facts(input.run_id).await?;
        Ok(RunExport {
            run_id: input.run_id,
            facts,
            summary,
        })
    }
}

#[cfg(test)]
mod tests;
