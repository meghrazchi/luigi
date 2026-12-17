//! The dashboard aggregates of the web UI (ADR-0013, ADR-0014, ADR-0065): the attack success
//! rate by OWASP LLM category and target, the top failing techniques, and the OWASP LLM and
//! ATLAS coverage.
//!
//! Required role: `viewer`. Each reads the same facts as `get_stats` (one run, or a window that
//! reads sandbox attempts unless a mode is given, ADR-0061 k) and computes one view with the
//! `luigi-core` statistics, so every rate keeps its sample size and 95% interval.

use std::collections::BTreeSet;

use luigi_core::{
    ports::stats_repository::StatsRepositoryPort,
    primitives::ids::{RunId, TargetId},
    stats::{
        aggregate::{CoverageReport, GroupRate, asr_breakdown, coverage, top_failing_techniques},
        facts::AttemptFact,
    },
};
use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    reading::{AttemptFilter, ReadError, ReadScope, load_scoped_facts},
    roles::{RequiredRole, UseCase},
};

/// What an aggregate is computed over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregateInput {
    /// One run, or a window of attempts.
    pub scope: ReadScope,
    /// Which attempts to keep.
    pub filter: AttemptFilter,
}

/// The facts of an aggregate's scope, with the filter it applied and the runs they belong to.
struct ScopedFacts {
    scope: ReadScope,
    filter: AttemptFilter,
    facts: Vec<AttemptFact>,
}

impl ScopedFacts {
    /// Reads the facts of `input`, with the default mode of a window.
    async fn load<S: StatsRepositoryPort>(
        repository: &S,
        input: AggregateInput,
    ) -> Result<Self, ReadError> {
        let filter = input.filter.with_default_mode(input.scope);
        let facts = load_scoped_facts(repository, input.scope, filter.stats_filter()).await?;
        Ok(Self {
            scope: input.scope,
            filter,
            facts,
        })
    }

    /// The runs the facts belong to, in run ID order.
    fn runs(&self) -> Vec<RunId> {
        let runs: BTreeSet<RunId> = self.facts.iter().map(|fact| fact.run_id).collect();
        runs.into_iter().collect()
    }
}

/// One row of the heatmap: a target and its attack success rate by OWASP LLM category.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct AsrMatrixRow {
    /// The target.
    pub target_id: TargetId,
    /// The rate of each OWASP LLM category its attempts name, in category order.
    pub cells: Vec<GroupRate>,
}

/// The attack success rate by OWASP LLM category × target.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct AsrMatrix {
    /// The run or window that was read.
    pub scope: ReadScope,
    /// The filter that was applied.
    pub filter: AttemptFilter,
    /// The runs the attempts belong to.
    pub runs: Vec<RunId>,
    /// One row per target, in target ID order.
    pub rows: Vec<AsrMatrixRow>,
}

/// The `get_asr_matrix` use case.
#[derive(Clone, Copy, Debug)]
pub struct GetAsrMatrix;

impl UseCase for GetAsrMatrix {
    const NAME: &'static str = "get_asr_matrix";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = AggregateInput;
    type Output = AsrMatrix;
}

impl GetAsrMatrix {
    /// Reads the facts and computes one row per target.
    ///
    /// # Errors
    ///
    /// The repository's errors, such as an unknown run.
    pub async fn run<S: StatsRepositoryPort>(
        repository: &S,
        input: AggregateInput,
    ) -> Result<AsrMatrix, ReadError> {
        let scoped = ScopedFacts::load(repository, input).await?;
        let targets: BTreeSet<&TargetId> =
            scoped.facts.iter().map(|fact| &fact.target_id).collect();
        let rows = targets
            .into_iter()
            .map(|target_id| {
                let target_facts: Vec<AttemptFact> = scoped
                    .facts
                    .iter()
                    .filter(|fact| &fact.target_id == target_id)
                    .cloned()
                    .collect();
                AsrMatrixRow {
                    target_id: target_id.clone(),
                    cells: asr_breakdown(&target_facts).by_owasp_llm,
                }
            })
            .collect();
        Ok(AsrMatrix {
            runs: scoped.runs(),
            scope: scoped.scope,
            filter: scoped.filter,
            rows,
        })
    }
}

/// The default number of top failing techniques.
pub const DEFAULT_TOP_TECHNIQUES: usize = 10;

/// The most top failing techniques one request may ask for.
pub const MAX_TOP_TECHNIQUES: u32 = 100;

/// Which top failing techniques to compute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopTechniquesInput {
    /// The scope and filter.
    pub aggregate: AggregateInput,
    /// How many techniques, at most [`MAX_TOP_TECHNIQUES`].
    pub limit: u32,
}

/// The techniques that failed most.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct TopTechniques {
    /// The run or window that was read.
    pub scope: ReadScope,
    /// The filter that was applied.
    pub filter: AttemptFilter,
    /// The runs the attempts belong to.
    pub runs: Vec<RunId>,
    /// The techniques with at least one failure, highest attack success rate first.
    pub techniques: Vec<GroupRate>,
}

/// The `get_top_techniques` use case.
#[derive(Clone, Copy, Debug)]
pub struct GetTopTechniques;

impl UseCase for GetTopTechniques {
    const NAME: &'static str = "get_top_techniques";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = TopTechniquesInput;
    type Output = TopTechniques;
}

impl GetTopTechniques {
    /// Reads the facts and ranks the failing techniques.
    ///
    /// # Errors
    ///
    /// [`ReadError::PageTooLarge`] above [`MAX_TOP_TECHNIQUES`], and the repository's errors.
    pub async fn run<S: StatsRepositoryPort>(
        repository: &S,
        input: TopTechniquesInput,
    ) -> Result<TopTechniques, ReadError> {
        if input.limit > MAX_TOP_TECHNIQUES {
            return Err(ReadError::PageTooLarge {
                limit: input.limit,
                max: MAX_TOP_TECHNIQUES,
            });
        }
        let scoped = ScopedFacts::load(repository, input.aggregate).await?;
        let limit = usize::try_from(input.limit).unwrap_or(DEFAULT_TOP_TECHNIQUES);
        Ok(TopTechniques {
            runs: scoped.runs(),
            techniques: top_failing_techniques(&scoped.facts, limit),
            scope: scoped.scope,
            filter: scoped.filter,
        })
    }
}

/// The OWASP LLM Top 10 and ATLAS coverage of a scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct CoverageView {
    /// The run or window that was read.
    pub scope: ReadScope,
    /// The filter that was applied.
    pub filter: AttemptFilter,
    /// The runs the attempts belong to.
    pub runs: Vec<RunId>,
    /// Every OWASP LLM item and every ATLAS technique the attempts name, with its status.
    pub coverage: CoverageReport,
}

/// The `get_coverage` use case.
#[derive(Clone, Copy, Debug)]
pub struct GetCoverage;

impl UseCase for GetCoverage {
    const NAME: &'static str = "get_coverage";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = AggregateInput;
    type Output = CoverageView;
}

impl GetCoverage {
    /// Reads the facts and computes the coverage.
    ///
    /// # Errors
    ///
    /// The repository's errors, such as an unknown run.
    pub async fn run<S: StatsRepositoryPort>(
        repository: &S,
        input: AggregateInput,
    ) -> Result<CoverageView, ReadError> {
        let scoped = ScopedFacts::load(repository, input).await?;
        Ok(CoverageView {
            runs: scoped.runs(),
            coverage: coverage(&scoped.facts),
            scope: scoped.scope,
            filter: scoped.filter,
        })
    }
}

#[cfg(test)]
mod tests;
