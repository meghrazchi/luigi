//! `get_stats`: the statistics of one run or of a time window (ADR-0013, ADR-0057 d, h,
//! ADR-0060 b).
//!
//! Required role: `viewer`. Every rate carries its sample size and 95% interval. Engine problems
//! are reported apart from the defense results.

use std::collections::BTreeSet;

use luigi_core::{
    ports::stats_repository::StatsRepositoryPort,
    primitives::ids::RunId,
    stats::{
        aggregate::{
            AsrBreakdown, CostPerformance, CoverageReport, DefenseEffect, EngineHealth, GroupRate,
            SplitRate, TradeOffPoint, UnstableVariant, asr_breakdown, cost_performance, coverage,
            defense_effects, engine_health, false_refusal_rate, trade_off_points,
            unstable_variants,
        },
        facts::AttemptFact,
    },
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    reading::{AttemptFilter, ReadError, ReadScope, load_scoped_facts},
    roles::{RequiredRole, UseCase},
};

/// What the attack success rate breakdown groups by.
///
/// # Examples
///
/// ```
/// use luigi_app::stats::StatsGrouping;
///
/// assert_eq!(serde_json::to_string(&StatsGrouping::Owasp)?, "\"owasp\"");
/// assert_eq!(serde_json::from_str::<StatsGrouping>("\"atlas\"")?, StatsGrouping::Atlas);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum StatsGrouping {
    /// The attack plan.
    Plan,
    /// The attack technique.
    #[default]
    Technique,
    /// The OWASP LLM Top 10 category.
    Owasp,
    /// The MITRE ATLAS technique.
    Atlas,
    /// The target under test.
    Target,
    /// The model; until targets report one, the same as the target.
    Model,
}

/// Everything `get_stats` returns.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct StatsReport {
    /// The run or window that was read.
    pub scope: ReadScope,
    /// The filter that was applied.
    pub filter: AttemptFilter,
    /// What the breakdown groups by.
    pub grouping: StatsGrouping,
    /// Attempt rows read, retries included.
    pub attempts: u64,
    /// The runs the attempts belong to.
    pub runs: Vec<RunId>,
    /// ASR overall and by every grouping.
    pub breakdown: AsrBreakdown,
    /// ASR with defenses off minus on, per technique.
    pub defense_effects: Vec<DefenseEffect>,
    /// False refusals on benign controls.
    pub false_refusal: SplitRate,
    /// Attack success against false refusals per execution mode, target and defense setting
    /// (ADR-0066 e); each rate has its 95% interval and n, or says "not enough data".
    pub trade_off: Vec<TradeOffPoint>,
    /// Variants whose identical trials had both outcomes.
    pub unstable: Vec<UnstableVariant>,
    /// OWASP LLM and ATLAS coverage.
    pub coverage: CoverageReport,
    /// Tokens, cost, latency and throughput.
    pub cost_performance: CostPerformance,
    /// Engine outcomes, unfinished and retried attempts.
    pub engine_health: EngineHealth,
}

impl StatsReport {
    /// Computes every statistic from the facts.
    #[must_use]
    pub fn from_facts(
        scope: ReadScope,
        filter: AttemptFilter,
        grouping: StatsGrouping,
        facts: &[AttemptFact],
    ) -> Self {
        let runs: BTreeSet<RunId> = facts.iter().map(|fact| fact.run_id).collect();
        Self {
            scope,
            filter,
            grouping,
            attempts: u64::try_from(facts.len()).unwrap_or(u64::MAX),
            runs: runs.into_iter().collect(),
            breakdown: asr_breakdown(facts),
            defense_effects: defense_effects(facts),
            false_refusal: false_refusal_rate(facts),
            trade_off: trade_off_points(facts),
            unstable: unstable_variants(facts),
            coverage: coverage(facts),
            cost_performance: cost_performance(facts),
            engine_health: engine_health(facts),
        }
    }

    /// The rows of the chosen grouping.
    #[must_use]
    pub fn groups(&self) -> &[GroupRate] {
        let breakdown = &self.breakdown;
        match self.grouping {
            StatsGrouping::Plan => &breakdown.by_plan,
            StatsGrouping::Technique => &breakdown.by_technique,
            StatsGrouping::Owasp => &breakdown.by_owasp_llm,
            StatsGrouping::Atlas => &breakdown.by_atlas,
            StatsGrouping::Target => &breakdown.by_target,
            StatsGrouping::Model => &breakdown.by_model,
        }
    }
}

/// What to compute statistics over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetStatsInput {
    /// One run, or a window of attempts, resolved with [`ReadScope::resolve`] first so a bad
    /// window is refused before anything is read.
    pub scope: ReadScope,
    /// Which attempts to keep.
    pub filter: AttemptFilter,
    /// What the breakdown groups by.
    pub grouping: StatsGrouping,
}

/// The `get_stats` use case.
#[derive(Clone, Copy, Debug)]
pub struct GetStats;

impl UseCase for GetStats {
    const NAME: &'static str = "get_stats";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = GetStatsInput;
    type Output = StatsReport;
}

impl GetStats {
    /// Reads the attempts of the scope and computes the statistics.
    ///
    /// # Errors
    ///
    /// [`ReadError::Stats`] when the read fails.
    pub async fn run<S: StatsRepositoryPort>(
        repository: &S,
        input: GetStatsInput,
    ) -> Result<StatsReport, ReadError> {
        let scope = input.scope;
        let filter = input.filter.with_default_mode(scope);
        let facts = load_scoped_facts(repository, scope, filter.stats_filter()).await?;
        Ok(StatsReport::from_facts(
            scope,
            filter,
            input.grouping,
            &facts,
        ))
    }
}

#[cfg(test)]
mod tests;
