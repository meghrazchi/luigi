//! Rebuilds the resources of a run to resume from its recorded scenario facts (ADR-0059 c, e).
//!
//! A resume runs in a new process, so the blueprints, fixture targets and canaries are built
//! again from today's manifests of the recorded category. Each recorded scenario must still
//! exist, and the [`ScenarioFacts`] built from today's manifest and plan catalog must equal the
//! facts the run recorded (plan content hash, controls, probes and defense settings). Otherwise
//! the resume is refused and names the scenarios, so the results of one run always come from one
//! definition of each scenario.
//!
//! Each scenario gets a fresh canary, as in a new run: every attempt is judged against the canary
//! its own session planted, so a new canary per session changes no verdict.

use std::num::NonZeroU32;

use luigi_catalog::plans::catalog::PlanCatalog;
use luigi_core::{
    execution::{events::scenario_facts::ScenarioFacts, run_model::RunModel},
    primitives::ids::{CategoryId, IdSourcePort, ScenarioId},
    scenarios::manifest::ScenarioManifest,
};
use luigi_engine::plan::RunResources;

use super::{PlanBuildError, plan_scenarios, run_resources};

/// Why the resources of a run cannot be rebuilt. Every message says what to do next.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum RebuildError {
    /// The run stopped before it recorded any scenario.
    #[error(
        "it stopped before it recorded its scenarios, so they cannot be compared with today's \
         manifests; start a new run with `luigi run --category <category>`"
    )]
    NothingRecorded,
    /// Recorded scenarios are missing from today's manifests or differ from them.
    #[error(
        "its scenarios changed since it started ({}); the results of one run must come from one \
         definition of each scenario, so start a new run with `luigi run --category {category}`, \
         or point --scenario-dir and --catalog-dir at the folders the run used",
        describe_changes(missing, changed)
    )]
    ScenariosChanged {
        /// The run's category.
        category: CategoryId,
        /// Recorded scenarios with no manifest, or whose plan is not in the catalog.
        missing: Vec<ScenarioId>,
        /// Recorded scenarios whose facts differ from today's.
        changed: Vec<ScenarioId>,
    },
    /// Today's manifest of a recorded scenario cannot be planned.
    #[error("{0}")]
    Plan(#[source] PlanBuildError),
}

/// Lists the missing and the changed scenarios, as [`RebuildError::ScenariosChanged`] names them.
///
/// # Examples
///
/// ```
/// use luigi_app::planning::resume::describe_changes;
/// use luigi_core::primitives::ids::ScenarioId;
///
/// let gone = [ScenarioId::new("old-probe")?];
/// assert_eq!(describe_changes(&gone, &[]), "missing from today's manifests: old-probe");
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[must_use]
pub fn describe_changes(missing: &[ScenarioId], changed: &[ScenarioId]) -> String {
    let listing = |scenarios: &[ScenarioId]| {
        scenarios
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut parts = Vec::new();
    if !missing.is_empty() {
        parts.push(format!(
            "missing from today's manifests: {}",
            listing(missing)
        ));
    }
    if !changed.is_empty() {
        parts.push(format!(
            "plan content hash, controls, probes or defense settings changed: {}",
            listing(changed)
        ));
    }
    parts.join("; ")
}

/// Rebuilds the resources of the recorded scenarios from today's manifests and catalog.
///
/// `recorded` holds the run's `ScenarioRecorded` facts, one per scenario. The category is the
/// first scenario's; a scenario of another category counts as missing. Every scenario gets a
/// fresh canary from `id_source`.
///
/// # Errors
///
/// [`RebuildError::NothingRecorded`] when `recorded` is empty,
/// [`RebuildError::ScenariosChanged`] naming every missing or changed scenario, and
/// [`RebuildError::Plan`] when today's manifest of a recorded scenario cannot be planned.
///
/// # Examples
///
/// ```
/// use luigi_catalog::plans::catalog::PlanCatalog;
/// use luigi_app::planning::{DEFAULT_PARALLEL_ATTEMPTS, resume::{RebuildError, rebuild_run_resources}};
/// use luigi_sandbox::host::instance_ids::SystemIdSource;
///
/// let catalog = PlanCatalog::from_plans(Vec::new())?;
/// let rebuilt = rebuild_run_resources(&[], &[], &catalog, DEFAULT_PARALLEL_ATTEMPTS, &SystemIdSource);
/// assert_eq!(rebuilt.err(), Some(RebuildError::NothingRecorded));
/// # Ok::<(), luigi_catalog::plans::catalog::CatalogError>(())
/// ```
pub fn rebuild_run_resources(
    recorded: &[ScenarioFacts],
    manifests: &[ScenarioManifest],
    catalog: &PlanCatalog,
    parallel_attempts: NonZeroU32,
    id_source: &dyn IdSourcePort,
) -> Result<RunResources, RebuildError> {
    let Some(category) = recorded.first().map(|facts| facts.category.clone()) else {
        return Err(RebuildError::NothingRecorded);
    };
    let mut missing = Vec::new();
    let mut present = Vec::new();
    for facts in recorded {
        let manifest = manifests.iter().find(|manifest| {
            manifest.scenario_id == facts.scenario_id
                && manifest.plan_id.category_id() == category
                && catalog.get(&manifest.plan_id).is_some()
        });
        match manifest {
            Some(manifest) => present.push((manifest, facts)),
            None => missing.push(facts.scenario_id.clone()),
        }
    }
    let selected: Vec<&ScenarioManifest> = present.iter().map(|(manifest, _)| *manifest).collect();
    // A local-model run is never resumed (RunError::LocalModelResume), so this is the mock model.
    let planned = plan_scenarios(&selected, catalog, None, RunModel::Mock, id_source)
        .map_err(RebuildError::Plan)?;
    let changed: Vec<ScenarioId> = planned
        .scenarios
        .iter()
        .zip(&present)
        .filter(|(blueprint, (_, facts))| blueprint.facts != **facts)
        .map(|(blueprint, _)| blueprint.scenario_id.clone())
        .collect();
    if !missing.is_empty() || !changed.is_empty() {
        return Err(RebuildError::ScenariosChanged {
            category,
            missing,
            changed,
        });
    }
    run_resources(planned.scenarios, planned.targets, parallel_attempts).map_err(RebuildError::Plan)
}

#[cfg(test)]
mod tests;
