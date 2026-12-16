//! `list_plans`: the defensive plans of the catalog and the scenarios that verify them
//! (ADR-0060).
//!
//! Required role: `viewer` (ADR-0027). It reads the plan catalog and the scenario folder and
//! writes nothing. A scenario file that fails to load is counted, not listed, so the listing
//! still shows every plan.

use std::collections::BTreeMap;

use luigi_catalog::{
    manifests::directory::{ScenarioFilter, load_scenario_directory},
    plans::loader::load_catalog_from_directory,
};
use luigi_core::{
    plans::severity::Severity,
    primitives::{
        content_hash::ContentHash,
        ids::{CategoryId, PlanId, ScenarioId},
    },
    scenarios::safety::SafetyPolicy,
};
use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    roles::{RequiredRole, UseCase},
    running::{RunError, SourcePaths},
};

/// Which plans to list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListPlansInput {
    /// Where scenarios and plans are read from.
    pub sources: SourcePaths,
    /// Only the plans of this category, or every plan.
    pub category: Option<CategoryId>,
}

/// One defensive plan and its scenarios.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PlanEntry {
    /// The plan.
    pub plan_id: PlanId,
    /// Its category.
    pub category: CategoryId,
    /// The category's name.
    pub category_name: String,
    /// The plan's title.
    pub title: String,
    /// Its severity.
    pub severity: Severity,
    /// The hash of the plan document, as runs record it.
    pub content_hash: ContentHash,
    /// The valid scenarios that verify it, in path order.
    pub scenario_ids: Vec<ScenarioId>,
}

/// The listed plans.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PlanList {
    /// The plans, in catalog order.
    pub plans: Vec<PlanEntry>,
    /// Scenario files that failed to load and so are not listed; `luigi validate` names them.
    pub invalid_scenario_files: u64,
}

/// The `list_plans` use case.
#[derive(Clone, Copy, Debug)]
pub struct ListPlans;

impl UseCase for ListPlans {
    const NAME: &'static str = "list_plans";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = ListPlansInput;
    type Output = PlanList;
}

impl ListPlans {
    /// Reads the catalog and the scenarios, and lists the selected plans.
    ///
    /// # Errors
    ///
    /// [`RunError::Catalog`], [`RunError::Scenarios`] or [`RunError::Policy`] when a source
    /// cannot be read.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use luigi_app::{plans::{ListPlans, ListPlansInput}, running::SourcePaths};
    ///
    /// let input = ListPlansInput {
    ///     sources: SourcePaths { scenario_dir: "scenarios".into(), catalog_dir: "docs/attacks".into() },
    ///     category: None,
    /// };
    /// let listed = ListPlans::run(&input)?;
    /// assert!(!listed.plans.is_empty());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn run(input: &ListPlansInput) -> Result<PlanList, RunError> {
        let catalog =
            load_catalog_from_directory(&input.sources.catalog_dir).map_err(RunError::Catalog)?;
        let filter = input
            .category
            .clone()
            .map_or_else(ScenarioFilter::all, ScenarioFilter::category);
        let report = SafetyPolicy::mvp_default()
            .map_err(RunError::Policy)
            .and_then(|policy| {
                load_scenario_directory(&input.sources.scenario_dir, &filter, &catalog, &policy)
                    .map_err(RunError::Scenarios)
            })?;
        let mut scenarios: BTreeMap<&PlanId, Vec<ScenarioId>> = BTreeMap::new();
        for loaded in &report.scenarios {
            let manifest = loaded.scenario.manifest();
            scenarios
                .entry(&manifest.plan_id)
                .or_default()
                .push(manifest.scenario_id.clone());
        }
        let plans = catalog
            .iter()
            .filter(|plan| {
                input
                    .category
                    .as_ref()
                    .is_none_or(|category| &plan.category.category_id == category)
            })
            .map(|plan| PlanEntry {
                plan_id: plan.plan_id.clone(),
                category: plan.category.category_id.clone(),
                category_name: plan.category.name.clone(),
                title: plan.title.clone(),
                severity: plan.severity,
                content_hash: plan.content_hash,
                scenario_ids: scenarios.get(&plan.plan_id).cloned().unwrap_or_default(),
            })
            .collect();
        Ok(PlanList {
            plans,
            invalid_scenario_files: u64::try_from(report.errors.len()).unwrap_or(u64::MAX),
        })
    }
}

#[cfg(test)]
mod tests;
