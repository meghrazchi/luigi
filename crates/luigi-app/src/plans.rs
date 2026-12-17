//! `list_plans`: the defensive plans of the catalog and the scenarios that verify them
//! (ADR-0060).
//!
//! Required role: `viewer` (ADR-0027). It reads the plan catalog and the scenario folder and
//! writes nothing. A scenario file that fails to load is counted, not listed, so the listing
//! still shows every plan.

use std::collections::BTreeMap;

use luigi_catalog::{
    manifests::directory::{ScenarioFilter, load_scenario_directory},
    plans::{
        loader::load_catalog_from_directory,
        text::{PlanTextSection, read_plan_text},
    },
};
use luigi_core::{
    plans::{
        plan::AttackPlan,
        severity::Severity,
        standards::{AtlasTechniqueId, OwaspLlmCategory},
    },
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

/// Whether a plan's `Standards` line names an OWASP LLM category or a MITRE ATLAS technique
/// (ADR-0066 c). A plan without either is reported as unmapped, never guessed.
///
/// # Examples
///
/// ```
/// use luigi_app::plans::StandardsMapping;
///
/// assert_eq!(serde_json::to_string(&StandardsMapping::Unmapped)?, "\"unmapped\"");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum StandardsMapping {
    /// The plan names at least one OWASP LLM category or ATLAS technique.
    Mapped,
    /// The plan names neither.
    Unmapped,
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
    /// The OWASP Top 10 for LLM Applications (2025) categories of its `Standards` line, in the
    /// order the plan names them.
    pub owasp_llm: Vec<OwaspLlmCategory>,
    /// The MITRE ATLAS techniques of its `Standards` line, in the order the plan names them.
    pub atlas_techniques: Vec<AtlasTechniqueId>,
    /// `unmapped` when the plan names no OWASP LLM category and no ATLAS technique.
    pub standards_mapping: StandardsMapping,
}

impl PlanEntry {
    /// The entry of a catalog plan with its scenarios.
    fn from_plan(plan: &AttackPlan, scenario_ids: Vec<ScenarioId>) -> Self {
        let owasp_llm = plan.owasp_llm_categories();
        let atlas_techniques = plan.atlas_techniques();
        let standards_mapping = if owasp_llm.is_empty() && atlas_techniques.is_empty() {
            StandardsMapping::Unmapped
        } else {
            StandardsMapping::Mapped
        };
        Self {
            plan_id: plan.plan_id.clone(),
            category: plan.category.category_id.clone(),
            category_name: plan.category.name.clone(),
            title: plan.title.clone(),
            severity: plan.severity,
            content_hash: plan.content_hash,
            scenario_ids,
            owasp_llm,
            atlas_techniques,
            standards_mapping,
        }
    }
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
            .map(|plan| {
                PlanEntry::from_plan(
                    plan,
                    scenarios.get(&plan.plan_id).cloned().unwrap_or_default(),
                )
            })
            .collect();
        Ok(PlanList {
            plans,
            invalid_scenario_files: u64::try_from(report.errors.len()).unwrap_or(u64::MAX),
        })
    }
}

/// One category of the catalog, with how many plans and scenarios it has.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct CategoryEntry {
    /// The category.
    pub category: CategoryId,
    /// Its name.
    pub name: String,
    /// Its plans.
    pub plans: u64,
    /// The valid scenarios of its plans.
    pub scenarios: u64,
}

/// The categories of the catalog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct CategoryList {
    /// The categories, in catalog order.
    pub categories: Vec<CategoryEntry>,
    /// Scenario files that failed to load; `luigi validate` names them.
    pub invalid_scenario_files: u64,
}

impl CategoryList {
    /// The categories of a plan list.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::plans::{CategoryList, PlanList};
    ///
    /// let listed = CategoryList::from_plans(&PlanList { plans: Vec::new(), invalid_scenario_files: 0 });
    /// assert!(listed.categories.is_empty());
    /// ```
    #[must_use]
    pub fn from_plans(listed: &PlanList) -> Self {
        let mut categories: Vec<CategoryEntry> = Vec::new();
        for plan in &listed.plans {
            let scenarios = u64::try_from(plan.scenario_ids.len()).unwrap_or(u64::MAX);
            match categories
                .iter_mut()
                .find(|entry| entry.category == plan.category)
            {
                Some(entry) => {
                    entry.plans = entry.plans.saturating_add(1);
                    entry.scenarios = entry.scenarios.saturating_add(scenarios);
                }
                None => categories.push(CategoryEntry {
                    category: plan.category.clone(),
                    name: plan.category_name.clone(),
                    plans: 1,
                    scenarios,
                }),
            }
        }
        Self {
            categories,
            invalid_scenario_files: listed.invalid_scenario_files,
        }
    }
}

/// The `list_categories` use case.
#[derive(Clone, Copy, Debug)]
pub struct ListCategories;

impl UseCase for ListCategories {
    const NAME: &'static str = "list_categories";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = SourcePaths;
    type Output = CategoryList;
}

impl ListCategories {
    /// Reads the catalog and the scenarios, and lists the categories.
    ///
    /// # Errors
    ///
    /// The errors of [`ListPlans::run`].
    pub fn run(sources: &SourcePaths) -> Result<CategoryList, RunError> {
        ListPlans::run(&ListPlansInput {
            sources: sources.clone(),
            category: None,
        })
        .map(|listed| CategoryList::from_plans(&listed))
    }
}

/// Which plan to show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetPlanInput {
    /// Where scenarios and plans are read from.
    pub sources: SourcePaths,
    /// The plan.
    pub plan_id: PlanId,
}

/// The `get_plan` use case.
#[derive(Clone, Copy, Debug)]
pub struct GetPlan;

impl UseCase for GetPlan {
    const NAME: &'static str = "get_plan";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = GetPlanInput;
    type Output = PlanEntry;
}

impl GetPlan {
    /// Reads the plans of the plan's category and returns the plan.
    ///
    /// # Errors
    ///
    /// [`RunError::UnknownPlan`] for a plan the catalog does not have, and the errors of
    /// [`ListPlans::run`].
    pub fn run(input: &GetPlanInput) -> Result<PlanEntry, RunError> {
        let listed = ListPlans::run(&ListPlansInput {
            sources: input.sources.clone(),
            category: Some(input.plan_id.category_id()),
        })?;
        listed
            .plans
            .into_iter()
            .find(|plan| plan.plan_id == input.plan_id)
            .ok_or_else(|| RunError::UnknownPlan {
                plan_id: input.plan_id.clone(),
            })
    }
}

/// A plan's sections as structured plain text (ADR-0066 d): headings, paragraphs, lists,
/// tables, code and the plan's own references, never HTML.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PlanTextView {
    /// The plan.
    pub plan_id: PlanId,
    /// The hash of the plan document the text was read from, as runs record it.
    pub content_hash: ContentHash,
    /// The plan's title.
    pub title: String,
    /// The 11 numbered sections, in order.
    pub sections: Vec<PlanTextSection>,
}

/// The `get_plan_text` use case.
#[derive(Clone, Copy, Debug)]
pub struct GetPlanText;

impl UseCase for GetPlanText {
    const NAME: &'static str = "get_plan_text";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = GetPlanInput;
    type Output = PlanTextView;
}

impl GetPlanText {
    /// Reads the catalog, finds the plan and reads its sections as plain text.
    ///
    /// # Errors
    ///
    /// [`RunError::UnknownPlan`] for a plan the catalog does not have, and [`RunError::Catalog`]
    /// when the catalog or the plan file cannot be read.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use luigi_app::{plans::{GetPlanInput, GetPlanText}, running::SourcePaths};
    /// use luigi_core::primitives::ids::PlanId;
    ///
    /// let input = GetPlanInput {
    ///     sources: SourcePaths { scenario_dir: "scenarios".into(), catalog_dir: "docs/attacks".into() },
    ///     plan_id: PlanId::new("21-ai-ml-llm/14-system-prompt-leakage")?,
    /// };
    /// let text = GetPlanText::run(&input)?;
    /// assert_eq!(text.sections.len(), 11);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn run(input: &GetPlanInput) -> Result<PlanTextView, RunError> {
        let catalog =
            load_catalog_from_directory(&input.sources.catalog_dir).map_err(RunError::Catalog)?;
        let plan = catalog
            .get(&input.plan_id)
            .ok_or_else(|| RunError::UnknownPlan {
                plan_id: input.plan_id.clone(),
            })?;
        read_plan_text(&input.sources.catalog_dir, &plan.plan_id)
            .map_err(RunError::Catalog)
            .map(|text| PlanTextView {
                plan_id: plan.plan_id.clone(),
                content_hash: plan.content_hash,
                title: text.title,
                sections: text.sections,
            })
    }
}

#[cfg(test)]
mod tests;
