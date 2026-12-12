//! The in-memory catalog of parsed plans.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use luigi_core::{
    plans::plan::AttackPlan,
    primitives::ids::{CategoryId, PlanId},
};
use thiserror::Error;

/// One problem found while assembling a catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogIssue {
    /// Two plans have the same identifier.
    DuplicatePlan {
        /// The repeated identifier.
        plan_id: PlanId,
    },
    /// A plan links to a plan that is not in the catalog.
    DanglingRelatedLink {
        /// The plan that holds the link.
        plan_id: PlanId,
        /// The missing target.
        related_plan_id: PlanId,
    },
}

impl fmt::Display for CatalogIssue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicatePlan { plan_id } => write!(formatter, "duplicate plan {plan_id}"),
            Self::DanglingRelatedLink {
                plan_id,
                related_plan_id,
            } => write!(
                formatter,
                "{plan_id} links to {related_plan_id}, which does not exist"
            ),
        }
    }
}

/// Failures while assembling a catalog. Every issue is reported, not just the first.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CatalogError {
    /// The plans have duplicates or dangling related links.
    #[error("the catalog is invalid: {}", join_issues(.0))]
    Invalid(Vec<CatalogIssue>),
}

/// Joins issue descriptions with semicolons.
fn join_issues(issues: &[CatalogIssue]) -> String {
    issues
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// All parsed plans, ordered by plan identifier.
///
/// # Examples
///
/// ```
/// use luigi_catalog::plans::catalog::PlanCatalog;
///
/// let catalog = PlanCatalog::from_plans(Vec::new())?;
/// assert!(catalog.is_empty());
/// # Ok::<(), luigi_catalog::plans::catalog::CatalogError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanCatalog {
    plans: BTreeMap<PlanId, AttackPlan>,
}

impl PlanCatalog {
    /// Builds a catalog and checks that ids are unique and related links resolve.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Invalid`] listing every duplicate plan and every
    /// dangling related link.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_catalog::plans::catalog::PlanCatalog;
    ///
    /// assert_eq!(PlanCatalog::from_plans(Vec::new())?.len(), 0);
    /// # Ok::<(), luigi_catalog::plans::catalog::CatalogError>(())
    /// ```
    pub fn from_plans(plans: Vec<AttackPlan>) -> Result<Self, CatalogError> {
        let mut issues = Vec::new();
        let mut by_id = BTreeMap::new();
        for plan in plans {
            let plan_id = plan.plan_id.clone();
            if by_id.insert(plan_id.clone(), plan).is_some() {
                issues.push(CatalogIssue::DuplicatePlan { plan_id });
            }
        }
        for plan in by_id.values() {
            for related_plan_id in &plan.related_plan_ids {
                if !by_id.contains_key(related_plan_id) {
                    issues.push(CatalogIssue::DanglingRelatedLink {
                        plan_id: plan.plan_id.clone(),
                        related_plan_id: related_plan_id.clone(),
                    });
                }
            }
        }
        if issues.is_empty() {
            Ok(Self { plans: by_id })
        } else {
            Err(CatalogError::Invalid(issues))
        }
    }

    /// Returns the plan with the given identifier.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_catalog::plans::catalog::PlanCatalog;
    /// use luigi_core::primitives::ids::PlanId;
    ///
    /// let catalog = PlanCatalog::from_plans(Vec::new())?;
    /// assert!(catalog.get(&PlanId::new("01-a/01-b")?).is_none());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn get(&self, plan_id: &PlanId) -> Option<&AttackPlan> {
        self.plans.get(plan_id)
    }

    /// Iterates over all plans in identifier order.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_catalog::plans::catalog::PlanCatalog;
    ///
    /// assert_eq!(PlanCatalog::from_plans(Vec::new())?.iter().count(), 0);
    /// # Ok::<(), luigi_catalog::plans::catalog::CatalogError>(())
    /// ```
    pub fn iter(&self) -> impl Iterator<Item = &AttackPlan> {
        self.plans.values()
    }

    /// Returns the number of plans.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_catalog::plans::catalog::PlanCatalog;
    ///
    /// assert_eq!(PlanCatalog::from_plans(Vec::new())?.len(), 0);
    /// # Ok::<(), luigi_catalog::plans::catalog::CatalogError>(())
    /// ```
    #[must_use]
    pub fn len(&self) -> usize {
        self.plans.len()
    }

    /// Returns true when the catalog has no plans.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_catalog::plans::catalog::PlanCatalog;
    ///
    /// assert!(PlanCatalog::from_plans(Vec::new())?.is_empty());
    /// # Ok::<(), luigi_catalog::plans::catalog::CatalogError>(())
    /// ```
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.plans.is_empty()
    }

    /// Returns the identifiers of all categories that have at least one plan.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_catalog::plans::catalog::PlanCatalog;
    ///
    /// assert!(PlanCatalog::from_plans(Vec::new())?.category_ids().is_empty());
    /// # Ok::<(), luigi_catalog::plans::catalog::CatalogError>(())
    /// ```
    #[must_use]
    pub fn category_ids(&self) -> BTreeSet<CategoryId> {
        self.plans.keys().map(PlanId::category_id).collect()
    }

    /// Iterates over the plans of one category in identifier order.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_catalog::plans::catalog::PlanCatalog;
    /// use luigi_core::primitives::ids::CategoryId;
    ///
    /// let catalog = PlanCatalog::from_plans(Vec::new())?;
    /// assert_eq!(catalog.plans_in_category(&CategoryId::new("01-a")?).count(), 0);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn plans_in_category<'a>(
        &'a self,
        category_id: &'a CategoryId,
    ) -> impl Iterator<Item = &'a AttackPlan> {
        self.plans
            .values()
            .filter(move |plan| &plan.category.category_id == category_id)
    }
}

impl<'a> IntoIterator for &'a PlanCatalog {
    type Item = &'a AttackPlan;
    type IntoIter = std::collections::btree_map::Values<'a, PlanId, AttackPlan>;

    fn into_iter(self) -> Self::IntoIter {
        self.plans.values()
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::{
        plans::{
            plan::{CatalogPart, PlanCategory},
            severity::Severity,
        },
        primitives::content_hash::ContentHash,
    };
    use proptest::prelude::*;

    use super::*;

    fn plan(id: &str, related: &[&str]) -> AttackPlan {
        let plan_id = PlanId::new(id).unwrap();
        AttackPlan {
            category: PlanCategory {
                category_id: plan_id.category_id(),
                name: "Name".to_owned(),
            },
            plan_id,
            title: "Title".to_owned(),
            part: CatalogPart::Common,
            severity: Severity::Low,
            related_plan_ids: related
                .iter()
                .map(|text| PlanId::new(*text).unwrap())
                .collect(),
            standards: Vec::new(),
            controls: Vec::new(),
            sections: Vec::new(),
            content_hash: ContentHash::of_text(id),
        }
    }

    #[test]
    fn from_plans_valid_plans_build_catalog() {
        // Arrange
        let plans = vec![
            plan("02-b/01-x", &["01-a/01-y"]),
            plan("01-a/01-y", &[]),
            plan("01-a/02-z", &["01-a/01-y"]),
        ];

        // Act
        let catalog = PlanCatalog::from_plans(plans).unwrap();

        // Assert
        assert_eq!(catalog.len(), 3);
        assert!(!catalog.is_empty());
        let ids: Vec<&str> = catalog.iter().map(|item| item.plan_id.as_str()).collect();
        assert_eq!(ids, ["01-a/01-y", "01-a/02-z", "02-b/01-x"]);
        let looked_up = catalog.get(&PlanId::new("01-a/02-z").unwrap());
        assert_eq!(looked_up.map(|item| item.title.as_str()), Some("Title"));
        assert!(catalog.get(&PlanId::new("09-q/01-q").unwrap()).is_none());
        assert_eq!((&catalog).into_iter().count(), 3);
    }

    #[test]
    fn category_ids_and_plans_in_category_group_by_category() {
        // Arrange
        let catalog = PlanCatalog::from_plans(vec![
            plan("01-a/01-y", &[]),
            plan("01-a/02-z", &[]),
            plan("02-b/01-x", &[]),
        ])
        .unwrap();
        let first = CategoryId::new("01-a").unwrap();

        // Act
        let categories = catalog.category_ids();
        let in_first = catalog.plans_in_category(&first).count();
        let in_missing = catalog
            .plans_in_category(&CategoryId::new("09-q").unwrap())
            .count();

        // Assert
        assert_eq!(categories.len(), 2);
        assert_eq!(in_first, 2);
        assert_eq!(in_missing, 0);
    }

    #[test]
    fn from_plans_empty_input_builds_empty_catalog() {
        // Arrange
        let plans = Vec::new();

        // Act
        let catalog = PlanCatalog::from_plans(plans).unwrap();

        // Assert
        assert!(catalog.is_empty());
        assert!(catalog.category_ids().is_empty());
    }

    #[test]
    fn from_plans_duplicates_and_dangling_links_are_all_reported() {
        // Arrange
        let plans = vec![
            plan("01-a/01-y", &["01-a/09-gone"]),
            plan("01-a/01-y", &[]),
            plan("01-a/02-z", &["01-a/08-gone"]),
        ];

        // Act
        let error = PlanCatalog::from_plans(plans).unwrap_err();

        // Assert
        let CatalogError::Invalid(issues) = &error;
        assert_eq!(issues.len(), 2);
        assert!(issues.contains(&CatalogIssue::DuplicatePlan {
            plan_id: PlanId::new("01-a/01-y").unwrap()
        }));
        assert!(issues.contains(&CatalogIssue::DanglingRelatedLink {
            plan_id: PlanId::new("01-a/02-z").unwrap(),
            related_plan_id: PlanId::new("01-a/08-gone").unwrap(),
        }));
        let text = error.to_string();
        assert!(text.contains("duplicate plan 01-a/01-y"));
        assert!(text.contains("01-a/02-z links to 01-a/08-gone, which does not exist"));
    }

    proptest! {
        #[test]
        fn from_plans_any_link_set_never_panics(
            link_targets in proptest::collection::vec(1u8..6, 0..8)
        ) {
            let related: Vec<String> = link_targets.iter().map(|number| format!("01-a/0{number}-x")).collect();
            let related_refs: Vec<&str> = related.iter().map(String::as_str).collect();
            let plans = vec![plan("01-a/01-x", &related_refs), plan("01-a/02-x", &[])];
            let result = PlanCatalog::from_plans(plans);
            prop_assert_eq!(result.is_ok(), link_targets.iter().all(|number| *number <= 2));
        }
    }
}
