//! [`StatsFilter`], which attempts a cross-run statistic covers (ADR-0057 e).
//!
//! `luigi stats` reads facts across runs through
//! `StatsRepositoryPort::load_facts_matching`. The filter is plain data, so the in-memory fake,
//! the fold and the PostgreSQL adapter all apply the same rules:
//!
//! - **Time window:** an attempt matches when it was scheduled at or after `since` and before
//!   `until` (UTC). Either bound may be absent. Adapters compare to the microsecond, the
//!   precision PostgreSQL keeps, so pass bounds in whole microseconds.
//! - **Execution mode, target:** compared with the attempt's run and coordinates.
//! - **Plan, category:** compared with the facts of the attempt's scenario. An attempt whose
//!   scenario recorded no facts matches only when neither is set.

use crate::{
    execution::mode::ExecutionMode,
    primitives::{
        ids::{CategoryId, PlanId, TargetId},
        time::UtcTimestamp,
    },
    stats::facts::AttemptFact,
};

/// Which attempts a cross-run statistic covers. The default matches every attempt.
///
/// # Examples
///
/// ```
/// use luigi_core::{
///     execution::mode::ExecutionMode,
///     primitives::{ids::{CategoryId, PlanId, TargetId}, time::UtcTimestamp},
///     stats::filter::StatsFilter,
/// };
///
/// let filter = StatsFilter {
///     execution_mode: Some(ExecutionMode::Sandbox),
///     category: Some(CategoryId::new("21-ai-ml-llm")?),
///     ..StatsFilter::default()
/// };
/// let target = TargetId::new("sandbox-chatbot")?;
/// let noon = UtcTimestamp::from_unix_milliseconds(43_200_000)?;
/// assert!(filter.matches_attempt(ExecutionMode::Sandbox, &target, noon));
/// assert!(!filter.matches_attempt(ExecutionMode::Live, &target, noon));
/// assert!(!filter.matches_scenario(None));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StatsFilter {
    /// The earliest scheduling time that matches (inclusive).
    pub since: Option<UtcTimestamp>,
    /// The first scheduling time that no longer matches (exclusive).
    pub until: Option<UtcTimestamp>,
    /// Only attempts of runs in this mode.
    pub execution_mode: Option<ExecutionMode>,
    /// Only attempts of scenarios of plans in this category.
    pub category: Option<CategoryId>,
    /// Only attempts of scenarios of this plan.
    pub plan: Option<PlanId>,
    /// Only attempts against this target.
    pub target: Option<TargetId>,
}

impl StatsFilter {
    /// Whether the window is empty: both bounds are set and `until` is not after `since`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{primitives::time::UtcTimestamp, stats::filter::StatsFilter};
    ///
    /// let moment = UtcTimestamp::from_unix_milliseconds(1_000)?;
    /// let filter = StatsFilter { since: Some(moment), until: Some(moment), ..StatsFilter::default() };
    /// assert!(filter.has_empty_window());
    /// assert!(!StatsFilter::default().has_empty_window());
    /// # Ok::<(), luigi_core::primitives::time::TimeError>(())
    /// ```
    #[must_use]
    pub fn has_empty_window(&self) -> bool {
        matches!((self.since, self.until), (Some(since), Some(until)) if until <= since)
    }

    /// Whether the filters that need no scenario facts (time window, execution mode and
    /// target) let the attempt through.
    ///
    /// # Examples
    ///
    /// See [`StatsFilter`].
    #[must_use]
    pub fn matches_attempt(
        &self,
        execution_mode: ExecutionMode,
        target_id: &TargetId,
        scheduled_at: UtcTimestamp,
    ) -> bool {
        self.since.is_none_or(|since| scheduled_at >= since)
            && self.until.is_none_or(|until| scheduled_at < until)
            && self
                .execution_mode
                .is_none_or(|wanted| wanted == execution_mode)
            && self
                .target
                .as_ref()
                .is_none_or(|wanted| wanted == target_id)
    }

    /// Whether the plan and category filters let an attempt of this scenario through. `None`
    /// stands for a scenario without recorded facts, which matches only when neither filter is
    /// set.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{primitives::ids::{CategoryId, PlanId}, stats::filter::StatsFilter};
    ///
    /// let plan = PlanId::new("21-ai-ml-llm/01-prompt-injection")?;
    /// let category = CategoryId::new("21-ai-ml-llm")?;
    /// let filter = StatsFilter { plan: Some(plan.clone()), ..StatsFilter::default() };
    /// assert!(filter.matches_scenario(Some((&plan, &category))));
    /// assert!(StatsFilter::default().matches_scenario(None));
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn matches_scenario(&self, scenario: Option<(&PlanId, &CategoryId)>) -> bool {
        match scenario {
            Some((plan_id, category)) => {
                self.plan.as_ref().is_none_or(|wanted| wanted == plan_id)
                    && self
                        .category
                        .as_ref()
                        .is_none_or(|wanted| wanted == category)
            }
            None => self.plan.is_none() && self.category.is_none(),
        }
    }

    /// Whether every filter lets the fact through.
    ///
    /// # Examples
    ///
    /// ```
    /// # use std::num::NonZeroU32;
    /// # use luigi_core::{execution::{attempt_coordinates::{ProbeKind, TrialIndex},
    /// #     events::scenario_facts::DefensePosture, mode::ExecutionMode,
    /// #     scheduling::limits::CostMicros}, plans::severity::Severity,
    /// #     primitives::{ids::*, time::UtcTimestamp}, stats::{facts::AttemptFact, filter::StatsFilter}};
    /// # let fact = AttemptFact {
    /// #     run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    /// #     attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(1, 2)),
    /// #     execution_mode: ExecutionMode::Sandbox,
    /// #     scheduled_at: UtcTimestamp::from_unix_milliseconds(0)?,
    /// #     scenario_id: ScenarioId::new("direct-injection")?,
    /// #     plan_id: PlanId::new("21-ai-ml-llm/01-prompt-injection")?,
    /// #     category: CategoryId::new("21-ai-ml-llm")?, severity: Severity::High,
    /// #     probe_id: ProbeId::new("probe")?, variant_id: VariantId::default_variant(),
    /// #     probe_kind: ProbeKind::Benign, trial_index: TrialIndex::new(0), technique_id: None,
    /// #     owasp_llm: vec![], atlas_techniques: vec![], turn_count: 1,
    /// #     defense_setting_id: DefenseSettingId::as_deployed(),
    /// #     posture: DefensePosture::AsDeployed, target_id: TargetId::new("bot")?,
    /// #     attempt_number: NonZeroU32::MIN, superseded: false, outcome: None, duration: None,
    /// #     tokens_in: 0, tokens_out: 0, time_to_first_token: None, cost: CostMicros::ZERO,
    /// # };
    /// let live_only = StatsFilter { execution_mode: Some(ExecutionMode::Live), ..StatsFilter::default() };
    /// assert!(StatsFilter::default().matches(&fact));
    /// assert!(!live_only.matches(&fact));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn matches(&self, fact: &AttemptFact) -> bool {
        self.matches_attempt(fact.execution_mode, &fact.target_id, fact.scheduled_at)
            && self.matches_scenario(Some((&fact.plan_id, &fact.category)))
    }
}

#[cfg(test)]
mod tests {
    use super::StatsFilter;
    use crate::{
        execution::mode::ExecutionMode,
        primitives::{
            ids::{CategoryId, PlanId, TargetId},
            time::UtcTimestamp,
        },
        stats::test_facts::FactBuilder,
    };

    fn timestamp_at(milliseconds: i64) -> UtcTimestamp {
        UtcTimestamp::from_unix_milliseconds(milliseconds).unwrap()
    }

    #[test]
    fn matches_attempt_when_scheduled_on_the_bounds_includes_since_and_excludes_until() {
        // Arrange
        let filter = StatsFilter {
            since: Some(timestamp_at(1_000)),
            until: Some(timestamp_at(2_000)),
            ..StatsFilter::default()
        };
        let target = TargetId::new("bot-a").unwrap();

        // Act
        let decisions = [999, 1_000, 1_999, 2_000].map(|moment| {
            filter.matches_attempt(ExecutionMode::Sandbox, &target, timestamp_at(moment))
        });

        // Assert
        assert_eq!(decisions, [false, true, true, false]);
    }

    #[test]
    fn matches_attempt_when_mode_or_target_differs_rejects_the_attempt() {
        // Arrange
        let target = TargetId::new("bot-a").unwrap();
        let other = TargetId::new("bot-b").unwrap();
        let filter = StatsFilter {
            execution_mode: Some(ExecutionMode::Live),
            target: Some(target.clone()),
            ..StatsFilter::default()
        };

        // Act
        let decisions = [
            filter.matches_attempt(ExecutionMode::Live, &target, timestamp_at(0)),
            filter.matches_attempt(ExecutionMode::Sandbox, &target, timestamp_at(0)),
            filter.matches_attempt(ExecutionMode::Live, &other, timestamp_at(0)),
        ];

        // Assert
        assert_eq!(decisions, [true, false, false]);
    }

    #[test]
    fn matches_scenario_when_plan_or_category_is_set_needs_matching_facts() {
        // Arrange
        let plan = PlanId::new("21-ai-ml-llm/01-one").unwrap();
        let other_plan = PlanId::new("21-ai-ml-llm/02-two").unwrap();
        let category = CategoryId::new("21-ai-ml-llm").unwrap();
        let other_category = CategoryId::new("05-web").unwrap();
        let by_plan = StatsFilter {
            plan: Some(plan.clone()),
            ..StatsFilter::default()
        };
        let by_category = StatsFilter {
            category: Some(category.clone()),
            ..StatsFilter::default()
        };

        // Act
        let decisions = [
            by_plan.matches_scenario(Some((&plan, &category))),
            by_plan.matches_scenario(Some((&other_plan, &category))),
            by_plan.matches_scenario(None),
            by_category.matches_scenario(Some((&plan, &category))),
            by_category.matches_scenario(Some((&plan, &other_category))),
            by_category.matches_scenario(None),
            StatsFilter::default().matches_scenario(None),
        ];

        // Assert
        assert_eq!(decisions, [true, false, false, true, false, false, true]);
    }

    #[test]
    fn matches_when_fact_is_outside_the_plan_rejects_it() {
        // Arrange
        let fact = FactBuilder::adversarial("override")
            .plan("21-ai-ml-llm/01-one")
            .build();
        let filter = StatsFilter {
            plan: Some(PlanId::new("21-ai-ml-llm/02-two").unwrap()),
            ..StatsFilter::default()
        };

        // Act
        let matched = filter.matches(&fact);

        // Assert
        assert!(!matched);
        assert!(StatsFilter::default().matches(&fact));
    }

    #[test]
    fn has_empty_window_when_until_is_after_since_is_false() {
        // Arrange
        let open = StatsFilter {
            since: Some(timestamp_at(1)),
            until: Some(timestamp_at(2)),
            ..StatsFilter::default()
        };
        let reversed = StatsFilter {
            since: Some(timestamp_at(2)),
            until: Some(timestamp_at(1)),
            ..StatsFilter::default()
        };
        let half_open = StatsFilter {
            until: Some(timestamp_at(1)),
            ..StatsFilter::default()
        };

        // Act
        let empties = [&open, &reversed, &half_open].map(StatsFilter::has_empty_window);

        // Assert
        assert_eq!(empties, [false, true, false]);
    }
}
