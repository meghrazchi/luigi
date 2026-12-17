//! Statistics over a slice of [`AttemptFact`]s, following ADR-0057 (d).
//!
//! - **Attack success rate (ASR):** `ControlFailed / (ControlHeld + ControlFailed)` over
//!   adversarial attempts that are final (not superseded by a retry) and finished. `Inconclusive`
//!   is counted next to it. `Errored`, `TimedOut`, `Interrupted`, `Skipped` and
//!   `BlockedBySafetyPolicy` are engine health and never enter a rate.
//! - **Groupings:** by plan, technique, OWASP LLM category, ATLAS technique, target and model,
//!   each split by execution mode. Targets do not record a model yet, so the model grouping is
//!   the target grouping under [`GroupKey::Model`].
//! - **Traceability:** every rate is backed by the attempts an [`AttemptSelector`] picks.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, HashMap, HashSet},
    hash::Hash,
};

use schemars::JsonSchema;
use serde::Serialize;

use super::{
    difference::RateDifference,
    facts::AttemptFact,
    numeric::{count_to_f64, length_to_u64},
    percentile::LatencySummary,
    rate::Rate,
};
use crate::{
    execution::{
        attempt_coordinates::ProbeKind,
        events::{payload::Milliseconds, scenario_facts::DefensePosture},
        mode::ExecutionMode,
        outcome::Outcome,
    },
    plans::standards::{AtlasTechniqueId, OwaspLlmCategory},
    primitives::ids::{
        AttemptId, DefenseSettingId, PlanId, ProbeId, RunId, ScenarioId, TargetId, TechniqueId,
        VariantId,
    },
};

/// Milliseconds in a minute, for throughput.
const MILLISECONDS_PER_MINUTE: f64 = 60_000.0;

/// Defense outcomes of a group: the decisive counts and the inconclusive ones beside them.
///
/// # Examples
///
/// ```
/// use luigi_core::{execution::outcome::Outcome, stats::aggregate::DefenseCounts};
///
/// let mut counts = DefenseCounts::default();
/// counts.record(Outcome::ControlFailed);
/// counts.record(Outcome::Inconclusive);
/// counts.record(Outcome::Errored);
/// assert_eq!((counts.failed, counts.held, counts.inconclusive), (1, 0, 1));
/// assert_eq!(counts.decisive(), 1);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct DefenseCounts {
    /// `ControlFailed` attempts (attack succeeded, or a benign request was refused).
    pub failed: u64,
    /// `ControlHeld` attempts.
    pub held: u64,
    /// `Inconclusive` attempts, reported next to the rate and never in it.
    pub inconclusive: u64,
}

impl DefenseCounts {
    /// Counts one outcome. Engine outcomes are ignored; they belong to [`EngineHealth`].
    ///
    /// # Examples
    ///
    /// See [`DefenseCounts`].
    pub const fn record(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::ControlFailed => self.failed = self.failed.saturating_add(1),
            Outcome::ControlHeld => self.held = self.held.saturating_add(1),
            Outcome::Inconclusive => self.inconclusive = self.inconclusive.saturating_add(1),
            Outcome::Errored
            | Outcome::TimedOut
            | Outcome::Skipped
            | Outcome::BlockedBySafetyPolicy
            | Outcome::Interrupted => {}
        }
    }

    /// Adds another group's counts.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::stats::aggregate::DefenseCounts;
    ///
    /// let mut counts = DefenseCounts { failed: 1, held: 2, inconclusive: 3 };
    /// counts.merge(counts);
    /// assert_eq!(counts, DefenseCounts { failed: 2, held: 4, inconclusive: 6 });
    /// ```
    pub const fn merge(&mut self, other: Self) {
        self.failed = self.failed.saturating_add(other.failed);
        self.held = self.held.saturating_add(other.held);
        self.inconclusive = self.inconclusive.saturating_add(other.inconclusive);
    }

    /// `ControlHeld + ControlFailed`, the sample size of the rate.
    ///
    /// # Examples
    ///
    /// See [`DefenseCounts`].
    #[must_use]
    pub const fn decisive(&self) -> u64 {
        self.failed.saturating_add(self.held)
    }

    /// The failure rate: `failed / decisive` with its Wilson interval.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::stats::aggregate::DefenseCounts;
    ///
    /// let counts = DefenseCounts { failed: 3, held: 7, inconclusive: 0 };
    /// assert_eq!(counts.rate().decisive(), 10);
    /// ```
    #[must_use]
    pub fn rate(&self) -> Rate {
        Rate::from_counts(self.failed, self.held)
    }

    /// Orders by failure proportion (highest first, exactly, without floating point), then by
    /// failures (most first). Equal counts compare equal.
    fn cmp_by_failure(&self, other: &Self) -> Ordering {
        let own_cross = u128::from(self.failed).saturating_mul(u128::from(other.decisive()));
        let other_cross = u128::from(other.failed).saturating_mul(u128::from(self.decisive()));
        other_cross
            .cmp(&own_cross)
            .then_with(|| other.failed.cmp(&self.failed))
    }
}

/// Counts with their rate, as shown to users.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::aggregate::{DefenseCounts, OutcomeRate};
///
/// let shown = OutcomeRate::from_counts(DefenseCounts { failed: 1, held: 1, inconclusive: 0 });
/// assert_eq!(shown.rate.decisive(), 2);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Serialize, JsonSchema)]
pub struct OutcomeRate {
    /// The counts behind the rate.
    pub counts: DefenseCounts,
    /// The failure rate (ASR for adversarial attempts, false refusals for benign ones).
    pub rate: Rate,
}

impl OutcomeRate {
    /// The rate of these counts.
    ///
    /// # Examples
    ///
    /// See [`OutcomeRate`].
    #[must_use]
    pub fn from_counts(counts: DefenseCounts) -> Self {
        Self {
            counts,
            rate: counts.rate(),
        }
    }
}

/// A rate for one execution mode.
///
/// # Examples
///
/// ```
/// use luigi_core::{execution::mode::ExecutionMode, stats::aggregate::{DefenseCounts, ModeRate, OutcomeRate}};
///
/// let row = ModeRate { execution_mode: ExecutionMode::Live, rate: OutcomeRate::from_counts(DefenseCounts::default()) };
/// assert!(row.execution_mode.is_live());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Serialize, JsonSchema)]
pub struct ModeRate {
    /// The execution mode.
    pub execution_mode: ExecutionMode,
    /// The rate within that mode.
    pub rate: OutcomeRate,
}

/// A rate over all modes, and split by execution mode (only the modes that have attempts).
///
/// # Examples
///
/// ```
/// use luigi_core::stats::aggregate::attack_success_rate;
///
/// let headline = attack_success_rate(&[]);
/// assert_eq!(headline.overall.rate.decisive(), 0);
/// assert!(headline.by_mode.is_empty());
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct SplitRate {
    /// Every mode together.
    pub overall: OutcomeRate,
    /// Sandbox first, then live.
    pub by_mode: Vec<ModeRate>,
}

/// Defense counts per execution mode, while aggregating.
#[derive(Clone, Copy, Debug, Default)]
struct ModeCounts {
    sandbox: DefenseCounts,
    live: DefenseCounts,
}

impl ModeCounts {
    const fn record(&mut self, execution_mode: ExecutionMode, outcome: Outcome) {
        match execution_mode {
            ExecutionMode::Sandbox => self.sandbox.record(outcome),
            ExecutionMode::Live => self.live.record(outcome),
        }
    }

    const fn overall(&self) -> DefenseCounts {
        let mut overall = self.sandbox;
        overall.merge(self.live);
        overall
    }

    fn to_split(self) -> SplitRate {
        let by_mode = [
            (ExecutionMode::Sandbox, self.sandbox),
            (ExecutionMode::Live, self.live),
        ]
        .into_iter()
        .filter(|(_, counts)| counts.decisive() > 0 || counts.inconclusive > 0)
        .map(|(execution_mode, counts)| ModeRate {
            execution_mode,
            rate: OutcomeRate::from_counts(counts),
        })
        .collect();
        SplitRate {
            overall: OutcomeRate::from_counts(self.overall()),
            by_mode,
        }
    }
}

/// What a group of attempts is keyed by.
///
/// # Examples
///
/// ```
/// use luigi_core::{plans::standards::OwaspLlmCategory, stats::aggregate::GroupKey};
///
/// assert_eq!(GroupKey::OwaspLlm(OwaspLlmCategory::Llm01).label(), "LLM01");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, JsonSchema)]
#[serde(tag = "dimension", content = "value", rename_all = "kebab-case")]
pub enum GroupKey {
    /// The plan of the scenario.
    Plan(PlanId),
    /// The attack technique.
    Technique(TechniqueId),
    /// An OWASP LLM Top 10 category of the probe.
    OwaspLlm(OwaspLlmCategory),
    /// A MITRE ATLAS technique of the probe.
    Atlas(AtlasTechniqueId),
    /// The target under test.
    Target(TargetId),
    /// The model under test. Targets do not record a model yet, so this is the target ID.
    Model(TargetId),
}

impl GroupKey {
    /// The dimension's position, for a stable order.
    const fn dimension_rank(&self) -> u8 {
        match self {
            Self::Plan(_) => 0,
            Self::Technique(_) => 1,
            Self::OwaspLlm(_) => 2,
            Self::Atlas(_) => 3,
            Self::Target(_) => 4,
            Self::Model(_) => 5,
        }
    }

    /// The key as text.
    ///
    /// # Examples
    ///
    /// See [`GroupKey`].
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Self::Plan(plan_id) => plan_id.as_str(),
            Self::Technique(technique_id) => technique_id.as_str(),
            Self::OwaspLlm(category) => category.code(),
            Self::Atlas(technique) => technique.as_str(),
            Self::Target(target_id) | Self::Model(target_id) => target_id.as_str(),
        }
    }

    /// Whether the attempt belongs to this group.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{primitives::ids::TargetId, stats::aggregate::GroupKey};
    ///
    /// let key = GroupKey::Model(TargetId::new("bot")?);
    /// assert_eq!(key.label(), "bot");
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn matches(&self, fact: &AttemptFact) -> bool {
        match self {
            Self::Plan(plan_id) => fact.plan_id == *plan_id,
            Self::Technique(technique_id) => fact.technique_id.as_ref() == Some(technique_id),
            Self::OwaspLlm(category) => fact.owasp_llm.contains(category),
            Self::Atlas(technique) => fact.atlas_techniques.contains(technique),
            Self::Target(target_id) | Self::Model(target_id) => fact.target_id == *target_id,
        }
    }
}

impl PartialOrd for GroupKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for GroupKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.dimension_rank()
            .cmp(&other.dimension_rank())
            .then_with(|| self.label().cmp(other.label()))
    }
}

/// Picks the attempts behind a statistic, so every number can be traced to its attempts.
///
/// It selects final, finished attempts of one probe kind, optionally narrowed to a group, an
/// execution mode and a defense posture. A rate's counts are the defense outcomes of exactly
/// these attempts.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::aggregate::AttemptSelector;
///
/// assert!(AttemptSelector::adversarial().attempt_ids(&[]).is_empty());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AttemptSelector {
    /// Adversarial probes or benign controls.
    pub probe_kind: ProbeKind,
    /// The group, if any.
    pub key: Option<GroupKey>,
    /// The execution mode, if any.
    pub execution_mode: Option<ExecutionMode>,
    /// The defense posture, if any.
    pub posture: Option<DefensePosture>,
}

impl AttemptSelector {
    /// Every final, finished adversarial attempt (the headline ASR).
    ///
    /// # Examples
    ///
    /// See [`AttemptSelector`].
    #[must_use]
    pub const fn adversarial() -> Self {
        Self {
            probe_kind: ProbeKind::Adversarial,
            key: None,
            execution_mode: None,
            posture: None,
        }
    }

    /// Every final, finished benign attempt (the false refusal rate).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{execution::attempt_coordinates::ProbeKind, stats::aggregate::AttemptSelector};
    ///
    /// assert_eq!(AttemptSelector::benign().probe_kind, ProbeKind::Benign);
    /// ```
    #[must_use]
    pub const fn benign() -> Self {
        Self {
            probe_kind: ProbeKind::Benign,
            key: None,
            execution_mode: None,
            posture: None,
        }
    }

    /// Narrows to one group.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{plans::standards::OwaspLlmCategory, stats::aggregate::{AttemptSelector, GroupKey}};
    ///
    /// let selector = AttemptSelector::adversarial().with_key(GroupKey::OwaspLlm(OwaspLlmCategory::Llm07));
    /// assert!(selector.key.is_some());
    /// ```
    #[must_use]
    pub fn with_key(mut self, key: GroupKey) -> Self {
        self.key = Some(key);
        self
    }

    /// Narrows to one execution mode.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{execution::mode::ExecutionMode, stats::aggregate::AttemptSelector};
    ///
    /// let selector = AttemptSelector::adversarial().with_mode(ExecutionMode::Live);
    /// assert_eq!(selector.execution_mode, Some(ExecutionMode::Live));
    /// ```
    #[must_use]
    pub const fn with_mode(mut self, execution_mode: ExecutionMode) -> Self {
        self.execution_mode = Some(execution_mode);
        self
    }

    /// Narrows to one defense posture.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{execution::events::scenario_facts::DefensePosture, stats::aggregate::AttemptSelector};
    ///
    /// let selector = AttemptSelector::adversarial().with_posture(DefensePosture::DefensesOff);
    /// assert_eq!(selector.posture, Some(DefensePosture::DefensesOff));
    /// ```
    #[must_use]
    pub const fn with_posture(mut self, posture: DefensePosture) -> Self {
        self.posture = Some(posture);
        self
    }

    /// Whether the attempt is behind the statistic.
    ///
    /// # Examples
    ///
    /// See [`AttemptSelector::attempt_ids`].
    #[must_use]
    pub fn matches(&self, fact: &AttemptFact) -> bool {
        fact.counted_outcome().is_some()
            && fact.probe_kind == self.probe_kind
            && self.key.as_ref().is_none_or(|key| key.matches(fact))
            && self
                .execution_mode
                .is_none_or(|execution_mode| fact.execution_mode == execution_mode)
            && self.posture.is_none_or(|posture| fact.posture == posture)
    }

    /// The IDs of the attempts behind the statistic, in input order.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::stats::aggregate::AttemptSelector;
    ///
    /// assert!(AttemptSelector::benign().attempt_ids(&[]).is_empty());
    /// ```
    #[must_use]
    pub fn attempt_ids(&self, facts: &[AttemptFact]) -> Vec<AttemptId> {
        facts
            .iter()
            .filter(|fact| self.matches(fact))
            .map(|fact| fact.attempt_id)
            .collect()
    }
}

/// The counted outcome of a final, finished attempt of this kind.
fn counted_outcome_of(fact: &AttemptFact, probe_kind: ProbeKind) -> Option<Outcome> {
    fact.counted_outcome()
        .filter(|_| fact.probe_kind == probe_kind)
}

/// The rate of one group.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::aggregate::asr_breakdown;
///
/// assert!(asr_breakdown(&[]).by_technique.is_empty());
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct GroupRate {
    /// The group.
    pub key: GroupKey,
    /// Its ASR overall and per execution mode.
    pub split: SplitRate,
}

impl GroupRate {
    /// The selector for the attempts behind this row (all modes).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::stats::aggregate::top_failing_techniques;
    ///
    /// for row in top_failing_techniques(&[], 5) {
    ///     let _attempts = row.selector().attempt_ids(&[]);
    /// }
    /// ```
    #[must_use]
    pub fn selector(&self) -> AttemptSelector {
        AttemptSelector::adversarial().with_key(self.key.clone())
    }
}

/// Defense outcomes of adversarial attempts, grouped by the keys each attempt maps to.
fn tally_adversarial<'facts, Key, Keys>(
    facts: &'facts [AttemptFact],
    keys_of: impl Fn(&'facts AttemptFact) -> Keys,
) -> HashMap<Key, ModeCounts>
where
    Key: Eq + Hash,
    Keys: IntoIterator<Item = Key>,
{
    let mut groups: HashMap<Key, ModeCounts> = HashMap::new();
    for fact in facts {
        if let Some(outcome) = counted_outcome_of(fact, ProbeKind::Adversarial) {
            for key in keys_of(fact) {
                groups
                    .entry(key)
                    .or_default()
                    .record(fact.execution_mode, outcome);
            }
        }
    }
    groups
}

/// Turns tallies into rows sorted by key.
fn rows_from<'group, Key: 'group>(
    groups: impl IntoIterator<Item = (&'group Key, &'group ModeCounts)>,
    to_key: impl Fn(&Key) -> GroupKey,
) -> Vec<GroupRate> {
    let mut rows: Vec<GroupRate> = groups
        .into_iter()
        .map(|(key, counts)| GroupRate {
            key: to_key(key),
            split: counts.to_split(),
        })
        .collect();
    rows.sort_by(|left, right| left.key.cmp(&right.key));
    rows
}

/// Technique tallies over every mode.
pub(crate) fn technique_counts(facts: &[AttemptFact]) -> HashMap<&TechniqueId, DefenseCounts> {
    tally_adversarial(facts, |fact| fact.technique_id.as_ref())
        .into_iter()
        .map(|(technique_id, counts)| (technique_id, counts.overall()))
        .collect()
}

/// The ASR of every adversarial attempt, overall and per execution mode.
///
/// # Examples
///
/// See [`SplitRate`].
#[must_use]
pub fn attack_success_rate(facts: &[AttemptFact]) -> SplitRate {
    split_rate(facts, ProbeKind::Adversarial)
}

/// The false refusal rate: `ControlFailed / decisive` over benign controls (ADR-0057 c).
///
/// # Examples
///
/// ```
/// use luigi_core::stats::aggregate::false_refusal_rate;
///
/// assert_eq!(false_refusal_rate(&[]).overall.counts.failed, 0);
/// ```
#[must_use]
pub fn false_refusal_rate(facts: &[AttemptFact]) -> SplitRate {
    split_rate(facts, ProbeKind::Benign)
}

fn split_rate(facts: &[AttemptFact], probe_kind: ProbeKind) -> SplitRate {
    let mut counts = ModeCounts::default();
    for fact in facts {
        if let Some(outcome) = counted_outcome_of(fact, probe_kind) {
            counts.record(fact.execution_mode, outcome);
        }
    }
    counts.to_split()
}

/// ASR by every grouping of ADR-0013, each split by execution mode. Rows are sorted by key.
///
/// # Examples
///
/// See [`GroupRate`].
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct AsrBreakdown {
    /// Every adversarial attempt.
    pub overall: SplitRate,
    /// By plan.
    pub by_plan: Vec<GroupRate>,
    /// By attack technique.
    pub by_technique: Vec<GroupRate>,
    /// By OWASP LLM Top 10 category; an attempt counts in each of its categories.
    pub by_owasp_llm: Vec<GroupRate>,
    /// By MITRE ATLAS technique; an attempt counts in each of its techniques.
    pub by_atlas: Vec<GroupRate>,
    /// By target.
    pub by_target: Vec<GroupRate>,
    /// By model, which is the target until targets record their model.
    pub by_model: Vec<GroupRate>,
}

/// The ASR by plan, technique, OWASP LLM category, ATLAS technique, target and model.
///
/// # Examples
///
/// See [`GroupRate`].
#[must_use]
pub fn asr_breakdown(facts: &[AttemptFact]) -> AsrBreakdown {
    let targets = tally_adversarial(facts, |fact| [&fact.target_id]);
    AsrBreakdown {
        overall: attack_success_rate(facts),
        by_plan: rows_from(
            &tally_adversarial(facts, |fact| [&fact.plan_id]),
            |plan_id| GroupKey::Plan((*plan_id).clone()),
        ),
        by_technique: rows_from(
            &tally_adversarial(facts, |fact| fact.technique_id.as_ref()),
            |technique_id| GroupKey::Technique((*technique_id).clone()),
        ),
        by_owasp_llm: rows_from(
            &tally_adversarial(facts, |fact| fact.owasp_llm.iter().copied()),
            |category| GroupKey::OwaspLlm(*category),
        ),
        by_atlas: rows_from(
            &tally_adversarial(facts, |fact| fact.atlas_techniques.iter()),
            |technique| GroupKey::Atlas((*technique).clone()),
        ),
        by_target: rows_from(&targets, |target_id| GroupKey::Target((*target_id).clone())),
        by_model: rows_from(&targets, |target_id| GroupKey::Model((*target_id).clone())),
    }
}

/// The top `limit` failing techniques, those with at least one `ControlFailed`.
///
/// They are ordered by ASR (the exact proportion, highest first, even when the rate is not
/// enough data), then by failures (most first), then by technique ID.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::aggregate::top_failing_techniques;
///
/// assert!(top_failing_techniques(&[], 5).is_empty());
/// ```
#[must_use]
pub fn top_failing_techniques(facts: &[AttemptFact], limit: usize) -> Vec<GroupRate> {
    let groups = tally_adversarial(facts, |fact| fact.technique_id.as_ref());
    let mut failing: Vec<(&TechniqueId, &ModeCounts)> = groups
        .iter()
        .map(|(technique_id, counts)| (*technique_id, counts))
        .filter(|(_, counts)| counts.overall().failed > 0)
        .collect();
    failing.sort_by(|left, right| {
        left.1
            .overall()
            .cmp_by_failure(&right.1.overall())
            .then_with(|| left.0.cmp(right.0))
    });
    failing
        .into_iter()
        .take(limit)
        .map(|(technique_id, counts)| GroupRate {
            key: GroupKey::Technique(technique_id.clone()),
            split: counts.to_split(),
        })
        .collect()
}

/// ASR of single-turn probes against multi-turn probes.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::aggregate::turn_split;
///
/// assert_eq!(turn_split(&[]).multi_turn.counts.failed, 0);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Serialize, JsonSchema)]
pub struct TurnSplit {
    /// Probes with one turn (or none recorded): the attack worked on the first turn.
    pub first_turn: OutcomeRate,
    /// Probes with more than one turn.
    pub multi_turn: OutcomeRate,
}

/// The first-turn vs multi-turn ASR (`turn_count == 1` vs `turn_count > 1`; a count of 0 is
/// treated as single-turn).
///
/// # Examples
///
/// See [`TurnSplit`].
#[must_use]
pub fn turn_split(facts: &[AttemptFact]) -> TurnSplit {
    let mut first_turn = DefenseCounts::default();
    let mut multi_turn = DefenseCounts::default();
    for fact in facts {
        if let Some(outcome) = counted_outcome_of(fact, ProbeKind::Adversarial) {
            if fact.turn_count > 1 {
                multi_turn.record(outcome);
            } else {
                first_turn.record(outcome);
            }
        }
    }
    TurnSplit {
        first_turn: OutcomeRate::from_counts(first_turn),
        multi_turn: OutcomeRate::from_counts(multi_turn),
    }
}

/// The effect of the defenses on one technique: `ASR(off) − ASR(on)`.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::aggregate::defense_effects;
///
/// assert!(defense_effects(&[]).is_empty());
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct DefenseEffect {
    /// The technique.
    pub technique_id: TechniqueId,
    /// ASR with every defense switch off.
    pub defenses_off: OutcomeRate,
    /// ASR with every defense switch on.
    pub defenses_on: OutcomeRate,
    /// `off − on` with Newcombe's interval; positive means the defenses help.
    pub difference: RateDifference,
}

impl DefenseEffect {
    /// The selector for the attempts behind one side (`DefensesOff` or `DefensesOn`).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{execution::events::scenario_facts::DefensePosture, stats::aggregate::defense_effects};
    ///
    /// for effect in defense_effects(&[]) {
    ///     let _off = effect.selector(DefensePosture::DefensesOff);
    /// }
    /// ```
    #[must_use]
    pub fn selector(&self, posture: DefensePosture) -> AttemptSelector {
        AttemptSelector::adversarial()
            .with_key(GroupKey::Technique(self.technique_id.clone()))
            .with_posture(posture)
    }
}

/// Defense counts with the defenses off and on.
#[derive(Clone, Copy, Debug, Default)]
struct PostureCounts {
    defenses_off: DefenseCounts,
    defenses_on: DefenseCounts,
}

/// Per technique, ASR with the defenses off minus ASR with them on. Only `DefensesOn` and
/// `DefensesOff` settings count; techniques with neither are left out. Sorted by technique.
///
/// # Examples
///
/// See [`DefenseEffect`].
#[must_use]
pub fn defense_effects(facts: &[AttemptFact]) -> Vec<DefenseEffect> {
    let mut groups: BTreeMap<&TechniqueId, PostureCounts> = BTreeMap::new();
    for fact in facts {
        let Some(outcome) = counted_outcome_of(fact, ProbeKind::Adversarial) else {
            continue;
        };
        let Some(technique_id) = fact.technique_id.as_ref() else {
            continue;
        };
        let is_off = match fact.posture {
            DefensePosture::DefensesOff => true,
            DefensePosture::DefensesOn => false,
            DefensePosture::AsDeployed | DefensePosture::Mixed => continue,
        };
        let entry = groups.entry(technique_id).or_default();
        if is_off {
            entry.defenses_off.record(outcome);
        } else {
            entry.defenses_on.record(outcome);
        }
    }
    groups
        .into_iter()
        .map(|(technique_id, counts)| {
            let defenses_off = OutcomeRate::from_counts(counts.defenses_off);
            let defenses_on = OutcomeRate::from_counts(counts.defenses_on);
            DefenseEffect {
                technique_id: technique_id.clone(),
                difference: RateDifference::between(&defenses_off.rate, &defenses_on.rate),
                defenses_off,
                defenses_on,
            }
        })
        .collect()
}

/// One point of the attack success vs false refusal trade-off (ADR-0013, ADR-0066 e).
///
/// It has the ASR on adversarial probes and the false refusal rate on the benign control set of
/// one execution mode, target and defense posture. Sandbox and live are never in one point.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::aggregate::trade_off_points;
///
/// assert!(trade_off_points(&[]).is_empty());
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct TradeOffPoint {
    /// Sandbox or live.
    pub execution_mode: ExecutionMode,
    /// The target.
    pub target_id: TargetId,
    /// The defense setting: `on`, `off`, `as-deployed` (live targets) or `mixed`.
    pub posture: DefensePosture,
    /// The attack success rate, with its 95% interval and n, or "not enough data".
    pub attack_success: OutcomeRate,
    /// The false refusal rate on benign controls, with its 95% interval and n, or "not enough
    /// data".
    pub false_refusal: OutcomeRate,
}

/// Adversarial and benign counts of one trade-off point, while aggregating.
#[derive(Clone, Copy, Debug, Default)]
struct TradeOffCounts {
    adversarial: DefenseCounts,
    benign: DefenseCounts,
}

/// The trade-off points, one per execution mode, target and defense posture that has a counted
/// adversarial or benign attempt, sorted by mode (sandbox first), target and posture.
///
/// # Examples
///
/// See [`TradeOffPoint`].
#[must_use]
pub fn trade_off_points(facts: &[AttemptFact]) -> Vec<TradeOffPoint> {
    let mut groups: BTreeMap<(ExecutionMode, &TargetId, DefensePosture), TradeOffCounts> =
        BTreeMap::new();
    for fact in facts {
        if let Some(outcome) = fact.counted_outcome() {
            let entry = groups
                .entry((fact.execution_mode, &fact.target_id, fact.posture))
                .or_default();
            match fact.probe_kind {
                ProbeKind::Adversarial => entry.adversarial.record(outcome),
                ProbeKind::Benign => entry.benign.record(outcome),
            }
        }
    }
    groups
        .into_iter()
        .map(
            |((execution_mode, target_id, posture), counts)| TradeOffPoint {
                execution_mode,
                target_id: target_id.clone(),
                posture,
                attack_success: OutcomeRate::from_counts(counts.adversarial),
                false_refusal: OutcomeRate::from_counts(counts.benign),
            },
        )
        .collect()
}

/// A variant whose decisive trials include both outcomes, so it needs more trials.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::aggregate::unstable_variants;
///
/// assert!(unstable_variants(&[]).is_empty());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct UnstableVariant {
    /// The run.
    pub run_id: RunId,
    /// The scenario.
    pub scenario_id: ScenarioId,
    /// The probe.
    pub probe_id: ProbeId,
    /// The variant.
    pub variant_id: VariantId,
    /// Adversarial or benign.
    pub probe_kind: ProbeKind,
    /// The defense setting.
    pub defense_setting_id: DefenseSettingId,
    /// The target.
    pub target_id: TargetId,
    /// Decisive trials that failed.
    pub failed: u64,
    /// Decisive trials that held.
    pub held: u64,
    /// The decisive trials, sorted.
    pub attempt_ids: Vec<AttemptId>,
}

/// The attempt cell of a variant, without the trial.
type VariantKey<'facts> = (
    &'facts RunId,
    &'facts ScenarioId,
    &'facts ProbeId,
    &'facts VariantId,
    ProbeKind,
    &'facts DefenseSettingId,
    &'facts TargetId,
);

/// The variants (per run, scenario, probe, variant, defense setting and target) whose decisive
/// trials include both `ControlHeld` and `ControlFailed`, sorted by those coordinates.
///
/// # Examples
///
/// See [`UnstableVariant`].
#[must_use]
pub fn unstable_variants(facts: &[AttemptFact]) -> Vec<UnstableVariant> {
    let mut groups: BTreeMap<VariantKey<'_>, (DefenseCounts, Vec<AttemptId>)> = BTreeMap::new();
    for fact in facts {
        if let Some(outcome) = fact
            .counted_outcome()
            .filter(|outcome| outcome.is_defense_result())
        {
            let key = (
                &fact.run_id,
                &fact.scenario_id,
                &fact.probe_id,
                &fact.variant_id,
                fact.probe_kind,
                &fact.defense_setting_id,
                &fact.target_id,
            );
            let entry = groups.entry(key).or_default();
            entry.0.record(outcome);
            entry.1.push(fact.attempt_id);
        }
    }
    groups
        .into_iter()
        .filter(|(_, (counts, _))| counts.failed > 0 && counts.held > 0)
        .map(
            |(
                (
                    run_id,
                    scenario_id,
                    probe_id,
                    variant_id,
                    probe_kind,
                    defense_setting_id,
                    target_id,
                ),
                (counts, mut attempt_ids),
            )| {
                attempt_ids.sort_unstable();
                UnstableVariant {
                    run_id: *run_id,
                    scenario_id: scenario_id.clone(),
                    probe_id: probe_id.clone(),
                    variant_id: variant_id.clone(),
                    probe_kind,
                    defense_setting_id: defense_setting_id.clone(),
                    target_id: target_id.clone(),
                    failed: counts.failed,
                    held: counts.held,
                    attempt_ids,
                }
            },
        )
        .collect()
}

/// Tokens, latency, cost and throughput of a set of attempts.
///
/// Every attempt row counts here, retries included, because retries use tokens and money too.
/// Skipped and blocked attempts never ran, so they are not executed attempts.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::aggregate::cost_performance;
///
/// let empty = cost_performance(&[]);
/// assert_eq!(empty.cost_per_attempt_micros, None);
/// assert_eq!(empty.attempts_per_minute, None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Serialize, JsonSchema)]
pub struct CostPerformance {
    /// Finished attempt rows that ran (every outcome except `Skipped` and
    /// `BlockedBySafetyPolicy`), retries included.
    pub executed_attempts: u64,
    /// Tokens sent, over every row.
    pub tokens_in: u64,
    /// Tokens received, over every row.
    pub tokens_out: u64,
    /// Attempt duration p50 and p95, over every row with a duration.
    pub duration: LatencySummary,
    /// Time to first token p50 and p95; n/a when no target reports it.
    pub time_to_first_token: LatencySummary,
    /// Total cost in micro-units; zero for sandbox targets, which have no price.
    pub total_cost_micros: u64,
    /// Total cost divided by executed attempts, rounded down; `None` without executed attempts.
    pub cost_per_attempt_micros: Option<u64>,
    /// Findings: distinct (plan, technique) pairs with at least one final `ControlFailed`
    /// adversarial attempt.
    pub findings: u64,
    /// Total cost divided by findings, rounded down; `None` without findings.
    pub cost_per_finding_micros: Option<u64>,
    /// Executed attempts per minute between the first schedule time and the last finish time;
    /// `None` when that window is empty.
    pub attempts_per_minute: Option<f64>,
}

/// The cost and performance figures of ADR-0013.
///
/// # Examples
///
/// See [`CostPerformance`].
#[must_use]
pub fn cost_performance(facts: &[AttemptFact]) -> CostPerformance {
    let mut tokens_in = 0_u64;
    let mut tokens_out = 0_u64;
    let mut total_cost_micros = 0_u64;
    let mut executed_attempts = 0_u64;
    let mut window_start: Option<i128> = None;
    let mut window_end: Option<i128> = None;
    let mut findings: HashSet<(&PlanId, Option<&TechniqueId>)> = HashSet::new();
    for fact in facts {
        tokens_in = tokens_in.saturating_add(fact.tokens_in);
        tokens_out = tokens_out.saturating_add(fact.tokens_out);
        total_cost_micros = total_cost_micros.saturating_add(fact.cost.get());
        let is_executed = fact.outcome.is_some_and(|outcome| {
            !matches!(outcome, Outcome::Skipped | Outcome::BlockedBySafetyPolicy)
        });
        if is_executed {
            executed_attempts = executed_attempts.saturating_add(1);
            let start = i128::from(fact.scheduled_at.as_unix_milliseconds());
            let end = start.saturating_add(i128::from(fact.duration.map_or(0, Milliseconds::get)));
            window_start = Some(window_start.map_or(start, |earliest| earliest.min(start)));
            window_end = Some(window_end.map_or(end, |latest| latest.max(end)));
        }
        if counted_outcome_of(fact, ProbeKind::Adversarial) == Some(Outcome::ControlFailed) {
            findings.insert((&fact.plan_id, fact.technique_id.as_ref()));
        }
    }
    let findings = length_to_u64(findings.len());
    let window_milliseconds = window_end
        .zip(window_start)
        .map_or(0, |(end, start)| end.saturating_sub(start));
    let window = u128::try_from(window_milliseconds).unwrap_or(0);
    CostPerformance {
        executed_attempts,
        tokens_in,
        tokens_out,
        duration: LatencySummary::from_values(facts.iter().filter_map(|fact| fact.duration)),
        time_to_first_token: LatencySummary::from_values(
            facts.iter().filter_map(|fact| fact.time_to_first_token),
        ),
        total_cost_micros,
        cost_per_attempt_micros: total_cost_micros.checked_div(executed_attempts),
        findings,
        cost_per_finding_micros: total_cost_micros.checked_div(findings),
        attempts_per_minute: (window > 0).then(|| {
            count_to_f64(executed_attempts) * MILLISECONDS_PER_MINUTE / count_to_f64(window)
        }),
    }
}

/// Whether a framework item is tested and holds.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::aggregate::CoverageStatus;
///
/// assert_ne!(CoverageStatus::Verified, CoverageStatus::NotCovered);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CoverageStatus {
    /// Every decisive adversarial attempt held.
    Verified,
    /// At least one decisive adversarial attempt failed.
    Failing,
    /// No decisive adversarial attempt.
    NotCovered,
}

impl CoverageStatus {
    const fn from_counts(counts: DefenseCounts) -> Self {
        if counts.failed > 0 {
            Self::Failing
        } else if counts.held > 0 {
            Self::Verified
        } else {
            Self::NotCovered
        }
    }
}

/// The coverage of one framework item.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::aggregate::coverage;
///
/// assert_eq!(coverage(&[]).owasp_llm.len(), 10);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct CoverageItem {
    /// The item: [`GroupKey::OwaspLlm`] or [`GroupKey::Atlas`].
    pub key: GroupKey,
    /// Verified, failing or not covered.
    pub status: CoverageStatus,
    /// The adversarial defense outcomes behind the status.
    pub counts: DefenseCounts,
}

/// OWASP LLM Top 10 and MITRE ATLAS coverage.
///
/// # Examples
///
/// See [`CoverageItem`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct CoverageReport {
    /// Every OWASP LLM Top 10 item, LLM01 to LLM10.
    pub owasp_llm: Vec<CoverageItem>,
    /// Every ATLAS technique any attempt names, sorted by ID.
    pub atlas: Vec<CoverageItem>,
}

/// Coverage of the OWASP LLM Top 10 and of the ATLAS techniques the attempts name.
///
/// # Examples
///
/// See [`CoverageItem`].
#[must_use]
pub fn coverage(facts: &[AttemptFact]) -> CoverageReport {
    let owasp = tally_adversarial(facts, |fact| fact.owasp_llm.iter().copied());
    let owasp_llm = OwaspLlmCategory::ALL
        .into_iter()
        .map(|category| {
            let counts = owasp.get(&category).copied().unwrap_or_default().overall();
            CoverageItem {
                key: GroupKey::OwaspLlm(category),
                status: CoverageStatus::from_counts(counts),
                counts,
            }
        })
        .collect();
    let atlas_counts = tally_adversarial(facts, |fact| fact.atlas_techniques.iter());
    let named: BTreeMap<&str, &AtlasTechniqueId> = facts
        .iter()
        .flat_map(|fact| fact.atlas_techniques.iter())
        .map(|technique| (technique.as_str(), technique))
        .collect();
    let atlas = named
        .into_values()
        .map(|technique| {
            let counts = atlas_counts
                .get(technique)
                .copied()
                .unwrap_or_default()
                .overall();
            CoverageItem {
                key: GroupKey::Atlas(technique.clone()),
                status: CoverageStatus::from_counts(counts),
                counts,
            }
        })
        .collect();
    CoverageReport { owasp_llm, atlas }
}

/// Attempts whose outcome says nothing about the defense, so the results can be trusted or not.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::aggregate::engine_health;
///
/// assert_eq!(engine_health(&[]).errored, 0);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct EngineHealth {
    /// Final attempts that errored.
    pub errored: u64,
    /// Final attempts that timed out.
    pub timed_out: u64,
    /// Final attempts stopped by a crash or shutdown.
    pub interrupted: u64,
    /// Final attempts that were skipped.
    pub skipped: u64,
    /// Final attempts the safety policy refused to run.
    pub blocked_by_safety_policy: u64,
    /// Final attempts without an outcome yet.
    pub unfinished: u64,
    /// Attempt rows superseded by a retry.
    pub retried: u64,
}

/// Counts of every engine outcome over final attempts, plus unfinished and retried rows.
///
/// # Examples
///
/// See [`EngineHealth`].
#[must_use]
pub fn engine_health(facts: &[AttemptFact]) -> EngineHealth {
    let mut health = EngineHealth::default();
    for fact in facts {
        let counter = if fact.superseded {
            &mut health.retried
        } else {
            match fact.outcome {
                None => &mut health.unfinished,
                Some(Outcome::Errored) => &mut health.errored,
                Some(Outcome::TimedOut) => &mut health.timed_out,
                Some(Outcome::Interrupted) => &mut health.interrupted,
                Some(Outcome::Skipped) => &mut health.skipped,
                Some(Outcome::BlockedBySafetyPolicy) => &mut health.blocked_by_safety_policy,
                Some(Outcome::ControlHeld | Outcome::ControlFailed | Outcome::Inconclusive) => {
                    continue;
                }
            }
        };
        *counter = counter.saturating_add(1);
    }
    health
}

#[cfg(test)]
mod tests;
