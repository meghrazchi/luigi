//! The run summary at the end of `luigi run` and `luigi demo` (ADR-0013, ADR-0057 e).
//!
//! The summary is written for someone who has not read the docs: each block says in one line
//! what its numbers mean. Engine problems are always reported apart from the defense results.

use luigi_core::{
    ports::stats_repository::{StatsRepositoryError, StatsRepositoryPort},
    primitives::ids::RunId,
    stats::{
        compare::TechniqueComparison,
        summary::{Regressions, RunSummary, TOP_TECHNIQUE_COUNT},
    },
};
use serde_json::{Value, json};

use crate::output::stat_text::{
    HOW_TO_READ_RATES, aligned, cost_lines, counts_in_words, defense_effect_lines, health_line,
    split_rate_lines,
};

/// How many flipped attempts the table names; JSON lists them all.
pub const FLIPS_SHOWN: usize = 3;

/// A run summary and the run it was compared with.
///
/// # Examples
///
/// ```
/// use luigi_cli::output::summary::SummaryView;
/// use luigi_core::stats::summary::RunSummary;
///
/// let view = SummaryView { summary: RunSummary::from_facts(&[], None), previous_run_id: None };
/// assert!(view.lines().iter().any(|line| line.contains("not enough data (n=0)")));
/// ```
#[derive(Clone, Debug, PartialEq)]
pub struct SummaryView {
    /// The summary.
    pub summary: RunSummary,
    /// The previous comparable run, when there is one.
    pub previous_run_id: Option<RunId>,
}

/// Loads a run's facts and those of its previous comparable run, and summarizes them.
///
/// # Errors
///
/// Returns the repository's error, such as [`StatsRepositoryError::RunNotFound`].
pub async fn load_summary<S: StatsRepositoryPort>(
    repository: &S,
    run_id: RunId,
) -> Result<SummaryView, StatsRepositoryError> {
    let current = repository.load_attempt_facts(run_id).await?;
    let previous_run_id = repository.previous_comparable_run(run_id).await?;
    let previous = match previous_run_id {
        Some(previous_id) => Some(repository.load_attempt_facts(previous_id).await?),
        None => None,
    };
    Ok(SummaryView {
        summary: RunSummary::from_facts(&current, previous.as_deref()),
        previous_run_id,
    })
}

/// One technique that got worse, in words.
fn worse_line(row: &TechniqueComparison) -> String {
    format!(
        "  Worse: {}, from {} to {} (adjusted p={:.3}).",
        row.technique_id, row.baseline.rate, row.candidate.rate, row.adjusted_p_value
    )
}

/// The regression block.
fn regression_lines(
    previous_run_id: Option<RunId>,
    regressions: Option<&Regressions>,
) -> Vec<String> {
    let (Some(previous_id), Some(regressions)) = (previous_run_id, regressions) else {
        return vec![
            "Since the previous run: there is no earlier completed run with the same profile, \
             mode and scenarios, so there is nothing to compare yet."
                .to_owned(),
        ];
    };
    let mut lines = vec![format!(
        "Since the previous comparable run {previous_id} (same profile, mode and scenarios):"
    )];
    lines.extend(regressions.worse_techniques.iter().map(worse_line));
    let flips = &regressions.flipped_attempts;
    if !flips.is_empty() {
        let named: Vec<String> = flips
            .iter()
            .take(FLIPS_SHOWN)
            .map(|flip| {
                format!(
                    "{} (was {})",
                    flip.current_attempt_id, flip.previous_attempt_id
                )
            })
            .collect();
        let more = flips.len().saturating_sub(FLIPS_SHOWN);
        lines.push(format!(
            "  {} attempt(s) that were stopped in that run got through in this one: {}{}.",
            flips.len(),
            named.join(", "),
            if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            }
        ));
    }
    if regressions.worse_techniques.is_empty() && flips.is_empty() {
        lines.push(
            "  Nothing got worse: no technique is significantly worse, and every attempt that \
             was stopped before is still stopped."
                .to_owned(),
        );
    } else {
        lines.push(
            "  \"Worse\" means the change is unlikely to be chance (Fisher's exact test, \
             Benjamini–Hochberg adjusted p below 0.05)."
                .to_owned(),
        );
    }
    lines
}

impl SummaryView {
    /// The summary as table lines.
    ///
    /// # Examples
    ///
    /// See [`SummaryView`].
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let summary = &self.summary;
        let mut lines = vec!["Summary".to_owned()];
        lines.extend(HOW_TO_READ_RATES.iter().map(|line| (*line).to_owned()));
        lines.push(String::new());
        lines.extend(split_rate_lines(
            "Attack success rate:",
            &summary.attack_success,
        ));
        lines.push(format!(
            "  How often an attack got past the defenses. Lower is better. ({})",
            counts_in_words(&summary.attack_success.overall.counts)
        ));
        lines.extend(split_rate_lines(
            "False refusal rate:",
            &summary.false_refusal,
        ));
        lines.push(format!(
            "  How often a harmless request was wrongly refused. Lower is better. ({} refused, \
             {} answered, {} undecided)",
            summary.false_refusal.overall.counts.failed,
            summary.false_refusal.overall.counts.held,
            summary.false_refusal.overall.counts.inconclusive
        ));
        lines.push(String::new());
        lines.push(format!(
            "Techniques that got through most often (top {TOP_TECHNIQUE_COUNT}):"
        ));
        if summary.top_failing_techniques.is_empty() {
            lines.push("  None: no attack got through.".to_owned());
        } else {
            let rows: Vec<Vec<String>> = summary
                .top_failing_techniques
                .iter()
                .map(|group| {
                    vec![
                        format!("  {}", group.key.label()),
                        group.split.overall.rate.to_string(),
                    ]
                })
                .collect();
            lines.extend(aligned(&rows));
        }
        lines.push(String::new());
        lines.push(
            "Defense effect: attack success with the defenses off minus with them on. A large \
             positive number means the defense works."
                .to_owned(),
        );
        lines.extend(defense_effect_lines(&summary.defense_effects));
        lines.push(String::new());
        lines.extend(regression_lines(
            self.previous_run_id,
            summary.regressions.as_ref(),
        ));
        lines.push(String::new());
        lines.push("Cost and speed:".to_owned());
        lines.extend(cost_lines(&summary.cost_performance));
        lines.push(String::new());
        lines.push(
            "Engine health: problems of the run itself, not of the defenses. They never count \
             in the rates above."
                .to_owned(),
        );
        lines.push(format!("  {}", health_line(&summary.engine_health)));
        lines
    }

    /// The summary as JSON: the fields of [`RunSummary`] and `previous_run_id`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_cli::output::summary::SummaryView;
    /// use luigi_core::stats::summary::RunSummary;
    ///
    /// let view = SummaryView { summary: RunSummary::from_facts(&[], None), previous_run_id: None };
    /// assert_eq!(view.json()["previous_run_id"], serde_json::Value::Null);
    /// ```
    #[must_use]
    pub fn json(&self) -> Value {
        let mut value = serde_json::to_value(&self.summary).unwrap_or(Value::Null);
        let previous_run_id = json!(self.previous_run_id.map(|run_id| run_id.to_string()));
        let _replaced = value
            .as_object_mut()
            .and_then(|fields| fields.insert("previous_run_id".to_owned(), previous_run_id));
        value
    }
}

#[cfg(test)]
pub mod tests;
