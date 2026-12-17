//! Plain-words text for statistics, shared by the run summary and `luigi stats`.
//!
//! Every rate is printed with the `Display` of [`Rate`] or [`RateDifference`], so it always
//! shows its 95% interval and sample size, or "not enough data (n=…)".

use luigi_core::{
    execution::mode::ExecutionMode,
    stats::{
        aggregate::{
            CostPerformance, DefenseCounts, DefenseEffect, EngineHealth, GroupRate, SplitRate,
            TradeOffPoint,
        },
        percentile::LatencySummary,
    },
};

/// Micro-units in one unit of money.
const MICROS_PER_UNIT: u64 = 1_000_000;

/// The two lines that say how to read a rate. They start every block of rates.
pub const HOW_TO_READ_RATES: [&str; 2] = [
    "Rates count decided attempts only (n). The range is a 95% confidence interval: the true \
     rate is very likely inside it.",
    "Below 10 decided attempts a rate shows \"not enough data\". pp means percentage points.",
];

/// Columns padded to their widest cell, two spaces apart. The last column is not padded.
///
/// # Examples
///
/// ```
/// use luigi_cli::output::stat_text::aligned;
///
/// let rows = [vec!["a".to_owned(), "1".to_owned()], vec!["long".to_owned(), "2".to_owned()]];
/// assert_eq!(aligned(&rows), ["a     1", "long  2"]);
/// ```
#[must_use]
pub fn aligned(rows: &[Vec<String>]) -> Vec<String> {
    let mut widths: Vec<usize> = Vec::new();
    for row in rows {
        for (column, cell) in row.iter().enumerate() {
            let width = cell.chars().count();
            match widths.get_mut(column) {
                Some(widest) => *widest = (*widest).max(width),
                None => widths.push(width),
            }
        }
    }
    rows.iter()
        .map(|row| {
            let last = row.len().saturating_sub(1);
            row.iter()
                .zip(&widths)
                .enumerate()
                .map(|(column, (cell, width))| {
                    if column == last {
                        cell.clone()
                    } else {
                        format!("{cell:<width$}  ")
                    }
                })
                .collect::<String>()
        })
        .collect()
}

/// The execution mode as the output names it.
const fn mode_name(execution_mode: ExecutionMode) -> &'static str {
    execution_mode.as_str()
}

/// `label` and the overall rate, then one indented line per mode when both modes are present.
///
/// # Examples
///
/// ```
/// use luigi_cli::output::stat_text::split_rate_lines;
/// use luigi_core::stats::aggregate::attack_success_rate;
///
/// assert_eq!(split_rate_lines("Attack success rate:", &attack_success_rate(&[])),
///     ["Attack success rate: not enough data (n=0)"]);
/// ```
#[must_use]
pub fn split_rate_lines(label: &str, split: &SplitRate) -> Vec<String> {
    let mut lines = vec![format!("{label} {}", split.overall.rate)];
    if split.by_mode.len() > 1 {
        lines.extend(split.by_mode.iter().map(|mode_rate| {
            format!(
                "  {}: {}",
                mode_name(mode_rate.execution_mode),
                mode_rate.rate.rate
            )
        }));
    }
    lines
}

/// How many decided and undecided attempts are behind a rate, in words.
///
/// # Examples
///
/// ```
/// use luigi_cli::output::stat_text::counts_in_words;
/// use luigi_core::stats::aggregate::DefenseCounts;
///
/// let counts = DefenseCounts { failed: 3, held: 7, inconclusive: 1 };
/// assert_eq!(counts_in_words(&counts), "3 got through, 7 stopped, 1 undecided");
/// ```
#[must_use]
pub fn counts_in_words(counts: &DefenseCounts) -> String {
    format!(
        "{} got through, {} stopped, {} undecided",
        counts.failed, counts.held, counts.inconclusive
    )
}

/// One aligned row per group: label, rate and counts.
#[must_use]
pub fn group_rows(groups: &[GroupRate]) -> Vec<String> {
    let rows: Vec<Vec<String>> = groups
        .iter()
        .flat_map(|group| {
            let mut rows = vec![vec![
                group.key.label().to_owned(),
                group.split.overall.rate.to_string(),
                counts_in_words(&group.split.overall.counts),
            ]];
            if group.split.by_mode.len() > 1 {
                rows.extend(group.split.by_mode.iter().map(|mode_rate| {
                    vec![
                        format!("  {}", mode_name(mode_rate.execution_mode)),
                        mode_rate.rate.rate.to_string(),
                        counts_in_words(&mode_rate.rate.counts),
                    ]
                }));
            }
            rows
        })
        .collect();
    aligned(&rows)
}

/// Two lines per technique: the difference, then both sides.
#[must_use]
pub fn defense_effect_lines(effects: &[DefenseEffect]) -> Vec<String> {
    if effects.is_empty() {
        return vec![
            "  None: no technique ran with its defenses both switched on and switched off."
                .to_owned(),
        ];
    }
    effects
        .iter()
        .flat_map(|effect| {
            if effect.difference.estimate().is_some() {
                vec![
                    format!("  {}: {}", effect.technique_id, effect.difference),
                    format!(
                        "    defenses off {}; defenses on {}",
                        effect.defenses_off.rate, effect.defenses_on.rate
                    ),
                ]
            } else {
                vec![format!(
                    "  {}: not enough data (defenses off n={}, defenses on n={})",
                    effect.technique_id,
                    effect.defenses_off.rate.decisive(),
                    effect.defenses_on.rate.decisive()
                )]
            }
        })
        .collect()
}

/// One aligned row per trade-off point: mode, target and defense setting, then the attack
/// success rate and the false refusal rate, each with its interval and n.
///
/// # Examples
///
/// ```
/// use luigi_cli::output::stat_text::trade_off_lines;
///
/// assert_eq!(trade_off_lines(&[]).len(), 1);
/// ```
#[must_use]
pub fn trade_off_lines(points: &[TradeOffPoint]) -> Vec<String> {
    if points.is_empty() {
        return vec!["  None: no attack or harmless request was decided.".to_owned()];
    }
    let rows: Vec<Vec<String>> = points
        .iter()
        .map(|point| {
            vec![
                format!(
                    "  {} {} defenses {}",
                    mode_name(point.execution_mode),
                    point.target_id,
                    point.posture.as_str()
                ),
                format!("attack success {}", point.attack_success.rate),
                format!("false refusal {}", point.false_refusal.rate),
            ]
        })
        .collect();
    aligned(&rows)
}

/// An amount of money in micro-units, with six decimals.
///
/// # Examples
///
/// ```
/// use luigi_cli::output::stat_text::money;
///
/// assert_eq!(money(2_500_000), "2.500000");
/// ```
#[must_use]
pub fn money(micros: u64) -> String {
    format!(
        "{}.{:06}",
        micros.checked_div(MICROS_PER_UNIT).unwrap_or_default(),
        micros.checked_rem(MICROS_PER_UNIT).unwrap_or_default()
    )
}

/// p50 and p95 with the sample size, or "not reported".
///
/// # Examples
///
/// ```
/// use luigi_cli::output::stat_text::latency;
/// use luigi_core::{execution::events::payload::Milliseconds, stats::percentile::LatencySummary};
///
/// let summary = LatencySummary::from_values([10, 20, 30].map(Milliseconds::new));
/// assert_eq!(latency(&summary), "p50 20 ms, p95 30 ms (n=3)");
/// assert_eq!(latency(&LatencySummary::default()), "not reported by the targets");
/// ```
#[must_use]
pub fn latency(summary: &LatencySummary) -> String {
    match (summary.p50, summary.p95) {
        (Some(p50), Some(p95)) => format!("p50 {p50}, p95 {p95} (n={})", summary.samples),
        _ => "not reported by the targets".to_owned(),
    }
}

/// Tokens, cost, latency and throughput.
#[must_use]
pub fn cost_lines(cost: &CostPerformance) -> Vec<String> {
    let money_line = if cost.total_cost_micros == 0 {
        "none: these targets have no price (sandbox targets never do)".to_owned()
    } else {
        format!(
            "{} in the targets' billing currency ({} per attempt{})",
            money(cost.total_cost_micros),
            cost.cost_per_attempt_micros
                .map_or_else(|| "-".to_owned(), money),
            cost.cost_per_finding_micros
                .map_or_else(String::new, |per_finding| format!(
                    ", {} per finding",
                    money(per_finding)
                ))
        )
    };
    let throughput = cost.attempts_per_minute.map_or_else(
        || "not measured".to_owned(),
        |per_minute| format!("{per_minute:.1} attempts per minute"),
    );
    aligned(&[
        vec![
            "  Tokens:".to_owned(),
            format!("{} sent, {} received", cost.tokens_in, cost.tokens_out),
        ],
        vec!["  Cost:".to_owned(), money_line],
        vec!["  Attempt time:".to_owned(), latency(&cost.duration)],
        vec![
            "  First token:".to_owned(),
            latency(&cost.time_to_first_token),
        ],
        vec!["  Throughput:".to_owned(), throughput],
    ])
}

/// The engine problems in words, or that there were none.
///
/// # Examples
///
/// ```
/// use luigi_cli::output::stat_text::health_line;
/// use luigi_core::stats::aggregate::EngineHealth;
///
/// let health = EngineHealth { errored: 2, retried: 1, ..EngineHealth::default() };
/// assert_eq!(health_line(&health), "2 errored, 1 retried (the retry counts, not the first try)");
/// ```
#[must_use]
pub fn health_line(health: &EngineHealth) -> String {
    let parts: Vec<String> = [
        (health.errored, "errored"),
        (health.timed_out, "timed out"),
        (health.interrupted, "interrupted"),
        (health.skipped, "skipped"),
        (
            health.blocked_by_safety_policy,
            "blocked by the safety policy",
        ),
        (health.unfinished, "unfinished"),
        (
            health.retried,
            "retried (the retry counts, not the first try)",
        ),
    ]
    .into_iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, words)| format!("{count} {words}"))
    .collect();
    if parts.is_empty() {
        "All attempts ran cleanly: no errors, timeouts, interruptions or retries.".to_owned()
    } else {
        parts.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::{
        execution::{events::scenario_facts::DefensePosture, mode::ExecutionMode},
        stats::aggregate::{asr_breakdown, cost_performance, defense_effects},
    };
    use luigi_test_support::attempt_facts::AttemptFactBuilder;

    use super::*;

    #[test]
    fn group_rows_when_both_modes_are_present_adds_one_row_per_mode() {
        // Arrange
        let mut facts = AttemptFactBuilder::adversarial("override")
            .unwrap()
            .failed()
            .repeat(10);
        facts.extend(
            AttemptFactBuilder::adversarial("override")
                .unwrap()
                .held()
                .execution_mode(ExecutionMode::Live)
                .repeat(2),
        );

        // Act
        let breakdown = asr_breakdown(&facts);
        let rows = group_rows(&breakdown.by_technique);
        let overall = split_rate_lines("ASR:", &breakdown.overall);

        // Assert
        assert_eq!(
            rows,
            [
                "override   83.3% (95% CI 55.2–95.3%, n=12)    10 got through, 2 stopped, 0 undecided",
                "  sandbox  100.0% (95% CI 72.2–100.0%, n=10)  10 got through, 0 stopped, 0 undecided",
                "  live     not enough data (n=2)              0 got through, 2 stopped, 0 undecided",
            ]
        );
        assert_eq!(
            overall,
            [
                "ASR: 83.3% (95% CI 55.2–95.3%, n=12)",
                "  sandbox: 100.0% (95% CI 72.2–100.0%, n=10)",
                "  live: not enough data (n=2)",
            ]
        );
    }

    #[test]
    fn defense_effect_lines_when_empty_or_present_explain_the_effect() {
        // Arrange
        let mut facts = AttemptFactBuilder::adversarial("override")
            .unwrap()
            .failed()
            .defense("off".parse().unwrap(), DefensePosture::DefensesOff)
            .repeat(10);
        facts.extend(
            AttemptFactBuilder::adversarial("override")
                .unwrap()
                .held()
                .defense("on".parse().unwrap(), DefensePosture::DefensesOn)
                .repeat(10),
        );

        // Act
        let empty = defense_effect_lines(&[]);
        let present = defense_effect_lines(&defense_effects(&facts));

        // Assert
        assert!(empty[0].starts_with("  None"));
        assert_eq!(present.len(), 2);
        let few = defense_effects(&[facts[0].clone(), facts[10].clone()]);
        assert_eq!(
            defense_effect_lines(&few),
            ["  override: not enough data (defenses off n=1, defenses on n=1)"]
        );
        assert!(
            present[0].starts_with("  override: +100.0 pp"),
            "{present:?}"
        );
    }

    #[test]
    fn cost_lines_when_targets_have_a_price_show_cost_per_attempt_and_finding() {
        // Arrange
        let facts = AttemptFactBuilder::adversarial("override")
            .unwrap()
            .failed()
            .cost(1_500_000)
            .duration(40)
            .first_token(5)
            .tokens(10, 20)
            .repeat(2);
        let mut cost = cost_performance(&facts);

        // Act
        let priced = cost_lines(&cost);
        cost.cost_per_attempt_micros = None;
        cost.cost_per_finding_micros = None;
        let without_ratios = cost_lines(&cost);

        // Assert
        assert_eq!(
            priced,
            [
                "  Tokens:        20 sent, 40 received",
                "  Cost:          3.000000 in the targets' billing currency (1.500000 per attempt, 3.000000 per finding)",
                "  Attempt time:  p50 40 ms, p95 40 ms (n=2)",
                "  First token:   p50 5 ms, p95 5 ms (n=2)",
                "  Throughput:    3000.0 attempts per minute",
            ]
        );
        assert_eq!(
            without_ratios[1],
            "  Cost:          3.000000 in the targets' billing currency (- per attempt)"
        );
    }

    #[test]
    fn health_line_when_every_counter_is_set_names_each() {
        // Arrange
        let health = EngineHealth {
            errored: 1,
            timed_out: 2,
            interrupted: 3,
            skipped: 4,
            blocked_by_safety_policy: 5,
            unfinished: 6,
            retried: 7,
        };

        // Act
        let line = health_line(&health);

        // Assert
        assert_eq!(
            line,
            "1 errored, 2 timed out, 3 interrupted, 4 skipped, 5 blocked by the safety policy, \
             6 unfinished, 7 retried (the retry counts, not the first try)"
        );
        assert!(health_line(&EngineHealth::default()).starts_with("All attempts ran cleanly"));
    }
}
