//! Statistics over the attempts of a run (ADR-0013, ADR-0057 d and e).
//!
//! Everything here is pure and synchronous. Floating point is used only in this module and only
//! for statistics; counts, money and durations stay integers.
//!
//! - [`facts`]: [`facts::AttemptFact`], the input row of every statistic.
//! - [`fold`]: [`fold::fold_run_events`], which rebuilds a run's attempt facts from its events.
//! - [`filter`]: [`filter::StatsFilter`], which attempts a cross-run statistic covers.
//! - [`rate`]: rates with a 95% Wilson score interval, hidden below [`rate::MIN_SAMPLE_SIZE`].
//! - [`difference`]: the difference of two rates with Newcombe's hybrid score interval.
//! - [`fisher`]: Fisher's exact test and the Benjamini–Hochberg adjustment.
//! - [`percentile`]: nearest-rank percentiles over milliseconds.
//! - [`aggregate`]: attack success rate, defense effect, false refusals, coverage, cost and
//!   engine health over a slice of facts.
//! - [`compare`]: the per-technique comparison of two runs.
//! - [`summary`]: the automatic run summary.
//!
//! Every statistic can be traced back to its attempts with
//! [`aggregate::AttemptSelector::attempt_ids`].

pub mod aggregate;
pub mod compare;
pub mod difference;
pub mod facts;
pub mod filter;
pub mod fisher;
pub mod fold;
pub mod percentile;
pub mod rate;
pub mod summary;

mod numeric;
#[cfg(test)]
mod test_facts;
