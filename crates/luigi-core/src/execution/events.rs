//! The append-only run event log (ADR-0012, ADR-0055).
//!
//! Every fact about a run is an event: run start and end, the facts of each scenario
//! ([`scenario_facts`], ADR-0057 b), attempts scheduled, started and finished, conversation
//! turns, sampling parameters, tool calls, retrievals, guardrail decisions, attempt log lines,
//! evidence and verdicts. Events are never changed. The `runs` and
//! `attempts` tables, and the [`progress::RunProgress`] projection used by resume, are rebuilt
//! from them.
//!
//! Text and JSON that came from a target (conversation content, tool arguments, retrieved
//! documents, guardrail reasons) is untrusted data (ADR-0029). It is stored and shown, never
//! interpreted and never placed in a prompt or an instruction.

pub mod envelope;
#[cfg(test)]
mod fixtures;
pub mod payload;
pub mod progress;
pub mod scenario_facts;
pub mod sequencer;
