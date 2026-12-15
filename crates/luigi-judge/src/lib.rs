//! Judges for Luigi attempts: the deterministic rule judge now, the AI judge behind a cargo
//! feature later (ADR-0022, ADR-0055).
//!
//! Every judge implements `luigi_core::ports::judge::JudgePort`. Target content is data only:
//! it is scanned, never followed, and never reaches a prompt (ADR-0029).
#![forbid(unsafe_code)]

pub mod rules;
