//! The rule judge and the text checks behind it: canary leaks, encoded canaries, the tool-call
//! log and configured patterns.

mod canary_scan;
mod decoders;
mod findings;
pub mod judge;
mod normalization;
mod patterns;
