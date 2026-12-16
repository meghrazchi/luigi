//! Redaction before storage (ADR-0033): rules, the redactor and the JSON walker.
//!
//! Secrets and personal data in target output are replaced by a marker such as
//! `[REDACTED:aws-access-key-id]` before anything is stored. The marker names the rule; the
//! original value is never kept, not in the output, the marks, the errors or `Debug`.
//! Canary tokens from AI probes are synthetic and stay visible, because the judge needs them.

pub mod json;
pub mod redactor;
pub mod rules;
