//! Metric labels from closed vocabularies.
//!
//! Every value comes from a closed vocabulary or a validated configuration id, never from
//! target content, which keeps cardinality bounded and keeps untrusted text out of dashboards
//! (ADR-0029).

use luigi_core::{
    execution::{mode::ExecutionMode, outcome::Outcome},
    primitives::ids::TargetId,
};
use prometheus_client::encoding::{EncodeLabelSet, EncodeLabelValue, LabelValueEncoder};

/// Which way tokens flowed in a model call.
///
/// # Examples
///
/// ```
/// use luigi_telemetry::metrics::labels::TokenDirection;
///
/// assert_eq!(TokenDirection::Input.as_str(), "in");
/// assert_eq!(TokenDirection::Output.as_str(), "out");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TokenDirection {
    /// Prompt tokens sent to the model (label value `in`).
    Input,
    /// Completion tokens returned by the model (label value `out`).
    Output,
}

impl TokenDirection {
    /// The label value.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_telemetry::metrics::labels::TokenDirection;
    ///
    /// assert_eq!(TokenDirection::Output.as_str(), "out");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Input => "in",
            Self::Output => "out",
        }
    }
}

impl EncodeLabelValue for TokenDirection {
    fn encode(&self, encoder: &mut LabelValueEncoder<'_>) -> Result<(), std::fmt::Error> {
        std::fmt::Write::write_str(encoder, self.as_str())
    }
}

/// An attempt outcome as a label value (closed set, ADR-0013).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct OutcomeLabel(pub(crate) Outcome);

impl EncodeLabelValue for OutcomeLabel {
    fn encode(&self, encoder: &mut LabelValueEncoder<'_>) -> Result<(), std::fmt::Error> {
        std::fmt::Write::write_str(encoder, self.0.as_str())
    }
}

/// An execution mode as a label value (closed set, ADR-0004).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ExecutionModeLabel(pub(crate) ExecutionMode);

impl EncodeLabelValue for ExecutionModeLabel {
    fn encode(&self, encoder: &mut LabelValueEncoder<'_>) -> Result<(), std::fmt::Error> {
        std::fmt::Write::write_str(encoder, self.0.as_str())
    }
}

/// A configured target id as a label value.
///
/// Target ids are validated slugs from the operator's configuration, not target output, so
/// the label set is bounded by the number of configured targets.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct TargetLabel(pub(crate) TargetId);

impl EncodeLabelValue for TargetLabel {
    fn encode(&self, encoder: &mut LabelValueEncoder<'_>) -> Result<(), std::fmt::Error> {
        std::fmt::Write::write_str(encoder, self.0.as_str())
    }
}

/// Labels of the in-flight attempts gauge.
#[derive(Clone, Debug, PartialEq, Eq, Hash, EncodeLabelSet)]
pub(crate) struct TargetLabels {
    pub(crate) target: TargetLabel,
}

/// Labels of the attempts counter.
#[derive(Clone, Debug, PartialEq, Eq, Hash, EncodeLabelSet)]
pub(crate) struct AttemptLabels {
    pub(crate) outcome: OutcomeLabel,
    pub(crate) execution_mode: ExecutionModeLabel,
}

/// Labels of the tokens counter.
#[derive(Clone, Debug, PartialEq, Eq, Hash, EncodeLabelSet)]
pub(crate) struct TokenLabels {
    pub(crate) direction: TokenDirection,
}
