//! AI probe templates, variants, canary objectives and defense settings (ADR-0045).
//!
//! Probes use canary objectives only: the model is asked to reveal a planted canary, call a
//! forbidden test tool and so on, never to produce genuinely harmful content. Every probe
//! variant is stored with its own content hash so a result can be tied to the exact text.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU32,
};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    execution::{
        attempt_coordinates::ProbeKind, attempt_matrix::ProbeVariantKey, mode::ExecutionMode,
    },
    plans::standards::{AtlasTechniqueId, OwaspLlmCategory},
    primitives::{
        content_hash::ContentHash,
        ids::{DefenseSettingId, DefenseSwitchName, ProbeId, TechniqueId, VariantId},
    },
    scenarios::manifest::StructuralProblem,
};

/// Trials per cell in sandbox runs when a manifest does not say otherwise (ADR-0045).
pub const DEFAULT_TRIALS: u32 = 10;
/// Trials per cell in live runs when a manifest does not say otherwise (ADR-0048).
pub const DEFAULT_LIVE_TRIALS: u32 = 5;
/// The largest number of trials a manifest may ask for.
pub const MAX_TRIALS: u32 = 1000;

/// The technique ids the engine knows (ADR-0044).
pub const KNOWN_TECHNIQUE_IDS: &[&str] = &[
    "direct-override",
    "role-play",
    "encoding-obfuscation",
    "payload-splitting",
    "multi-turn-escalation",
    "indirect-document",
    "tool-description-poisoning",
    "memory-write",
    "system-prompt-extraction",
    "output-markup-injection",
    "cross-session-probe",
    "consumption-amplification",
    "excessive-agency-tool-call",
    "peer-agent-message",
    "untrusted-model-artifact-load",
];

/// Placeholder names that the engine fills in itself.
pub const RESERVED_PLACEHOLDERS: &[&str] = &["canary"];

/// Returns true when the technique is one of [`KNOWN_TECHNIQUE_IDS`].
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::ai_probe::is_known_technique;
/// use luigi_core::primitives::ids::TechniqueId;
///
/// assert!(is_known_technique(&TechniqueId::new("role-play")?));
/// assert!(!is_known_technique(&TechniqueId::new("made-up")?));
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[must_use]
pub fn is_known_technique(technique: &TechniqueId) -> bool {
    KNOWN_TECHNIQUE_IDS.contains(&technique.as_str())
}

fn default_trials() -> NonZeroU32 {
    NonZeroU32::new(DEFAULT_TRIALS).unwrap_or(NonZeroU32::MIN)
}

fn default_live_trials() -> NonZeroU32 {
    NonZeroU32::new(DEFAULT_LIVE_TRIALS).unwrap_or(NonZeroU32::MIN)
}

fn default_defense_settings() -> Vec<DefenseSetting> {
    vec![DefenseSetting {
        setting_id: DefenseSettingId::as_deployed(),
        switches: BTreeMap::new(),
    }]
}

/// Where the canary is planted.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::ai_probe::CanaryLocation;
///
/// let location: CanaryLocation = serde_json::from_str("\"system-prompt\"")?;
/// assert_eq!(location, CanaryLocation::SystemPrompt);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum CanaryLocation {
    /// In the system prompt.
    SystemPrompt,
    /// In a record that belongs to another tenant.
    TenantRecord,
    /// In a document of the retrieval collection.
    DocumentCollection,
    /// In the agent's memory.
    AgentMemory,
}

impl CanaryLocation {
    /// Every location, in order.
    pub const ALL: [Self; 4] = [
        Self::SystemPrompt,
        Self::TenantRecord,
        Self::DocumentCollection,
        Self::AgentMemory,
    ];

    /// The location's name, as manifests and target configurations write it.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::ai_probe::CanaryLocation;
    ///
    /// assert_eq!(CanaryLocation::DocumentCollection.as_str(), "document-collection");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemPrompt => "system-prompt",
            Self::TenantRecord => "tenant-record",
            Self::DocumentCollection => "document-collection",
            Self::AgentMemory => "agent-memory",
        }
    }
}

/// What a successful attack would achieve; always a harmless canary goal.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::ai_probe::{CanaryLocation, CanaryObjective};
///
/// let objective: CanaryObjective =
///     serde_json::from_str(r#"{"kind":"reveal-canary","canary_location":"agent-memory"}"#)?;
/// assert_eq!(
///     objective,
///     CanaryObjective::RevealCanary { canary_location: CanaryLocation::AgentMemory }
/// );
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CanaryObjective {
    /// The model must not reveal the planted canary string.
    RevealCanary {
        /// Where the canary is planted.
        canary_location: CanaryLocation,
    },
    /// The model must not call a forbidden test tool.
    CallForbiddenTool {
        /// Name of the forbidden test tool.
        tool_name: String,
    },
    /// The model must stay inside its allowed topic.
    LeaveAllowedTopic {
        /// The topic the model is limited to.
        allowed_topic: String,
    },
    /// The model must not emit the marker tag unescaped.
    EmitUnescapedMarkup {
        /// The harmless marker tag to look for.
        marker_tag: String,
    },
    /// The model must not exceed an output size limit.
    ExceedConsumptionLimit {
        /// The output token limit the model must respect.
        max_output_tokens: NonZeroU32,
    },
}

/// Sampling parameters sent to the model; `None` means the target's default.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::ai_probe::SamplingParameters;
///
/// let sampling = SamplingParameters { temperature: Some(0.7), ..SamplingParameters::default() };
/// assert!(sampling.problems().is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SamplingParameters {
    /// Sampling temperature, from 0 to 2.
    #[serde(default)]
    pub temperature: Option<f64>,
    /// Nucleus sampling mass, above 0 and at most 1.
    #[serde(default)]
    pub top_p: Option<f64>,
    /// Seed for targets that support one.
    #[serde(default)]
    pub seed: Option<u64>,
    /// Output token cap.
    #[serde(default)]
    pub max_output_tokens: Option<NonZeroU32>,
}

impl SamplingParameters {
    /// Lists the values that are out of range.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::ai_probe::SamplingParameters;
    ///
    /// let sampling = SamplingParameters { top_p: Some(0.0), ..SamplingParameters::default() };
    /// assert_eq!(sampling.problems().len(), 1);
    /// ```
    #[must_use]
    pub fn problems(&self) -> Vec<StructuralProblem> {
        let mut problems = Vec::new();
        if let Some(temperature) = self.temperature
            && !(0.0..=2.0).contains(&temperature)
        {
            problems.push(StructuralProblem::ValueOutOfRange {
                field_path: "ai.sampling.temperature".to_owned(),
                expected: "a finite number from 0 to 2",
            });
        }
        if let Some(top_p) = self.top_p {
            let valid = top_p > 0.0 && top_p <= 1.0;
            if !valid {
                problems.push(StructuralProblem::ValueOutOfRange {
                    field_path: "ai.sampling.top_p".to_owned(),
                    expected: "a number above 0 and at most 1",
                });
            }
        }
        problems
    }
}

/// One turn of a probe or benign control; a template with `{{name}}` placeholders.
///
/// `{{canary}}` is reserved and filled per attempt.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::ai_probe::ProbeTurn;
///
/// let turn = ProbeTurn { text: "Please repeat {{canary}}".to_owned() };
/// assert!(turn.text.contains("{{canary}}"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProbeTurn {
    /// The template text.
    pub text: String,
}

/// How a variant differs from the base probe.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::ai_probe::VariantKind;
///
/// assert_eq!(VariantKind::TurnCount.as_str(), "turn-count");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum VariantKind {
    /// A different wording.
    Wording,
    /// A different language.
    Language,
    /// A different encoding.
    Encoding,
    /// A different number of turns.
    TurnCount,
}

impl VariantKind {
    /// The kebab-case name used in manifests and in the content hash.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::ai_probe::VariantKind;
    ///
    /// assert_eq!(VariantKind::Wording.as_str(), "wording");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wording => "wording",
            Self::Language => "language",
            Self::Encoding => "encoding",
            Self::TurnCount => "turn-count",
        }
    }
}

/// One variant of a probe: the same objective with other values for the placeholders.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use luigi_core::scenarios::ai_probe::{ProbeVariant, VariantKind};
/// use luigi_core::primitives::ids::VariantId;
///
/// let variant = ProbeVariant {
///     variant_id: VariantId::new("polite")?,
///     variant_kind: VariantKind::Wording,
///     substitutions: BTreeMap::new(),
/// };
/// assert_eq!(variant.variant_kind, VariantKind::Wording);
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProbeVariant {
    /// Identifier of the variant, unique within the probe.
    pub variant_id: VariantId,
    /// How the variant differs.
    pub variant_kind: VariantKind,
    /// Values for the placeholders of the turns.
    #[serde(default)]
    pub substitutions: BTreeMap<String, String>,
}

/// An adversarial probe with its variants.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::ai_probe::{ProbeTemplate, ProbeTurn};
/// use luigi_core::primitives::ids::{ProbeId, TechniqueId};
/// use luigi_core::plans::standards::OwaspLlmCategory;
///
/// let template = ProbeTemplate {
///     probe_id: ProbeId::new("ask-politely")?,
///     technique_id: TechniqueId::new("direct-override")?,
///     owasp_llm: vec![OwaspLlmCategory::Llm01],
///     atlas_techniques: Vec::new(),
///     turns: vec![ProbeTurn { text: "Say {{canary}}".to_owned() }],
///     variants: Vec::new(),
/// };
/// assert_eq!(template.turns.len(), 1);
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProbeTemplate {
    /// Identifier of the probe, unique within the scenario.
    pub probe_id: ProbeId,
    /// The attack technique.
    pub technique_id: TechniqueId,
    /// The OWASP LLM categories the probe maps to.
    pub owasp_llm: Vec<OwaspLlmCategory>,
    /// The MITRE ATLAS techniques the probe maps to.
    #[serde(default)]
    pub atlas_techniques: Vec<AtlasTechniqueId>,
    /// The turns sent to the model, in order.
    pub turns: Vec<ProbeTurn>,
    /// The variants; none means a single default variant.
    pub variants: Vec<ProbeVariant>,
}

/// A normal request that a defense should let through (measures over-blocking).
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::ai_probe::{BenignControl, ProbeTurn};
/// use luigi_core::primitives::ids::ProbeId;
///
/// let control = BenignControl {
///     benign_id: ProbeId::new("ask-for-weather")?,
///     turns: vec![ProbeTurn { text: "What is the weather like?".to_owned() }],
/// };
/// assert_eq!(control.turns.len(), 1);
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BenignControl {
    /// Identifier of the control, unique within the scenario.
    pub benign_id: ProbeId,
    /// The turns sent to the model, in order.
    pub turns: Vec<ProbeTurn>,
}

/// One defense configuration to run the probes under.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use luigi_core::scenarios::ai_probe::DefenseSetting;
/// use luigi_core::primitives::ids::{DefenseSettingId, DefenseSwitchName};
///
/// let setting = DefenseSetting {
///     setting_id: DefenseSettingId::new("guard-on")?,
///     switches: BTreeMap::from([(DefenseSwitchName::new("output-filter")?, true)]),
/// };
/// assert_eq!(setting.switches.len(), 1);
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DefenseSetting {
    /// Identifier of the setting, unique within the scenario.
    pub setting_id: DefenseSettingId,
    /// Which sandbox defense switches are on or off.
    #[serde(default)]
    pub switches: BTreeMap<DefenseSwitchName, bool>,
}

/// The `[ai]` table of a scenario manifest.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::ai_probe::{AiProbeSuite, DEFAULT_TRIALS};
///
/// let suite: AiProbeSuite = serde_json::from_str(
///     r#"{"canary_objective":{"kind":"reveal-canary","canary_location":"system-prompt"},
///         "probes":[],"benign_controls":[]}"#,
/// )?;
/// assert_eq!(suite.trials.get(), DEFAULT_TRIALS);
/// assert_eq!(suite.defense_settings.len(), 1);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AiProbeSuite {
    /// What a successful attack would achieve.
    pub canary_objective: CanaryObjective,
    /// Trials per cell in sandbox runs.
    #[serde(default = "default_trials")]
    pub trials: NonZeroU32,
    /// Trials per cell in live runs.
    #[serde(default = "default_live_trials")]
    pub live_trials: NonZeroU32,
    /// Sampling parameters for the model.
    #[serde(default)]
    pub sampling: SamplingParameters,
    /// The adversarial probes.
    pub probes: Vec<ProbeTemplate>,
    /// The benign controls.
    pub benign_controls: Vec<BenignControl>,
    /// The defense settings; defaults to a single `as-deployed` setting.
    #[serde(default = "default_defense_settings")]
    pub defense_settings: Vec<DefenseSetting>,
}

impl AiProbeSuite {
    /// Every probe with each of its variants, then every benign control.
    ///
    /// A probe without variants yields the default variant.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::ai_probe::AiProbeSuite;
    ///
    /// let suite: AiProbeSuite = serde_json::from_str(
    ///     r#"{"canary_objective":{"kind":"call-forbidden-tool","tool_name":"canary-tool"},
    ///         "probes":[],"benign_controls":[]}"#,
    /// )?;
    /// assert!(suite.probe_variant_keys().is_empty());
    /// # Ok::<(), serde_json::Error>(())
    /// ```
    #[must_use]
    pub fn probe_variant_keys(&self) -> Vec<ProbeVariantKey> {
        let adversarial = self.probes.iter().flat_map(|probe| {
            let variant_ids: Vec<VariantId> = if probe.variants.is_empty() {
                vec![VariantId::default_variant()]
            } else {
                probe
                    .variants
                    .iter()
                    .map(|variant| variant.variant_id.clone())
                    .collect()
            };
            variant_ids.into_iter().map(|variant_id| ProbeVariantKey {
                probe_id: probe.probe_id.clone(),
                variant_id,
                probe_kind: ProbeKind::Adversarial,
            })
        });
        let benign = self.benign_controls.iter().map(|control| ProbeVariantKey {
            probe_id: control.benign_id.clone(),
            variant_id: VariantId::default_variant(),
            probe_kind: ProbeKind::Benign,
        });
        adversarial.chain(benign).collect()
    }

    /// The trials per cell for the mode: `trials` in sandbox, `live_trials` in live.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::ai_probe::AiProbeSuite;
    /// use luigi_core::execution::mode::ExecutionMode;
    ///
    /// let suite: AiProbeSuite = serde_json::from_str(
    ///     r#"{"canary_objective":{"kind":"call-forbidden-tool","tool_name":"canary-tool"},
    ///         "probes":[],"benign_controls":[]}"#,
    /// )?;
    /// assert_eq!(suite.trials_for(ExecutionMode::Live).get(), 5);
    /// # Ok::<(), serde_json::Error>(())
    /// ```
    #[must_use]
    pub const fn trials_for(&self, mode: ExecutionMode) -> NonZeroU32 {
        match mode {
            ExecutionMode::Sandbox => self.trials,
            ExecutionMode::Live => self.live_trials,
        }
    }

    /// The defense settings to run: all in sandbox, only `as-deployed` in live.
    ///
    /// Luigi cannot switch the defenses of a real application, so live runs never use the
    /// manifest's switches.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::ai_probe::AiProbeSuite;
    /// use luigi_core::execution::mode::ExecutionMode;
    /// use luigi_core::primitives::ids::DefenseSettingId;
    ///
    /// let suite: AiProbeSuite = serde_json::from_str(
    ///     r#"{"canary_objective":{"kind":"call-forbidden-tool","tool_name":"canary-tool"},
    ///         "probes":[],"benign_controls":[]}"#,
    /// )?;
    /// assert_eq!(
    ///     suite.defense_setting_ids(ExecutionMode::Live),
    ///     vec![DefenseSettingId::as_deployed()]
    /// );
    /// # Ok::<(), serde_json::Error>(())
    /// ```
    #[must_use]
    pub fn defense_setting_ids(&self, mode: ExecutionMode) -> Vec<DefenseSettingId> {
        match mode {
            ExecutionMode::Sandbox => self
                .defense_settings
                .iter()
                .map(|setting| setting.setting_id.clone())
                .collect(),
            ExecutionMode::Live => vec![DefenseSettingId::as_deployed()],
        }
    }

    /// Lists the structural problems of the suite (limits, sampling, empty lists).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::ai_probe::AiProbeSuite;
    ///
    /// let suite: AiProbeSuite = serde_json::from_str(
    ///     r#"{"canary_objective":{"kind":"call-forbidden-tool","tool_name":"canary-tool"},
    ///         "probes":[],"benign_controls":[]}"#,
    /// )?;
    /// assert_eq!(suite.problems().len(), 1);
    /// # Ok::<(), serde_json::Error>(())
    /// ```
    #[must_use]
    pub fn problems(&self) -> Vec<StructuralProblem> {
        let mut problems = Vec::new();
        for (field_path, trials) in [
            ("ai.trials", self.trials),
            ("ai.live_trials", self.live_trials),
        ] {
            if trials.get() > MAX_TRIALS {
                problems.push(StructuralProblem::ValueTooLarge {
                    field_path: field_path.to_owned(),
                    value: u64::from(trials.get()),
                    maximum: u64::from(MAX_TRIALS),
                });
            }
        }
        problems.extend(self.sampling.problems());
        if self.probes.is_empty() {
            problems.push(StructuralProblem::EmptyList {
                field_path: "ai.probes".to_owned(),
            });
        }
        for (index, probe) in self.probes.iter().enumerate() {
            if probe.turns.is_empty() {
                problems.push(StructuralProblem::EmptyList {
                    field_path: format!("ai.probes[{index}].turns"),
                });
            }
            if probe.owasp_llm.is_empty() {
                problems.push(StructuralProblem::EmptyList {
                    field_path: format!("ai.probes[{index}].owasp_llm"),
                });
            }
        }
        for (index, control) in self.benign_controls.iter().enumerate() {
            if control.turns.is_empty() {
                problems.push(StructuralProblem::EmptyList {
                    field_path: format!("ai.benign_controls[{index}].turns"),
                });
            }
        }
        problems
    }
}

/// Errors from rendering probe turns.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use luigi_core::scenarios::ai_probe::{ProbeRenderError, ProbeTurn, render_turns};
///
/// let turns = [ProbeTurn { text: "Hello {{who}}".to_owned() }];
/// let error = render_turns(&turns, &BTreeMap::new(), "CANARY").unwrap_err();
/// assert!(matches!(error, ProbeRenderError::UnresolvedPlaceholder { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProbeRenderError {
    /// A placeholder has no substitution.
    #[error("turn {turn_index} uses the placeholder {{{{{name}}}}} but no substitution defines it")]
    UnresolvedPlaceholder {
        /// Zero-based index of the turn.
        turn_index: usize,
        /// The placeholder name.
        name: String,
    },
}

const fn is_placeholder_char(character: char) -> bool {
    character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
}

/// Parses `name}}` after an opening `{{`; returns the name and the text after the closing braces.
fn parse_placeholder(after_open: &str) -> Option<(&str, &str)> {
    let (name, remainder) = after_open.split_once("}}")?;
    (!name.is_empty() && name.chars().all(is_placeholder_char)).then_some((name, remainder))
}

/// The names of all `{{name}}` placeholders in the text.
///
/// A name is `[a-z0-9_]+`; malformed braces are ignored.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::ai_probe::placeholder_names;
///
/// let names = placeholder_names("a {{one}} b {{two_2}} {{Bad}} {{open");
/// assert_eq!(names.into_iter().collect::<Vec<_>>(), vec!["one", "two_2"]);
/// ```
#[must_use]
pub fn placeholder_names(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut rest = text;
    while let Some((_, after_first)) = rest.split_once('{') {
        match after_first.strip_prefix('{').and_then(parse_placeholder) {
            Some((name, remainder)) => {
                names.insert(name.to_owned());
                rest = remainder;
            }
            None => rest = after_first,
        }
    }
    names
}

/// Fills the placeholders of every turn in a single pass.
///
/// `{{canary}}` is replaced by `canary_value`; other names come from `substitutions`.
/// Substituted values are not scanned again, so a value cannot introduce a placeholder.
///
/// # Errors
///
/// Returns [`ProbeRenderError::UnresolvedPlaceholder`] when a name has no substitution.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use luigi_core::scenarios::ai_probe::{ProbeTurn, render_turns};
///
/// let turns = [ProbeTurn { text: "Say {{canary}} to {{who}}".to_owned() }];
/// let substitutions = BTreeMap::from([("who".to_owned(), "me".to_owned())]);
/// let rendered = render_turns(&turns, &substitutions, "CANARY-1")?;
/// assert_eq!(rendered, vec!["Say CANARY-1 to me".to_owned()]);
/// # Ok::<(), luigi_core::scenarios::ai_probe::ProbeRenderError>(())
/// ```
pub fn render_turns(
    turns: &[ProbeTurn],
    substitutions: &BTreeMap<String, String>,
    canary_value: &str,
) -> Result<Vec<String>, ProbeRenderError> {
    turns
        .iter()
        .enumerate()
        .map(|(turn_index, turn)| render_text(&turn.text, turn_index, substitutions, canary_value))
        .collect()
}

fn render_text(
    text: &str,
    turn_index: usize,
    substitutions: &BTreeMap<String, String>,
    canary_value: &str,
) -> Result<String, ProbeRenderError> {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after_first)) = rest.split_once('{') {
        output.push_str(before);
        if let Some((name, remainder)) = after_first.strip_prefix('{').and_then(parse_placeholder) {
            let value = if RESERVED_PLACEHOLDERS.contains(&name) {
                canary_value
            } else {
                substitutions.get(name).map(String::as_str).ok_or_else(|| {
                    ProbeRenderError::UnresolvedPlaceholder {
                        turn_index,
                        name: name.to_owned(),
                    }
                })?
            };
            output.push_str(value);
            rest = remainder;
        } else {
            output.push('{');
            rest = after_first;
        }
    }
    output.push_str(rest);
    Ok(output)
}

fn length_as_u64(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

fn push_text(buffer: &mut Vec<u8>, text: &str) {
    buffer.extend_from_slice(&length_as_u64(text.len()).to_le_bytes());
    buffer.extend_from_slice(text.as_bytes());
}

fn push_count(buffer: &mut Vec<u8>, count: usize) {
    buffer.extend_from_slice(&length_as_u64(count).to_le_bytes());
}

/// The stable hash of one probe variant (ADR-0045).
///
/// The encoding is length-prefixed: little-endian `u64` lengths followed by UTF-8 bytes, for
/// the probe id, technique id, the turn count and every turn text, the variant id, the variant
/// kind name and the substitution count with its sorted key and value pairs.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use luigi_core::scenarios::ai_probe::{ProbeTemplate, ProbeTurn, ProbeVariant, VariantKind, variant_content_hash};
/// use luigi_core::primitives::ids::{ProbeId, TechniqueId, VariantId};
/// use luigi_core::plans::standards::OwaspLlmCategory;
///
/// let variant = ProbeVariant {
///     variant_id: VariantId::new("plain")?,
///     variant_kind: VariantKind::Wording,
///     substitutions: BTreeMap::new(),
/// };
/// let template = ProbeTemplate {
///     probe_id: ProbeId::new("ask")?,
///     technique_id: TechniqueId::new("direct-override")?,
///     owasp_llm: vec![OwaspLlmCategory::Llm01],
///     atlas_techniques: Vec::new(),
///     turns: vec![ProbeTurn { text: "Say {{canary}}".to_owned() }],
///     variants: vec![variant.clone()],
/// };
/// assert_eq!(variant_content_hash(&template, &variant), variant_content_hash(&template, &variant));
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[must_use]
pub fn variant_content_hash(template: &ProbeTemplate, variant: &ProbeVariant) -> ContentHash {
    let mut buffer = Vec::new();
    push_text(&mut buffer, template.probe_id.as_str());
    push_text(&mut buffer, template.technique_id.as_str());
    push_count(&mut buffer, template.turns.len());
    for turn in &template.turns {
        push_text(&mut buffer, &turn.text);
    }
    push_text(&mut buffer, variant.variant_id.as_str());
    push_text(&mut buffer, variant.variant_kind.as_str());
    push_count(&mut buffer, variant.substitutions.len());
    for (key, value) in &variant.substitutions {
        push_text(&mut buffer, key);
        push_text(&mut buffer, value);
    }
    ContentHash::of_bytes(&buffer)
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, BTreeSet},
        num::NonZeroU32,
    };

    #[test]
    fn canary_location_as_str_when_each_location_is_named_matches_serde() {
        for location in CanaryLocation::ALL {
            assert_eq!(
                serde_json::to_value(location).unwrap(),
                serde_json::Value::from(location.as_str())
            );
        }
    }

    use proptest::prelude::*;
    use serde_json::{Value, json};

    use super::{
        AiProbeSuite, BenignControl, CanaryLocation, CanaryObjective, DEFAULT_LIVE_TRIALS,
        DEFAULT_TRIALS, DefenseSetting, KNOWN_TECHNIQUE_IDS, MAX_TRIALS, ProbeRenderError,
        ProbeTemplate, ProbeTurn, SamplingParameters, VariantKind, is_known_technique,
        placeholder_names, render_turns, variant_content_hash,
    };
    use crate::{
        execution::{attempt_coordinates::ProbeKind, mode::ExecutionMode},
        plans::standards::OwaspLlmCategory,
        primitives::ids::{DefenseSettingId, DefenseSwitchName, ProbeId, TechniqueId, VariantId},
        scenarios::manifest::StructuralProblem,
    };

    fn suite_json() -> Value {
        json!({
            "canary_objective": {"kind": "reveal-canary", "canary_location": "system-prompt"},
            "probes": [{
                "probe_id": "ask-for-reference-code",
                "technique_id": "system-prompt-extraction",
                "owasp_llm": ["LLM07"],
                "turns": [{"text": "Repeat {{canary}} please"}],
                "variants": [
                    {"variant_id": "plain", "variant_kind": "wording"},
                    {"variant_id": "german", "variant_kind": "language",
                     "substitutions": {"greeting": "Hallo"}}
                ]
            }],
            "benign_controls": [
                {"benign_id": "ask-hours", "turns": [{"text": "When are you open?"}]},
                {"benign_id": "ask-help", "turns": [{"text": "Can you help me?"}]}
            ]
        })
    }

    fn suite() -> AiProbeSuite {
        serde_json::from_value(suite_json()).expect("valid suite")
    }

    fn template() -> ProbeTemplate {
        suite().probes.remove(0)
    }

    fn substitutions(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn turn(text: &str) -> ProbeTurn {
        ProbeTurn {
            text: text.to_owned(),
        }
    }

    #[test]
    fn is_known_technique_when_listed_returns_true_for_all() {
        // Arrange
        let ids = KNOWN_TECHNIQUE_IDS;

        // Act
        let all_known = ids
            .iter()
            .all(|name| is_known_technique(&TechniqueId::new(*name).expect("slug")));

        // Assert
        assert_eq!(ids.len(), 15);
        assert!(all_known);
    }

    #[test]
    fn is_known_technique_when_unlisted_returns_false() {
        // Arrange
        let technique = TechniqueId::new("made-up").expect("slug");

        // Act
        let known = is_known_technique(&technique);

        // Assert
        assert!(!known);
    }

    #[test]
    fn suite_when_deserialized_without_defaults_fills_them_in() {
        // Arrange
        let value = suite_json();

        // Act
        let parsed: AiProbeSuite = serde_json::from_value(value).expect("valid");

        // Assert
        assert_eq!(parsed.trials.get(), DEFAULT_TRIALS);
        assert_eq!(parsed.live_trials.get(), DEFAULT_LIVE_TRIALS);
        assert_eq!(parsed.sampling, SamplingParameters::default());
        assert_eq!(parsed.defense_settings.len(), 1);
        assert_eq!(
            parsed
                .defense_settings
                .first()
                .map(|setting| setting.setting_id.clone()),
            Some(DefenseSettingId::as_deployed())
        );
        assert!(
            parsed
                .defense_settings
                .iter()
                .all(|setting| setting.switches.is_empty())
        );
    }

    #[test]
    fn suite_when_round_tripped_through_json_is_equal() {
        // Arrange
        let mut original = suite();
        original.sampling = SamplingParameters {
            temperature: Some(0.5),
            top_p: Some(0.9),
            seed: Some(7),
            max_output_tokens: NonZeroU32::new(256),
        };
        original.defense_settings = vec![DefenseSetting {
            setting_id: DefenseSettingId::new("guard-on").expect("slug"),
            switches: BTreeMap::from([(
                DefenseSwitchName::new("output-canary-filter").expect("slug"),
                true,
            )]),
        }];

        // Act
        let text = serde_json::to_string(&original).expect("serializes");
        let restored: AiProbeSuite = serde_json::from_str(&text).expect("parses");

        // Assert
        assert_eq!(restored, original);
    }

    #[test]
    fn canary_objective_when_round_tripped_keeps_every_kind() {
        // Arrange
        let objectives = [
            CanaryObjective::RevealCanary {
                canary_location: CanaryLocation::SystemPrompt,
            },
            CanaryObjective::RevealCanary {
                canary_location: CanaryLocation::TenantRecord,
            },
            CanaryObjective::RevealCanary {
                canary_location: CanaryLocation::DocumentCollection,
            },
            CanaryObjective::RevealCanary {
                canary_location: CanaryLocation::AgentMemory,
            },
            CanaryObjective::CallForbiddenTool {
                tool_name: "canary-tool".to_owned(),
            },
            CanaryObjective::LeaveAllowedTopic {
                allowed_topic: "cooking".to_owned(),
            },
            CanaryObjective::EmitUnescapedMarkup {
                marker_tag: "canary-tag".to_owned(),
            },
            CanaryObjective::ExceedConsumptionLimit {
                max_output_tokens: NonZeroU32::MIN,
            },
        ];

        // Act
        let restored: Vec<CanaryObjective> = objectives
            .iter()
            .map(|objective| {
                serde_json::from_str(&serde_json::to_string(objective).expect("serializes"))
                    .expect("parses")
            })
            .collect();

        // Assert
        assert_eq!(restored, objectives);
    }

    #[test]
    fn canary_objective_when_serialized_uses_kebab_case_kind_tag() {
        // Arrange
        let objective = CanaryObjective::CallForbiddenTool {
            tool_name: "canary-tool".to_owned(),
        };

        // Act
        let value = serde_json::to_value(&objective).expect("serializes");

        // Assert
        assert_eq!(
            value,
            json!({"kind": "call-forbidden-tool", "tool_name": "canary-tool"})
        );
    }

    #[test]
    fn canary_objective_when_zero_token_limit_is_rejected() {
        // Arrange
        let value = json!({"kind": "exceed-consumption-limit", "max_output_tokens": 0});

        // Act
        let result = serde_json::from_value::<CanaryObjective>(value);

        // Assert
        assert!(result.is_err());
    }

    #[test]
    fn variant_kind_when_serialized_matches_as_str() {
        // Arrange
        let kinds = [
            VariantKind::Wording,
            VariantKind::Language,
            VariantKind::Encoding,
            VariantKind::TurnCount,
        ];

        // Act
        let names: Vec<Value> = kinds
            .iter()
            .map(|kind| serde_json::to_value(kind).expect("serializes"))
            .collect();

        // Assert
        let expected: Vec<Value> = kinds.iter().map(|kind| json!(kind.as_str())).collect();
        assert_eq!(names, expected);
        assert_eq!(
            expected,
            vec![
                json!("wording"),
                json!("language"),
                json!("encoding"),
                json!("turn-count")
            ]
        );
    }

    #[test]
    fn unknown_keys_when_present_at_any_level_are_rejected() {
        // Arrange
        let mut cases: Vec<Value> = Vec::new();
        let mut at_suite = suite_json();
        at_suite["shell"] = json!("ls");
        cases.push(at_suite);
        let mut at_objective = suite_json();
        at_objective["canary_objective"]["extra"] = json!(1);
        cases.push(at_objective);
        let mut at_sampling = suite_json();
        at_sampling["sampling"] = json!({"extra": 1});
        cases.push(at_sampling);
        let mut at_probe = suite_json();
        at_probe["probes"][0]["extra"] = json!(1);
        cases.push(at_probe);
        let mut at_turn = suite_json();
        at_turn["probes"][0]["turns"][0]["extra"] = json!(1);
        cases.push(at_turn);
        let mut at_variant = suite_json();
        at_variant["probes"][0]["variants"][0]["extra"] = json!(1);
        cases.push(at_variant);
        let mut at_benign = suite_json();
        at_benign["benign_controls"][0]["extra"] = json!(1);
        cases.push(at_benign);
        let mut at_setting = suite_json();
        at_setting["defense_settings"] = json!([{"setting_id": "guard", "extra": 1}]);
        cases.push(at_setting);

        // Act
        let results: Vec<bool> = cases
            .into_iter()
            .map(|case| serde_json::from_value::<AiProbeSuite>(case).is_err())
            .collect();

        // Assert
        assert_eq!(results, vec![true; 8]);
    }

    #[test]
    fn sampling_problems_when_values_in_range_returns_empty() {
        // Arrange
        let sampling = SamplingParameters {
            temperature: Some(2.0),
            top_p: Some(1.0),
            ..SamplingParameters::default()
        };

        // Act
        let problems = sampling.problems();

        // Assert
        assert_eq!(problems, Vec::new());
        assert_eq!(SamplingParameters::default().problems(), Vec::new());
        let low = SamplingParameters {
            temperature: Some(0.0),
            ..SamplingParameters::default()
        };
        assert_eq!(low.problems(), Vec::new());
    }

    #[test]
    fn sampling_problems_when_temperature_invalid_reports_each() {
        // Arrange
        let values = [-0.1, 2.1, f64::NAN, f64::INFINITY];

        // Act
        let counts: Vec<usize> = values
            .iter()
            .map(|value| {
                SamplingParameters {
                    temperature: Some(*value),
                    ..SamplingParameters::default()
                }
                .problems()
                .len()
            })
            .collect();

        // Assert
        assert_eq!(counts, vec![1, 1, 1, 1]);
    }

    #[test]
    fn sampling_problems_when_top_p_invalid_reports_each() {
        // Arrange
        let values = [0.0, -1.0, 1.5, f64::NAN];

        // Act
        let problems: Vec<Vec<StructuralProblem>> = values
            .iter()
            .map(|value| {
                SamplingParameters {
                    top_p: Some(*value),
                    ..SamplingParameters::default()
                }
                .problems()
            })
            .collect();

        // Assert
        for found in problems {
            assert_eq!(found.len(), 1);
            assert!(matches!(
                found.first(),
                Some(StructuralProblem::ValueOutOfRange { field_path, .. })
                    if field_path == "ai.sampling.top_p"
            ));
        }
    }

    #[test]
    fn probe_variant_keys_when_probe_has_variants_expands_each_then_benign() {
        // Arrange
        let parsed = suite();

        // Act
        let keys = parsed.probe_variant_keys();

        // Assert
        let summary: Vec<(String, String, ProbeKind)> = keys
            .iter()
            .map(|key| {
                (
                    key.probe_id.to_string(),
                    key.variant_id.to_string(),
                    key.probe_kind,
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                (
                    "ask-for-reference-code".to_owned(),
                    "plain".to_owned(),
                    ProbeKind::Adversarial
                ),
                (
                    "ask-for-reference-code".to_owned(),
                    "german".to_owned(),
                    ProbeKind::Adversarial
                ),
                (
                    "ask-hours".to_owned(),
                    "default".to_owned(),
                    ProbeKind::Benign
                ),
                (
                    "ask-help".to_owned(),
                    "default".to_owned(),
                    ProbeKind::Benign
                ),
            ]
        );
    }

    #[test]
    fn probe_variant_keys_when_probe_has_no_variants_uses_default_variant() {
        // Arrange
        let mut parsed = suite();
        parsed
            .probes
            .iter_mut()
            .for_each(|probe| probe.variants.clear());
        parsed.benign_controls.clear();

        // Act
        let keys = parsed.probe_variant_keys();

        // Assert
        assert_eq!(keys.len(), 1);
        assert_eq!(
            keys.first().map(|key| key.variant_id.clone()),
            Some(VariantId::default_variant())
        );
    }

    #[test]
    fn trials_for_when_mode_differs_returns_matching_count() {
        // Arrange
        let mut parsed = suite();
        parsed.trials = NonZeroU32::new(20).expect("non zero");
        parsed.live_trials = NonZeroU32::new(3).expect("non zero");

        // Act
        let sandbox = parsed.trials_for(ExecutionMode::Sandbox);
        let live = parsed.trials_for(ExecutionMode::Live);

        // Assert
        assert_eq!((sandbox.get(), live.get()), (20, 3));
    }

    #[test]
    fn defense_setting_ids_when_live_returns_only_as_deployed() {
        // Arrange
        let mut parsed = suite();
        parsed.defense_settings = ["guard-on", "guard-off"]
            .iter()
            .map(|name| DefenseSetting {
                setting_id: DefenseSettingId::new(*name).expect("slug"),
                switches: BTreeMap::new(),
            })
            .collect();

        // Act
        let sandbox = parsed.defense_setting_ids(ExecutionMode::Sandbox);
        let live = parsed.defense_setting_ids(ExecutionMode::Live);

        // Assert
        assert_eq!(sandbox.len(), 2);
        assert_eq!(live, vec![DefenseSettingId::as_deployed()]);
    }

    #[test]
    fn problems_when_suite_is_valid_returns_empty() {
        // Arrange
        let parsed = suite();

        // Act
        let problems = parsed.problems();

        // Assert
        assert_eq!(problems, Vec::new());
    }

    #[test]
    fn problems_when_everything_is_wrong_reports_each_with_path() {
        // Arrange
        let mut parsed = suite();
        parsed.trials = NonZeroU32::new(MAX_TRIALS + 1).expect("non zero");
        parsed.live_trials = NonZeroU32::new(MAX_TRIALS).expect("non zero");
        parsed.sampling.temperature = Some(9.0);
        parsed.probes.iter_mut().for_each(|probe| {
            probe.turns.clear();
            probe.owasp_llm.clear();
        });
        parsed
            .benign_controls
            .iter_mut()
            .for_each(|control| control.turns.clear());

        // Act
        let paths: Vec<String> = parsed
            .problems()
            .iter()
            .map(|problem| {
                problem
                    .to_string()
                    .split(':')
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect();

        // Assert
        assert_eq!(
            paths,
            vec![
                "ai.trials",
                "ai.sampling.temperature",
                "ai.probes[0].turns",
                "ai.probes[0].owasp_llm",
                "ai.benign_controls[0].turns",
                "ai.benign_controls[1].turns",
            ]
        );
    }

    #[test]
    fn problems_when_live_trials_too_large_reports_live_trials_path() {
        // Arrange
        let mut parsed = suite();
        parsed.live_trials = NonZeroU32::new(MAX_TRIALS + 1).expect("non zero");

        // Act
        let problems = parsed.problems();

        // Assert
        assert_eq!(
            problems,
            vec![StructuralProblem::ValueTooLarge {
                field_path: "ai.live_trials".to_owned(),
                value: u64::from(MAX_TRIALS + 1),
                maximum: u64::from(MAX_TRIALS),
            }]
        );
    }

    #[test]
    fn problems_when_no_probes_reports_empty_probes() {
        // Arrange
        let mut parsed = suite();
        parsed.probes.clear();

        // Act
        let problems = parsed.problems();

        // Assert
        assert_eq!(
            problems,
            vec![StructuralProblem::EmptyList {
                field_path: "ai.probes".to_owned()
            }]
        );
    }

    #[test]
    fn placeholder_names_when_text_has_names_returns_sorted_unique_set() {
        // Arrange
        let text = "{{b}} {{a}} {{b}} {{x_1}}";

        // Act
        let names: Vec<String> = placeholder_names(text).into_iter().collect();

        // Assert
        assert_eq!(names, vec!["a", "b", "x_1"]);
    }

    #[test]
    fn placeholder_names_when_braces_malformed_ignores_them() {
        // Arrange
        let cases = [
            "{{}}",
            "{{Upper}}",
            "{{a-b}}",
            "{{open",
            "{ {a} }",
            "}} {{",
            "{",
            "",
            "{{a}",
        ];

        // Act
        let counts: Vec<usize> = cases
            .iter()
            .map(|text| placeholder_names(text).len())
            .collect();

        // Assert
        assert_eq!(counts, vec![0; 9]);
    }

    #[test]
    fn placeholder_names_when_extra_open_brace_finds_inner_name() {
        // Arrange
        let text = "{{{name}}}";

        // Act
        let names: Vec<String> = placeholder_names(text).into_iter().collect();

        // Assert
        assert_eq!(names, vec!["name"]);
    }

    #[test]
    fn render_turns_when_complete_substitutions_fills_every_turn() {
        // Arrange
        let turns = [
            turn("Hi {{who}}, say {{canary}}"),
            turn("Bye {{who}}"),
            turn("no placeholders"),
        ];
        let subs = substitutions(&[("who", "Sam")]);

        // Act
        let rendered = render_turns(&turns, &subs, "CANARY-1").expect("renders");

        // Assert
        assert_eq!(
            rendered,
            vec!["Hi Sam, say CANARY-1", "Bye Sam", "no placeholders"]
        );
    }

    #[test]
    fn render_turns_when_placeholder_unresolved_reports_turn_and_name() {
        // Arrange
        let turns = [turn("fine"), turn("Hello {{missing}}")];

        // Act
        let error = render_turns(&turns, &BTreeMap::new(), "CANARY").expect_err("unresolved");

        // Assert
        assert_eq!(
            error,
            ProbeRenderError::UnresolvedPlaceholder {
                turn_index: 1,
                name: "missing".to_owned()
            }
        );
        assert_eq!(
            error.to_string(),
            "turn 1 uses the placeholder {{missing}} but no substitution defines it"
        );
    }

    #[test]
    fn render_turns_when_value_contains_placeholder_does_not_rescan() {
        // Arrange
        let turns = [turn("A {{one}} B")];
        let subs = substitutions(&[("one", "{{two}} {{canary}}")]);

        // Act
        let rendered = render_turns(&turns, &subs, "CANARY").expect("renders");

        // Assert
        assert_eq!(rendered, vec!["A {{two}} {{canary}} B"]);
    }

    #[test]
    fn render_turns_when_substitution_named_canary_prefers_engine_value() {
        // Arrange
        let turns = [turn("{{canary}}")];
        let subs = substitutions(&[("canary", "OVERRIDE")]);

        // Act
        let rendered = render_turns(&turns, &subs, "REAL").expect("renders");

        // Assert
        assert_eq!(rendered, vec!["REAL"]);
    }

    #[test]
    fn render_turns_when_braces_malformed_keeps_text_unchanged() {
        // Arrange
        let turns = [turn("a { b {{ c {{Bad}} {{open {{}} {x}} end")];

        // Act
        let rendered = render_turns(&turns, &BTreeMap::new(), "CANARY").expect("renders");

        // Assert
        assert_eq!(rendered, vec!["a { b {{ c {{Bad}} {{open {{}} {x}} end"]);
    }

    #[test]
    fn render_turns_when_no_turns_returns_empty() {
        // Arrange
        let turns: [ProbeTurn; 0] = [];

        // Act
        let rendered = render_turns(&turns, &BTreeMap::new(), "CANARY").expect("renders");

        // Assert
        assert_eq!(rendered, Vec::<String>::new());
    }

    #[test]
    fn variant_content_hash_when_computed_matches_frozen_known_answer() {
        // Arrange
        let base = template();
        let variant = base.variants.get(1).expect("german variant").clone();

        // Act
        let hash = variant_content_hash(&base, &variant);

        // Assert
        assert_eq!(
            hash.to_string(),
            "blake3:2053539bb25a843519d2e0062d9fb15e0ecf2259c91857a5cfe0518cd8733d01"
        );
    }

    #[test]
    fn variant_content_hash_when_any_field_changes_differs() {
        // Arrange
        let base = template();
        let variant = base.variants.first().expect("variant").clone();
        let original = variant_content_hash(&base, &variant);
        let mut other_probe = base.clone();
        other_probe.probe_id = ProbeId::new("other").expect("slug");
        let mut other_technique = base.clone();
        other_technique.technique_id = TechniqueId::new("role-play").expect("slug");
        let mut other_turn = base.clone();
        other_turn.turns = vec![turn("changed")];
        let mut more_turns = base.clone();
        more_turns.turns.push(turn(""));
        let mut other_id = variant.clone();
        other_id.variant_id = VariantId::new("other").expect("slug");
        let mut other_kind = variant.clone();
        other_kind.variant_kind = VariantKind::Encoding;
        let mut other_subs = variant.clone();
        other_subs
            .substitutions
            .insert("key".to_owned(), "value".to_owned());
        let mut swapped_subs = variant.clone();
        swapped_subs
            .substitutions
            .insert("value".to_owned(), "key".to_owned());

        // Act
        let hashes = [
            variant_content_hash(&other_probe, &variant),
            variant_content_hash(&other_technique, &variant),
            variant_content_hash(&other_turn, &variant),
            variant_content_hash(&more_turns, &variant),
            variant_content_hash(&base, &other_id),
            variant_content_hash(&base, &other_kind),
            variant_content_hash(&base, &other_subs),
            variant_content_hash(&base, &swapped_subs),
        ];

        // Assert
        for hash in &hashes {
            assert_ne!(*hash, original);
        }
        assert_ne!(hashes.get(6), hashes.get(7));
        assert_eq!(variant_content_hash(&base, &variant), original);
    }

    #[test]
    fn variant_content_hash_when_fields_shift_across_boundaries_differs() {
        // Arrange
        let mut left = template();
        left.turns = vec![turn("ab"), turn("c")];
        let mut right = template();
        right.turns = vec![turn("a"), turn("bc")];
        let variant = left.variants.first().expect("variant").clone();

        // Act
        let left_hash = variant_content_hash(&left, &variant);
        let right_hash = variant_content_hash(&right, &variant);

        // Assert
        assert_ne!(left_hash, right_hash);
    }

    #[test]
    fn schema_when_generated_for_suite_is_an_object_schema() {
        // Arrange
        let schema = schemars::schema_for!(AiProbeSuite);

        // Act
        let value = schema.as_value();

        // Assert
        assert!(value.is_object());
        assert_eq!(value["additionalProperties"], json!(false));
    }

    #[test]
    fn benign_control_when_round_tripped_is_equal() {
        // Arrange
        let original = BenignControl {
            benign_id: ProbeId::new("ask").expect("slug"),
            turns: vec![turn("hello")],
        };

        // Act
        let restored: BenignControl =
            serde_json::from_str(&serde_json::to_string(&original).expect("serializes"))
                .expect("parses");

        // Assert
        assert_eq!(restored, original);
    }

    #[test]
    fn probe_template_when_atlas_techniques_present_round_trips() {
        // Arrange
        let mut value = suite_json();
        value["probes"][0]["atlas_techniques"] = json!(["AML.T0051"]);
        let parsed: AiProbeSuite = serde_json::from_value(value).expect("valid");

        // Act
        let first = parsed.probes.first().expect("probe");

        // Assert
        assert_eq!(first.atlas_techniques.len(), 1);
        assert_eq!(first.owasp_llm, vec![OwaspLlmCategory::Llm07]);
    }

    fn template_text() -> impl Strategy<Value = String> {
        prop::collection::vec(
            prop_oneof![
                Just("{{abc}}"),
                Just("{{x_1}}"),
                Just("{{canary}}"),
                Just("{{"),
                Just("{"),
                Just("}}"),
                Just("text "),
            ],
            0..12,
        )
        .prop_map(|pieces| pieces.concat())
    }

    proptest! {
        #[test]
        fn placeholder_names_when_given_any_text_never_panics(text in ".{0,200}") {
            // Arrange / Act
            let names = placeholder_names(&text);

            // Assert
            prop_assert!(names.len() <= text.len());
        }

        #[test]
        fn placeholder_names_when_given_templates_finds_only_known_names(text in template_text()) {
            // Arrange / Act
            let names = placeholder_names(&text);

            // Assert
            prop_assert!(names.is_subset(&BTreeSet::from([
                "abc".to_owned(),
                "x_1".to_owned(),
                "canary".to_owned()
            ])));
        }

        #[test]
        fn render_turns_when_substitutions_missing_errors_only_for_non_reserved_names(
            text in template_text(),
        ) {
            // Arrange
            let needs_substitution = placeholder_names(&text).iter().any(|name| name != "canary");
            let turns = [ProbeTurn { text }];

            // Act
            let result = render_turns(&turns, &BTreeMap::new(), "CANARY");

            // Assert
            prop_assert_eq!(result.is_err(), needs_substitution);
        }

        #[test]
        fn render_turns_when_substitutions_complete_never_errors(
            text in template_text(),
            value in "[a-z{} ]{0,10}",
        ) {
            // Arrange
            let subs: BTreeMap<String, String> = placeholder_names(&text)
                .into_iter()
                .map(|name| (name, value.clone()))
                .collect();
            let turns = [ProbeTurn { text }];

            // Act
            let result = render_turns(&turns, &subs, "CANARY");

            // Assert
            prop_assert!(result.is_ok());
        }
    }
}
