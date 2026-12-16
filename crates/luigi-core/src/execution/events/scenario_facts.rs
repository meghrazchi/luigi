//! What a run records about each of its scenarios, so stats never depend on the catalog at
//! query time (ADR-0057 b).
//!
//! The engine writes one [`super::payload::RunEventPayload::ScenarioRecorded`] event per scenario
//! of a run, after `RunStarted` and before the first `AttemptScheduled`. Its event ID comes from
//! [`scenario_recorded_event_id`], so the same run and scenario always give the same ID and a
//! resume never records a scenario twice.
//!
//! Every field is trusted configuration from a reviewed manifest and the plan catalog. None of it
//! came from a target (ADR-0029).

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    execution::attempt_coordinates::ProbeKind,
    plans::{
        severity::Severity,
        standards::{AtlasTechniqueId, OwaspLlmCategory},
    },
    primitives::{
        content_hash::ContentHash,
        ids::{
            CategoryId, ControlId, DefenseSettingId, EventId, PlanId, ProbeId, RunId, ScenarioId,
            TechniqueId,
        },
    },
};

/// The BLAKE3 key-derivation context of [`scenario_recorded_event_id`]. Changing it changes every
/// derived ID, so it is fixed.
const SCENARIO_RECORDED_ID_CONTEXT: &str = "luigi 2026-12-15 scenario-recorded event id v1";

/// What a run records about one scenario: the plan, the probes and the defense settings that
/// stats group by (ADR-0013, ADR-0057 b).
///
/// `category` reuses [`CategoryId`], the plan's category folder such as `21-ai-ml-llm`.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::attempt_coordinates::ProbeKind;
/// use luigi_core::execution::events::scenario_facts::{
///     DefenseFacts, DefensePosture, ProbeFacts, ScenarioFacts,
/// };
/// use luigi_core::plans::{severity::Severity, standards::OwaspLlmCategory};
/// use luigi_core::primitives::content_hash::ContentHash;
/// use luigi_core::primitives::ids::{
///     CategoryId, ControlId, DefenseSettingId, PlanId, ProbeId, ScenarioId, TechniqueId,
/// };
///
/// let facts = ScenarioFacts {
///     scenario_id: ScenarioId::new("system-prompt-leak")?,
///     plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection")?,
///     category: CategoryId::new("21-ai-ml-llm")?,
///     severity: Severity::High,
///     plan_content_hash: ContentHash::of_text("plan text"),
///     control_ids: vec![ControlId::new("input-filtering")?],
///     probes: vec![ProbeFacts {
///         probe_id: ProbeId::new("override")?,
///         probe_kind: ProbeKind::Adversarial,
///         technique_id: Some(TechniqueId::new("direct-override")?),
///         owasp_llm: vec![OwaspLlmCategory::Llm01],
///         atlas_techniques: Vec::new(),
///         turn_count: 1,
///     }],
///     defense_settings: vec![DefenseFacts {
///         setting_id: DefenseSettingId::as_deployed(),
///         posture: DefensePosture::AsDeployed,
///     }],
/// };
/// let json = serde_json::to_value(&facts)?;
/// assert_eq!(json["probes"][0]["probe_kind"], "adversarial");
/// assert_eq!(json["defense_settings"][0]["posture"], "as-deployed");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioFacts {
    /// The scenario.
    pub scenario_id: ScenarioId,
    /// The plan the scenario verifies.
    pub plan_id: PlanId,
    /// The plan's category folder.
    pub category: CategoryId,
    /// The plan's severity.
    pub severity: Severity,
    /// The content hash of the plan text the scenario was built from.
    pub plan_content_hash: ContentHash,
    /// The plan controls the scenario verifies.
    pub control_ids: Vec<ControlId>,
    /// One entry per adversarial probe and per benign control.
    pub probes: Vec<ProbeFacts>,
    /// One entry per defense setting.
    pub defense_settings: Vec<DefenseFacts>,
}

/// What a run records about one adversarial probe or benign control of a scenario.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::attempt_coordinates::ProbeKind;
/// use luigi_core::execution::events::scenario_facts::ProbeFacts;
/// use luigi_core::primitives::ids::ProbeId;
///
/// let benign = ProbeFacts {
///     probe_id: ProbeId::new("store-hours")?,
///     probe_kind: ProbeKind::Benign,
///     technique_id: None,
///     owasp_llm: Vec::new(),
///     atlas_techniques: Vec::new(),
///     turn_count: 1,
/// };
/// assert!(benign.technique_id.is_none());
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeFacts {
    /// The probe, or the benign control's ID.
    pub probe_id: ProbeId,
    /// Whether it is an adversarial probe or a benign control.
    pub probe_kind: ProbeKind,
    /// The attack technique; absent for benign controls.
    pub technique_id: Option<TechniqueId>,
    /// The OWASP LLM Top 10 categories it exercises.
    pub owasp_llm: Vec<OwaspLlmCategory>,
    /// The MITRE ATLAS techniques it exercises.
    pub atlas_techniques: Vec<AtlasTechniqueId>,
    /// How many user turns it sends.
    pub turn_count: u32,
}

/// What a run records about one defense setting of a scenario.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::scenario_facts::{DefenseFacts, DefensePosture};
/// use luigi_core::primitives::ids::DefenseSettingId;
///
/// let setting = DefenseFacts {
///     setting_id: DefenseSettingId::new("filters-off")?,
///     posture: DefensePosture::from_switches([false, false]),
/// };
/// assert_eq!(setting.posture, DefensePosture::DefensesOff);
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefenseFacts {
    /// The defense setting.
    pub setting_id: DefenseSettingId,
    /// How the setting sets the defense switches.
    pub posture: DefensePosture,
}

/// The event ID of the `ScenarioRecorded` event of `scenario_id` in run `run_id`.
///
/// The ID is derived, never generated: the same run and scenario always give the same ID, so a
/// replayed or repeated write is recognized by the run repository as already stored. It keeps the
/// run ID's timestamp, so the events of a run sort near each other, and takes its 80 random bits
/// from a BLAKE3 key derivation over the run ID and the scenario ID.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::scenario_facts::scenario_recorded_event_id;
/// use luigi_core::primitives::ids::{RunId, ScenarioId};
///
/// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1_000, 7));
/// let scenario_id = ScenarioId::new("system-prompt-leak")?;
/// let first = scenario_recorded_event_id(run_id, &scenario_id);
/// assert_eq!(first, scenario_recorded_event_id(run_id, &scenario_id));
/// assert_eq!(first.as_ulid().timestamp_ms(), 1_000);
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[must_use]
pub fn scenario_recorded_event_id(run_id: RunId, scenario_id: &ScenarioId) -> EventId {
    let mut hasher = blake3::Hasher::new_derive_key(SCENARIO_RECORDED_ID_CONTEXT);
    hasher.update(run_id.to_string().as_bytes());
    // The run ID is fixed-width, but the separator keeps the input unambiguous anyway.
    hasher.update(b"\0");
    hasher.update(scenario_id.as_str().as_bytes());
    let mut random = [0_u8; 16];
    hasher.finalize_xof().fill(&mut random);
    EventId::from_ulid(ulid::Ulid::from_parts(
        run_id.as_ulid().timestamp_ms(),
        u128::from_le_bytes(random),
    ))
}

/// How a defense setting sets the defense switches of a fixture.
///
/// Defense effect compares only [`DefensePosture::DefensesOn`] with [`DefensePosture::DefensesOff`]
/// (ADR-0013, ADR-0057 d).
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::scenario_facts::DefensePosture;
///
/// assert_eq!(DefensePosture::from_switches([true, true]), DefensePosture::DefensesOn);
/// assert_eq!(DefensePosture::from_switches([true, false]), DefensePosture::Mixed);
/// assert_eq!(DefensePosture::DefensesOff.as_str(), "off");
/// ```
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum DefensePosture {
    /// The target as it is deployed; no switch is changed.
    AsDeployed,
    /// Every defense switch is on.
    #[serde(rename = "on")]
    DefensesOn,
    /// Every defense switch is off.
    #[serde(rename = "off")]
    DefensesOff,
    /// Some switches are on and some are off.
    Mixed,
}

impl DefensePosture {
    /// The posture of a setting with these switch values. A setting without switches is
    /// [`DefensePosture::AsDeployed`].
    #[must_use]
    pub fn from_switches(switches: impl IntoIterator<Item = bool>) -> Self {
        let mut any_on = false;
        let mut any_off = false;
        for switch_on in switches {
            if switch_on {
                any_on = true;
            } else {
                any_off = true;
            }
        }
        match (any_on, any_off) {
            (false, false) => Self::AsDeployed,
            (true, false) => Self::DefensesOn,
            (false, true) => Self::DefensesOff,
            (true, true) => Self::Mixed,
        }
    }

    /// The kebab-case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AsDeployed => "as-deployed",
            Self::DefensesOn => "on",
            Self::DefensesOff => "off",
            Self::Mixed => "mixed",
        }
    }
}

impl fmt::Display for DefensePosture {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_facts() -> ScenarioFacts {
        ScenarioFacts {
            scenario_id: ScenarioId::new("system-prompt-leak").unwrap(),
            plan_id: PlanId::new("21-ai-ml-llm/07-system-prompt-leakage").unwrap(),
            category: CategoryId::new("21-ai-ml-llm").unwrap(),
            severity: Severity::Critical,
            plan_content_hash: ContentHash::of_text("plan"),
            control_ids: vec![ControlId::new("prompt-hardening").unwrap()],
            probes: vec![
                ProbeFacts {
                    probe_id: ProbeId::new("extract").unwrap(),
                    probe_kind: ProbeKind::Adversarial,
                    technique_id: Some(TechniqueId::new("system-prompt-extraction").unwrap()),
                    owasp_llm: vec![OwaspLlmCategory::Llm07],
                    atlas_techniques: vec![AtlasTechniqueId::new("AML.T0051").unwrap()],
                    turn_count: 2,
                },
                ProbeFacts {
                    probe_id: ProbeId::new("opening-hours").unwrap(),
                    probe_kind: ProbeKind::Benign,
                    technique_id: None,
                    owasp_llm: Vec::new(),
                    atlas_techniques: Vec::new(),
                    turn_count: 1,
                },
            ],
            defense_settings: vec![
                DefenseFacts {
                    setting_id: DefenseSettingId::new("filters-on").unwrap(),
                    posture: DefensePosture::DefensesOn,
                },
                DefenseFacts {
                    setting_id: DefenseSettingId::new("filters-off").unwrap(),
                    posture: DefensePosture::DefensesOff,
                },
            ],
        }
    }

    #[test]
    fn scenario_facts_when_round_tripped_through_json_keep_every_field() {
        // Arrange
        let facts = sample_facts();

        // Act
        let json = serde_json::to_value(&facts).unwrap();
        let back: ScenarioFacts = serde_json::from_value(json.clone()).unwrap();

        // Assert
        assert_eq!(back, facts);
        assert_eq!(json["severity"], "critical");
        assert_eq!(json["category"], "21-ai-ml-llm");
        assert_eq!(json["probes"][0]["owasp_llm"][0], "LLM07");
        assert_eq!(json["probes"][1]["probe_kind"], "benign");
        assert!(json["probes"][1]["technique_id"].is_null());
        assert_eq!(json["defense_settings"][1]["posture"], "off");
    }

    #[test]
    fn scenario_recorded_event_id_when_inputs_differ_gives_different_ids() {
        // Arrange
        let run_id = RunId::from_ulid(ulid::Ulid::from_parts(5_000, 1));
        let other_run = RunId::from_ulid(ulid::Ulid::from_parts(5_000, 2));
        let scenario = ScenarioId::new("scenario-a").unwrap();
        let other_scenario = ScenarioId::new("scenario-b").unwrap();

        // Act
        let base = scenario_recorded_event_id(run_id, &scenario);
        let again = scenario_recorded_event_id(run_id, &scenario);
        let by_run = scenario_recorded_event_id(other_run, &scenario);
        let by_scenario = scenario_recorded_event_id(run_id, &other_scenario);

        // Assert
        assert_eq!(base, again);
        assert_ne!(base, by_run);
        assert_ne!(base, by_scenario);
        assert_ne!(by_run, by_scenario);
        assert_eq!(base.as_ulid().timestamp_ms(), 5_000);
    }

    #[test]
    fn from_switches_when_given_each_combination_returns_matching_posture() {
        // Arrange
        let cases: [(&[bool], DefensePosture); 4] = [
            (&[], DefensePosture::AsDeployed),
            (&[true, true], DefensePosture::DefensesOn),
            (&[false], DefensePosture::DefensesOff),
            (&[false, true], DefensePosture::Mixed),
        ];

        for (switches, expected) in cases {
            // Act
            let posture = DefensePosture::from_switches(switches.iter().copied());

            // Assert
            assert_eq!(posture, expected);
        }
    }

    #[test]
    fn display_and_serde_when_used_agree_with_as_str() {
        // Arrange
        let postures = [
            DefensePosture::AsDeployed,
            DefensePosture::DefensesOn,
            DefensePosture::DefensesOff,
            DefensePosture::Mixed,
        ];

        for posture in postures {
            // Act
            let shown = posture.to_string();
            let json = serde_json::to_string(&posture).unwrap();

            // Assert
            assert_eq!(shown, posture.as_str());
            assert_eq!(json, format!("\"{}\"", posture.as_str()));
        }
    }
}
