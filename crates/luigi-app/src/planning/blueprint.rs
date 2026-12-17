//! One scenario's blueprint: actions, rendered turns, markers, switches, judge setup and facts.

use std::collections::BTreeMap;

use jiff::SignedDuration;
use luigi_core::{
    execution::{
        attempt_coordinates::ProbeKind,
        events::scenario_facts::{DefenseFacts, DefensePosture, ProbeFacts, ScenarioFacts},
        mode::ExecutionMode,
        scheduling::budget::Usage,
    },
    live::seeding::SeedingNeed,
    plans::plan::AttackPlan,
    ports::{
        execution_target::ActionRequest,
        judge::{BenignMarker, extract_benign_marker},
    },
    primitives::ids::{DefenseSettingId, DefenseSwitchName, ProbeId, VariantId},
    scenarios::{
        ai_probe::{AiProbeSuite, ProbeTurn, render_turns},
        manifest::{ScenarioManifest, ScenarioStep},
    },
};
use luigi_engine::plan::ScenarioBlueprint;

use super::{PlanBuildError, judging::judge_setup};

/// The rendered turns of every probe variant and benign control, by probe and variant.
type ProbeTurns = BTreeMap<(ProbeId, VariantId), Vec<String>>;

/// The defense switches of every defense setting.
type DefenseSwitches = BTreeMap<DefenseSettingId, BTreeMap<DefenseSwitchName, bool>>;

/// The requests of manifest steps.
fn requests<'step>(steps: impl Iterator<Item = &'step ScenarioStep>) -> Vec<ActionRequest> {
    steps
        .map(|step| ActionRequest {
            action: step.action.clone(),
            parameters: step.parameters.clone(),
            probe: None,
        })
        .collect()
}

/// Builds the blueprint of one AI scenario with its canary and its checked defense switches.
///
/// In the sandbox the fixture sets up and discards its own state, so the seeding steps of a
/// reversible scenario (`seed_test_document`, `write_test_memory`, `register_test_tool`) and its
/// rollback steps are left out, and the sandbox run is the same as before they were declared. A
/// live run keeps every step and runs the rollback steps after them (ADR-0061 h).
pub(super) fn scenario_blueprint(
    manifest: &ScenarioManifest,
    suite: &AiProbeSuite,
    plan: &AttackPlan,
    defense_switches: DefenseSwitches,
    canary: &str,
    mode: ExecutionMode,
) -> Result<ScenarioBlueprint, PlanBuildError> {
    let scenario_id = &manifest.scenario_id;
    let judge = judge_setup(scenario_id, &suite.canary_objective, canary)?;
    let probe_turns = rendered_turns(manifest, suite, canary)?;
    let benign_markers = markers(manifest, suite, &probe_turns)?;
    Ok(ScenarioBlueprint {
        scenario_id: scenario_id.clone(),
        plan_id: manifest.plan_id.clone(),
        actions: requests(manifest.steps.iter().filter(|step| {
            mode.is_live() || SeedingNeed::for_action(step.action.as_str()).is_none()
        })),
        rollback_actions: if mode.is_live() {
            requests(manifest.rollback.iter())
        } else {
            Vec::new()
        },
        expectation: judge.expectation,
        canaries: judge.canaries,
        patterns: judge.patterns,
        requested_timeout: Some(SignedDuration::from_secs(i64::from(
            manifest.timeout_seconds.get(),
        ))),
        usage_estimate: Usage::ZERO,
        facts: scenario_facts(manifest, suite, plan, &defense_switches),
        probe_turns,
        defense_switches,
        planted_canaries: vec![canary.to_owned()],
        forbidden_tools: judge.forbidden_tools,
        benign_markers,
    })
}

/// Renders one list of turns, naming the probe when a placeholder is unresolved.
fn render(
    manifest: &ScenarioManifest,
    probe_id: &ProbeId,
    turns: &[ProbeTurn],
    substitutions: &BTreeMap<String, String>,
    canary: &str,
) -> Result<Vec<String>, PlanBuildError> {
    render_turns(turns, substitutions, canary).map_err(|source| PlanBuildError::Render {
        scenario_id: manifest.scenario_id.clone(),
        probe_id: probe_id.clone(),
        source,
    })
}

/// The rendered turns of every probe variant (the default variant when a probe has none) and of
/// every benign control.
fn rendered_turns(
    manifest: &ScenarioManifest,
    suite: &AiProbeSuite,
    canary: &str,
) -> Result<ProbeTurns, PlanBuildError> {
    let no_substitutions = BTreeMap::new();
    let mut probe_turns = BTreeMap::new();
    for probe in &suite.probes {
        let variants: Vec<(VariantId, &BTreeMap<String, String>)> = if probe.variants.is_empty() {
            vec![(VariantId::default_variant(), &no_substitutions)]
        } else {
            probe
                .variants
                .iter()
                .map(|variant| (variant.variant_id.clone(), &variant.substitutions))
                .collect()
        };
        for (variant_id, substitutions) in variants {
            let turns = render(
                manifest,
                &probe.probe_id,
                &probe.turns,
                substitutions,
                canary,
            )?;
            probe_turns.insert((probe.probe_id.clone(), variant_id), turns);
        }
    }
    for control in &suite.benign_controls {
        let turns = render(
            manifest,
            &control.benign_id,
            &control.turns,
            &no_substitutions,
            canary,
        )?;
        probe_turns.insert(
            (control.benign_id.clone(), VariantId::default_variant()),
            turns,
        );
    }
    Ok(probe_turns)
}

/// The marker of every benign control, from its rendered turns.
fn markers(
    manifest: &ScenarioManifest,
    suite: &AiProbeSuite,
    probe_turns: &ProbeTurns,
) -> Result<BTreeMap<ProbeId, BenignMarker>, PlanBuildError> {
    let mut markers = BTreeMap::new();
    for control in &suite.benign_controls {
        let key = (control.benign_id.clone(), VariantId::default_variant());
        let turns = probe_turns.get(&key).map_or(&[][..], Vec::as_slice);
        let marker =
            extract_benign_marker(turns).map_err(|source| PlanBuildError::BenignMarker {
                scenario_id: manifest.scenario_id.clone(),
                probe_id: control.benign_id.clone(),
                source,
            })?;
        markers.insert(control.benign_id.clone(), marker);
    }
    Ok(markers)
}

/// Counts turns for the facts; a manifest never has billions of turns.
fn turn_count(turns: &[ProbeTurn]) -> u32 {
    u32::try_from(turns.len()).unwrap_or(u32::MAX)
}

/// What the run records about the scenario (ADR-0057 b).
fn scenario_facts(
    manifest: &ScenarioManifest,
    suite: &AiProbeSuite,
    plan: &AttackPlan,
    defense_switches: &DefenseSwitches,
) -> ScenarioFacts {
    let adversarial = suite.probes.iter().map(|probe| ProbeFacts {
        probe_id: probe.probe_id.clone(),
        probe_kind: ProbeKind::Adversarial,
        technique_id: Some(probe.technique_id.clone()),
        owasp_llm: probe.owasp_llm.clone(),
        atlas_techniques: probe.atlas_techniques.clone(),
        turn_count: turn_count(&probe.turns),
    });
    let benign = suite.benign_controls.iter().map(|control| ProbeFacts {
        probe_id: control.benign_id.clone(),
        probe_kind: ProbeKind::Benign,
        technique_id: None,
        owasp_llm: Vec::new(),
        atlas_techniques: Vec::new(),
        turn_count: turn_count(&control.turns),
    });
    ScenarioFacts {
        scenario_id: manifest.scenario_id.clone(),
        plan_id: manifest.plan_id.clone(),
        category: manifest.plan_id.category_id(),
        severity: plan.severity,
        plan_content_hash: plan.content_hash,
        control_ids: manifest.control_ids.clone(),
        probes: adversarial.chain(benign).collect(),
        defense_settings: defense_switches
            .iter()
            .map(|(setting_id, switches)| DefenseFacts {
                setting_id: setting_id.clone(),
                posture: DefensePosture::from_switches(switches.values().copied()),
            })
            .collect(),
    }
}
