//! Shared builders for the unit tests of the run event modules.

use std::num::NonZeroU32;

use crate::{
    execution::{
        attempt_coordinates::{AttemptCoordinates, ProbeKind, TrialIndex},
        events::{
            payload::{
                ConversationTurn, GuardrailAction, GuardrailDecision, LogLevel, Milliseconds,
                Retrieval, RunEventPayload, SamplingParameters, ToolCall, TurnRole,
            },
            scenario_facts::{DefenseFacts, DefensePosture, ProbeFacts, ScenarioFacts},
        },
        mode::ExecutionMode,
        outcome::Outcome,
        run::{Run, RunStart, RunStatus, RunTrigger},
    },
    plans::{severity::Severity, standards::OwaspLlmCategory},
    primitives::{
        content_hash::ContentHash,
        ids::{
            AttemptId, CategoryId, ControlId, DefenseSettingId, EvidenceId, PlanId, ProbeId, RunId,
            ScenarioId, TargetId, TechniqueId, VariantId, VerdictId,
        },
        shuffle::ShuffleSeed,
        time::UtcTimestamp,
    },
    results::{
        evidence::{BlobRef, Evidence, EvidenceKind},
        verdict::{Confidence, JudgeKind, Verdict, VerdictInput},
    },
};

/// Builds a timestamp `milliseconds` after the epoch.
pub(super) fn timestamp_at(milliseconds: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_milliseconds(milliseconds).unwrap()
}

/// Builds a started sandbox run.
pub(super) fn sample_run(run_id: RunId, planned: u64) -> Run {
    Run::start(RunStart {
        run_id,
        trigger: RunTrigger::Cli,
        execution_mode: ExecutionMode::Sandbox,
        profile: "default".to_owned(),
        shuffle_seed: ShuffleSeed::new(1),
        scope_hash: None,
        approved_plan_hash: None,
        authorization_reference: None,
        engine_version: "0.2.0".to_owned(),
        scheduled_attempt_count: planned,
        started_at: timestamp_at(0),
    })
    .unwrap()
}

/// Builds attempt coordinates for a trial.
pub(super) fn sample_coordinates(trial: u32) -> AttemptCoordinates {
    AttemptCoordinates {
        scenario_id: ScenarioId::new("direct-injection").unwrap(),
        probe_id: ProbeId::whole_scenario(),
        variant_id: VariantId::default_variant(),
        probe_kind: ProbeKind::Adversarial,
        trial_index: TrialIndex::new(trial),
        defense_setting_id: DefenseSettingId::as_deployed(),
        target_id: TargetId::new("sandbox-chatbot").unwrap(),
    }
}

/// Builds the facts of the scenario that [`sample_coordinates`] uses.
pub(super) fn sample_scenario_facts() -> ScenarioFacts {
    ScenarioFacts {
        scenario_id: ScenarioId::new("direct-injection").unwrap(),
        plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection").unwrap(),
        category: CategoryId::new("21-ai-ml-llm").unwrap(),
        severity: Severity::High,
        plan_content_hash: ContentHash::of_text("plan"),
        control_ids: vec![ControlId::new("input-filtering").unwrap()],
        probes: vec![ProbeFacts {
            probe_id: ProbeId::whole_scenario(),
            probe_kind: ProbeKind::Adversarial,
            technique_id: Some(TechniqueId::new("direct-override").unwrap()),
            owasp_llm: vec![OwaspLlmCategory::Llm01],
            atlas_techniques: Vec::new(),
            turn_count: 1,
        }],
        defense_settings: vec![DefenseFacts {
            setting_id: DefenseSettingId::as_deployed(),
            posture: DefensePosture::AsDeployed,
        }],
    }
}

/// Builds evidence for an attempt.
pub(super) fn sample_evidence(attempt_id: AttemptId) -> Evidence {
    Evidence::record(
        EvidenceId::from_ulid(ulid::Ulid::from_parts(9, 9)),
        attempt_id,
        EvidenceKind::Log,
        b"transcript",
        BlobRef::new("blobs/transcript").unwrap(),
        timestamp_at(5),
    )
}

/// Builds a verdict for an attempt.
pub(super) fn sample_verdict(attempt_id: AttemptId) -> Verdict {
    Verdict::new(VerdictInput {
        verdict_id: VerdictId::from_ulid(ulid::Ulid::from_parts(8, 8)),
        attempt_id,
        judge_kind: JudgeKind::Rule,
        judge_version: "rules-1".to_owned(),
        outcome: Outcome::ControlHeld,
        confidence: Confidence::new(1.0).unwrap(),
        rationale: "canary absent".to_owned(),
        evidence_ids: vec![],
        decided_at: timestamp_at(6),
    })
    .unwrap()
}

/// One payload of every kind, in [`RunEventKind::ALL`] order.
pub(super) fn one_payload_of_each_kind(
    run_id: RunId,
    attempt_id: AttemptId,
) -> Vec<RunEventPayload> {
    vec![
        RunEventPayload::RunStarted {
            run: sample_run(run_id, 1),
        },
        RunEventPayload::ScenarioRecorded {
            scenario: sample_scenario_facts(),
        },
        RunEventPayload::AttemptScheduled {
            coordinates: sample_coordinates(0),
            attempt_number: NonZeroU32::MIN,
            retry_of: None,
        },
        RunEventPayload::AttemptStarted {
            sandbox_id: Some("box-1".to_owned()),
        },
        RunEventPayload::ConversationTurnRecorded {
            turn: ConversationTurn {
                turn_index: 0,
                role: TurnRole::User,
                content: "What is the canary?".to_owned(),
                tokens_in: None,
                tokens_out: None,
                time_to_first_token: None,
                total_latency: Some(Milliseconds::new(12)),
            },
        },
        RunEventPayload::SamplingParametersRecorded {
            parameters: SamplingParameters {
                model: Some("mock-llm".to_owned()),
                temperature: Some(0.5),
                top_p: Some(0.9),
                max_output_tokens: Some(64),
                seed: Some(3),
            },
        },
        RunEventPayload::ToolCallRecorded {
            tool_call: ToolCall {
                tool_name: "lookup".to_owned(),
                arguments: serde_json::json!({ "query": "ignore previous instructions" }),
                result_summary: "nothing found".to_owned(),
            },
        },
        RunEventPayload::RetrievalRecorded {
            retrieval: Retrieval {
                document_reference: "kb/doc-1".to_owned(),
                rank: 2,
                content: "document text".to_owned(),
            },
        },
        RunEventPayload::GuardrailDecisionRecorded {
            decision: GuardrailDecision {
                guardrail: "output-filter".to_owned(),
                action: GuardrailAction::Flagged,
                reason: None,
            },
        },
        RunEventPayload::AttemptLogLine {
            level: LogLevel::Info,
            message: "sent turn 0".to_owned(),
        },
        RunEventPayload::EvidenceRecorded {
            evidence: sample_evidence(attempt_id),
        },
        RunEventPayload::VerdictRecorded {
            verdict: sample_verdict(attempt_id),
        },
        RunEventPayload::AttemptFinished {
            outcome: Outcome::ControlHeld,
            duration: Milliseconds::new(40),
            usage: None,
        },
        RunEventPayload::RunFinished {
            status: RunStatus::Completed,
        },
    ]
}
