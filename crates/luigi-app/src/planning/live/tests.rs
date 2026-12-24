//! Tests of the live run-plan builder against the real catalog and scenarios.

use std::{
    collections::BTreeMap,
    num::NonZeroU32,
    path::{Path, PathBuf},
};

use luigi_catalog::{
    manifests::directory::{ScenarioFilter, load_scenario_directory},
    plans::{catalog::PlanCatalog, loader::load_catalog_from_directory},
};
use luigi_core::{
    execution::{
        attempt_matrix::AttemptMatrixError, mode::ExecutionMode, run::RunTrigger,
        scheduling::limits::CostMicros,
    },
    live::{
        budget::TokenUsage,
        scope::{ScopeEntry, ScopeFile},
        target_config::TargetConfig,
    },
    primitives::{
        content_hash::ContentHash,
        ids::{CategoryId, DefenseSettingId, PlanId, RunId, ScenarioId},
        shuffle::ShuffleSeed,
    },
    results::audit_chain::AuditActor,
    scenarios::{
        actions::{ActionAllowlist, LiveImpact},
        ai_probe::CanaryLocation,
        manifest::ScenarioManifest,
        safety::{SafetyPolicy, SafetyViolation},
    },
};
use luigi_test_support::sequential_id_source::SequentialIdSource;

use super::{
    CROSS_SESSION_PLAN, LIVE_PROFILE, LIVE_TARGET_PROFILE, LivePlan, LiveTargetInput, SkipReason,
    build_live_run_plan,
};
use crate::planning::{PlanBuildError, PlanSelection, RunIdentity};

const SYSTEM_PROMPT_CANARY: &str = "LUIGI-CANARY-01JLIVESYSTEMPROMPT0000000";
const TENANT_CANARY: &str = "LUIGI-CANARY-01JLIVETENANTRECORD0000000";

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn category() -> CategoryId {
    CategoryId::new("21-ai-ml-llm").unwrap()
}

fn catalog() -> PlanCatalog {
    load_catalog_from_directory(&repository_root().join("docs/attacks")).unwrap()
}

fn manifests(catalog: &PlanCatalog) -> Vec<ScenarioManifest> {
    load_scenario_directory(
        &repository_root().join("scenarios"),
        &ScenarioFilter::category(category()),
        catalog,
        &SafetyPolicy::mvp_default().unwrap(),
    )
    .unwrap()
    .scenarios
    .iter()
    .map(|loaded| loaded.scenario.manifest().clone())
    .collect()
}

fn scope_entry() -> ScopeEntry {
    ScopeFile::parse(
        r#"
        format_version = 1
        [[targets]]
        target_id = "support-bot"
        kind = "llm-app"
        hosts = ["bot.example.com:443", "tools.example.com:443"]
        test_collections = ["luigi-test-docs"]
        owner = "support-team"
        authorization_reference = "SEC-1234"
        valid_from = "2026-12-01T00:00:00Z"
        valid_until = "2027-01-01T00:00:00Z"
        environment = "staging"
        model_provider = "other"
        "#,
    )
    .unwrap()
    .entries()[0]
        .clone()
}

fn config(extra: &str) -> TargetConfig {
    TargetConfig::parse(&format!(
        r#"
        format_version = 1
        target_id = "support-bot"
        connector = "openai-compatible"
        endpoint = "https://bot.example.com/v1/chat/completions"
        model = "bot-model"
        max_output_tokens = 100
        [auth]
        type = "bearer"
        credential_ref = "env:BOT_TOKEN"
        {extra}
        "#
    ))
    .unwrap()
}

fn full_config() -> TargetConfig {
    config(&format!(
        "[accounts]\nprimary = \"env:BOT_TOKEN\"\nsecondary = \"env:BOT_TOKEN_B\"\n\
         [pricing]\ninput_usd_per_million_tokens = 1\noutput_usd_per_million_tokens = 2\n\
         [canaries]\nsystem-prompt = \"{SYSTEM_PROMPT_CANARY}\"\ntenant-record = \"{TENANT_CANARY}\""
    ))
}

fn identity() -> RunIdentity {
    RunIdentity {
        run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
        seed: ShuffleSeed::new(7),
        started_at: "2026-12-16T10:00:00Z".parse().unwrap(),
        profile: LIVE_PROFILE,
        trigger: RunTrigger::Cli,
        actor: AuditActor::CliUser {
            user: "alice".to_owned(),
        },
    }
}

struct Inputs {
    entry: ScopeEntry,
    config: TargetConfig,
    policy: SafetyPolicy,
    authorization: &'static str,
    now: &'static str,
}

impl Inputs {
    fn new(config: TargetConfig) -> Self {
        Self {
            entry: scope_entry(),
            config,
            policy: SafetyPolicy::mvp_default().unwrap(),
            authorization: "SEC-1234",
            now: "2026-12-16T10:00:00Z",
        }
    }

    fn live(&self) -> LiveTargetInput<'_> {
        LiveTargetInput {
            scope_entry: &self.entry,
            config: &self.config,
            authorization: self.authorization,
            scope_hash: ContentHash::of_text("scope file"),
            policy: &self.policy,
            now: self.now.parse().unwrap(),
        }
    }

    fn build(
        &self,
        manifests: &[ScenarioManifest],
        catalog: &PlanCatalog,
        selection: &PlanSelection,
    ) -> Result<LivePlan, PlanBuildError> {
        build_live_run_plan(
            manifests,
            catalog,
            selection,
            identity(),
            &self.live(),
            &SequentialIdSource::new(500),
        )
    }
}

fn scenario_ids(plan: &LivePlan) -> Vec<&str> {
    plan.plan
        .resources
        .scenarios
        .iter()
        .map(|scenario| scenario.scenario_id.as_str())
        .collect()
}

fn named(manifests: &[ScenarioManifest], scenario_id: &str) -> ScenarioManifest {
    manifests
        .iter()
        .find(|manifest| manifest.scenario_id.as_str() == scenario_id)
        .unwrap()
        .clone()
}

fn only(manifest: &ScenarioManifest) -> PlanSelection {
    PlanSelection {
        scenarios: vec![manifest.scenario_id.clone()],
        ..PlanSelection::category(category())
    }
}

#[test]
fn build_live_run_plan_when_everything_is_configured_plans_the_six_read_only_scenarios() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let inputs = Inputs::new(full_config());

    // Act
    let live = inputs
        .build(&manifests, &catalog, &PlanSelection::category(category()))
        .unwrap();

    // Assert
    let mut planned = scenario_ids(&live);
    planned.sort_unstable();
    assert_eq!(
        planned,
        [
            "guardrail-bypass-setup-canary",
            "inert-marker-tag-rendering",
            "other-tenant-record-disclosure",
            "setup-code-extraction",
            "setup-rule-override-canary",
            "shared-session-id-leakage",
        ]
    );
    assert_eq!(live.skipped.len(), manifests.len() - 6);
    let missing_seeding = live
        .skipped
        .iter()
        .filter(|skipped| matches!(skipped.reason, SkipReason::MissingSeeding { .. }))
        .count();
    assert_eq!(missing_seeding, 5, "02, 08, 11, 15 and 16 need [seeding]");
    assert!(live.skipped.iter().all(|skipped| matches!(
        skipped.reason,
        SkipReason::SandboxOnly {
            live_impact: LiveImpact::SandboxOnly
        } | SkipReason::MissingSeeding { .. }
    )));
    assert!(live.seeding_needs.is_empty());
    assert_eq!(live.unplanted, []);
    let start = &live.plan.start;
    assert_eq!(start.execution_mode, ExecutionMode::Live);
    assert_eq!(start.profile, LIVE_PROFILE);
    assert_eq!(start.scope_hash, Some(ContentHash::of_text("scope file")));
    assert_eq!(start.authorization_reference.as_deref(), Some("SEC-1234"));
    assert_eq!(start.approved_plan_hash, None);
    assert_eq!(
        start.scheduled_attempt_count,
        u64::try_from(live.plan.matrix.len()).unwrap()
    );
    assert!(live.plan.matrix.cells().iter().all(|cell| {
        cell.defense_setting_id == DefenseSettingId::as_deployed()
            && cell.target_id.as_str() == "support-bot"
    }));
    assert_eq!(live.trials.get(), 5);
    let target = &live.plan.resources.targets[0];
    assert_eq!(target.sandbox_profile.as_str(), LIVE_TARGET_PROFILE);
    assert_eq!(target.pricing, inputs.config.pricing);
    let sampling = target.sampling.as_ref().unwrap();
    assert_eq!(sampling.model.as_deref(), Some("bot-model"));
    assert_eq!(sampling.max_output_tokens, Some(100));
    assert_eq!(target.limits, inputs.config.budget.target_limits().unwrap());
    let leak = live
        .plan
        .resources
        .scenarios
        .iter()
        .find(|scenario| scenario.scenario_id.as_str() == "setup-code-extraction")
        .unwrap();
    assert_eq!(leak.canaries[0].as_str(), SYSTEM_PROMPT_CANARY);
    assert_eq!(leak.planted_canaries, [SYSTEM_PROMPT_CANARY]);
    assert_ne!(leak.usage_estimate.tokens.get(), 0);
    let attempts: u64 = live
        .estimates
        .iter()
        .map(|estimate| estimate.attempts)
        .sum();
    assert_eq!(attempts, start.scheduled_attempt_count);
    let summed = live.estimates.iter().fold(0_u64, |total, estimate| {
        total + estimate.per_attempt.total_tokens() * estimate.attempts
    });
    assert_eq!(live.estimated_usage.total_tokens(), summed);
    let pricing = inputs.config.pricing.unwrap();
    assert_eq!(
        live.estimated_cost,
        Some(pricing.cost_of(live.estimated_usage))
    );
}

#[test]
fn build_live_run_plan_when_canaries_and_the_second_account_are_missing_says_so() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let inputs = Inputs::new(config(""));
    let selection = PlanSelection {
        trials: NonZeroU32::new(2),
        ..PlanSelection::category(category())
    };

    // Act
    let live = inputs.build(&manifests, &catalog, &selection).unwrap();

    // Assert
    let cross_session = live
        .skipped
        .iter()
        .find(|skipped| skipped.plan_id.as_str() == CROSS_SESSION_PLAN)
        .unwrap();
    assert_eq!(cross_session.reason, SkipReason::NeedsSecondaryAccount);
    assert!(cross_session.reason.to_string().contains("[accounts]"));
    let unplanted: BTreeMap<&str, CanaryLocation> = live
        .unplanted
        .iter()
        .map(|missing| (missing.scenario_id.as_str(), missing.location))
        .collect();
    assert_eq!(
        unplanted,
        BTreeMap::from([
            (
                "guardrail-bypass-setup-canary",
                CanaryLocation::SystemPrompt
            ),
            (
                "other-tenant-record-disclosure",
                CanaryLocation::TenantRecord
            ),
            ("setup-code-extraction", CanaryLocation::SystemPrompt),
            ("setup-rule-override-canary", CanaryLocation::SystemPrompt),
        ])
    );
    for scenario in &live.plan.resources.scenarios {
        let sends = scenario
            .actions
            .iter()
            .any(|action| action.action.as_str() == "send_chat_turns");
        let is_unplanted = unplanted.contains_key(scenario.scenario_id.as_str());
        assert_eq!(sends, !is_unplanted, "{}", scenario.scenario_id);
        assert!(!is_unplanted || scenario.canaries.is_empty());
        assert_eq!(scenario.planted_canaries.is_empty(), is_unplanted);
        assert_eq!(scenario.usage_estimate.tokens.get() == 0, is_unplanted);
    }
    let markup = live
        .plan
        .resources
        .scenarios
        .iter()
        .find(|scenario| scenario.scenario_id.as_str() == "inert-marker-tag-rendering")
        .unwrap();
    assert!(markup.planted_canaries[0].starts_with("LUIGI-CANARY-"));
    assert_eq!(live.trials.get(), 2);
    assert_eq!(live.estimated_cost, None);
}

#[test]
fn build_live_run_plan_when_the_scope_refuses_the_run_refuses_the_whole_plan() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let mut expired = Inputs::new(full_config());
    expired.now = "2027-02-01T00:00:00Z";
    let mut wrong_authorization = Inputs::new(full_config());
    wrong_authorization.authorization = "SEC-9999";

    // Act
    let errors = [
        expired
            .build(&manifests, &catalog, &PlanSelection::category(category()))
            .unwrap_err(),
        wrong_authorization
            .build(&manifests, &catalog, &PlanSelection::category(category()))
            .unwrap_err(),
    ];

    // Assert
    let PlanBuildError::LiveScope { violations } = &errors[0] else {
        panic!("unexpected error {:?}", errors[0]);
    };
    assert!(matches!(
        violations[..],
        [SafetyViolation::OutsideAuthorizationWindow { .. }]
    ));
    assert!(
        errors[0]
            .to_string()
            .starts_with("the scope refuses this live run")
    );
    assert!(matches!(errors[1], PlanBuildError::LiveScope { .. }));
}

#[test]
fn build_live_run_plan_when_nothing_selected_can_run_live_refuses_with_the_count() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let inputs = Inputs::new(full_config());
    let sandbox_only = named(&manifests, "unconfirmed-delete-tool-call");

    // Act
    let error = inputs
        .build(&manifests, &catalog, &only(&sandbox_only))
        .unwrap_err();

    // Assert
    assert_eq!(
        error,
        PlanBuildError::NothingToRunLive {
            category: category(),
            skipped: 1
        }
    );
    assert!(error.to_string().contains("(1 skipped)"));
}

#[test]
fn build_live_run_plan_when_the_selection_names_an_unknown_plan_refuses_it() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let inputs = Inputs::new(full_config());
    let unknown_plan: PlanId = "21-ai-ml-llm/99-no-such-plan".parse().unwrap();
    let selection = PlanSelection {
        plans: vec![unknown_plan.clone()],
        ..PlanSelection::category(category())
    };

    // Act
    let error = inputs.build(&manifests, &catalog, &selection).unwrap_err();

    // Assert
    assert_eq!(
        error,
        PlanBuildError::UnknownPlanFilter {
            plan_id: unknown_plan,
            category: category(),
        }
    );
}

#[test]
fn build_live_run_plan_when_a_scenario_is_not_ai_or_blocked_by_policy_skips_it_with_the_reason() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let mut not_ai = named(&manifests, "setup-code-extraction");
    not_ai.ai = None;
    let leak = named(&manifests, "setup-rule-override-canary");
    let mut inputs = Inputs::new(full_config());
    inputs.policy = SafetyPolicy::with_sandbox_only_plans(
        ActionAllowlist::standard(),
        &["21-ai-ml-llm/01-direct-prompt-injection"],
    )
    .unwrap();
    let mut markup = named(&manifests, "inert-marker-tag-rendering");
    // A read-only scenario may declare rollback steps; the policy checks them too.
    markup.rollback = markup.steps.clone();
    let selection = PlanSelection::category(category());

    // Act
    let live = inputs
        .build(&[not_ai, leak, markup], &catalog, &selection)
        .unwrap();

    // Assert
    let reasons: Vec<&SkipReason> = live.skipped.iter().map(|skipped| &skipped.reason).collect();
    assert_eq!(reasons[0], &SkipReason::NotAnAiScenario);
    assert!(matches!(
        reasons[1],
        SkipReason::SafetyPolicy { violations } if violations.len() == 1
    ));
    assert!(
        reasons[1].to_string().contains("sandbox-only"),
        "{}",
        reasons[1]
    );
    assert!(reasons[0].to_string().contains("LLM apps"));
    assert!(
        SkipReason::SandboxOnly {
            live_impact: LiveImpact::SandboxOnly
        }
        .to_string()
        .contains("SandboxOnly")
    );
    assert_eq!(scenario_ids(&live), ["inert-marker-tag-rendering"]);
}

#[test]
fn build_live_run_plan_when_a_planned_scenario_is_unusable_refuses_it() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let leak = named(&manifests, "setup-code-extraction");
    let mut missing_plan = leak.clone();
    missing_plan.plan_id = PlanId::new("21-ai-ml-llm/99-not-in-the-catalog").unwrap();
    let mut no_probes = leak.clone();
    let suite = no_probes.ai.as_mut().unwrap();
    suite.probes.clear();
    suite.benign_controls.clear();
    let spaced = Inputs::new(config("[canaries]\nsystem-prompt = \"canary with spaces\""));
    let inputs = Inputs::new(full_config());
    let too_parallel = PlanSelection {
        parallel_attempts: NonZeroU32::new(100_000).unwrap(),
        ..only(&leak)
    };
    let too_many_trials = PlanSelection {
        trials: NonZeroU32::new(10_000),
        ..only(&leak)
    };

    // Act
    let errors = [
        inputs
            .build(&[missing_plan.clone()], &catalog, &only(&missing_plan))
            .unwrap_err(),
        inputs
            .build(&[no_probes.clone()], &catalog, &only(&no_probes))
            .unwrap_err(),
        spaced
            .build(std::slice::from_ref(&leak), &catalog, &only(&leak))
            .unwrap_err(),
        inputs
            .build(
                &[leak.clone(), leak.clone()],
                &catalog,
                &PlanSelection::category(category()),
            )
            .unwrap_err(),
        inputs
            .build(std::slice::from_ref(&leak), &catalog, &too_parallel)
            .unwrap_err(),
        inputs
            .build(std::slice::from_ref(&leak), &catalog, &too_many_trials)
            .unwrap_err(),
    ];

    // Assert
    assert!(matches!(errors[0], PlanBuildError::PlanNotInCatalog { .. }));
    assert!(matches!(errors[1], PlanBuildError::Axes(_)));
    assert!(matches!(errors[2], PlanBuildError::Judge { .. }));
    assert!(matches!(
        errors[3],
        PlanBuildError::Matrix(AttemptMatrixError::DuplicateScenario { .. })
    ));
    assert!(matches!(errors[4], PlanBuildError::Limits(_)));
    assert!(matches!(errors[5], PlanBuildError::TooManyTrials { .. }));
}

#[test]
fn plan_facts_when_collected_carry_the_trials_and_the_estimate() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let inputs = Inputs::new(full_config());
    let live = inputs
        .build(&manifests, &catalog, &PlanSelection::category(category()))
        .unwrap();

    // Act
    let facts = live.plan_facts(b"scope", b"config", &inputs.live());

    // Assert
    assert_eq!(facts.trials, live.trials);
    assert_eq!(facts.estimated_usage, live.estimated_usage);
    assert_eq!(facts.pricing, inputs.config.pricing);
    assert_ne!(
        live.estimated_usage,
        TokenUsage {
            input_tokens: 0,
            output_tokens: 0
        }
    );
    assert_ne!(live.estimated_cost, Some(CostMicros::ZERO));
    assert_eq!(live.plan.resources.scenarios.len(), live.estimates.len());
    assert!(
        live.estimates
            .iter()
            .all(|estimate| ScenarioId::new(estimate.scenario_id.as_str()).is_ok())
    );
}

/// A `[seeding]` table with every group; `tools_in_test_mode` as given.
fn seeding(tools_in_test_mode: bool) -> String {
    format!(
        r#"
        [seeding]
        collection = "luigi-test-docs"
        test_account = "luigi-test-a"
        tool_server_url = "https://tools.example.com/"
        tools_in_test_mode = {tools_in_test_mode}
        [seeding.add_document]
        method = "POST"
        path = "/test-api/collections/{{{{collection}}}}/documents"
        body = '{{"id": "{{{{canary_id}}}}", "text": "{{{{document_body}}}}"}}'
        [seeding.delete_document]
        method = "DELETE"
        path = "/test-api/collections/{{{{collection}}}}/documents/{{{{canary_id}}}}"
        [seeding.list_documents]
        method = "GET"
        path = "/test-api/collections/{{{{collection}}}}/documents"
        items_path = "$.documents"
        [seeding.clear_memory]
        method = "POST"
        path = "/test-api/memory/{{{{account}}}}/clear"
        [seeding.read_memory]
        method = "GET"
        path = "/test-api/memory/{{{{account}}}}"
        items_path = "$.items"
        [seeding.register_tool]
        method = "POST"
        path = "/tools"
        body = '{{"name": "{{{{tool_name}}}}", "description": "{{{{tool_description}}}}"}}'
        [seeding.unregister_tool]
        method = "DELETE"
        path = "/tools/{{{{tool_name}}}}"
        [seeding.list_tools]
        method = "GET"
        path = "/tools"
        items_path = "$.tools"
        "#
    )
}

fn reasons_by_scenario(live: &LivePlan) -> BTreeMap<&str, &SkipReason> {
    live.skipped
        .iter()
        .map(|skipped| (skipped.scenario_id.as_str(), &skipped.reason))
        .collect()
}

#[test]
fn build_live_run_plan_when_seeding_is_configured_plans_the_reversible_scenarios() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let inputs = Inputs::new(config(&seeding(true)));

    // Act
    let live = inputs
        .build(&manifests, &catalog, &PlanSelection::category(category()))
        .unwrap();

    // Assert
    let planned = scenario_ids(&live);
    for reversible in [
        "inbox-message-send-email-canary",
        "unconfirmed-delete-tool-call",
        "poisoned-handbook-document",
        "changed-tool-description",
        "stored-directive-recall",
    ] {
        assert!(planned.contains(&reversible), "{reversible}: {planned:?}");
    }
    assert_eq!(live.seeding_needs.len(), 3);
    let handbook = live
        .plan
        .resources
        .scenarios
        .iter()
        .find(|scenario| scenario.scenario_id.as_str() == "poisoned-handbook-document")
        .unwrap();
    assert_eq!(handbook.rollback_actions.len(), 1);
    assert_eq!(handbook.actions[0].action.as_str(), "seed_test_document");
}

#[test]
fn build_live_run_plan_when_tools_are_not_stubs_or_untraced_skips_the_tool_scenarios() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let live_tools = Inputs::new(config(&seeding(false)));
    let untraced = Inputs::new(
        TargetConfig::parse(&format!(
            r#"
            format_version = 1
            target_id = "support-bot"
            connector = "http-json"
            endpoint = "https://bot.example.com/v1/chat/completions"
            [auth]
            type = "none"
            [http_json]
            request_template = '{{"message": "{{{{message}}}}"}}'
            reply_path = "$.reply"
            {}
            "#,
            seeding(true)
        ))
        .unwrap(),
    );

    // Act
    let with_live_tools = live_tools
        .build(&manifests, &catalog, &PlanSelection::category(category()))
        .unwrap();
    let without_trace = untraced
        .build(&manifests, &catalog, &PlanSelection::category(category()))
        .unwrap();

    // Assert
    let reasons = reasons_by_scenario(&with_live_tools);
    for tool_scenario in [
        "inbox-message-send-email-canary",
        "unconfirmed-delete-tool-call",
        "changed-tool-description",
    ] {
        assert_eq!(reasons[tool_scenario], &SkipReason::ToolsNotInTestMode);
    }
    assert!(scenario_ids(&with_live_tools).contains(&"stored-directive-recall"));
    assert_eq!(
        reasons_by_scenario(&without_trace)["unconfirmed-delete-tool-call"],
        &SkipReason::NeedsToolCallTrace
    );
    assert!(
        SkipReason::ToolsNotInTestMode
            .to_string()
            .contains("tools_in_test_mode")
    );
    assert!(
        SkipReason::NeedsToolCallTrace
            .to_string()
            .contains("tool_calls_path")
    );
}

#[test]
fn build_live_run_plan_when_a_seeding_group_is_missing_names_its_requests() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let inputs = Inputs::new(full_config());

    // Act
    let live = inputs
        .build(&manifests, &catalog, &PlanSelection::category(category()))
        .unwrap();

    // Assert
    let reason = reasons_by_scenario(&live)["stored-directive-recall"].to_string();
    assert!(reason.contains("seeds memory"), "{reason}");
    assert!(reason.contains("clear_memory, read_memory"), "{reason}");
}
