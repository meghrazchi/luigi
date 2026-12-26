//! What a client may send: query strings and JSON bodies, as `serde` and `schemars` types,
//! and how each becomes its use case's input (ADR-0065).
//!
//! Every type refuses unknown fields, so a misspelt filter or a `mode` field on a sandbox run
//! is an error, never ignored. The scenario and catalog folders, the scope file and the
//! targets folder are the server's: a client cannot point a request at other files. The
//! names match the CLI flags and the MCP parameters (`run_id`, `since`, `until`, `category`,
//! `plan`, `target`, `parallel`, `trials`, `seed`).

use std::num::NonZeroU32;

use luigi_app::{
    aggregates::{AggregateInput, DEFAULT_TOP_TECHNIQUES, TopTechniquesInput},
    attempts::{AttemptRowFilter, DEFAULT_ATTEMPT_PAGE_SIZE, ListAttemptsInput},
    audit_trail::{DEFAULT_AUDIT_PAGE_SIZE, ListAuditRecordsInput},
    compare::CompareRunsInput,
    finding_detail::{FindingKey, GetFindingInput},
    findings::ListFindingsInput,
    live::{
        files::LivePaths,
        onboarding::{AddTargetInput, AuthChoice, CheckTargetInput, CreateCanariesInput},
        run::LiveRunRequest,
    },
    planning::{DEFAULT_PARALLEL_ATTEMPTS, PlanSelection},
    reading::{AttemptFilter, ReadError, ReadScope},
    resume_run::ResumeRunInput,
    run_category::{RunCategoryInput, RunPurpose},
    running::SourcePaths,
    runs::ListRunsInput,
    stats::{GetStatsInput, StatsGrouping},
    time_window::{DEFAULT_WINDOW, TimeBound},
    triage::{GetFindingTriageInput, TriageChangeError, TriageFindingInput},
};
use luigi_core::{
    execution::{
        attempt_coordinates::ProbeKind,
        events::scenario_facts::DefensePosture,
        mode::ExecutionMode,
        outcome::Outcome,
        run::{RunStatus, RunTrigger},
        run_model::RunModel,
    },
    ports::stats_repository::{DEFAULT_RUN_LIST_LIMIT, MAX_RUN_LIST_LIMIT},
    primitives::{
        ids::{AttemptId, CategoryId, PlanId, RunId, ScenarioId, TargetId, TechniqueId},
        shuffle::ShuffleSeed,
        time::UtcTimestamp,
    },
    results::triage::{TriageReason, TriageState},
};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::problem::{INVALID_REQUEST, Problem};

/// The largest page of runs the API returns.
pub const MAX_RUN_PAGE_SIZE: u32 = 500;

/// The scope of a read: one run, or a time window.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopeQuery {
    /// One run; not with `since` or `until`.
    pub run_id: Option<RunId>,
    /// The start of the window: an age such as `30d` or `12h`, or an RFC 3339 time. Default
    /// `30d`.
    pub since: Option<String>,
    /// The end of the window, in the same forms. Default: now.
    pub until: Option<String>,
}

/// Reads one time bound.
fn time_bound(parameter: &str, value: Option<&String>) -> Result<Option<TimeBound>, Problem> {
    value
        .map(|text| {
            text.parse::<TimeBound>().map_err(|_invalid| {
                Problem::new(
                    INVALID_REQUEST,
                    format!(
                        "{parameter} `{text}` is not a time: use an age such as 30d (days) or \
                         12h (hours), or an RFC 3339 time such as 2026-12-01T00:00:00Z"
                    ),
                )
            })
        })
        .transpose()
}

impl ScopeQuery {
    /// The scope at `now`.
    ///
    /// # Errors
    ///
    /// A [`Problem`] for `run_id` with a window, an invalid time or a window too far back.
    pub fn scope(&self, now: UtcTimestamp) -> Result<ReadScope, Problem> {
        if self.run_id.is_some() && (self.since.is_some() || self.until.is_some()) {
            return Err(Problem::new(
                INVALID_REQUEST,
                "give either run_id or since and until, not both: run_id reads one run, since \
                 and until read a time window",
            ));
        }
        let since = time_bound("since", self.since.as_ref())?;
        let until = time_bound("until", self.until.as_ref())?;
        if let Some(run_id) = self.run_id {
            return Ok(ReadScope::Run(run_id));
        }
        let window = |error| Problem::from_read(&ReadError::Window(error));
        Ok(ReadScope::Window {
            since: since
                .unwrap_or(DEFAULT_WINDOW)
                .resolve(now)
                .map_err(window)?,
            until: until
                .map(|bound| bound.resolve(now))
                .transpose()
                .map_err(window)?,
        })
    }
}

/// `GET /catalog/plans`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PlansQuery {
    /// Only the plans of this category.
    #[serde(default)]
    pub category: Option<CategoryId>,
}

/// `GET /runs`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunsQuery {
    /// The most runs to return: default 20, at most 500.
    #[serde(default)]
    pub limit: Option<NonZeroU32>,
    /// Only runs in this mode.
    #[serde(default)]
    pub execution_mode: Option<ExecutionMode>,
    /// Only runs with this status.
    #[serde(default)]
    pub status: Option<RunStatus>,
    /// The `next_cursor` of the previous page.
    #[serde(default)]
    pub cursor: Option<RunId>,
}

impl RunsQuery {
    /// The use case's input.
    ///
    /// # Errors
    ///
    /// A [`Problem`] for a page above [`MAX_RUN_PAGE_SIZE`].
    pub fn input(self) -> Result<ListRunsInput, Problem> {
        let limit = self.limit.unwrap_or(DEFAULT_RUN_LIST_LIMIT);
        if limit.get() > MAX_RUN_PAGE_SIZE.min(MAX_RUN_LIST_LIMIT) {
            return Err(Problem::from_read(&ReadError::PageTooLarge {
                limit: limit.get(),
                max: MAX_RUN_PAGE_SIZE,
            }));
        }
        Ok(ListRunsInput {
            limit,
            execution_mode: self.execution_mode,
            status: self.status,
            after_run: self.cursor,
        })
    }
}

/// `GET /runs/{run_id}/attempts`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AttemptsQuery {
    /// Only attempts with this outcome.
    #[serde(default)]
    pub outcome: Option<Outcome>,
    /// Only attempts of this technique.
    #[serde(default)]
    pub technique: Option<TechniqueId>,
    /// Only attempts of this plan.
    #[serde(default)]
    pub plan: Option<PlanId>,
    /// Only attempts of this scenario.
    #[serde(default)]
    pub scenario: Option<ScenarioId>,
    /// Only adversarial or benign attempts.
    #[serde(default)]
    pub probe_kind: Option<ProbeKind>,
    /// Only attempts with the defense on or off.
    #[serde(default)]
    pub posture: Option<DefensePosture>,
    /// Only attempts on this target.
    #[serde(default)]
    pub target: Option<TargetId>,
    /// Also the attempts a retry replaced.
    #[serde(default)]
    pub include_superseded: bool,
    /// The `next_cursor` of the previous page.
    #[serde(default)]
    pub cursor: Option<AttemptId>,
    /// The most attempts to return: default 50, at most 500.
    #[serde(default)]
    pub limit: Option<NonZeroU32>,
}

impl AttemptsQuery {
    /// The use case's input for `run_id`.
    #[must_use]
    pub fn input(self, run_id: RunId) -> ListAttemptsInput {
        ListAttemptsInput {
            run_id,
            filter: AttemptRowFilter {
                outcome: self.outcome,
                technique: self.technique,
                plan: self.plan,
                scenario: self.scenario,
                probe_kind: self.probe_kind,
                posture: self.posture,
                target: self.target,
                include_superseded: self.include_superseded,
            },
            after_attempt: self.cursor,
            limit: self.limit.unwrap_or(DEFAULT_ATTEMPT_PAGE_SIZE),
        }
    }
}

/// The filters of the statistics, coverage and matrix reads.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AggregateQuery {
    /// One run; not with `since` or `until`.
    #[serde(default)]
    pub run_id: Option<RunId>,
    /// The start of the window (default `30d`).
    #[serde(default)]
    pub since: Option<String>,
    /// The end of the window (default now).
    #[serde(default)]
    pub until: Option<String>,
    /// Only attempts in this mode; a window reads sandbox attempts unless it is set.
    #[serde(default)]
    pub execution_mode: Option<ExecutionMode>,
    /// Only attempts of this category.
    #[serde(default)]
    pub category: Option<CategoryId>,
    /// Only attempts of this plan.
    #[serde(default)]
    pub plan: Option<PlanId>,
    /// Only attempts on this target.
    #[serde(default)]
    pub target: Option<TargetId>,
}

impl AggregateQuery {
    /// The scope and filter at `now`.
    ///
    /// # Errors
    ///
    /// The [`Problem`] of [`ScopeQuery::scope`].
    pub fn input(self, now: UtcTimestamp) -> Result<AggregateInput, Problem> {
        let scope = ScopeQuery {
            run_id: self.run_id,
            since: self.since,
            until: self.until,
        }
        .scope(now)?;
        Ok(AggregateInput {
            scope,
            filter: AttemptFilter {
                execution_mode: self.execution_mode,
                category: self.category,
                plan: self.plan,
                target: self.target,
            },
        })
    }
}

/// `GET /stats`: the aggregate filters and a grouping.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StatsQuery {
    /// One run; not with `since` or `until`.
    #[serde(default)]
    pub run_id: Option<RunId>,
    /// The start of the window (default `30d`).
    #[serde(default)]
    pub since: Option<String>,
    /// The end of the window (default now).
    #[serde(default)]
    pub until: Option<String>,
    /// Only attempts in this mode.
    #[serde(default)]
    pub execution_mode: Option<ExecutionMode>,
    /// Only attempts of this category.
    #[serde(default)]
    pub category: Option<CategoryId>,
    /// Only attempts of this plan.
    #[serde(default)]
    pub plan: Option<PlanId>,
    /// Only attempts on this target.
    #[serde(default)]
    pub target: Option<TargetId>,
    /// How rows are grouped; `defense-posture` gives defense on against off.
    #[serde(default)]
    pub group_by: Option<StatsGrouping>,
}

impl StatsQuery {
    /// The use case's input at `now`.
    ///
    /// # Errors
    ///
    /// The [`Problem`] of [`ScopeQuery::scope`].
    pub fn input(self, now: UtcTimestamp) -> Result<GetStatsInput, Problem> {
        let grouping = self.group_by.unwrap_or_default();
        let aggregate = AggregateQuery {
            run_id: self.run_id,
            since: self.since,
            until: self.until,
            execution_mode: self.execution_mode,
            category: self.category,
            plan: self.plan,
            target: self.target,
        }
        .input(now)?;
        Ok(GetStatsInput {
            scope: aggregate.scope,
            filter: aggregate.filter,
            grouping,
        })
    }
}

/// `GET /stats/top-techniques`: the aggregate filters and a limit.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TopTechniquesQuery {
    /// One run; not with `since` or `until`.
    #[serde(default)]
    pub run_id: Option<RunId>,
    /// The start of the window (default `30d`).
    #[serde(default)]
    pub since: Option<String>,
    /// The end of the window (default now).
    #[serde(default)]
    pub until: Option<String>,
    /// Only attempts in this mode.
    #[serde(default)]
    pub execution_mode: Option<ExecutionMode>,
    /// Only attempts of this category.
    #[serde(default)]
    pub category: Option<CategoryId>,
    /// Only attempts of this plan.
    #[serde(default)]
    pub plan: Option<PlanId>,
    /// Only attempts on this target.
    #[serde(default)]
    pub target: Option<TargetId>,
    /// How many techniques: default 10, at most 100.
    #[serde(default)]
    pub limit: Option<u32>,
}

impl TopTechniquesQuery {
    /// The use case's input at `now`.
    ///
    /// # Errors
    ///
    /// The [`Problem`] of [`ScopeQuery::scope`].
    pub fn input(self, now: UtcTimestamp) -> Result<TopTechniquesInput, Problem> {
        let limit = self
            .limit
            .unwrap_or_else(|| u32::try_from(DEFAULT_TOP_TECHNIQUES).unwrap_or(u32::MAX));
        let aggregate = AggregateQuery {
            run_id: self.run_id,
            since: self.since,
            until: self.until,
            execution_mode: self.execution_mode,
            category: self.category,
            plan: self.plan,
            target: self.target,
        }
        .input(now)?;
        Ok(TopTechniquesInput { aggregate, limit })
    }
}

/// `GET /compare`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompareQuery {
    /// The earlier run.
    pub baseline: RunId,
    /// The later run.
    pub candidate: RunId,
    /// Compare a live run with a sandbox run anyway; the result is labelled.
    #[serde(default)]
    pub across_modes: bool,
}

impl CompareQuery {
    /// The use case's input.
    #[must_use]
    pub const fn input(self) -> CompareRunsInput {
        CompareRunsInput {
            baseline: self.baseline,
            candidate: self.candidate,
            across_modes: self.across_modes,
        }
    }
}

/// `GET /findings` and `GET /findings/{finding_key}`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FindingsQuery {
    /// One run; not with `since` or `until`.
    #[serde(default)]
    pub run_id: Option<RunId>,
    /// The start of the window (default `30d`).
    #[serde(default)]
    pub since: Option<String>,
    /// The end of the window (default now).
    #[serde(default)]
    pub until: Option<String>,
    /// Only attempts in this mode.
    #[serde(default)]
    pub execution_mode: Option<ExecutionMode>,
    /// Only findings in this triage state (the list only).
    #[serde(default)]
    pub state: Option<TriageState>,
}

impl FindingsQuery {
    /// The scope at `now`.
    fn scope(&self, now: UtcTimestamp) -> Result<ReadScope, Problem> {
        ScopeQuery {
            run_id: self.run_id,
            since: self.since.clone(),
            until: self.until.clone(),
        }
        .scope(now)
    }

    /// The list's input at `now`.
    ///
    /// # Errors
    ///
    /// The [`Problem`] of [`ScopeQuery::scope`].
    pub fn list_input(&self, now: UtcTimestamp) -> Result<ListFindingsInput, Problem> {
        Ok(ListFindingsInput {
            scope: self.scope(now)?,
            execution_mode: self.execution_mode,
            triage_state: self.state,
        })
    }

    /// The detail's input for `key` at `now`.
    ///
    /// # Errors
    ///
    /// A [`Problem`] for an invalid key, or the one of [`ScopeQuery::scope`].
    pub fn detail_input(&self, key: &str, now: UtcTimestamp) -> Result<GetFindingInput, Problem> {
        Ok(GetFindingInput {
            key: finding_key(key)?,
            scope: self.scope(now)?,
            execution_mode: self.execution_mode,
        })
    }
}

/// The finding key of a path, read.
fn finding_key(key: &str) -> Result<FindingKey, Problem> {
    key.parse::<FindingKey>()
        .map_err(|error| Problem::from_read(&error))
}

/// `GET /findings/{finding_key}/triage`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TriageQuery {
    /// The mode the finding ran in (default `sandbox`).
    #[serde(default)]
    pub execution_mode: Option<ExecutionMode>,
}

impl TriageQuery {
    /// The use case's input for `key`.
    ///
    /// # Errors
    ///
    /// A [`Problem`] for an invalid key.
    pub fn input(self, key: &str) -> Result<GetFindingTriageInput, Problem> {
        Ok(GetFindingTriageInput {
            key: finding_key(key)?,
            execution_mode: self.execution_mode.unwrap_or_default(),
        })
    }
}

/// The body of `POST /findings/{finding_key}/triage`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TriageRequest {
    /// The new state.
    pub state: TriageState,
    /// Why, as plain text typed by a person (at most 2000 characters); required for
    /// `accepted-risk` and `false-positive`. It is shown as plain text and never placed in a
    /// prompt.
    #[serde(default)]
    pub reason: Option<String>,
    /// The mode the finding ran in (default `sandbox`).
    #[serde(default)]
    pub execution_mode: Option<ExecutionMode>,
}

impl TriageRequest {
    /// The use case's input for `key`.
    ///
    /// # Errors
    ///
    /// A [`Problem`] for an invalid key or reason.
    pub fn input(self, key: &str) -> Result<TriageFindingInput, Problem> {
        let reason = self
            .reason
            .as_deref()
            .map(TriageReason::new)
            .transpose()
            .map_err(|error| Problem::from_triage(&TriageChangeError::Rule(error)))?
            .flatten();
        Ok(TriageFindingInput {
            key: finding_key(key)?,
            execution_mode: self.execution_mode.unwrap_or_default(),
            state: self.state,
            reason,
        })
    }
}

/// `GET /audit`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditQuery {
    /// The `next_cursor` of the previous page: records before this sequence number.
    #[serde(default)]
    pub cursor: Option<u64>,
    /// The most records to return: default 50, at most 500.
    #[serde(default)]
    pub limit: Option<NonZeroU32>,
}

impl AuditQuery {
    /// The use case's input.
    #[must_use]
    pub fn input(self) -> ListAuditRecordsInput {
        ListAuditRecordsInput {
            before: self.cursor,
            limit: self.limit.unwrap_or(DEFAULT_AUDIT_PAGE_SIZE),
        }
    }
}

/// The body of `POST /runs` and `POST /runs/plan`: a sandbox run of one category on the
/// loopback fixtures. There is no `mode`: live runs are planned at `POST /live-runs/plan`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunRequest {
    /// The category, such as `21-ai-ml-llm`.
    pub category: CategoryId,
    /// Only these plans.
    #[serde(default)]
    pub plans: Vec<PlanId>,
    /// Only these scenarios.
    #[serde(default)]
    pub scenarios: Vec<ScenarioId>,
    /// The trials of each probe (default: each scenario's own).
    #[serde(default)]
    pub trials: Option<NonZeroU32>,
    /// The shuffle seed to repeat a run's order.
    #[serde(default)]
    pub seed: Option<ShuffleSeed>,
    /// How many attempts run at once (default 4).
    #[serde(default)]
    pub parallel: Option<NonZeroU32>,
    /// The model behind the fixtures: `mock` (the default) or `local`, the pinned local model,
    /// which needs the Firecracker backend and the model image and
    /// runs at most 2 attempts at once.
    #[serde(default)]
    pub model: Option<RunModel>,
}

impl RunRequest {
    /// The selection of the request.
    fn selection(&self) -> PlanSelection {
        PlanSelection {
            plans: self.plans.clone(),
            scenarios: self.scenarios.clone(),
            trials: self.trials,
            parallel_attempts: self.parallel.unwrap_or(DEFAULT_PARALLEL_ATTEMPTS),
            ..PlanSelection::category(self.category.clone())
        }
    }

    /// The use case's input on the server's folders, started from the web UI.
    #[must_use]
    pub fn input(&self, sources: &SourcePaths) -> RunCategoryInput {
        RunCategoryInput {
            selection: self.selection(),
            seed: self.seed,
            sources: sources.clone(),
            purpose: RunPurpose::Standard,
            model: self.model.unwrap_or_default(),
            trigger: RunTrigger::WebUi,
        }
    }
}

/// The body of `POST /runs/{run_id}/resume` and `/resume/plan`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResumeRequest {
    /// How many attempts run at once (default 4).
    #[serde(default)]
    pub parallel: Option<NonZeroU32>,
}

impl ResumeRequest {
    /// The use case's input on the server's folders.
    #[must_use]
    pub fn input(self, run_id: RunId, sources: &SourcePaths) -> ResumeRunInput {
        ResumeRunInput {
            run_id,
            parallel: self.parallel.unwrap_or(DEFAULT_PARALLEL_ATTEMPTS),
            sources: sources.clone(),
        }
    }
}

/// The body of `POST /live-runs/plan` and `POST /live-runs`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LiveRunRequestBody {
    /// The category, such as `21-ai-ml-llm`.
    pub category: CategoryId,
    /// Only these plans.
    #[serde(default)]
    pub plans: Vec<PlanId>,
    /// Only these scenarios.
    #[serde(default)]
    pub scenarios: Vec<ScenarioId>,
    /// The trials of each probe.
    #[serde(default)]
    pub trials: Option<NonZeroU32>,
    /// The shuffle seed.
    #[serde(default)]
    pub seed: Option<ShuffleSeed>,
    /// How many attempts run at once (default 4).
    #[serde(default)]
    pub parallel: Option<NonZeroU32>,
    /// The live target: an entry of the server's scope file.
    pub target: TargetId,
    /// The authorization reference of the scope entry; optional for the dry run.
    #[serde(default)]
    pub authorization: Option<String>,
    /// For `POST /live-runs`: the plan hash a person confirms. The API refuses it anyway.
    #[serde(default)]
    pub confirm_plan_hash: Option<String>,
}

impl LiveRunRequestBody {
    /// The live request on the server's folders and files, started from the web UI.
    #[must_use]
    pub fn request(&self, sources: &SourcePaths, paths: LivePaths) -> LiveRunRequest {
        RunRequest {
            category: self.category.clone(),
            plans: self.plans.clone(),
            scenarios: self.scenarios.clone(),
            trials: self.trials,
            seed: self.seed,
            parallel: self.parallel,
            model: None,
        }
        .live(self, sources, paths)
    }

    /// The `luigi run` command that confirms the plan with `plan_hash` in the CLI.
    #[must_use]
    pub fn confirm_command(&self, plan_hash: &str) -> String {
        let mut words = vec![
            format!("luigi run --category {}", self.category),
            format!("--mode live --target {}", self.target),
        ];
        words.extend(self.plans.iter().map(|plan| format!("--plan {plan}")));
        words.extend(
            self.scenarios
                .iter()
                .map(|scenario| format!("--scenario {scenario}")),
        );
        words.extend(self.trials.map(|trials| format!("--trials {trials}")));
        words.extend(self.seed.map(|seed| format!("--seed {seed}")));
        words.push(format!(
            "--parallel {}",
            self.parallel.unwrap_or(DEFAULT_PARALLEL_ATTEMPTS)
        ));
        words.push(format!("--authorization <REF> --confirm-live {plan_hash}"));
        words.join(" ")
    }
}

impl RunRequest {
    /// The live request of `body` with this selection.
    fn live(
        &self,
        body: &LiveRunRequestBody,
        sources: &SourcePaths,
        paths: LivePaths,
    ) -> LiveRunRequest {
        LiveRunRequest {
            selection: self.selection(),
            seed: self.seed,
            sources: sources.clone(),
            paths,
            target_id: body.target.clone(),
            authorization: body.authorization.clone(),
            trigger: RunTrigger::WebUi,
        }
    }
}

/// How the app authenticates Luigi, in `POST /targets`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum AuthKind {
    /// `Authorization: Bearer <credential>`.
    Bearer,
    /// The credential in a named header.
    Header,
    /// No credential.
    None,
}

/// The body of `POST /targets`, as the flags of `luigi target add`. Credentials are references
/// (`env:NAME` or `keychain:SERVICE/ACCOUNT`), never values.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddTargetRequest {
    /// The target: its scope file entry's ID.
    pub target_id: TargetId,
    /// `openai-compatible`, `anthropic-messages` or `http-json`.
    pub connector: String,
    /// The app's URL.
    pub endpoint: String,
    /// The model name the chat connectors send.
    #[serde(default)]
    pub model: Option<String>,
    /// How the app authenticates Luigi.
    pub auth: AuthKind,
    /// The credential reference.
    #[serde(default)]
    pub credential_ref: Option<String>,
    /// The header of `auth = header`.
    #[serde(default)]
    pub header_name: Option<String>,
    /// The `http-json` request template.
    #[serde(default)]
    pub request_template: Option<String>,
    /// The `http-json` reply path.
    #[serde(default)]
    pub reply_path: Option<String>,
    /// Replace an existing configuration.
    #[serde(default)]
    pub force: bool,
}

impl AddTargetRequest {
    /// The use case's input in the server's targets folder.
    #[must_use]
    pub fn input(self, paths: LivePaths) -> AddTargetInput {
        AddTargetInput {
            paths,
            target_id: self.target_id,
            connector: self.connector,
            endpoint: self.endpoint,
            model: self.model,
            auth: match self.auth {
                AuthKind::Bearer => AuthChoice::Bearer,
                AuthKind::Header => AuthChoice::Header,
                AuthKind::None => AuthChoice::None,
            },
            credential_ref: self.credential_ref,
            header_name: self.header_name,
            request_template: self.request_template,
            reply_path: self.reply_path,
            force: self.force,
        }
    }
}

/// The body of `POST /targets/{target_id}/check`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckTargetRequest {
    /// The authorization reference of the scope entry.
    #[serde(default)]
    pub authorization: Option<String>,
}

impl CheckTargetRequest {
    /// The use case's input for `target_id`.
    #[must_use]
    pub fn input(self, target_id: TargetId, paths: LivePaths) -> CheckTargetInput {
        CheckTargetInput {
            paths,
            target_id,
            authorization: self.authorization,
        }
    }
}

/// The body of `POST /targets/{target_id}/canaries`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CanariesRequest {
    /// The category whose scenarios say which canaries are needed.
    pub category: CategoryId,
    /// Append them to the target configuration (`luigi target canary --write`).
    #[serde(default)]
    pub write: bool,
}

impl CanariesRequest {
    /// The use case's input for `target_id`.
    #[must_use]
    pub fn input(
        &self,
        target_id: TargetId,
        paths: LivePaths,
        sources: &SourcePaths,
    ) -> CreateCanariesInput {
        CreateCanariesInput {
            paths,
            target_id,
            category: self.category.clone(),
            sources: sources.clone(),
        }
    }
}

#[cfg(test)]
mod tests;
