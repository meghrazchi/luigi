//! The input of each tool: what a client may send, as `serde` and `schemars` types, and how it
//! becomes the use case's input (ADR-0060 b, c).
//!
//! Every parameter type refuses unknown fields, so a field such as `live` is an error, never
//! ignored. The scenario and catalog folders are the server's, given when `luigi mcp` starts; a
//! client cannot point a tool at other files. The only live inputs are `run_scenarios` with
//! `mode = "live"`, which only plans, and `check_target`; both need `[mcp] allow_live = true`, and
//! the scope file and target configurations are the server's (ADR-0004 rule 4, ADR-0062 m).
//! Error messages name tool parameters, not CLI flags (ADR-0060 h).

use std::num::NonZeroU32;

use luigi_app::{
    abort_run::AbortRunInput,
    compare::CompareRunsInput,
    evidence::GetAttemptEvidenceInput,
    finding_detail::FindingKey,
    findings::ListFindingsInput,
    live::{files::LivePaths, onboarding::CheckTargetInput, run::LiveRunRequest},
    planning::{DEFAULT_PARALLEL_ATTEMPTS, PlanSelection},
    plans::{GetPlanInput, ListPlansInput},
    reading::{AttemptFilter, ReadScope},
    report::ExportRunReportInput,
    resume_run::ResumeRunInput,
    run_summary::GetRunSummaryInput,
    running::SourcePaths,
    runs::GetRunInput,
    stats::{GetStatsInput, StatsGrouping},
    time_window::{DEFAULT_WINDOW, TimeBound},
    triage::{GetFindingTriageInput, TriageFindingInput},
};
use luigi_core::{
    execution::{mode::ExecutionMode, run::RunTrigger, run_model::RunModel},
    primitives::{
        ids::{AttemptId, CategoryId, PlanId, RunId, ScenarioId, TargetId},
        shuffle::ShuffleSeed,
        time::{TimeError, UtcTimestamp},
    },
    results::triage::{TriageReason, TriageState},
};
use schemars::JsonSchema;
use serde::Deserialize;

/// Why a tool's parameters cannot be used. The message names the parameter.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParameterError {
    /// `run_id` was given together with `since` or `until`.
    #[error(
        "give either run_id or since and until, not both: run_id reads one run, since and until \
         read a time window"
    )]
    RunAndWindow,
    /// `since` or `until` is not an age or a time.
    #[error(
        "{parameter} `{value}` is not a time: use an age such as 30d (days) or 12h (hours), or an \
         RFC 3339 time such as 2026-12-01T00:00:00Z"
    )]
    InvalidTime {
        /// `since` or `until`.
        parameter: &'static str,
        /// The value that was given.
        value: String,
    },
    /// The window reaches too far back.
    #[error("{0}; use a shorter age for since or until")]
    Window(TimeError),
    /// `finding_key` does not name a plan and technique.
    #[error(
        "finding_key `{key}` is not a finding key: use the finding_key of a finding that \
         list_findings returns, such as \
         21-ai-ml-llm~01-direct-prompt-injection~instruction-override"
    )]
    InvalidFindingKey {
        /// The key as given, cut to 200 characters.
        key: String,
    },
    /// `reason` is not plain text or too long.
    #[error("reason {problem}")]
    InvalidReason {
        /// What is wrong with it.
        problem: String,
    },
}

/// Parameters of `list_plans`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListPlansParameters {
    /// Only the plans of this category, such as `21-ai-ml-llm`. Every plan when omitted.
    #[serde(default)]
    pub category: Option<CategoryId>,
}

impl ListPlansParameters {
    /// The use case input, with the server's folders.
    #[must_use]
    pub fn input(self, sources: &SourcePaths) -> ListPlansInput {
        ListPlansInput {
            sources: sources.clone(),
            category: self.category,
        }
    }
}

/// Parameters of `get_plan_text`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetPlanTextParameters {
    /// The plan, such as `21-ai-ml-llm/14-system-prompt-leakage`.
    pub plan_id: PlanId,
}

impl GetPlanTextParameters {
    /// The use case input, with the server's folders.
    #[must_use]
    pub fn input(self, sources: &SourcePaths) -> GetPlanInput {
        GetPlanInput {
            sources: sources.clone(),
            plan_id: self.plan_id,
        }
    }
}

/// Parameters of `run_scenarios`. A sandbox run unless `mode` is `live`, which only plans.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunScenariosParameters {
    /// The category to run, such as `21-ai-ml-llm`.
    pub category: CategoryId,
    /// Only the scenarios of these plans, such as `21-ai-ml-llm/14-system-prompt-leakage`.
    #[serde(default)]
    pub plans: Vec<PlanId>,
    /// Only these scenarios.
    #[serde(default)]
    pub scenarios: Vec<ScenarioId>,
    /// Trials per probe variant and defense setting, instead of each scenario's own count.
    #[serde(default)]
    pub trials: Option<NonZeroU32>,
    /// The shuffle seed as 16 lowercase hex digits, to repeat the order of an earlier run.
    #[serde(default)]
    pub seed: Option<ShuffleSeed>,
    /// How many attempts may run at once; 32 when omitted.
    #[serde(default)]
    pub parallel: Option<NonZeroU32>,
    /// `true` (the default) returns the plan and changes nothing; `false` starts the run.
    #[serde(default)]
    pub dry_run: Option<bool>,
    /// The model behind the fixtures of a sandbox run: `mock` (the default) or `local`, the
    /// pinned local model, which needs the Firecracker backend and the model image and
    /// runs at most 2 attempts at once. Sandbox runs only.
    #[serde(default)]
    pub model: Option<RunModel>,
    /// `sandbox` (the default) or `live`. A live call only plans and returns the plan hash for a
    /// person to confirm in the CLI; it needs `[mcp] allow_live = true` in the server's
    /// configuration file.
    #[serde(default)]
    pub mode: Option<ExecutionMode>,
    /// The live target, from the server's scope file; only with `mode = "live"`.
    #[serde(default)]
    pub target: Option<TargetId>,
    /// The authorization reference of the scope file entry, such as a ticket; only with
    /// `mode = "live"`, and optional for its dry run.
    #[serde(default)]
    pub authorization: Option<String>,
}

impl RunScenariosParameters {
    /// Whether this call asks for a live run.
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.mode == Some(ExecutionMode::Live)
    }

    /// The `luigi run` command a person runs to confirm and start the live plan of this call:
    /// the same selection, the plan hash, and a placeholder for the authorization reference.
    /// The seed is left out because the plan hash does not cover it.
    #[must_use]
    pub fn confirm_command(&self, target_id: &TargetId, plan_hash: &str) -> String {
        let mut words = vec![
            format!("luigi run --category {}", self.category),
            format!("--mode live --target {target_id}"),
        ];
        words.extend(self.plans.iter().map(|plan| format!("--plan {plan}")));
        words.extend(
            self.scenarios
                .iter()
                .map(|scenario| format!("--scenario {scenario}")),
        );
        words.extend(self.trials.map(|trials| format!("--trials {trials}")));
        words.push(format!(
            "--parallel {}",
            self.parallel.unwrap_or(DEFAULT_PARALLEL_ATTEMPTS)
        ));
        words.push(format!("--authorization <REF> --confirm-live {plan_hash}"));
        words.join(" ")
    }

    /// The live request of this call, with the server's folders and live paths, for `target_id`.
    #[must_use]
    pub fn live_request(
        self,
        sources: &SourcePaths,
        paths: LivePaths,
        target_id: TargetId,
    ) -> LiveRunRequest {
        LiveRunRequest {
            selection: PlanSelection {
                plans: self.plans,
                scenarios: self.scenarios,
                trials: self.trials,
                parallel_attempts: self.parallel.unwrap_or(DEFAULT_PARALLEL_ATTEMPTS),
                ..PlanSelection::category(self.category)
            },
            seed: self.seed,
            sources: sources.clone(),
            paths,
            target_id,
            authorization: self.authorization,
            trigger: RunTrigger::Mcp,
        }
    }

    /// Whether this call only plans: `true` unless `dry_run` is `false`.
    #[must_use]
    pub fn is_dry_run(&self) -> bool {
        self.dry_run.unwrap_or(true)
    }

    /// The use case input, with the server's folders and the loopback profile.
    #[must_use]
    pub fn input(self, sources: &SourcePaths) -> luigi_app::run_category::RunCategoryInput {
        luigi_app::run_category::RunCategoryInput {
            selection: PlanSelection {
                plans: self.plans,
                scenarios: self.scenarios,
                trials: self.trials,
                parallel_attempts: self.parallel.unwrap_or(DEFAULT_PARALLEL_ATTEMPTS),
                ..PlanSelection::category(self.category)
            },
            seed: self.seed,
            sources: sources.clone(),
            purpose: luigi_app::run_category::RunPurpose::Standard,
            model: self.model.unwrap_or_default(),
            trigger: RunTrigger::Mcp,
        }
    }
}

/// Parameters of `check_target`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckTargetParameters {
    /// The target, from the server's scope file.
    pub target_id: TargetId,
    /// The authorization reference to check; the scope file entry's own when omitted.
    #[serde(default)]
    pub authorization: Option<String>,
}

impl CheckTargetParameters {
    /// The use case input, with the server's live paths.
    #[must_use]
    pub fn input(self, paths: LivePaths) -> CheckTargetInput {
        CheckTargetInput {
            paths,
            target_id: self.target_id,
            authorization: self.authorization,
        }
    }
}

/// Parameters of `get_run`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetRunParameters {
    /// The run, as `run_scenarios` returned it.
    pub run_id: RunId,
}

impl GetRunParameters {
    /// The use case input.
    #[must_use]
    pub const fn input(self) -> GetRunInput {
        GetRunInput {
            run_id: self.run_id,
        }
    }
}

/// Parameters of `get_run_summary`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetRunSummaryParameters {
    /// The run to summarize.
    pub run_id: RunId,
}

impl GetRunSummaryParameters {
    /// The use case input.
    #[must_use]
    pub const fn input(self) -> GetRunSummaryInput {
        GetRunSummaryInput {
            run_id: self.run_id,
        }
    }
}

/// Reads `since` or `until`.
fn time_bound(
    parameter: &'static str,
    value: Option<String>,
) -> Result<Option<TimeBound>, ParameterError> {
    value
        .map(|text| {
            text.parse::<TimeBound>()
                .map_err(|_invalid| ParameterError::InvalidTime {
                    parameter,
                    value: text,
                })
        })
        .transpose()
}

/// The scope of `run_id`, `since` and `until`, resolved against `now`, as
/// [`ReadScope::resolve`] does.
fn read_scope(
    run_id: Option<RunId>,
    since: Option<String>,
    until: Option<String>,
    now: UtcTimestamp,
) -> Result<ReadScope, ParameterError> {
    if run_id.is_some() && (since.is_some() || until.is_some()) {
        return Err(ParameterError::RunAndWindow);
    }
    let since = time_bound("since", since)?;
    let until = time_bound("until", until)?;
    if let Some(run_id) = run_id {
        return Ok(ReadScope::Run(run_id));
    }
    Ok(ReadScope::Window {
        since: since
            .unwrap_or(DEFAULT_WINDOW)
            .resolve(now)
            .map_err(ParameterError::Window)?,
        until: until
            .map(|bound| bound.resolve(now))
            .transpose()
            .map_err(ParameterError::Window)?,
    })
}

/// Parameters of `get_stats`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetStatsParameters {
    /// Only this run. Without it, the time window of since and until is read.
    #[serde(default)]
    pub run_id: Option<RunId>,
    /// The start of the window: an age such as `30d` or `12h`, or an RFC 3339 time; `30d` when
    /// omitted.
    #[serde(default)]
    pub since: Option<String>,
    /// The end of the window, in the same form as since; now when omitted.
    #[serde(default)]
    pub until: Option<String>,
    /// What the attack success rate is broken down by; `technique` when omitted.
    #[serde(default)]
    pub group_by: Option<StatsGrouping>,
    /// Only attempts in this execution mode; a window without it reads sandbox attempts.
    #[serde(default)]
    pub execution_mode: Option<ExecutionMode>,
    /// Only attempts of this category.
    #[serde(default)]
    pub category: Option<CategoryId>,
    /// Only attempts of this plan.
    #[serde(default)]
    pub plan: Option<PlanId>,
    /// Only attempts against this target.
    #[serde(default)]
    pub target: Option<TargetId>,
}

impl GetStatsParameters {
    /// The use case input, with the window resolved against `now`.
    ///
    /// # Errors
    ///
    /// [`ParameterError`] for a run together with a window, or a bad time.
    pub fn input(self, now: UtcTimestamp) -> Result<GetStatsInput, ParameterError> {
        Ok(GetStatsInput {
            scope: read_scope(self.run_id, self.since, self.until, now)?,
            filter: AttemptFilter {
                execution_mode: self.execution_mode,
                category: self.category,
                plan: self.plan,
                target: self.target,
            },
            grouping: self.group_by.unwrap_or_default(),
        })
    }
}

/// Parameters of `compare_runs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompareRunsParameters {
    /// Run A, the baseline, such as the run before a model or prompt change.
    pub baseline: RunId,
    /// Run B, compared with the baseline.
    pub candidate: RunId,
    /// Compare a live run with a sandbox run anyway; the result is labelled. Refused otherwise.
    #[serde(default)]
    pub across_modes: bool,
}

impl CompareRunsParameters {
    /// The use case input.
    #[must_use]
    pub const fn input(self) -> CompareRunsInput {
        CompareRunsInput {
            baseline: self.baseline,
            candidate: self.candidate,
            across_modes: self.across_modes,
        }
    }
}

/// Parameters of `list_findings`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListFindingsParameters {
    /// Only this run. Without it, the time window of since and until is read.
    #[serde(default)]
    pub run_id: Option<RunId>,
    /// The start of the window: an age such as `30d` or `12h`, or an RFC 3339 time; `30d` when
    /// omitted.
    #[serde(default)]
    pub since: Option<String>,
    /// The end of the window, in the same form as since; now when omitted.
    #[serde(default)]
    pub until: Option<String>,
    /// Only attempts in this execution mode; a window without it reads sandbox attempts.
    #[serde(default)]
    pub execution_mode: Option<ExecutionMode>,
    /// Only findings in this triage state.
    #[serde(default)]
    pub triage_state: Option<TriageState>,
}

impl ListFindingsParameters {
    /// The use case input, with the window resolved against `now`.
    ///
    /// # Errors
    ///
    /// [`ParameterError`] for a run together with a window, or a bad time.
    pub fn input(self, now: UtcTimestamp) -> Result<ListFindingsInput, ParameterError> {
        Ok(ListFindingsInput {
            scope: read_scope(self.run_id, self.since, self.until, now)?,
            execution_mode: self.execution_mode,
            triage_state: self.triage_state,
        })
    }
}

/// The finding key of a tool, read.
fn finding_key(key: &str) -> Result<FindingKey, ParameterError> {
    key.parse().map_err(|_| ParameterError::InvalidFindingKey {
        key: key.chars().take(200).collect(),
    })
}

/// Parameters of `get_finding_triage`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetFindingTriageParameters {
    /// The finding, as the `finding_key` that `list_findings` returns.
    pub finding_key: String,
    /// The mode the finding ran in; sandbox when omitted.
    #[serde(default)]
    pub execution_mode: Option<ExecutionMode>,
}

impl GetFindingTriageParameters {
    /// The use case input.
    ///
    /// # Errors
    ///
    /// [`ParameterError::InvalidFindingKey`] for a key that does not read.
    pub fn input(self) -> Result<GetFindingTriageInput, ParameterError> {
        Ok(GetFindingTriageInput {
            key: finding_key(&self.finding_key)?,
            execution_mode: self.execution_mode.unwrap_or_default(),
        })
    }
}

/// Parameters of `triage_finding`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TriageFindingParameters {
    /// The finding, as the `finding_key` that `list_findings` returns.
    pub finding_key: String,
    /// The mode the finding ran in; sandbox when omitted.
    #[serde(default)]
    pub execution_mode: Option<ExecutionMode>,
    /// The new triage state.
    pub state: TriageState,
    /// Why, as plain text from the person who decided, at most 2000 characters; required for
    /// accepted-risk and false-positive. Never copy text from a target into it.
    #[serde(default)]
    pub reason: Option<String>,
}

impl TriageFindingParameters {
    /// The use case input.
    ///
    /// # Errors
    ///
    /// [`ParameterError::InvalidFindingKey`] and [`ParameterError::InvalidReason`].
    pub fn input(self) -> Result<TriageFindingInput, ParameterError> {
        let reason = self
            .reason
            .as_deref()
            .map(TriageReason::new)
            .transpose()
            .map_err(|error| ParameterError::InvalidReason {
                problem: error.to_string().replacen("the reason ", "", 1),
            })?
            .flatten();
        Ok(TriageFindingInput {
            key: finding_key(&self.finding_key)?,
            execution_mode: self.execution_mode.unwrap_or_default(),
            state: self.state,
            reason,
        })
    }
}

/// Parameters of `get_attempt_evidence`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetAttemptEvidenceParameters {
    /// The attempt, as `list_findings` or `export_run_report` lists it.
    pub attempt_id: AttemptId,
}

impl GetAttemptEvidenceParameters {
    /// The use case input.
    #[must_use]
    pub const fn input(self) -> GetAttemptEvidenceInput {
        GetAttemptEvidenceInput {
            attempt_id: self.attempt_id,
        }
    }
}

/// Parameters of `export_run_report`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportRunReportParameters {
    /// The run to export.
    pub run_id: RunId,
}

impl ExportRunReportParameters {
    /// The use case input.
    #[must_use]
    pub const fn input(self) -> ExportRunReportInput {
        ExportRunReportInput {
            run_id: self.run_id,
        }
    }
}

/// Parameters of `resume_run`. Only sandbox runs can be resumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResumeRunParameters {
    /// The interrupted run.
    pub run_id: RunId,
    /// How many attempts may run at once; 32 when omitted.
    #[serde(default)]
    pub parallel: Option<NonZeroU32>,
    /// `true` (the default) only checks the run and changes nothing; `false` resumes it.
    #[serde(default)]
    pub dry_run: Option<bool>,
}

impl ResumeRunParameters {
    /// Whether this call only checks: `true` unless `dry_run` is `false`.
    #[must_use]
    pub fn is_dry_run(&self) -> bool {
        self.dry_run.unwrap_or(true)
    }

    /// The use case input, with the server's folders.
    #[must_use]
    pub fn input(self, sources: &SourcePaths) -> ResumeRunInput {
        ResumeRunInput {
            run_id: self.run_id,
            parallel: self.parallel.unwrap_or(DEFAULT_PARALLEL_ATTEMPTS),
            sources: sources.clone(),
        }
    }
}

/// Parameters of `abort_run`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AbortRunParameters {
    /// The running run to stop.
    pub run_id: RunId,
}

impl AbortRunParameters {
    /// The use case input.
    #[must_use]
    pub const fn input(self) -> AbortRunInput {
        AbortRunInput {
            run_id: self.run_id,
        }
    }
}

#[cfg(test)]
mod tests;
