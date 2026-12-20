//! `get_finding`: one finding, named by its key (ADR-0057 i, ADR-0065).
//!
//! Required role: `viewer`. A finding is a (plan, technique) pair, so its key is made of both,
//! in a form that fits one URL path segment: the plan ID with `~` for `/`, then `~` and the
//! technique ID, or `-` when the probe names no technique. Plan and technique IDs never contain
//! `~`, so the key always reads back to the same pair. The detail carries the finding's triage
//! history in each mode it ran in, newest first (ADR-0066 b).

use std::{fmt, str::FromStr};

use luigi_core::{
    execution::mode::ExecutionMode,
    ports::{finding_triage::FindingTriagePort, stats_repository::StatsRepositoryPort},
    primitives::ids::{PlanId, TechniqueId},
    results::triage::TriageRecord,
};
use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    findings::{Finding, ListFindings, ListFindingsInput},
    reading::{ReadError, ReadScope},
    roles::{RequiredRole, UseCase},
    triage::{TRIAGE_HISTORY_SHOWN, triage_key},
};

/// What stands in for `/` in a plan ID, and separates the plan from the technique.
const KEY_SEPARATOR: char = '~';

/// What stands in for a missing technique.
const NO_TECHNIQUE: &str = "-";

/// The key of a finding: its plan and technique.
///
/// # Examples
///
/// ```
/// use luigi_app::finding_detail::FindingKey;
///
/// let key: FindingKey = "21-ai-ml-llm~01-direct-prompt-injection~instruction-override".parse()?;
/// assert_eq!(key.plan_id.as_str(), "21-ai-ml-llm/01-direct-prompt-injection");
/// assert_eq!(key.to_string(), "21-ai-ml-llm~01-direct-prompt-injection~instruction-override");
/// # Ok::<(), luigi_app::reading::ReadError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FindingKey {
    /// The plan.
    pub plan_id: PlanId,
    /// The technique; `None` when the probe names none.
    pub technique_id: Option<TechniqueId>,
}

impl FindingKey {
    /// The key of a listed finding.
    ///
    /// # Examples
    ///
    /// See [`FindingKey`].
    #[must_use]
    pub fn from_finding(finding: &Finding) -> Self {
        Self {
            plan_id: finding.plan_id.clone(),
            technique_id: finding.technique_id.clone(),
        }
    }
}

impl fmt::Display for FindingKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let plan = self.plan_id.as_str().replace('/', "~");
        let technique = self
            .technique_id
            .as_ref()
            .map_or(NO_TECHNIQUE, TechniqueId::as_str);
        write!(formatter, "{plan}{KEY_SEPARATOR}{technique}")
    }
}

impl FromStr for FindingKey {
    type Err = ReadError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || ReadError::InvalidFindingKey {
            key: text.chars().take(200).collect(),
        };
        let (plan, technique) = text.rsplit_once(KEY_SEPARATOR).ok_or_else(invalid)?;
        let plan_id = PlanId::new(plan.replace(KEY_SEPARATOR, "/")).map_err(|_| invalid())?;
        let technique_id = if technique == NO_TECHNIQUE {
            None
        } else {
            Some(TechniqueId::new(technique).map_err(|_| invalid())?)
        };
        Ok(Self {
            plan_id,
            technique_id,
        })
    }
}

/// One finding and its key.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct FindingDetail {
    /// The key, as the finding's URL names it.
    pub finding_key: String,
    /// The run or window that was read.
    pub scope: ReadScope,
    /// The finding, with its current triage.
    pub finding: Finding,
    /// The triage records of every mode of the finding, newest first, at most
    /// [`TRIAGE_HISTORY_SHOWN`] per mode.
    pub triage_history: Vec<TriageRecord>,
}

/// Which finding to show, and where to look for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetFindingInput {
    /// The finding.
    pub key: FindingKey,
    /// One run, or a window of attempts.
    pub scope: ReadScope,
    /// Only attempts in this mode; a window without one reads sandbox attempts (ADR-0061 k).
    pub execution_mode: Option<ExecutionMode>,
}

/// The `get_finding` use case.
#[derive(Clone, Copy, Debug)]
pub struct GetFinding;

impl UseCase for GetFinding {
    const NAME: &'static str = "get_finding";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = GetFindingInput;
    type Output = FindingDetail;
}

impl GetFinding {
    /// Lists the findings of the scope, as `list_findings` does, and returns the one with the
    /// key, with its triage history.
    ///
    /// # Errors
    ///
    /// [`ReadError::FindingNotFound`] when nothing of that plan and technique got through,
    /// [`ReadError::Triage`] when the triage store fails, and the errors of `list_findings`.
    pub async fn run<S: StatsRepositoryPort, T: FindingTriagePort>(
        repository: &S,
        triage: &T,
        input: GetFindingInput,
    ) -> Result<FindingDetail, ReadError> {
        let listed = ListFindings::run(
            repository,
            triage,
            ListFindingsInput {
                scope: input.scope,
                execution_mode: input.execution_mode,
                triage_state: None,
            },
        )
        .await?;
        let finding_key = input.key.to_string();
        let finding = listed
            .findings
            .into_iter()
            .find(|finding| FindingKey::from_finding(finding) == input.key)
            .ok_or_else(|| ReadError::FindingNotFound {
                key: finding_key.clone(),
            })?;
        let mut triage_history = Vec::new();
        for mode in &finding.execution_modes {
            triage_history.extend(
                triage
                    .history(&triage_key(&input.key, *mode), TRIAGE_HISTORY_SHOWN)
                    .await
                    .map_err(ReadError::Triage)?,
            );
        }
        triage_history.sort_by_key(|record| std::cmp::Reverse(record.recorded_at()));
        Ok(FindingDetail {
            finding_key,
            scope: listed.scope,
            finding,
            triage_history,
        })
    }
}

#[cfg(test)]
mod tests;
