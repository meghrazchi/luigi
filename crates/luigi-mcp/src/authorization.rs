//! Who calls a tool, and the one function that decides whether they may (ADR-0027, ADR-0060 b).
//!
//! [`Caller`] and [`grants`] are shared with the HTTP API in `luigi_app::roles`.
//!
//! Every tool declares its role in [`Tool::required_role`], and every call goes through
//! [`authorize`] before anything is read or written. In local mode (stdio, and HTTP on
//! `127.0.0.1` with the local token) the caller is the local user, who holds every role, as with
//! the CLI. Team mode (Phase 8) builds a [`Caller`] from the signed-in user's roles and keeps the
//! same check.

#[cfg(test)]
use luigi_app::roles::RequiredRole;
pub use luigi_app::roles::{Caller, grants};

use crate::tools::Tool;

/// A call the caller's roles do not allow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "{} needs the role `{}` (ADR-0027), which this MCP client does not have; nothing was read or \
     changed; ask an admin for the role",
    tool.name(),
    tool.required_role().slug()
)]
pub struct Refusal {
    /// The refused tool.
    pub tool: Tool,
}

/// Checks that `caller` may call `tool`. Every tool call goes through here first.
///
/// # Errors
///
/// [`Refusal`] when none of the caller's roles grants the tool's role.
///
/// # Examples
///
/// ```
/// use luigi_app::roles::RequiredRole;
/// use luigi_mcp::{authorization::{Caller, authorize}, tools::Tool};
///
/// assert!(authorize(&Caller::local_user(), Tool::AbortRun).is_ok());
/// assert!(authorize(&Caller::with_roles(&[RequiredRole::Viewer]), Tool::GetAttemptEvidence).is_err());
/// ```
pub fn authorize(caller: &Caller, tool: Tool) -> Result<(), Refusal> {
    if caller.holds(tool.required_role()) {
        Ok(())
    } else {
        Err(Refusal { tool })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorize_when_the_caller_lacks_the_role_refuses_and_names_it() {
        // Arrange
        let viewer = Caller::with_roles(&[RequiredRole::Viewer]);

        // Act
        let refusals: Vec<Tool> = Tool::ALL
            .into_iter()
            .filter(|tool| authorize(&viewer, *tool).is_err())
            .collect();
        let message = authorize(&viewer, Tool::RunScenarios)
            .unwrap_err()
            .to_string();

        // Assert
        assert_eq!(
            refusals,
            [
                Tool::RunScenarios,
                Tool::TriageFinding,
                Tool::GetAttemptEvidence,
                Tool::ResumeRun,
                Tool::AbortRun,
                Tool::CheckTarget
            ]
        );
        assert!(
            message.starts_with("run_scenarios needs the role `runner`"),
            "{message}"
        );
        for tool in Tool::ALL {
            assert!(authorize(&Caller::local_user(), tool).is_ok());
        }
    }
}
