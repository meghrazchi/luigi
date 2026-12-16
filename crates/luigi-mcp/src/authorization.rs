//! Who calls a tool, and the one function that decides whether they may (ADR-0027, ADR-0060 b).
//!
//! Every tool declares its role in [`Tool::required_role`], and every call goes through
//! [`authorize`] before anything is read or written. In local mode (stdio, and HTTP on
//! `127.0.0.1` with the local token) the caller is the local user, who holds every role, as with
//! the CLI. Team mode (Phase 8) builds a [`Caller`] from the signed-in user's roles and keeps the
//! same check.

use luigi_app::roles::RequiredRole;

use crate::tools::Tool;

/// Whether holding `held` lets a caller do what `needed` allows (ADR-0027).
///
/// The run path is a ladder: `viewer`, `analyst`, `runner`, `live-requester`, each with everything below it.
/// `live-approver` and `admin` are separate duties that grant only themselves.
///
/// # Examples
///
/// ```
/// use luigi_app::roles::RequiredRole;
/// use luigi_mcp::authorization::grants;
///
/// assert!(grants(RequiredRole::Runner, RequiredRole::Analyst));
/// assert!(!grants(RequiredRole::Admin, RequiredRole::Viewer));
/// ```
#[must_use]
pub const fn grants(held: RequiredRole, needed: RequiredRole) -> bool {
    match (ladder_step(held), ladder_step(needed)) {
        (Some(held_step), Some(needed_step)) => held_step >= needed_step,
        _ => matches!(
            (held, needed),
            (RequiredRole::LiveApprover, RequiredRole::LiveApprover)
                | (RequiredRole::Admin, RequiredRole::Admin)
        ),
    }
}

/// The step of a role on the run-path ladder, or `None` for a separate duty.
const fn ladder_step(role: RequiredRole) -> Option<u8> {
    match role {
        RequiredRole::Viewer => Some(0),
        RequiredRole::Analyst => Some(1),
        RequiredRole::Runner => Some(2),
        RequiredRole::LiveRequester => Some(3),
        RequiredRole::LiveApprover | RequiredRole::Admin => None,
    }
}

/// Every role of ADR-0027.
const EVERY_ROLE: [RequiredRole; 6] = [
    RequiredRole::Viewer,
    RequiredRole::Analyst,
    RequiredRole::Runner,
    RequiredRole::LiveRequester,
    RequiredRole::LiveApprover,
    RequiredRole::Admin,
];

/// Who calls the tools of one MCP session, and the roles they hold.
///
/// # Examples
///
/// ```
/// use luigi_app::roles::RequiredRole;
/// use luigi_mcp::authorization::Caller;
///
/// assert!(Caller::local_user().holds(RequiredRole::Admin));
/// assert!(!Caller::with_roles(&[RequiredRole::Viewer]).holds(RequiredRole::Analyst));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    roles: Vec<RequiredRole>,
}

impl Caller {
    /// The local user of local mode, who holds every role, as with the CLI (ADR-0027, ADR-0060 f).
    ///
    /// # Examples
    ///
    /// See [`Caller`].
    #[must_use]
    pub fn local_user() -> Self {
        Self::with_roles(&EVERY_ROLE)
    }

    /// A caller holding exactly these roles, as team mode will build it from a signed-in user.
    ///
    /// # Examples
    ///
    /// See [`Caller`].
    #[must_use]
    pub fn with_roles(roles: &[RequiredRole]) -> Self {
        Self {
            roles: roles.to_vec(),
        }
    }

    /// Whether one of the caller's roles grants `needed`.
    ///
    /// # Examples
    ///
    /// See [`Caller`].
    #[must_use]
    pub fn holds(&self, needed: RequiredRole) -> bool {
        self.roles.iter().any(|held| grants(*held, needed))
    }
}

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
    fn grants_when_each_pair_of_roles_is_checked_follows_adr_0027() {
        // Arrange
        let expected = |held: RequiredRole, needed: RequiredRole| match (held, needed) {
            (RequiredRole::LiveApprover | RequiredRole::Admin, _)
            | (_, RequiredRole::LiveApprover | RequiredRole::Admin) => held == needed,
            _ => {
                EVERY_ROLE.iter().position(|role| *role == held)
                    >= EVERY_ROLE.iter().position(|role| *role == needed)
            }
        };

        // Act and assert
        for held in EVERY_ROLE {
            for needed in EVERY_ROLE {
                assert_eq!(
                    grants(held, needed),
                    expected(held, needed),
                    "{held:?} {needed:?}"
                );
            }
        }
    }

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
