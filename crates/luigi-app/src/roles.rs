//! The roles of ADR-0027 and the use cases that declare them (ADR-0060 a, b).
//!
//! Every use case is a [`UseCase`]: a unit type that names its typed input and output and the
//! least-privileged role that may call it. An adapter (the CLI, the MCP server, the HTTP API)
//! takes the role from the use case it calls, so a command, a tool and an endpoint of one action
//! always need the same role. A use case without a role does not compile.

use schemars::JsonSchema;
use serde::Serialize;

/// The least-privileged role that may run an action (ADR-0027). Ordered from least to most
/// privileged in the run path; `live-approver` and `admin` are separate duties.
///
/// # Examples
///
/// ```
/// use luigi_app::roles::RequiredRole;
///
/// assert_eq!(RequiredRole::LiveRequester.slug(), "live-requester");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RequiredRole {
    /// Reads catalog, runs, stats and findings.
    Viewer,
    /// `viewer`, plus triage, full evidence and exports.
    Analyst,
    /// `analyst`, plus sandbox runs and schedules.
    Runner,
    /// `runner`, plus requests for live runs.
    LiveRequester,
    /// Approves or rejects live run plans.
    LiveApprover,
    /// Users, roles, scope files, integrations, retention, settings and the database schema.
    Admin,
}

impl RequiredRole {
    /// The role name as ADR-0027 writes it.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::roles::RequiredRole;
    ///
    /// assert_eq!(RequiredRole::Admin.slug(), "admin");
    /// ```
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Analyst => "analyst",
            Self::Runner => "runner",
            Self::LiveRequester => "live-requester",
            Self::LiveApprover => "live-approver",
            Self::Admin => "admin",
        }
    }
}

/// Whether holding `held` lets a caller do what `needed` allows (ADR-0027).
///
/// The run path is a ladder: `viewer`, `analyst`, `runner`, `live-requester`, each with
/// everything below it. `live-approver` and `admin` are separate duties that grant only
/// themselves.
///
/// # Examples
///
/// ```
/// use luigi_app::roles::{RequiredRole, grants};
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

impl RequiredRole {
    /// Every role of ADR-0027, from the least privileged in the run path to the separate duties.
    pub const ALL: [Self; 6] = [
        Self::Viewer,
        Self::Analyst,
        Self::Runner,
        Self::LiveRequester,
        Self::LiveApprover,
        Self::Admin,
    ];
}

/// Who calls an adapter (a CLI command, an MCP tool, an HTTP endpoint), and the roles they hold.
///
/// Every adapter checks a use case's role against its caller with [`Caller::holds`] before
/// anything is read or written (ADR-0027).
///
/// # Examples
///
/// ```
/// use luigi_app::roles::{Caller, RequiredRole};
///
/// assert!(Caller::local_user().holds(RequiredRole::Admin));
/// assert!(!Caller::with_roles(&[RequiredRole::Viewer]).holds(RequiredRole::Analyst));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    roles: Vec<RequiredRole>,
}

impl Caller {
    /// The local user of local mode, who holds every role, as with the CLI (ADR-0027).
    ///
    /// # Examples
    ///
    /// See [`Caller`].
    #[must_use]
    pub fn local_user() -> Self {
        Self::with_roles(&RequiredRole::ALL)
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

    /// The roles the caller holds, as given.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::roles::{Caller, RequiredRole};
    ///
    /// assert_eq!(Caller::local_user().roles().len(), 6);
    /// ```
    #[must_use]
    pub fn roles(&self) -> &[RequiredRole] {
        &self.roles
    }
}

/// One use case: its name in the shared vocabulary, its role, its typed input and its typed
/// output (ADR-0060 a).
///
/// The output is what every adapter renders. It serializes to JSON and describes itself with a
/// JSON schema, so the MCP server can return it as structured content.
///
/// # Examples
///
/// ```
/// use luigi_app::{roles::{RequiredRole, UseCase}, runs::ListRuns};
///
/// assert_eq!(ListRuns::NAME, "list_runs");
/// assert_eq!(ListRuns::REQUIRED_ROLE, RequiredRole::Viewer);
/// ```
pub trait UseCase {
    /// The action's name, as the MCP tool calls it (ADR-0060 b).
    const NAME: &'static str;
    /// The least-privileged role that may call it (ADR-0027).
    const REQUIRED_ROLE: RequiredRole;
    /// What it reads besides the adapter's context.
    type Input;
    /// What it returns.
    type Output: Serialize + JsonSchema;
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
                RequiredRole::ALL.iter().position(|role| *role == held)
                    >= RequiredRole::ALL.iter().position(|role| *role == needed)
            }
        };

        // Act and assert
        for held in RequiredRole::ALL {
            for needed in RequiredRole::ALL {
                assert_eq!(
                    grants(held, needed),
                    expected(held, needed),
                    "{held:?} {needed:?}"
                );
            }
        }
    }

    #[test]
    fn caller_when_built_from_roles_holds_what_they_grant() {
        // Arrange
        let analyst = Caller::with_roles(&[RequiredRole::Analyst]);

        // Act
        let held: Vec<RequiredRole> = RequiredRole::ALL
            .into_iter()
            .filter(|role| analyst.holds(*role))
            .collect();

        // Assert
        assert_eq!(held, [RequiredRole::Viewer, RequiredRole::Analyst]);
        assert_eq!(analyst.roles(), [RequiredRole::Analyst]);
        assert!(
            RequiredRole::ALL
                .iter()
                .all(|role| Caller::local_user().holds(*role))
        );
    }

    #[test]
    fn slug_when_each_role_is_named_follows_adr_0027() {
        // Arrange
        let roles = [
            RequiredRole::Viewer,
            RequiredRole::Analyst,
            RequiredRole::Runner,
            RequiredRole::LiveRequester,
            RequiredRole::LiveApprover,
            RequiredRole::Admin,
        ];

        // Act
        let slugs = roles.map(RequiredRole::slug);
        let serialized = roles.map(|role| serde_json::to_value(role).unwrap());

        // Assert
        assert_eq!(
            slugs,
            [
                "viewer",
                "analyst",
                "runner",
                "live-requester",
                "live-approver",
                "admin"
            ]
        );
        for (slug, value) in slugs.iter().zip(serialized) {
            assert_eq!(value, *slug);
        }
        let schema = serde_json::to_value(schemars::schema_for!(RequiredRole)).unwrap();
        assert_eq!(schema["oneOf"].as_array().map(Vec::len), Some(6));
    }
}
