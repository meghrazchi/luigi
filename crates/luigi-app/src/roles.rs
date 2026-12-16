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
