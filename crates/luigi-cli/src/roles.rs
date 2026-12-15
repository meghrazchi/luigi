//! The role each command needs (ADR-0027).
//!
//! Every command declares its role here, in one exhaustive `match`, so a new command does not
//! compile until it has one. The matrix test below also walks the clap command tree and checks
//! every command against the documented table in `docs/reference/cli.md`.
//!
//! The declaration is enforced by the team server once the CLI talks to it (`luigi login`, a later
//! phase). Until then the CLI runs locally: the host account and the database credentials are
//! what limit it. `luigi db migrate`, for example, needs the database owner's credentials.

use crate::arguments::{Command, DbCommand, EvidenceCommand, RunAction};

/// The least-privileged role that may run a command (ADR-0027). Ordered from least to most
/// privileged in the run path; `live-approver` and `admin` are separate duties.
///
/// # Examples
///
/// ```
/// use luigi_cli::roles::RequiredRole;
///
/// assert_eq!(RequiredRole::LiveRequester.slug(), "live-requester");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    /// use luigi_cli::roles::RequiredRole;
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

impl Command {
    /// The role this command needs.
    ///
    /// # Examples
    ///
    /// ```
    /// use clap::Parser;
    /// use luigi_cli::arguments::CliArguments;
    /// use luigi_cli::roles::RequiredRole;
    ///
    /// let parsed = CliArguments::try_parse_from(["luigi", "db", "migrate"])?;
    /// assert_eq!(parsed.command.required_role(), RequiredRole::Admin);
    /// # Ok::<(), clap::Error>(())
    /// ```
    #[must_use]
    pub const fn required_role(&self) -> RequiredRole {
        match self {
            Self::Database(arguments) => match arguments.command {
                DbCommand::Migrate(_) => RequiredRole::Admin,
            },
            // ADR-0057 calls this duty "operator"; ADR-0027's role for sandbox runs is runner.
            // `luigi run resume` drives a sandbox run too (ADR-0059 a).
            Self::Run(command) => match command.action {
                None | Some(RunAction::Resume(_)) => RequiredRole::Runner,
            },
            Self::Abort(_) | Self::Demo(_) | Self::Init(_) => RequiredRole::Runner,
            // ADR-0057 (h): every read command needs only `viewer`.
            Self::Evidence(arguments) => match arguments.command {
                EvidenceCommand::Show(_) => RequiredRole::Analyst,
            },
            Self::Doctor(_)
            | Self::Runs(_)
            | Self::Stats(_)
            | Self::Compare(_)
            | Self::Findings(_)
            | Self::Report(_) => RequiredRole::Viewer,
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    use super::*;
    use crate::arguments::CliArguments;

    /// The documented authorization matrix: command path and role.
    const MATRIX: [(&str, &str); 13] = [
        ("abort", "runner"),
        ("compare", "viewer"),
        ("db migrate", "admin"),
        ("demo", "runner"),
        ("doctor", "viewer"),
        ("evidence show", "analyst"),
        ("findings", "viewer"),
        ("init", "runner"),
        ("report", "viewer"),
        ("run", "runner"),
        ("run resume", "runner"),
        ("runs", "viewer"),
        ("stats", "viewer"),
    ];

    /// Every runnable command path, such as `db migrate`: each leaf, and each command whose
    /// subcommand is optional, such as `run` next to `run resume`.
    fn leaf_commands(command: &clap::Command, prefix: &str, paths: &mut Vec<String>) {
        for subcommand in command.get_subcommands() {
            let path = format!("{prefix}{}", subcommand.get_name())
                .trim()
                .to_owned();
            if subcommand.has_subcommands() {
                leaf_commands(subcommand, &format!("{path} "), paths);
            }
            if !subcommand.is_subcommand_required_set() {
                paths.push(path);
            }
        }
    }

    #[test]
    fn required_role_when_every_command_is_parsed_matches_the_documented_matrix() {
        let mut paths = Vec::new();
        leaf_commands(&CliArguments::command(), "", &mut paths);
        paths.sort();
        let documented: Vec<String> = MATRIX.iter().map(|(path, _)| (*path).to_owned()).collect();
        assert_eq!(paths, documented);
        for (path, role) in MATRIX {
            let required: &[&str] = match path {
                "abort" | "evidence show" | "run resume" => &["01J0000000000000000000000R"],
                "run" => &["--category", "21-ai-ml-llm"],
                "compare" => &["01J0000000000000000000000R", "01J0000000000000000000000S"],
                "report" => &["--run", "01J0000000000000000000000R"],
                _ => &[],
            };
            let args = std::iter::once("luigi")
                .chain(path.split(' '))
                .chain(required.iter().copied());
            let parsed = CliArguments::try_parse_from(args).unwrap();
            assert_eq!(parsed.command.required_role().slug(), role, "{path}");
        }
    }

    #[test]
    fn required_role_when_documented_in_the_cli_reference_matches_the_matrix() {
        let reference = include_str!("../../../docs/reference/cli.md");
        for (path, role) in MATRIX {
            let row = format!("| `luigi {path}` | `{role}` |");
            assert!(reference.contains(&row), "missing row {row}");
        }
    }

    #[test]
    fn slug_when_each_role_is_named_follows_adr_0027() {
        let slugs = [
            RequiredRole::Viewer,
            RequiredRole::Analyst,
            RequiredRole::Runner,
            RequiredRole::LiveRequester,
            RequiredRole::LiveApprover,
            RequiredRole::Admin,
        ]
        .map(RequiredRole::slug);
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
    }
}
