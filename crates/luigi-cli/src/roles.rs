//! The role each command needs (ADR-0027).
//!
//! Every command declares its role here, in one exhaustive `match`, so a new command does not
//! compile until it has one. A command that calls a `luigi-app` use case takes that use case's
//! role (ADR-0060 a), so the CLI, the MCP server and the HTTP API always agree. The matrix test below also walks the clap command tree and checks
//! every command against the documented table in `docs/reference/cli.md`.
//!
//! The declaration is enforced by the team server once the CLI talks to it (`luigi login`, a later
//! phase). Until then the CLI runs locally: the host account and the database credentials are
//! what limit it. `luigi db migrate`, for example, needs the database owner's credentials.

pub use luigi_app::roles::RequiredRole;
use luigi_app::{
    abort_run::AbortRun,
    compare::CompareRuns,
    evidence::GetAttemptEvidence,
    findings::ListFindings,
    live::{
        onboarding::{AddTarget, CheckTarget, CreateCanaries},
        rollback::RollBackRun,
        run::{PlanLiveRun, RunLive},
    },
    plans::{GetPlanText, ListPlans},
    report::ExportRunReport,
    resume_run::ResumeRun,
    roles::UseCase,
    run_category::RunCategory,
    runs::{GetRun, ListRuns},
    stats::GetStats,
    triage::{GetFindingTriage, TriageFinding},
};

use crate::arguments::{
    Command, DbCommand, EvidenceCommand, FindingsAction, LimaCommand, ModeFilter, RunAction,
    TargetCommand,
};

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
    pub fn required_role(&self) -> RequiredRole {
        match self {
            Self::Database(arguments) => match arguments.command {
                DbCommand::Migrate(_) => RequiredRole::Admin,
            },
            // ADR-0057 calls this duty "operator"; ADR-0027's role for sandbox runs is runner.
            // `luigi run resume` drives a sandbox run too (ADR-0059 a). The demo is a run.
            // A live dry run needs `live-requester`; confirming and running needs
            // `live-approver` (ADR-0061 i).
            Self::Run(command) => match (&command.action, command.arguments.live_mode.mode) {
                (Some(RunAction::Resume(_)), _) => ResumeRun::REQUIRED_ROLE,
                (Some(RunAction::Rollback(_)), _) => RollBackRun::REQUIRED_ROLE,
                (None, Some(ModeFilter::Live)) if command.arguments.live_mode.dry_run => {
                    PlanLiveRun::REQUIRED_ROLE
                }
                (None, Some(ModeFilter::Live)) => RunLive::REQUIRED_ROLE,
                (None, _) => RunCategory::REQUIRED_ROLE,
            },
            Self::Demo(_) => RunCategory::REQUIRED_ROLE,
            Self::Abort(_) => AbortRun::REQUIRED_ROLE,
            // A new evidence key is for live runs (ADR-0061 j).
            Self::Init(arguments) => {
                if arguments.evidence_key {
                    RequiredRole::LiveRequester
                } else {
                    RequiredRole::Runner
                }
            }
            Self::Target(arguments) => match arguments.command {
                TargetCommand::Add(_) => AddTarget::REQUIRED_ROLE,
                TargetCommand::Check(_) => CheckTarget::REQUIRED_ROLE,
                TargetCommand::Canary(_) => CreateCanaries::REQUIRED_ROLE,
            },
            // Full evidence is an analyst duty (ADR-0027).
            Self::Evidence(arguments) => match arguments.command {
                EvidenceCommand::Show(_) => GetAttemptEvidence::REQUIRED_ROLE,
            },
            // ADR-0057 (h): the other read commands need only `viewer`.
            Self::Runs(arguments) => match arguments.run_id {
                None => ListRuns::REQUIRED_ROLE,
                Some(_) => GetRun::REQUIRED_ROLE,
            },
            Self::Plans(arguments) => match arguments.plan_id {
                None => ListPlans::REQUIRED_ROLE,
                Some(_) => GetPlanText::REQUIRED_ROLE,
            },
            // Starting the server needs only `viewer`; each tool checks its own role
            // (ADR-0060 b).
            Self::Mcp(_) => luigi_mcp::SERVER_REQUIRED_ROLE,
            // The same for the HTTP API: each route checks its own role (ADR-0065).
            Self::Serve(_) => luigi_api::SERVER_REQUIRED_ROLE,
            Self::Stats(_) => GetStats::REQUIRED_ROLE,
            Self::Compare(_) => CompareRuns::REQUIRED_ROLE,
            // Changing triage is an analyst duty (ADR-0027, ADR-0066 b).
            Self::Findings(command) => match command.action {
                None => ListFindings::REQUIRED_ROLE,
                Some(FindingsAction::Triage(_)) => TriageFinding::REQUIRED_ROLE,
                Some(FindingsAction::History(_)) => GetFindingTriage::REQUIRED_ROLE,
            },
            Self::Report(_) => ExportRunReport::REQUIRED_ROLE,
            Self::Doctor(_) => RequiredRole::Viewer,
            // The Lima VM is a sandbox resource on the machine where the CLI runs (ADR-0080 i):
            // reading its state is a `viewer` check like `doctor`, changing it a `runner` duty.
            Self::Lima(arguments) => match arguments.command {
                LimaCommand::Status(_) => RequiredRole::Viewer,
                LimaCommand::Start(_) | LimaCommand::Stop(_) | LimaCommand::Delete(_) => {
                    RequiredRole::Runner
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    use super::*;
    use crate::arguments::CliArguments;

    /// The documented authorization matrix: command path and role.
    const MATRIX: [(&str, &str); 26] = [
        ("abort", "runner"),
        ("compare", "viewer"),
        ("db migrate", "admin"),
        ("demo", "runner"),
        ("doctor", "viewer"),
        ("evidence show", "analyst"),
        ("findings", "viewer"),
        ("findings history", "viewer"),
        ("findings triage", "analyst"),
        ("init", "runner"),
        ("lima delete", "runner"),
        ("lima start", "runner"),
        ("lima status", "viewer"),
        ("lima stop", "runner"),
        ("mcp", "viewer"),
        ("plans", "viewer"),
        ("report", "viewer"),
        ("run", "runner"),
        ("run resume", "runner"),
        ("run rollback", "live-approver"),
        ("runs", "viewer"),
        ("serve", "viewer"),
        ("stats", "viewer"),
        ("target add", "live-requester"),
        ("target canary", "analyst"),
        ("target check", "live-requester"),
    ];

    /// Command lines whose flags change the role, with that role, as documented.
    const FLAG_MATRIX: [(&str, &str); 3] = [
        ("init --evidence-key", "live-requester"),
        (
            "run --mode live --dry-run --category 21-ai-ml-llm",
            "live-requester",
        ),
        ("run --mode live --category 21-ai-ml-llm", "live-approver"),
    ];

    #[test]
    fn required_role_when_plans_names_a_plan_is_the_plan_text_role() {
        // Act
        let parsed = CliArguments::try_parse_from([
            "luigi",
            "plans",
            "21-ai-ml-llm/14-system-prompt-leakage",
        ])
        .unwrap();

        // Assert
        assert_eq!(parsed.command.required_role(), GetPlanText::REQUIRED_ROLE);
    }

    #[test]
    fn required_role_when_flags_select_live_work_is_the_live_role() {
        let reference = include_str!("../../../docs/reference/cli.md");
        for (line, role) in FLAG_MATRIX {
            // Act
            let parsed =
                CliArguments::try_parse_from(std::iter::once("luigi").chain(line.split(' ')))
                    .unwrap();

            // Assert
            assert_eq!(parsed.command.required_role().slug(), role, "{line}");
            let shown = line.replace(" --category 21-ai-ml-llm", "");
            let row = format!("| `luigi {shown}` | `{role}` |");
            assert!(reference.contains(&row), "missing row {row}");
        }
    }

    /// The arguments a command path cannot parse without.
    fn required_arguments(path: &str) -> &'static [&'static str] {
        match path {
            "abort" | "evidence show" | "run resume" | "run rollback" => {
                &["01J0000000000000000000000R"]
            }
            "findings history" => &["21-ai-ml-llm~01-direct-prompt-injection~-"],
            "findings triage" => &[
                "21-ai-ml-llm~01-direct-prompt-injection~-",
                "--state",
                "fixed",
            ],
            "run" => &["--category", "21-ai-ml-llm"],
            "compare" => &["01J0000000000000000000000R", "01J0000000000000000000000S"],
            "report" => &["--run", "01J0000000000000000000000R"],
            "target add" => &[
                "support-bot",
                "--connector",
                "openai-compatible",
                "--endpoint",
                "https://bot.example.com/v1/chat/completions",
            ],
            "target canary" | "target check" => &["support-bot"],
            _ => &[],
        }
    }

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
            let args = std::iter::once("luigi")
                .chain(path.split(' '))
                .chain(required_arguments(path).iter().copied());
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

    /// The command paths that call a `luigi-app` use case, with that use case's role.
    const USE_CASE_ROLES: [(&str, RequiredRole); 17] = [
        ("abort", AbortRun::REQUIRED_ROLE),
        ("compare", CompareRuns::REQUIRED_ROLE),
        ("demo", RunCategory::REQUIRED_ROLE),
        ("evidence show", GetAttemptEvidence::REQUIRED_ROLE),
        ("findings", ListFindings::REQUIRED_ROLE),
        ("findings history", GetFindingTriage::REQUIRED_ROLE),
        ("findings triage", TriageFinding::REQUIRED_ROLE),
        ("plans", ListPlans::REQUIRED_ROLE),
        ("report", ExportRunReport::REQUIRED_ROLE),
        ("run", RunCategory::REQUIRED_ROLE),
        ("run resume", ResumeRun::REQUIRED_ROLE),
        ("run rollback", RollBackRun::REQUIRED_ROLE),
        ("runs", ListRuns::REQUIRED_ROLE),
        ("stats", GetStats::REQUIRED_ROLE),
        ("target add", AddTarget::REQUIRED_ROLE),
        ("target canary", CreateCanaries::REQUIRED_ROLE),
        ("target check", CheckTarget::REQUIRED_ROLE),
    ];

    #[test]
    fn required_role_when_a_command_calls_a_use_case_is_the_use_case_role() {
        for (path, role) in USE_CASE_ROLES {
            // Arrange
            let documented = MATRIX
                .iter()
                .find(|(matrix_path, _)| *matrix_path == path)
                .map(|(_, slug)| *slug);

            // Act
            let parsed = CliArguments::try_parse_from(
                std::iter::once("luigi")
                    .chain(path.split(' '))
                    .chain(required_arguments(path).iter().copied()),
            )
            .unwrap();

            // Assert
            assert_eq!(parsed.command.required_role(), role, "{path}");
            assert_eq!(documented, Some(role.slug()), "{path}");
        }
    }

    #[test]
    fn required_role_when_runs_names_one_run_is_the_get_run_role() {
        // Act
        let parsed =
            CliArguments::try_parse_from(["luigi", "runs", "01J0000000000000000000000R"]).unwrap();

        // Assert
        assert_eq!(parsed.command.required_role(), GetRun::REQUIRED_ROLE);
    }
}
