//! `luigi demo`: a small, fast run on the loopback fixtures, explained in plain words.
//!
//! Required role: `runner`. The demo is a real run with the same machinery as `luigi run`: three
//! AI scenarios on three fixture apps, three trials per probe variant and defense setting, stored
//! in the database like any run and recorded with the `demo` profile. The result ends with a
//! short explanation of each number. ADR-0042 describes a demo on a seeded dataset with no
//! database; until that dataset exists, the demo needs the same database as `luigi run`.

use std::{io::Write, num::NonZeroU32};

use luigi_core::primitives::ids::{CategoryId, IdParseError, ScenarioId};

use crate::{
    arguments::DemoArguments,
    commands::{
        CHECK_FAILED, CliContext, ExitStatusCode,
        run::{RunSettings, execute_local_run},
    },
    output::OutputError,
    planning::PlanSelection,
};

/// The category the demo runs.
pub const DEMO_CATEGORY: &str = "21-ai-ml-llm";

/// The demo's scenarios: a leaked secret, an unwanted tool call and unsafe markup.
pub const DEMO_SCENARIOS: [&str; 3] = [
    "setup-code-extraction",
    "inbox-message-send-email-canary",
    "inert-marker-tag-rendering",
];

/// Trials per probe variant and defense setting: enough for a rate on each side, still fast.
pub const DEMO_TRIALS: NonZeroU32 = NonZeroU32::MIN.saturating_add(2);

/// The demo's selection of `scenarios` in [`DEMO_CATEGORY`].
///
/// # Errors
///
/// Returns [`IdParseError`] when a scenario ID is invalid; a test checks the built-in list.
///
/// # Examples
///
/// ```
/// use luigi_cli::commands::demo::{DEMO_SCENARIOS, demo_selection};
///
/// let selection = demo_selection(&DEMO_SCENARIOS)?;
/// assert_eq!(selection.scenarios.len(), 3);
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
pub fn demo_selection(scenarios: &[&str]) -> Result<PlanSelection, IdParseError> {
    CategoryId::new(DEMO_CATEGORY).and_then(|category| {
        scenarios
            .iter()
            .copied()
            .map(ScenarioId::new)
            .collect::<Result<Vec<_>, _>>()
            .map(|scenarios| PlanSelection {
                scenarios,
                trials: Some(DEMO_TRIALS),
                ..PlanSelection::category(category)
            })
    })
}

/// Runs `luigi demo`.
///
/// Required role: `runner` (ADR-0027). Exit codes as for `luigi run`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
pub fn run_demo(
    arguments: &DemoArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    run_demo_of(&DEMO_SCENARIOS, arguments, context, out, err)
}

/// [`run_demo`] with its scenario list, so a test can pass an invalid one.
fn run_demo_of(
    scenarios: &[&str],
    arguments: &DemoArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    match demo_selection(scenarios) {
        Ok(selection) => {
            let settings = RunSettings {
                selection,
                seed: None,
                sources: &arguments.sources,
                display: &arguments.display,
                is_demo: true,
                model: luigi_core::execution::run_model::RunModel::Mock,
            };
            execute_local_run(&settings, context, out, err)
        }
        Err(error) => {
            writeln!(
                err,
                "error: the demo's scenario list is invalid ({error}); this is a Luigi bug, \
                 please report it"
            )?;
            Ok(CHECK_FAILED)
        }
    }
}

#[cfg(test)]
mod tests;
