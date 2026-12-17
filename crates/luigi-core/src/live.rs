//! The domain of live runs against the team's own LLM apps (ADR-0048, ADR-0061).
//!
//! Everything here is pure and synchronous: it parses the scope file and the target
//! configurations from text, checks a live request against the scope, estimates tokens and
//! cost, maps the budget onto the scheduler's limits and encodes the live facts that the run
//! plan hash covers.
//! Reading files, resolving credentials and sending requests belong to the adapters.
//!
//! - [`scope`]: `luigi-scope.toml` and the scope check (ADR-0061 c, d).
//! - [`target_config`]: `luigi-targets/<target_id>.toml` (ADR-0061 c).
//! - [`seeding`]: the `[seeding]` table of the reversible plans (ADR-0061 h).
//! - [`host`] and [`endpoint`]: exact `host:port` destinations and endpoint URLs.
//! - [`credential`]: `env:` and `keychain:` credential references, never values (ADR-0061 f).
//! - [`budget`]: limits, prices and estimates, mapped onto the scheduler's limits and budget
//!   ledger, which is the hard stop (ADR-0047, ADR-0061 g).
//! - [`plan_facts`]: what a live run adds to the plan hash (ADR-0061 i).

pub mod budget;
pub mod credential;
pub mod endpoint;
pub mod host;
pub mod plan_facts;
pub mod scope;
pub mod seeding;
pub mod target_config;

/// Describes a TOML error by line and column without quoting the line, so a secret pasted into
/// the file by mistake is not repeated in the message.
fn describe_toml_error(error: &toml::de::Error, text: &str) -> String {
    let position = error.span().and_then(|span| text.get(..span.start));
    position.map_or_else(
        || error.message().to_owned(),
        |before| {
            let line = before.matches('\n').count().saturating_add(1);
            let column = before
                .rsplit('\n')
                .next()
                .map_or(0, |current| current.chars().count())
                .saturating_add(1);
            format!("line {line}, column {column}: {}", error.message())
        },
    )
}

#[cfg(test)]
mod tests {
    use super::describe_toml_error;

    #[test]
    fn describe_toml_error_when_text_is_invalid_names_line_and_column_without_the_line() {
        let text = "first = 1\nsecond = secret-value";
        let error = toml::from_str::<toml::Table>(text).unwrap_err();

        let described = describe_toml_error(&error, text);

        assert!(described.starts_with("line 2, column 10: "), "{described}");
        assert!(!described.contains("secret-value"), "{described}");
    }

    #[test]
    fn describe_toml_error_when_error_has_no_span_uses_the_message() {
        let error = <toml::de::Error as serde::de::Error>::custom("no span here");

        assert_eq!(describe_toml_error(&error, "a = 1"), "no span here");
    }
}
