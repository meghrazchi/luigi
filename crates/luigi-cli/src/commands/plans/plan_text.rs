//! `luigi plans <plan-id>`: one plan's sections as plain text, as the MCP tool `get_plan_text`
//! returns them (ADR-0066 d).
//!
//! The text is the plan's own defensive content, printed as plain lines: no markup, no colour.
//! Web links follow their text in angle brackets, and links to other plans name the plan.

use std::io::Write;

use luigi_app::plans::PlanTextView;
use luigi_catalog::plans::text::{TextBlock, TextLink, TextSpan};

use crate::{
    arguments::OutputFormat,
    output::{OutputError, stat_text::aligned},
};

/// The text of a run of spans, with each link written after its text.
fn spans_text(spans: &[TextSpan]) -> String {
    let mut text = String::new();
    for span in spans {
        text.push_str(&span.text);
        match &span.link {
            Some(TextLink::Web { url }) => text.push_str(&[" <", url.as_str(), ">"].concat()),
            Some(TextLink::Plan { plan_id }) => {
                text.push_str(&[" [", plan_id.as_str(), "]"].concat());
            }
            None => {}
        }
    }
    text
}

/// The lines of one block, each prefixed by `indent`.
fn block_lines(block: &TextBlock, indent: &str) -> Vec<String> {
    match block {
        TextBlock::Heading { level, spans } => {
            let marks = "#".repeat(usize::from(*level));
            vec![format!("{indent}{marks} {}", spans_text(spans))]
        }
        TextBlock::Paragraph { spans } => spans_text(spans)
            .lines()
            .map(|line| format!("{indent}{line}"))
            .collect(),
        TextBlock::List { start, items } => {
            let mut lines = Vec::new();
            let mut number = *start;
            for item in items {
                let marker = number.map_or_else(|| "- ".to_owned(), |value| format!("{value}. "));
                number = number.map(|value| value.saturating_add(1));
                let nested = format!("{indent}{}", " ".repeat(marker.len()));
                let item_lines = item
                    .blocks
                    .iter()
                    .flat_map(|inner| block_lines(inner, &nested));
                for (position, line) in item_lines.enumerate() {
                    if position == 0 {
                        let body = line.strip_prefix(nested.as_str()).unwrap_or(&line);
                        lines.push(format!("{indent}{marker}{body}"));
                    } else {
                        lines.push(line);
                    }
                }
            }
            lines
        }
        TextBlock::Table { header, rows } => {
            let mut table = vec![header.iter().map(|cell| spans_text(&cell.spans)).collect()];
            table.extend(
                rows.iter()
                    .map(|row| row.iter().map(|cell| spans_text(&cell.spans)).collect()),
            );
            aligned(&table)
                .into_iter()
                .map(|line| format!("{indent}{line}"))
                .collect()
        }
        TextBlock::Code { text, .. } => text
            .lines()
            .map(|line| format!("{indent}    {line}"))
            .collect(),
        TextBlock::Quote { blocks } => blocks
            .iter()
            .flat_map(|inner| block_lines(inner, &format!("{indent}> ")))
            .collect(),
        TextBlock::Rule => vec![format!("{indent}---")],
    }
}

/// Writes a plan's text as plain lines or as JSON.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_plan_text(
    view: &PlanTextView,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *out, view)?;
            writeln!(out)?;
        }
        OutputFormat::Table => {
            let mut text = format!(
                "# {}\n{} · {}\n",
                view.title, view.plan_id, view.content_hash
            );
            for section in &view.sections {
                let number = section.number.to_string();
                text.push_str(&["\n## ", &number, ". ", &section.title, "\n"].concat());
                for block in &section.blocks {
                    text.push('\n');
                    for line in block_lines(block, "") {
                        text.push_str(&line);
                        text.push('\n');
                    }
                }
            }
            out.write_all(text.as_bytes())?;
        }
    }
    Ok(())
}
