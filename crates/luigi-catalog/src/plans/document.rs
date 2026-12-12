//! Markdown structure of a plan: header and H2 sections.

use std::ops::Range;

use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use thiserror::Error;

/// Titles of the 11 sections every plan has, in order, without the number prefix.
pub const CANONICAL_SECTION_TITLES: [&str; 11] = [
    "Summary",
    "How the attack works",
    "Attack and defense diagram",
    "Threat model",
    "Defensive controls",
    "Implementation plan",
    "Verification and testing",
    "Detection and monitoring",
    "Incident response playbook",
    "Implementation checklist",
    "References",
];

const CATEGORY_LINE_PREFIX: &str = "> **Category:**";
const STANDARDS_LINE_PREFIX: &str = "> **Standards:**";

/// A parsed plan: title, header values and numbered sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanDocument {
    /// Text of the H1 heading.
    pub title: String,
    /// Values of the two header lines.
    pub header: PlanHeader,
    /// The 11 sections in order.
    pub sections: Vec<PlanSection>,
}

/// Values of the `Category` and `Standards` header lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanHeader {
    /// Category display name.
    pub category_name: String,
    /// Part label, for example `Part I — Low-level`.
    pub part_label: String,
    /// Severity label, for example `High`.
    pub severity_label: String,
    /// Links listed under `Related`.
    pub related_links: Vec<MarkdownLink>,
    /// Raw value of the `Standards` line.
    pub standards_value: String,
}

/// A markdown link of the form `[text](target)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkdownLink {
    /// Link text.
    pub text: String,
    /// Link target as written.
    pub target: String,
}

/// One H2 section of a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanSection {
    /// Section number from 1 to 11.
    pub number: u8,
    /// Section title without the number prefix.
    pub title: String,
    /// Raw markdown between this heading and the next H2, trimmed.
    pub body: String,
}

/// Failures while reading the structure of a plan.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PlanDocumentError {
    /// There is no H1 title before the first H2.
    #[error("the plan has no H1 title before its first section")]
    MissingTitle,
    /// A second H1 heading was found.
    #[error("line {line}: the plan has more than one H1 title")]
    MultipleTitles {
        /// One-based line of the extra H1.
        line: usize,
    },
    /// A required header line is missing.
    #[error("the header line for {field} is missing")]
    MissingHeaderLine {
        /// Name of the header line.
        field: &'static str,
    },
    /// A field inside the category header line is missing.
    #[error("the header field {field} is missing")]
    MissingHeaderField {
        /// Name of the field.
        field: &'static str,
    },
    /// A section heading is not the expected numbered title.
    #[error("section {position}: unexpected heading {found:?}")]
    UnexpectedSection {
        /// One-based position of the section.
        position: usize,
        /// Heading text that was found.
        found: String,
    },
    /// The plan has fewer than 11 sections.
    #[error("expected 11 sections, found {found}")]
    MissingSections {
        /// Number of sections found.
        found: usize,
    },
}

/// An H1 or H2 heading with its byte range and text.
struct Heading {
    level: HeadingLevel,
    range: Range<usize>,
    text: String,
}

/// Returns the one-based line number of a byte offset.
fn line_of(source: &str, offset: usize) -> usize {
    source
        .get(..offset)
        .unwrap_or_default()
        .bytes()
        .filter(|byte| *byte == b'\n')
        .count()
        .saturating_add(1)
}

/// Collects all H1 and H2 headings, ignoring headings inside code fences.
fn collect_headings(source: &str) -> Vec<Heading> {
    let mut headings = Vec::new();
    let mut current: Option<Heading> = None;
    for (event, range) in Parser::new_ext(source, Options::empty()).into_offset_iter() {
        match event {
            Event::Start(Tag::Heading { level, .. })
                if matches!(level, HeadingLevel::H1 | HeadingLevel::H2) =>
            {
                current = Some(Heading {
                    level,
                    range,
                    text: String::new(),
                });
            }
            Event::Text(text) | Event::Code(text) => {
                if let Some(heading) = current.as_mut() {
                    heading.text.push_str(&text);
                }
            }
            Event::End(TagEnd::Heading(_)) => headings.extend(current.take()),
            _ => {}
        }
    }
    headings
}

/// Trims whitespace and the dot separators around a header value.
fn trim_separator(value: &str) -> &str {
    let value = value.trim();
    value.strip_suffix('\u{b7}').unwrap_or(value).trim()
}

/// Splits `text` at the first `**field:**` marker.
fn split_at_field<'text>(
    text: &'text str,
    field: &'static str,
) -> Result<(&'text str, &'text str), PlanDocumentError> {
    let marker = format!("**{field}:**");
    text.split_once(marker.as_str())
        .ok_or(PlanDocumentError::MissingHeaderField { field })
}

/// Reads all `[text](target)` links of a value.
fn scan_links(value: &str) -> Vec<MarkdownLink> {
    let mut links = Vec::new();
    let mut rest = value;
    while let Some((_, after_open)) = rest.split_once('[') {
        let Some((text, after_text)) = after_open.split_once("](") else {
            break;
        };
        let Some((target, after_link)) = after_text.split_once(')') else {
            break;
        };
        links.push(MarkdownLink {
            text: text.to_owned(),
            target: target.to_owned(),
        });
        rest = after_link;
    }
    links
}

/// Finds a header line by its prefix and returns the text after it.
fn header_line<'text>(
    header_text: &'text str,
    prefix: &str,
    field: &'static str,
) -> Result<&'text str, PlanDocumentError> {
    header_text
        .lines()
        .find_map(|line| line.trim_start().strip_prefix(prefix))
        .ok_or(PlanDocumentError::MissingHeaderLine { field })
}

/// Reads the header lines between the title and the first section.
fn parse_header(header_text: &str) -> Result<PlanHeader, PlanDocumentError> {
    let category_line = header_line(header_text, CATEGORY_LINE_PREFIX, "Category")?;
    let standards_line = header_line(header_text, STANDARDS_LINE_PREFIX, "Standards")?;
    let (category, after_category) = split_at_field(category_line, "Part")
        .map_err(|_| PlanDocumentError::MissingHeaderField { field: "Part" })?;
    let (part, after_part) = split_at_field(after_category, "Severity")?;
    let (severity, related) = split_at_field(after_part, "Related")?;
    Ok(PlanHeader {
        category_name: trim_separator(category).to_owned(),
        part_label: trim_separator(part).to_owned(),
        severity_label: trim_separator(severity).to_owned(),
        related_links: scan_links(related),
        standards_value: standards_line.trim().to_owned(),
    })
}

/// Parses the title, header and the 11 numbered sections of a plan.
///
/// Heading detection uses a `CommonMark` parser, so lines inside code fences
/// that look like headings are ignored.
///
/// # Errors
///
/// Returns [`PlanDocumentError`] when the title, header lines, header fields
/// or sections do not have the expected shape.
///
/// # Examples
///
/// ```
/// use luigi_catalog::plans::document::{parse_plan_document, CANONICAL_SECTION_TITLES};
///
/// let mut source = String::from("# Title\n\n> **Category:** Web \u{b7} **Part:** Part II \u{b7} **Severity:** High \u{b7} **Related:** \n> **Standards:** CWE-79\n\n");
/// for (index, title) in CANONICAL_SECTION_TITLES.iter().enumerate() {
///     source.push_str(&format!("## {}. {title}\n\nBody {index}\n\n", index + 1));
/// }
/// let document = parse_plan_document(&source)?;
/// assert_eq!(document.title, "Title");
/// assert_eq!(document.sections.len(), 11);
/// # Ok::<(), luigi_catalog::plans::document::PlanDocumentError>(())
/// ```
pub fn parse_plan_document(source: &str) -> Result<PlanDocument, PlanDocumentError> {
    let headings = collect_headings(source);
    let (titles, sections): (Vec<&Heading>, Vec<&Heading>) = headings
        .iter()
        .partition(|heading| heading.level == HeadingLevel::H1);
    let first_section_start = sections
        .first()
        .map_or(source.len(), |heading| heading.range.start);
    let mut title_headings = titles.into_iter();
    let title = title_headings
        .next()
        .filter(|heading| heading.range.start < first_section_start)
        .ok_or(PlanDocumentError::MissingTitle)?;
    if let Some(extra) = title_headings.next() {
        return Err(PlanDocumentError::MultipleTitles {
            line: line_of(source, extra.range.start),
        });
    }
    let header_text = source
        .get(title.range.end..first_section_start)
        .unwrap_or_default();
    let header = parse_header(header_text)?;
    let parsed_sections = build_sections(source, &sections)?;
    Ok(PlanDocument {
        title: title.text.clone(),
        header,
        sections: parsed_sections,
    })
}

/// Validates the H2 headings and slices out their bodies.
fn build_sections(
    source: &str,
    sections: &[&Heading],
) -> Result<Vec<PlanSection>, PlanDocumentError> {
    let mut parsed = Vec::new();
    let mut number = 0_u8;
    for (index, heading) in sections.iter().enumerate() {
        number = number.saturating_add(1);
        let expected_title = CANONICAL_SECTION_TITLES.get(index).copied();
        let matches_expected =
            expected_title.is_some_and(|title| heading.text == format!("{number}. {title}"));
        let Some(title) = expected_title.filter(|_| matches_expected) else {
            return Err(PlanDocumentError::UnexpectedSection {
                position: index.saturating_add(1),
                found: heading.text.clone(),
            });
        };
        let body_end = sections
            .get(index.saturating_add(1))
            .map_or(source.len(), |next| next.range.start);
        let body = source
            .get(heading.range.end..body_end)
            .unwrap_or_default()
            .trim();
        parsed.push(PlanSection {
            number,
            title: title.to_owned(),
            body: body.to_owned(),
        });
    }
    if parsed.len() < CANONICAL_SECTION_TITLES.len() {
        return Err(PlanDocumentError::MissingSections {
            found: parsed.len(),
        });
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{
        CANONICAL_SECTION_TITLES, PlanDocumentError, line_of, parse_plan_document, scan_links,
    };
    use crate::plans::{
        controls_table::parse_controls_table, standards_line::split_standards_value,
    };

    const PROMPT_INJECTION: &str =
        include_str!("../../../../docs/attacks/21-ai-ml-llm/01-direct-prompt-injection.md");
    const HASH_EXTENSION: &str =
        include_str!("../../../../docs/attacks/15-cryptography-data/13-hash-length-extension.md");
    const RACE_CONDITIONS: &str =
        include_str!("../../../../docs/attacks/05-os-kernel/02-race-conditions-toctou.md");
    const HEAP_SPRAYING: &str =
        include_str!("../../../../docs/attacks/01-memory-corruption/14-heap-spraying.md");

    const HEADER_LINES: &str = "> **Category:** Web · **Part:** Part II — Common · **Severity:** High · **Related:** [A](a.md), [B](../b.md)\n> **Standards:** CWE-79 / CAPEC-63\n\n";

    fn build_plan(title_block: &str, header: &str, section_count: usize) -> String {
        let mut source = format!("{title_block}\n\n{header}");
        for (number, title) in (1_u8..).zip(CANONICAL_SECTION_TITLES).take(section_count) {
            let _ = write!(source, "## {number}. {title}\n\nBody {number}\n\n");
        }
        source
    }

    #[test]
    fn parse_plan_document_with_valid_plan_returns_structure() {
        // Arrange
        let source = build_plan("# My title", HEADER_LINES, 11);

        // Act
        let document = parse_plan_document(&source).expect("valid plan");

        // Assert
        assert_eq!(document.title, "My title");
        assert_eq!(document.header.category_name, "Web");
        assert_eq!(document.header.part_label, "Part II — Common");
        assert_eq!(document.header.severity_label, "High");
        assert_eq!(document.header.related_links.len(), 2);
        assert_eq!(document.header.related_links[1].target, "../b.md");
        assert_eq!(document.header.standards_value, "CWE-79 / CAPEC-63");
        assert_eq!(document.sections.len(), 11);
        assert_eq!(document.sections[10].number, 11);
        assert_eq!(document.sections[0].body, "Body 1");
    }

    #[test]
    fn parse_plan_document_with_empty_related_returns_no_links() {
        // Arrange
        let header = "> **Category:** Web · **Part:** P · **Severity:** Low · **Related:**\n> **Standards:**\n\n";
        let source = build_plan("# T", header, 11);

        // Act
        let document = parse_plan_document(&source).expect("valid plan");

        // Assert
        assert_eq!(document.header.related_links, []);
        assert_eq!(document.header.standards_value, "");
    }

    #[test]
    fn parse_plan_document_with_heading_in_code_fence_ignores_it() {
        // Arrange
        let mut source = build_plan("# T", HEADER_LINES, 11);
        source.push_str("```\n# Not a title\n## 12. Not a section\n```\n");

        // Act
        let document = parse_plan_document(&source).expect("valid plan");

        // Assert
        assert_eq!(document.sections.len(), 11);
        assert!(document.sections[10].body.contains("# Not a title"));
    }

    #[test]
    fn parse_plan_document_with_inline_code_and_other_headings_reads_text() {
        // Arrange
        let source = build_plan("# Using `code` here", HEADER_LINES, 11)
            .replace("Body 2", "### Sub heading\n\nBody 2");

        // Act
        let document = parse_plan_document(&source).expect("valid plan");

        // Assert
        assert_eq!(document.title, "Using code here");
        assert!(document.sections[1].body.contains("### Sub heading"));
    }

    #[test]
    fn parse_plan_document_without_title_returns_missing_title() {
        // Arrange
        let source = build_plan("Just text", HEADER_LINES, 11);

        // Act
        let error = parse_plan_document(&source).expect_err("no title");

        // Assert
        assert_eq!(error, PlanDocumentError::MissingTitle);
    }

    #[test]
    fn parse_plan_document_with_title_after_section_returns_missing_title() {
        // Arrange
        let source = format!("## 1. Summary\n\n# Late title\n\n{HEADER_LINES}");

        // Act
        let error = parse_plan_document(&source).expect_err("late title");

        // Assert
        assert_eq!(error, PlanDocumentError::MissingTitle);
    }

    #[test]
    fn parse_plan_document_with_second_title_returns_multiple_titles() {
        // Arrange
        let source = format!("# One\n\n{HEADER_LINES}# Two\n");

        // Act
        let error = parse_plan_document(&source).expect_err("two titles");

        // Assert
        assert_eq!(error, PlanDocumentError::MultipleTitles { line: 6 });
    }

    #[test]
    fn parse_plan_document_without_category_line_returns_missing_header_line() {
        // Arrange
        let source = build_plan("# T", "> **Standards:** CWE-1\n\n", 11);

        // Act
        let error = parse_plan_document(&source).expect_err("no category");

        // Assert
        assert_eq!(
            error,
            PlanDocumentError::MissingHeaderLine { field: "Category" }
        );
    }

    #[test]
    fn parse_plan_document_without_standards_line_returns_missing_header_line() {
        // Arrange
        let header = "> **Category:** Web · **Part:** P · **Severity:** Low · **Related:**\n\n";
        let source = build_plan("# T", header, 11);

        // Act
        let error = parse_plan_document(&source).expect_err("no standards");

        // Assert
        assert_eq!(
            error,
            PlanDocumentError::MissingHeaderLine { field: "Standards" }
        );
    }

    #[test]
    fn parse_plan_document_without_part_field_returns_missing_header_field() {
        // Arrange
        let header = "> **Category:** Web\n> **Standards:** x\n\n";
        let source = build_plan("# T", header, 11);

        // Act
        let error = parse_plan_document(&source).expect_err("no part");

        // Assert
        assert_eq!(
            error,
            PlanDocumentError::MissingHeaderField { field: "Part" }
        );
    }

    #[test]
    fn parse_plan_document_without_severity_field_returns_missing_header_field() {
        // Arrange
        let header = "> **Category:** Web · **Part:** P\n> **Standards:** x\n\n";
        let source = build_plan("# T", header, 11);

        // Act
        let error = parse_plan_document(&source).expect_err("no severity");

        // Assert
        assert_eq!(
            error,
            PlanDocumentError::MissingHeaderField { field: "Severity" }
        );
    }

    #[test]
    fn parse_plan_document_without_related_field_returns_missing_header_field() {
        // Arrange
        let header =
            "> **Category:** Web · **Part:** P · **Severity:** Low\n> **Standards:** x\n\n";
        let source = build_plan("# T", header, 11);

        // Act
        let error = parse_plan_document(&source).expect_err("no related");

        // Assert
        assert_eq!(
            error,
            PlanDocumentError::MissingHeaderField { field: "Related" }
        );
    }

    #[test]
    fn parse_plan_document_with_wrong_section_title_returns_unexpected_section() {
        // Arrange
        let source = build_plan("# T", HEADER_LINES, 11).replace("Threat model", "Threats");

        // Act
        let error = parse_plan_document(&source).expect_err("wrong title");

        // Assert
        assert_eq!(
            error,
            PlanDocumentError::UnexpectedSection {
                position: 4,
                found: "4. Threats".to_owned()
            }
        );
    }

    #[test]
    fn parse_plan_document_with_twelfth_section_returns_unexpected_section() {
        // Arrange
        let mut source = build_plan("# T", HEADER_LINES, 11);
        source.push_str("## 12. Extra\n");

        // Act
        let error = parse_plan_document(&source).expect_err("extra section");

        // Assert
        assert_eq!(
            error,
            PlanDocumentError::UnexpectedSection {
                position: 12,
                found: "12. Extra".to_owned()
            }
        );
    }

    #[test]
    fn parse_plan_document_with_ten_sections_returns_missing_sections() {
        // Arrange
        let source = build_plan("# T", HEADER_LINES, 10);

        // Act
        let error = parse_plan_document(&source).expect_err("missing section");

        // Assert
        assert_eq!(error, PlanDocumentError::MissingSections { found: 10 });
    }

    #[test]
    fn parse_plan_document_with_no_sections_returns_missing_sections() {
        // Arrange
        let source = format!("# T\n\n{HEADER_LINES}");

        // Act
        let error = parse_plan_document(&source).expect_err("no sections");

        // Assert
        assert_eq!(error, PlanDocumentError::MissingSections { found: 0 });
    }

    #[test]
    fn scan_links_with_unclosed_syntax_stops_without_links() {
        // Arrange
        let values = ["[text only", "[text](no close", "plain"];

        // Act
        let counts: Vec<usize> = values.iter().map(|value| scan_links(value).len()).collect();

        // Assert
        assert_eq!(counts, [0, 0, 0]);
    }

    #[test]
    fn line_of_with_offset_past_end_counts_from_empty_prefix() {
        // Arrange
        let source = "a\nb";

        // Act
        let line = line_of(source, 100);

        // Assert
        assert_eq!(line, 1);
    }

    #[test]
    fn error_display_with_context_mentions_fields() {
        // Arrange
        let error = PlanDocumentError::MultipleTitles { line: 9 };

        // Act
        let message = error.to_string();

        // Assert
        assert!(message.contains("line 9"));
    }

    #[test]
    fn parse_plan_document_with_prompt_injection_plan_reads_real_shape() {
        // Arrange
        let source = PROMPT_INJECTION;

        // Act
        let document = parse_plan_document(source).expect("real plan");
        let rows = parse_controls_table(&document.sections[4].body).expect("controls");

        // Assert
        assert_eq!(document.title, "Direct prompt injection");
        assert_eq!(document.header.category_name, "AI, ML & LLM systems");
        assert_eq!(document.header.severity_label, "High");
        assert_eq!(document.header.related_links.len(), 5);
        assert_eq!(document.sections.len(), 11);
        assert_eq!(rows.len(), 10);
    }

    #[test]
    fn parse_plan_document_with_hash_extension_plan_keeps_pipes_in_control() {
        // Arrange
        let document = parse_plan_document(HASH_EXTENSION).expect("real plan");

        // Act
        let rows = parse_controls_table(&document.sections[4].body).expect("controls");

        // Assert
        assert!(rows.iter().any(|row| row.control
            == "Replace `H(key || data)` with HMAC-SHA-256 or stronger"
            && row.control_type == "Prevent"
            && row.priority == "P1"));
    }

    #[test]
    fn parse_plan_document_with_race_condition_plan_restores_escaped_pipe() {
        // Arrange
        let document = parse_plan_document(RACE_CONDITIONS).expect("real plan");

        // Act
        let rows = parse_controls_table(&document.sections[4].body).expect("controls");

        // Assert
        assert!(
            rows.iter()
                .any(|row| row.control.contains("`O_CREAT|O_EXCL`"))
        );
    }

    #[test]
    fn parse_plan_document_with_single_standard_plan_splits_one_entry() {
        // Arrange
        let document = parse_plan_document(HEAP_SPRAYING).expect("real plan");

        // Act
        let entries = split_standards_value(&document.header.standards_value);

        // Assert
        assert_eq!(entries, ["MITRE ATT&CK T1203"]);
    }

    fn remove_char_range(text: &str, start: usize, length: usize) -> String {
        text.chars()
            .enumerate()
            .filter(|(index, _)| *index < start || *index >= start.saturating_add(length))
            .map(|(_, character)| character)
            .collect()
    }

    proptest! {
        #[test]
        fn parse_plan_document_with_arbitrary_text_never_panics(source in "(?s).*") {
            // Arrange
            let text = source;

            // Act
            let result = parse_plan_document(&text);

            // Assert
            prop_assert!(result.is_ok() || result.is_err());
        }

        #[test]
        fn parse_plan_document_with_deleted_ranges_of_real_plan_never_panics(
            first_start in 0_usize..12_000,
            first_length in 0_usize..800,
            second_start in 0_usize..12_000,
            second_length in 0_usize..800,
        ) {
            // Arrange
            let once = remove_char_range(PROMPT_INJECTION, first_start, first_length);
            let mutated = remove_char_range(&once, second_start, second_length);

            // Act
            let result = parse_plan_document(&mutated);

            // Assert
            prop_assert!(result.is_ok() || result.is_err());
        }
    }
}
