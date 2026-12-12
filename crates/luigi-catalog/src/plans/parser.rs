//! Parses plan documents into plan models.
//!
//! [`parse_plan_markdown`] combines the structural parsers of this crate with the
//! plan model of `luigi-core`. It is pure: the markdown text is passed in and no
//! file is read.

use std::str::FromStr;

use luigi_core::{
    plans::{
        plan::{
            AttackPlan, CatalogPart, Control, ControlPriority, ControlTypes, PlanCategory,
            PlanModelError, PlanSectionSummary, StandardEntry, derive_control_ids,
        },
        severity::Severity,
    },
    primitives::{
        content_hash::ContentHash,
        ids::{IdParseError, PlanId},
    },
};
use thiserror::Error;

use crate::plans::{
    controls_table::{ControlsTableError, RawControlRow, parse_controls_table},
    document::{MarkdownLink, PlanDocument, PlanDocumentError, PlanSection, parse_plan_document},
    standards_line::split_standards_value,
};

/// Number of the section that holds the defensive controls table.
const CONTROLS_SECTION_NUMBER: u8 = 5;

/// Failures while turning a plan document into a plan model.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PlanParseError {
    /// The markdown structure is wrong.
    #[error("{plan_id}: {source}")]
    Document {
        /// Plan that failed.
        plan_id: String,
        /// Structural failure.
        source: PlanDocumentError,
    },
    /// The controls table is wrong.
    #[error("{plan_id}: {source}")]
    ControlsTable {
        /// Plan that failed.
        plan_id: String,
        /// Table failure.
        source: ControlsTableError,
    },
    /// A control type, priority or id is wrong.
    #[error("{plan_id}: {source}")]
    Model {
        /// Plan that failed.
        plan_id: String,
        /// Model failure.
        source: PlanModelError,
    },
    /// The severity label is unknown.
    #[error("{plan_id}: unknown severity {label:?}")]
    InvalidSeverity {
        /// Plan that failed.
        plan_id: String,
        /// Label that was found.
        label: String,
    },
    /// The part label is unknown.
    #[error("{plan_id}: unknown catalog part {label:?}")]
    InvalidPart {
        /// Plan that failed.
        plan_id: String,
        /// Label that was found.
        label: String,
    },
    /// A related link is not a relative plan link.
    #[error("{plan_id}: unsupported related link {target:?}")]
    InvalidRelatedLink {
        /// Plan that failed.
        plan_id: String,
        /// Link target that was found.
        target: String,
    },
    /// A related link names an invalid plan identifier.
    #[error("{plan_id}: related link {target:?} is not a plan id: {source}")]
    InvalidRelatedId {
        /// Plan that failed.
        plan_id: String,
        /// Link target that was found.
        target: String,
        /// Identifier failure.
        source: IdParseError,
    },
    /// The plan has no section 5.
    #[error("{plan_id}: the plan has no defensive controls section")]
    MissingControlsSection {
        /// Plan that failed.
        plan_id: String,
    },
}

/// Resolves a related link of `current` to a plan identifier.
///
/// Supported forms are `NN-slug.md` (same category) and
/// `../NN-category/NN-slug.md`. A `#fragment` is ignored.
///
/// # Errors
///
/// Returns [`PlanParseError::InvalidRelatedLink`] for absolute paths, URLs and any
/// other shape, and [`PlanParseError::InvalidRelatedId`] when the result is not a valid plan id.
///
/// # Examples
///
/// ```
/// use luigi_catalog::plans::parser::resolve_related_link;
/// use luigi_core::primitives::ids::PlanId;
///
/// let current = PlanId::new("21-ai-ml-llm/01-direct-prompt-injection")?;
/// let same = resolve_related_link(&current, "02-indirect-prompt-injection.md#intro")?;
/// assert_eq!(same.as_str(), "21-ai-ml-llm/02-indirect-prompt-injection");
/// let other = resolve_related_link(&current, "../08-web-application/14-broken-access-control.md")?;
/// assert_eq!(other.as_str(), "08-web-application/14-broken-access-control");
/// assert!(resolve_related_link(&current, "https://example.com/a.md").is_err());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn resolve_related_link(current: &PlanId, target: &str) -> Result<PlanId, PlanParseError> {
    let invalid = || PlanParseError::InvalidRelatedLink {
        plan_id: current.to_string(),
        target: target.to_owned(),
    };
    let path = target.split_once('#').map_or(target, |(before, _)| before);
    let candidate = match path.strip_prefix("../") {
        Some(rest) => {
            let (category, file) = rest.split_once('/').ok_or_else(invalid)?;
            (category.to_owned(), file)
        }
        None => (current.category_id().to_string(), path),
    };
    let (category, file) = candidate;
    let stem = file
        .strip_suffix(".md")
        .filter(|stem| !stem.is_empty() && !stem.contains(['/', '\\', ':']))
        .ok_or_else(invalid)?;
    PlanId::new(format!("{category}/{stem}")).map_err(|source| PlanParseError::InvalidRelatedId {
        plan_id: current.to_string(),
        target: target.to_owned(),
        source,
    })
}

/// Reads the rows of the defensive controls table (section 5).
fn controls_rows(
    plan_id: &PlanId,
    sections: &[PlanSection],
) -> Result<Vec<RawControlRow>, PlanParseError> {
    sections
        .iter()
        .find(|section| section.number == CONTROLS_SECTION_NUMBER)
        .ok_or_else(|| PlanParseError::MissingControlsSection {
            plan_id: plan_id.to_string(),
        })
        .and_then(|section| {
            parse_controls_table(&section.body).map_err(|source| PlanParseError::ControlsTable {
                plan_id: plan_id.to_string(),
                source,
            })
        })
}

/// Resolves all related links of a header.
fn resolve_related_ids(
    plan_id: &PlanId,
    links: &[MarkdownLink],
) -> Result<Vec<PlanId>, PlanParseError> {
    links
        .iter()
        .map(|link| resolve_related_link(plan_id, &link.target))
        .collect()
}

/// Builds the controls of a plan from raw table rows.
fn build_controls(
    plan_id: &PlanId,
    rows: &[RawControlRow],
) -> Result<Vec<Control>, PlanParseError> {
    let model_error = |source: PlanModelError| PlanParseError::Model {
        plan_id: plan_id.to_string(),
        source,
    };
    let descriptions: Vec<&str> = rows.iter().map(|row| row.control.as_str()).collect();
    derive_control_ids(&descriptions)
        .map_err(model_error)
        .and_then(|control_ids| {
            rows.iter()
                .zip(control_ids)
                .map(|(row, control_id)| {
                    Ok(Control {
                        control_id,
                        plan_id: plan_id.clone(),
                        layer: row.layer.clone(),
                        description: row.control.clone(),
                        control_types: ControlTypes::parse(&row.control_type)
                            .map_err(model_error)?,
                        priority: ControlPriority::from_str(&row.priority).map_err(model_error)?,
                    })
                })
                .collect()
        })
}

/// Maps a parsed document to a plan model.
fn build_plan(
    plan_id: &PlanId,
    source: &str,
    document: &PlanDocument,
) -> Result<AttackPlan, PlanParseError> {
    let header = &document.header;
    let part =
        CatalogPart::from_str(&header.part_label).map_err(|_| PlanParseError::InvalidPart {
            plan_id: plan_id.to_string(),
            label: header.part_label.clone(),
        })?;
    let severity = Severity::from_str(&header.severity_label).map_err(|_| {
        PlanParseError::InvalidSeverity {
            plan_id: plan_id.to_string(),
            label: header.severity_label.clone(),
        }
    })?;
    let related_plan_ids = resolve_related_ids(plan_id, &header.related_links)?;
    let standards = split_standards_value(&header.standards_value)
        .into_iter()
        .map(StandardEntry::from_text)
        .collect();
    let rows = controls_rows(plan_id, &document.sections)?;
    let controls = build_controls(plan_id, &rows)?;
    let sections = document
        .sections
        .iter()
        .map(|section| PlanSectionSummary {
            number: section.number,
            title: section.title.clone(),
            content_hash: ContentHash::of_text(&section.body),
        })
        .collect();
    Ok(AttackPlan {
        plan_id: plan_id.clone(),
        title: document.title.clone(),
        category: PlanCategory {
            category_id: plan_id.category_id(),
            name: header.category_name.clone(),
        },
        part,
        severity,
        related_plan_ids,
        standards,
        controls,
        sections,
        content_hash: ContentHash::of_text(source),
    })
}

/// Parses the markdown of one plan into an [`AttackPlan`].
///
/// # Errors
///
/// Returns [`PlanParseError`] with the plan id as context when the structure,
/// header values, related links or controls table are wrong.
///
/// # Examples
///
/// ```
/// use luigi_catalog::plans::document::CANONICAL_SECTION_TITLES;
/// use luigi_catalog::plans::parser::parse_plan_markdown;
/// use luigi_core::primitives::ids::PlanId;
///
/// let mut source = String::from("# Title\n\n> **Category:** Web \u{b7} **Part:** Part II \u{2014} Common \u{b7} **Severity:** High \u{b7} **Related:** \n> **Standards:** CWE-79\n\n");
/// for (index, title) in CANONICAL_SECTION_TITLES.iter().enumerate() {
///     source.push_str(&format!("## {}. {title}\n\n", index + 1));
///     if index == 4 {
///         source.push_str("| Layer | Control | Type | Priority |\n|---|---|---|---|\n| Input | Validate input | Prevent | P1 |\n\n");
///     } else {
///         source.push_str("Text\n\n");
///     }
/// }
/// let plan_id = PlanId::new("08-web/01-xss")?;
/// let plan = parse_plan_markdown(&plan_id, &source)?;
/// assert_eq!(plan.controls.len(), 1);
/// assert_eq!(plan.sections.len(), 11);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn parse_plan_markdown(plan_id: &PlanId, source: &str) -> Result<AttackPlan, PlanParseError> {
    let document = parse_plan_document(source).map_err(|source| PlanParseError::Document {
        plan_id: plan_id.to_string(),
        source,
    })?;
    build_plan(plan_id, source, &document)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::plans::document::CANONICAL_SECTION_TITLES;

    const REAL_PLAN: &str =
        include_str!("../../../../docs/attacks/21-ai-ml-llm/01-direct-prompt-injection.md");

    fn plan_id() -> PlanId {
        PlanId::new("08-web/01-xss").unwrap()
    }

    fn build_source(part: &str, severity: &str, related: &str, table: &str) -> String {
        let head = format!(
            "# Title\n\n> **Category:** Web \u{b7} **Part:** {part} \u{b7} **Severity:** {severity} \u{b7} **Related:** {related}\n> **Standards:** CWE-79 / CAPEC-63 \u{b7} OWASP A03\n\n"
        );
        let sections: Vec<String> = CANONICAL_SECTION_TITLES
            .iter()
            .zip(1_u32..)
            .map(|(title, number)| {
                let body = if number == 5 { table } else { "Text\n" };
                format!("## {number}. {title}\n\n{body}\n")
            })
            .collect();
        let sections = sections.concat();
        format!("{head}{sections}")
    }

    fn table_with(rows: &str) -> String {
        format!("| Layer | Control | Type | Priority |\n|---|---|---|---|\n{rows}\n")
    }

    fn valid_source() -> String {
        build_source(
            "Part II \u{2014} Common",
            "High",
            "[A](02-csrf.md), [B](../09-auth/03-session.md#top)",
            &table_with(
                "| Input | Validate input | Prevent | P1 |\n| Output | Validate input | Detect/Respond | P3 |\n",
            ),
        )
    }

    #[test]
    fn parse_plan_markdown_valid_plan_maps_all_fields() {
        // Arrange
        let source = valid_source();

        // Act
        let plan = parse_plan_markdown(&plan_id(), &source).unwrap();

        // Assert
        assert_eq!(plan.title, "Title");
        assert_eq!(plan.category.category_id.as_str(), "08-web");
        assert_eq!(plan.category.name, "Web");
        assert_eq!(plan.part, CatalogPart::Common);
        assert_eq!(plan.severity, Severity::High);
        assert_eq!(
            plan.related_plan_ids,
            [
                PlanId::new("08-web/02-csrf").unwrap(),
                PlanId::new("09-auth/03-session").unwrap()
            ]
        );
        assert_eq!(plan.standards.len(), 3);
        assert_eq!(plan.controls.len(), 2);
        assert_eq!(plan.controls[0].priority, ControlPriority::Priority1);
        assert_eq!(plan.controls[0].control_id.as_str(), "validate-input");
        assert_eq!(plan.controls[1].control_id.as_str(), "validate-input-2");
        assert_eq!(plan.sections.len(), 11);
        assert_eq!(plan.content_hash, ContentHash::of_text(&source));
    }

    #[test]
    fn parse_plan_markdown_real_plan_parses() {
        // Arrange
        let id = PlanId::new("21-ai-ml-llm/01-direct-prompt-injection").unwrap();

        // Act
        let plan = parse_plan_markdown(&id, REAL_PLAN).unwrap();

        // Assert
        assert!(plan.controls.len() > 1);
        assert_eq!(plan.related_plan_ids.len(), 5);
    }

    #[test]
    fn parse_plan_markdown_without_title_returns_document_error() {
        // Arrange
        let source = "no heading";

        // Act
        let error = parse_plan_markdown(&plan_id(), source).unwrap_err();

        // Assert
        assert!(matches!(error, PlanParseError::Document { .. }));
        assert!(error.to_string().starts_with("08-web/01-xss: "));
    }

    #[test]
    fn parse_plan_markdown_unknown_part_returns_invalid_part() {
        // Arrange
        let source = build_source(
            "Part IX",
            "High",
            "",
            &table_with("| A | B | Prevent | P1 |\n"),
        );

        // Act
        let error = parse_plan_markdown(&plan_id(), &source).unwrap_err();

        // Assert
        assert!(matches!(&error, PlanParseError::InvalidPart { label, .. } if label == "Part IX"));
        assert!(error.to_string().contains("Part IX"));
    }

    #[test]
    fn parse_plan_markdown_unknown_severity_returns_invalid_severity() {
        // Arrange
        let source = build_source(
            "Part II \u{2014} Common",
            "Urgent",
            "",
            &table_with("| A | B | Prevent | P1 |\n"),
        );

        // Act
        let error = parse_plan_markdown(&plan_id(), &source).unwrap_err();

        // Assert
        assert!(
            matches!(&error, PlanParseError::InvalidSeverity { label, .. } if label == "Urgent")
        );
    }

    #[test]
    fn parse_plan_markdown_bad_related_link_returns_invalid_related_link() {
        // Arrange
        let source = build_source(
            "Part II \u{2014} Common",
            "High",
            "[A](https://example.com/a.md)",
            &table_with("| A | B | Prevent | P1 |\n"),
        );

        // Act
        let error = parse_plan_markdown(&plan_id(), &source).unwrap_err();

        // Assert
        assert!(matches!(error, PlanParseError::InvalidRelatedLink { .. }));
    }

    #[test]
    fn parse_plan_markdown_missing_table_returns_controls_table_error() {
        // Arrange
        let source = build_source("Part II \u{2014} Common", "High", "", "No table here\n");

        // Act
        let error = parse_plan_markdown(&plan_id(), &source).unwrap_err();

        // Assert
        assert!(matches!(
            error,
            PlanParseError::ControlsTable {
                source: ControlsTableError::MissingTable,
                ..
            }
        ));
    }

    #[test]
    fn parse_plan_markdown_bad_control_type_returns_model_error() {
        // Arrange
        let source = build_source(
            "Part II \u{2014} Common",
            "High",
            "",
            &table_with("| A | B | Wish | P1 |\n"),
        );

        // Act
        let error = parse_plan_markdown(&plan_id(), &source).unwrap_err();

        // Assert
        assert!(matches!(
            error,
            PlanParseError::Model {
                source: PlanModelError::InvalidControlType { .. },
                ..
            }
        ));
    }

    #[test]
    fn parse_plan_markdown_bad_priority_returns_model_error() {
        // Arrange
        let source = build_source(
            "Part II \u{2014} Common",
            "High",
            "",
            &table_with("| A | B | Prevent | P9 |\n"),
        );

        // Act
        let error = parse_plan_markdown(&plan_id(), &source).unwrap_err();

        // Assert
        assert!(matches!(
            error,
            PlanParseError::Model {
                source: PlanModelError::InvalidPriority { .. },
                ..
            }
        ));
    }

    #[test]
    fn controls_rows_without_section_five_returns_error() {
        // Arrange
        let sections: Vec<PlanSection> = Vec::new();

        // Act
        let error = controls_rows(&plan_id(), &sections).unwrap_err();

        // Assert
        assert_eq!(
            error,
            PlanParseError::MissingControlsSection {
                plan_id: "08-web/01-xss".to_owned()
            }
        );
        assert!(error.to_string().contains("no defensive controls"));
    }

    #[test]
    fn resolve_related_link_supported_forms_resolve() {
        // Arrange
        let cases = [
            ("02-csrf.md", "08-web/02-csrf"),
            ("02-csrf.md#frag", "08-web/02-csrf"),
            ("../09-auth/03-session.md", "09-auth/03-session"),
            ("../08-web/02-csrf.md#x", "08-web/02-csrf"),
        ];

        for (target, expected) in cases {
            // Act
            let resolved = resolve_related_link(&plan_id(), target).unwrap();

            // Assert
            assert_eq!(resolved.as_str(), expected);
        }
    }

    #[test]
    fn resolve_related_link_unsupported_forms_are_rejected() {
        // Arrange
        let targets = [
            "",
            "02-csrf",
            ".md",
            "/abs/02-csrf.md",
            "https://example.com/02-csrf.md",
            "../02-csrf.md",
            "../../a/b/02-csrf.md",
            "../09-auth/sub/03-session.md",
            "sub/02-csrf.md",
            "../09-auth/.md",
            "C:02-csrf.md",
        ];

        for target in targets {
            // Act
            let error = resolve_related_link(&plan_id(), target).unwrap_err();

            // Assert
            assert!(
                matches!(
                    error,
                    PlanParseError::InvalidRelatedLink { .. }
                        | PlanParseError::InvalidRelatedId { .. }
                ),
                "target {target:?} gave {error:?}"
            );
        }
    }

    #[test]
    fn resolve_related_link_invalid_plan_id_returns_id_error() {
        // Arrange
        let target = "../x/y.md";

        // Act
        let error = resolve_related_link(&plan_id(), target).unwrap_err();

        // Assert
        assert!(matches!(error, PlanParseError::InvalidRelatedId { .. }));
        assert!(error.to_string().contains("../x/y.md"));
    }

    fn delete_range(text: &str, start: usize, length: usize) -> String {
        let characters: Vec<char> = text.chars().collect();
        let begin = start.min(characters.len());
        let end = begin.saturating_add(length).min(characters.len());
        characters
            .iter()
            .take(begin)
            .chain(characters.iter().skip(end))
            .collect()
    }

    proptest! {
        #[test]
        fn parse_plan_markdown_arbitrary_text_never_panics(text in ".{0,400}") {
            let _ = parse_plan_markdown(&plan_id(), &text);
        }

        #[test]
        fn parse_plan_markdown_real_plan_with_deletions_never_panics(
            start in 0usize..9000,
            length in 0usize..400,
            second_start in 0usize..9000,
            second_length in 0usize..400,
        ) {
            let once = delete_range(REAL_PLAN, start, length);
            let twice = delete_range(&once, second_start, second_length);
            let _ = parse_plan_markdown(&plan_id(), &twice);
        }

        #[test]
        fn resolve_related_link_arbitrary_target_never_panics(target in ".{0,80}") {
            let _ = resolve_related_link(&plan_id(), &target);
        }
    }
}
