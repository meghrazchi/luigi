//! Tests of the plain-text plan structure on built sources and on the real catalog.

use std::{fmt::Write as _, path::Path};

use proptest::prelude::*;

use super::*;
use crate::plans::document::CANONICAL_SECTION_TITLES;

const PROMPT_INJECTION: &str =
    include_str!("../../../../../docs/attacks/21-ai-ml-llm/01-direct-prompt-injection.md");

fn plan_id() -> PlanId {
    PlanId::new("21-ai-ml-llm/01-direct-prompt-injection").unwrap()
}

/// A plan whose first section is `body` and whose other sections hold one word.
fn plan_with_first_section(body: &str) -> String {
    let mut source = String::from(
        "# Title\n\n> **Category:** AI \u{b7} **Part:** Part III \u{b7} **Severity:** High \u{b7} \
         **Related:** \n> **Standards:** LLM01\n\n",
    );
    for (number, title) in (1_u8..).zip(CANONICAL_SECTION_TITLES) {
        let section_body = if number == 1 { body } else { "Body." };
        write!(source, "## {number}. {title}\n\n{section_body}\n\n").unwrap();
    }
    source
}

fn first_section(body: &str) -> Vec<TextBlock> {
    parse_plan_text(&plan_id(), &plan_with_first_section(body))
        .unwrap()
        .sections
        .remove(0)
        .blocks
}

fn plain(text: &str) -> TextSpan {
    TextSpan {
        text: text.to_owned(),
        strong: false,
        emphasis: false,
        code: false,
        link: None,
    }
}

fn texts(spans: &[TextSpan]) -> String {
    spans.iter().map(|span| span.text.as_str()).collect()
}

#[test]
fn parse_plan_text_when_a_paragraph_has_styles_and_links_keeps_them_as_spans() {
    // Act
    let blocks = first_section(
        "Plain **bold *both*** _italic_ `code` [plan](02-indirect-prompt-injection.md) \
         [web](https://genai.owasp.org/) [old](http://example.com/) [anchor](#summary) \
         ![a diagram](diagram.png)\nnext  \nline",
    );

    // Assert
    let [TextBlock::Paragraph { spans }] = blocks.as_slice() else {
        panic!("{blocks:?}");
    };
    assert_eq!(spans[0], plain("Plain "));
    assert_eq!(
        (spans[1].text.as_str(), spans[1].strong, spans[1].emphasis),
        ("bold ", true, false)
    );
    assert_eq!(
        (spans[2].text.as_str(), spans[2].strong, spans[2].emphasis),
        ("both", true, true)
    );
    let find = |text: &str| spans.iter().find(|span| span.text == text).unwrap();
    assert!(find("italic").emphasis);
    assert!(find("code").code);
    assert_eq!(
        find("plan").link,
        Some(TextLink::Plan {
            plan_id: PlanId::new("21-ai-ml-llm/02-indirect-prompt-injection").unwrap()
        })
    );
    assert_eq!(
        find("web").link,
        Some(TextLink::Web {
            url: "https://genai.owasp.org/".to_owned()
        })
    );
    assert_eq!(
        find("old").link,
        Some(TextLink::Web {
            url: "http://example.com/".to_owned()
        })
    );
    assert!(texts(spans).contains(" anchor a diagram next\nline"));
    assert_eq!(spans.last().unwrap().link, None);
}

#[test]
fn parse_plan_text_when_plain_lines_follow_each_other_joins_them_into_one_span() {
    // Act
    let blocks = first_section("one\ntwo");

    // Assert
    assert_eq!(
        blocks,
        vec![TextBlock::Paragraph {
            spans: vec![plain("one two")]
        }]
    );
}

#[test]
fn parse_plan_text_when_bold_text_ends_keeps_the_rest_plain() {
    // Act
    let blocks = first_section("**bold** rest");

    // Assert
    let strong = TextSpan {
        strong: true,
        ..plain("bold")
    };
    assert_eq!(
        blocks,
        vec![TextBlock::Paragraph {
            spans: vec![strong, plain(" rest")]
        }]
    );
}

#[test]
fn parse_plan_text_when_lists_are_tight_loose_ordered_and_nested_reads_their_items() {
    // Act
    let blocks =
        first_section("- one\n- two\n  - nested\n\n3. first\n\n4. second\n\n   more text\n");

    // Assert
    let [
        TextBlock::List {
            start: None,
            items: bullets,
        },
        TextBlock::List {
            start: Some(3),
            items: numbered,
        },
    ] = blocks.as_slice()
    else {
        panic!("{blocks:?}");
    };
    assert_eq!(
        bullets[0].blocks,
        [TextBlock::Paragraph {
            spans: vec![plain("one")]
        }]
    );
    assert!(matches!(
        bullets[1].blocks.as_slice(),
        [TextBlock::Paragraph { .. }, TextBlock::List { start: None, items }] if items.len() == 1
    ));
    assert_eq!(numbered.len(), 2);
    assert_eq!(numbered[1].blocks.len(), 2);
}

#[test]
fn parse_plan_text_when_a_table_is_given_reads_its_header_and_rows() {
    // Act
    let blocks = first_section("| Layer | Control |\n|---|---|\n| Input | **Limit** length |\n");

    // Assert
    let [TextBlock::Table { header, rows }] = blocks.as_slice() else {
        panic!("{blocks:?}");
    };
    assert_eq!(
        header
            .iter()
            .map(|cell| texts(&cell.spans))
            .collect::<Vec<_>>(),
        ["Layer", "Control"]
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(texts(&rows[0][1].spans), "Limit length");
    assert!(rows[0][1].spans[0].strong);
}

#[test]
fn parse_plan_text_when_code_quotes_rules_headings_and_html_are_given_keeps_them_plain() {
    // Act
    let blocks = first_section(
        "### Phase 1\n\n```mermaid\nflowchart LR\n  A --> B\n```\n\n```\nno language\n```\n\n    \
         indented\n\n> quoted **text**\n\n---\n\n<div>\n<b>not html</b>\n</div>\n\nAfter <br> it.",
    );

    // Assert
    assert_eq!(
        blocks[0],
        TextBlock::Heading {
            level: 3,
            spans: vec![plain("Phase 1")]
        }
    );
    assert_eq!(
        blocks[1],
        TextBlock::Code {
            language: Some("mermaid".to_owned()),
            text: "flowchart LR\n  A --> B\n".to_owned()
        }
    );
    assert_eq!(
        blocks[2],
        TextBlock::Code {
            language: None,
            text: "no language\n".to_owned()
        }
    );
    assert_eq!(
        blocks[3],
        TextBlock::Code {
            language: None,
            text: "indented\n".to_owned()
        }
    );
    assert!(matches!(&blocks[4], TextBlock::Quote { blocks } if blocks.len() == 1));
    assert_eq!(blocks[5], TextBlock::Rule);
    let TextBlock::Paragraph { spans } = &blocks[6] else {
        panic!("{blocks:?}");
    };
    assert_eq!(texts(spans), "<div>\n<b>not html</b>\n</div>\n");
    let TextBlock::Paragraph { spans } = &blocks[7] else {
        panic!("{blocks:?}");
    };
    assert_eq!(texts(spans), "After <br> it.");
}

#[test]
fn heading_number_when_each_level_is_given_names_its_number() {
    for (level, number) in [
        (HeadingLevel::H1, 1),
        (HeadingLevel::H2, 2),
        (HeadingLevel::H3, 3),
        (HeadingLevel::H4, 4),
        (HeadingLevel::H5, 5),
        (HeadingLevel::H6, 6),
    ] {
        assert_eq!(heading_number(level), number);
    }
}

#[test]
fn parse_plan_text_when_the_plan_is_real_has_every_section_and_its_controls_table() {
    // Act
    let text = parse_plan_text(&plan_id(), PROMPT_INJECTION).unwrap();

    // Assert
    assert_eq!(text.title, "Direct prompt injection");
    assert_eq!(
        text.sections
            .iter()
            .map(|section| section.title.as_str())
            .collect::<Vec<_>>(),
        CANONICAL_SECTION_TITLES
    );
    assert!(
        text.sections[4]
            .blocks
            .iter()
            .any(|block| matches!(block, TextBlock::Table { rows, .. } if rows.len() > 5))
    );
    let json = serde_json::to_string(&text).unwrap();
    assert!(!json.contains("<p>"));
    assert!(!json.contains("<strong>"));
}

#[test]
fn parse_plan_text_when_the_structure_is_wrong_names_the_plan() {
    // Act
    let failed = parse_plan_text(&plan_id(), "no title").unwrap_err();

    // Assert
    assert!(matches!(failed, PlanParseError::Document { .. }));
    assert!(failed.to_string().contains("01-direct-prompt-injection"));
}

#[test]
fn read_plan_text_when_the_file_is_real_missing_or_malformed_reads_or_names_it() {
    // Arrange
    let catalog = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/attacks");
    let folder = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(folder.path().join("21-ai-ml-llm")).unwrap();
    std::fs::write(
        folder
            .path()
            .join("21-ai-ml-llm/01-direct-prompt-injection.md"),
        "# Only a title\n",
    )
    .unwrap();

    // Act
    let real = read_plan_text(&catalog, &plan_id()).unwrap();
    let missing = read_plan_text(Path::new("/nonexistent-luigi-catalog"), &plan_id());
    let malformed = read_plan_text(folder.path(), &plan_id());

    // Assert
    assert_eq!(real.sections.len(), 11);
    assert!(matches!(
        missing,
        Err(CatalogLoadError::FileNotReadable { path, .. })
            if path.ends_with("21-ai-ml-llm/01-direct-prompt-injection.md")
    ));
    assert!(matches!(malformed, Err(CatalogLoadError::Plans(failures)) if failures.len() == 1));
}

#[test]
fn read_plan_text_when_every_catalog_plan_is_read_succeeds() {
    // Arrange
    let catalog = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/attacks");
    let plans = crate::plans::loader::load_catalog_from_directory(&catalog).unwrap();

    // Act and assert
    for plan in plans.iter() {
        let text = read_plan_text(&catalog, &plan.plan_id).unwrap();
        assert_eq!(text.sections.len(), 11, "{}", plan.plan_id);
    }
}

proptest! {
    #[test]
    fn section_blocks_when_the_body_is_any_markdown_returns_serializable_blocks(body in "[ -~\n]{0,200}") {
        let section = PlanSection { number: 1, title: "Summary".to_owned(), body };
        let blocks = section_blocks(&plan_id(), &section);
        let json = serde_json::to_string(&blocks).unwrap();
        prop_assert!(json.starts_with('['));
    }
}
