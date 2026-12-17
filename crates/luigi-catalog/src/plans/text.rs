//! A plan's sections as structured plain text (ADR-0066 d).
//!
//! The plan Markdown is our own defensive content, but it is still never turned into HTML:
//! each section becomes typed blocks (headings, paragraphs, lists, tables, code and quotes)
//! whose text is plain. Links are kept only when they are web addresses or resolve to another
//! plan of the catalog; any other target is dropped and its text kept.

use std::{iter::Peekable, path::Path};

use luigi_core::primitives::ids::PlanId;
use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use schemars::JsonSchema;
use serde::Serialize;

use crate::plans::{
    document::{PlanSection, parse_plan_document},
    loader::{CatalogLoadError, PlanLoadFailure},
    parser::{PlanParseError, resolve_related_link},
};

/// A plan's title and its numbered sections, as plain text.
///
/// # Examples
///
/// See [`parse_plan_text`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PlanText {
    /// The plan's title.
    pub title: String,
    /// The 11 numbered sections, in order.
    pub sections: Vec<PlanTextSection>,
}

/// One numbered section of a plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct PlanTextSection {
    /// The section number, from 1 to 11.
    pub number: u8,
    /// The section title without its number, such as `Defensive controls`.
    pub title: String,
    /// The section's blocks, in order.
    pub blocks: Vec<TextBlock>,
}

/// One block of plain text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum TextBlock {
    /// A heading inside a section.
    Heading {
        /// Its level: 3 for `###` and so on (1 and 2 are the plan and section titles).
        level: u8,
        /// Its text.
        spans: Vec<TextSpan>,
    },
    /// A paragraph.
    Paragraph {
        /// Its text.
        spans: Vec<TextSpan>,
    },
    /// A bulleted or numbered list.
    List {
        /// The first number of a numbered list; `None` for a bulleted list.
        start: Option<u64>,
        /// The items, in order.
        items: Vec<ListItem>,
    },
    /// A table, such as the defensive controls.
    Table {
        /// The header cells.
        header: Vec<TableCell>,
        /// The body rows.
        rows: Vec<Vec<TableCell>>,
    },
    /// Preformatted text, such as a configuration example or a diagram's source, shown as is.
    Code {
        /// The language named after the fence, such as `mermaid`, if any.
        language: Option<String>,
        /// The text, unchanged.
        text: String,
    },
    /// A quotation.
    Quote {
        /// Its blocks.
        blocks: Vec<Self>,
    },
    /// A thematic break.
    Rule,
}

/// One item of a list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ListItem {
    /// The item's blocks: usually one paragraph, sometimes a nested list.
    pub blocks: Vec<TextBlock>,
}

/// One cell of a table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TableCell {
    /// Its text.
    pub spans: Vec<TextSpan>,
}

/// A run of plain text with one style.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TextSpan {
    /// The text, never markup.
    pub text: String,
    /// Bold.
    pub strong: bool,
    /// Italic.
    pub emphasis: bool,
    /// Inline code.
    pub code: bool,
    /// Where the text links to, if anywhere.
    pub link: Option<TextLink>,
}

/// A link target the UI may follow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum TextLink {
    /// An `http` or `https` address, such as a reference.
    Web {
        /// The address as written.
        url: String,
    },
    /// Another plan of the catalog.
    Plan {
        /// The plan.
        plan_id: PlanId,
    },
}

/// The current inline style while reading a paragraph.
#[derive(Default)]
struct InlineStyle {
    strong: u32,
    emphasis: u32,
    links: Vec<Option<TextLink>>,
}

impl InlineStyle {
    /// Appends `text` with the current style, joining it to the previous span when they match.
    fn push(&self, spans: &mut Vec<TextSpan>, text: &str, code: bool) {
        let span = TextSpan {
            text: text.to_owned(),
            strong: self.strong > 0,
            emphasis: self.emphasis > 0,
            code,
            link: self.links.last().cloned().flatten(),
        };
        match spans.last_mut() {
            Some(last)
                if (last.strong, last.emphasis, last.code, &last.link)
                    == (span.strong, span.emphasis, span.code, &span.link) =>
            {
                last.text.push_str(&span.text);
            }
            _ => spans.push(span),
        }
    }
}

/// Whether an event belongs inside a paragraph rather than starting or ending a block.
const fn is_inline(event: &Event<'_>) -> bool {
    matches!(
        event,
        Event::Text(_)
            | Event::Code(_)
            | Event::Html(_)
            | Event::InlineHtml(_)
            | Event::SoftBreak
            | Event::HardBreak
            | Event::Start(Tag::Strong | Tag::Emphasis | Tag::Link { .. } | Tag::Image { .. })
            | Event::End(TagEnd::Strong | TagEnd::Emphasis | TagEnd::Link | TagEnd::Image)
    )
}

/// The heading level as a number.
const fn heading_number(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

/// The link of a target: a web address, another plan, or nothing.
fn link_of(plan_id: &PlanId, target: &str) -> Option<TextLink> {
    if target.starts_with("https://") || target.starts_with("http://") {
        return Some(TextLink::Web {
            url: target.to_owned(),
        });
    }
    resolve_related_link(plan_id, target)
        .ok()
        .map(|linked| TextLink::Plan { plan_id: linked })
}

/// Reads the events of one section body into blocks.
struct BlockReader<'source, 'plan> {
    events: Peekable<Parser<'source>>,
    plan_id: &'plan PlanId,
}

impl BlockReader<'_, '_> {
    /// Reads blocks until the end of the enclosing container (consumed) or of the input.
    fn blocks(&mut self) -> Vec<TextBlock> {
        let mut blocks = Vec::new();
        loop {
            if self.events.peek().is_some_and(is_inline) {
                blocks.push(TextBlock::Paragraph {
                    spans: self.spans(),
                });
                continue;
            }
            match self.events.next() {
                Some(Event::Start(tag)) => self.start(tag, &mut blocks),
                Some(Event::Rule) => blocks.push(TextBlock::Rule),
                _ => return blocks,
            }
        }
    }

    /// Reads the block a start tag opens.
    fn start(&mut self, tag: Tag<'_>, blocks: &mut Vec<TextBlock>) {
        match tag {
            Tag::Paragraph => {
                let spans = self.spans();
                self.events.next();
                blocks.push(TextBlock::Paragraph { spans });
            }
            Tag::Heading { level, .. } => {
                let spans = self.spans();
                self.events.next();
                blocks.push(TextBlock::Heading {
                    level: heading_number(level),
                    spans,
                });
            }
            Tag::List(start) => blocks.push(TextBlock::List {
                start,
                items: self.items(),
            }),
            Tag::Table(_) => blocks.push(self.table()),
            Tag::CodeBlock(kind) => {
                let language = match kind {
                    CodeBlockKind::Fenced(info) => {
                        info.split_whitespace().next().map(str::to_owned)
                    }
                    CodeBlockKind::Indented => None,
                };
                blocks.push(TextBlock::Code {
                    language,
                    text: self.literal(),
                });
            }
            Tag::BlockQuote(_) => blocks.push(TextBlock::Quote {
                blocks: self.blocks(),
            }),
            // Any other container (an HTML block, for one) keeps its content as plain text.
            _ => blocks.extend(self.blocks()),
        }
    }

    /// Reads inline events into spans, up to the first event that is not inline (not consumed).
    fn spans(&mut self) -> Vec<TextSpan> {
        let mut spans = Vec::new();
        let mut style = InlineStyle::default();
        while let Some(event) = self.events.next_if(is_inline) {
            match event {
                Event::Code(text) => style.push(&mut spans, &text, true),
                Event::SoftBreak => style.push(&mut spans, " ", false),
                Event::HardBreak => style.push(&mut spans, "\n", false),
                Event::Start(Tag::Strong) => style.strong = style.strong.saturating_add(1),
                Event::End(TagEnd::Strong) => style.strong = style.strong.saturating_sub(1),
                Event::Start(Tag::Emphasis) => style.emphasis = style.emphasis.saturating_add(1),
                Event::End(TagEnd::Emphasis) => style.emphasis = style.emphasis.saturating_sub(1),
                Event::Start(Tag::Link { dest_url, .. }) => {
                    style.links.push(link_of(self.plan_id, &dest_url));
                }
                Event::End(TagEnd::Link) => {
                    style.links.pop();
                }
                Event::Text(text) | Event::Html(text) | Event::InlineHtml(text) => {
                    style.push(&mut spans, &text, false);
                }
                // An image keeps only its alternative text, which arrives as text events.
                _ => {}
            }
        }
        spans
    }

    /// Reads the items of a list, up to its end (consumed).
    fn items(&mut self) -> Vec<ListItem> {
        let mut items = Vec::new();
        while self.events.next() == Some(Event::Start(Tag::Item)) {
            items.push(ListItem {
                blocks: self.blocks(),
            });
        }
        items
    }

    /// Reads a table, up to its end (consumed).
    fn table(&mut self) -> TextBlock {
        let mut header = Vec::new();
        let mut rows = Vec::new();
        loop {
            match self.events.next() {
                Some(Event::Start(Tag::TableHead)) => header = self.cells(),
                Some(Event::Start(Tag::TableRow)) => rows.push(self.cells()),
                _ => return TextBlock::Table { header, rows },
            }
        }
    }

    /// Reads the cells of a table head or row, up to its end (consumed).
    fn cells(&mut self) -> Vec<TableCell> {
        let mut cells = Vec::new();
        while self.events.next() == Some(Event::Start(Tag::TableCell)) {
            cells.push(TableCell {
                spans: self.spans(),
            });
            self.events.next();
        }
        cells
    }

    /// Reads the text of a code or HTML block, up to its end (consumed).
    fn literal(&mut self) -> String {
        let mut text = String::new();
        while let Some(Event::Text(part)) = self.events.next() {
            text.push_str(&part);
        }
        text
    }
}

/// The blocks of one section body.
fn section_blocks(plan_id: &PlanId, section: &PlanSection) -> Vec<TextBlock> {
    BlockReader {
        events: Parser::new_ext(&section.body, Options::ENABLE_TABLES).peekable(),
        plan_id,
    }
    .blocks()
}

/// Parses a plan's Markdown into its title and sections as plain text.
///
/// # Errors
///
/// [`PlanParseError::Document`] when the plan does not have the title, header and 11 sections
/// every plan has.
///
/// # Examples
///
/// ```
/// use luigi_catalog::plans::{document::CANONICAL_SECTION_TITLES, text::{parse_plan_text, TextBlock}};
/// use luigi_core::primitives::ids::PlanId;
///
/// let mut source = String::from("# Title\n\n> **Category:** AI \u{b7} **Part:** Part III \u{b7} **Severity:** High \u{b7} **Related:** \n> **Standards:** LLM01\n\n");
/// for (index, title) in CANONICAL_SECTION_TITLES.iter().enumerate() {
///     source.push_str(&format!("## {}. {title}\n\n- **Keep** prompts free of secrets.\n\n", index + 1));
/// }
/// let text = parse_plan_text(&PlanId::new("21-ai-ml-llm/01-x")?, &source)?;
/// assert_eq!(text.sections.len(), 11);
/// assert!(matches!(text.sections[0].blocks[0], TextBlock::List { start: None, .. }));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn parse_plan_text(plan_id: &PlanId, source: &str) -> Result<PlanText, PlanParseError> {
    let document = parse_plan_document(source).map_err(|source| PlanParseError::Document {
        plan_id: plan_id.to_string(),
        source,
    })?;
    let sections = document
        .sections
        .iter()
        .map(|section| PlanTextSection {
            number: section.number,
            title: section.title.clone(),
            blocks: section_blocks(plan_id, section),
        })
        .collect();
    Ok(PlanText {
        title: document.title,
        sections,
    })
}

/// Reads one plan file below the catalog root and parses its text.
///
/// # Errors
///
/// [`CatalogLoadError::FileNotReadable`] when the file cannot be read, and
/// [`CatalogLoadError::Plans`] when it does not have the structure of a plan.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use luigi_catalog::plans::text::read_plan_text;
/// use luigi_core::primitives::ids::PlanId;
///
/// let missing = read_plan_text(Path::new("/nonexistent"), &PlanId::new("21-ai-ml-llm/01-x")?);
/// assert!(missing.is_err());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn read_plan_text(root: &Path, plan_id: &PlanId) -> Result<PlanText, CatalogLoadError> {
    let path = root.join(format!("{plan_id}.md"));
    let markdown =
        std::fs::read_to_string(&path).map_err(|source| CatalogLoadError::FileNotReadable {
            path: path.clone(),
            source,
        })?;
    parse_plan_text(plan_id, &markdown)
        .map_err(|source| CatalogLoadError::Plans(vec![PlanLoadFailure { path, source }]))
}

#[cfg(test)]
mod tests;
