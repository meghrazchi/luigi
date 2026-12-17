//! Attack plans and controls parsed from the catalog.
//!
//! These types are read-only data. The catalog crate builds them from the
//! markdown plans; this module also derives stable control identifiers from
//! control descriptions.

use std::{collections::HashSet, fmt, str::FromStr};

use serde::{Deserialize, Serialize};

use crate::{
    plans::{
        severity::Severity,
        standards::{
            AtlasTechniqueId, OwaspLlmCategory, StandardReference, extract_standard_references,
        },
    },
    primitives::{
        content_hash::ContentHash,
        ids::{CategoryId, ControlId, IdParseError, PlanId},
    },
};

/// Maximum length in bytes of a control slug before a duplicate suffix is added.
const MAX_SLUG_BYTES: usize = 48;

/// Slug used when a description has no ASCII letters or digits.
const FALLBACK_SLUG: &str = "control";

/// Error returned when plan data cannot be modelled.
///
/// # Examples
///
/// ```
/// use luigi_core::plans::plan::{ControlPriority, PlanModelError};
///
/// let error = "P9".parse::<ControlPriority>().unwrap_err();
/// assert!(matches!(error, PlanModelError::InvalidPriority { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanModelError {
    /// The catalog part label is not one of the three known labels.
    #[error("invalid catalog part {label:?}")]
    InvalidPart {
        /// The rejected label.
        label: String,
    },
    /// The control type label is not a combination of Prevent, Detect and Respond.
    #[error("invalid control type {label:?}")]
    InvalidControlType {
        /// The rejected label.
        label: String,
    },
    /// The priority label is not P1, P2 or P3.
    #[error("invalid control priority {label:?}")]
    InvalidPriority {
        /// The rejected label.
        label: String,
    },
    /// A derived control identifier was rejected.
    #[error("invalid control id: {source}")]
    InvalidControlId {
        /// The identifier error.
        #[from]
        source: IdParseError,
    },
}

/// The part of the catalog a plan belongs to.
///
/// # Examples
///
/// ```
/// use luigi_core::plans::plan::CatalogPart;
///
/// let part: CatalogPart = "Part II — Common".parse()?;
/// assert_eq!(part, CatalogPart::Common);
/// assert_eq!(part.to_string(), "Part II — Common");
/// # Ok::<(), luigi_core::plans::plan::PlanModelError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CatalogPart {
    /// Part I, low-level topics.
    LowLevel,
    /// Part II, common topics.
    Common,
    /// Part III, specialized domains.
    SpecializedDomains,
}

impl fmt::Display for CatalogPart {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::LowLevel => "Part I — Low-level",
            Self::Common => "Part II — Common",
            Self::SpecializedDomains => "Part III — Specialized domains",
        })
    }
}

impl FromStr for CatalogPart {
    type Err = PlanModelError;

    fn from_str(label: &str) -> Result<Self, Self::Err> {
        [Self::LowLevel, Self::Common, Self::SpecializedDomains]
            .into_iter()
            .find(|part| part.to_string() == label)
            .ok_or_else(|| PlanModelError::InvalidPart {
                label: label.to_owned(),
            })
    }
}

/// The category a plan belongs to.
///
/// # Examples
///
/// ```
/// use luigi_core::{primitives::ids::CategoryId, plans::plan::PlanCategory};
///
/// let category = PlanCategory {
///     category_id: CategoryId::new("21-ai-ml-llm")?,
///     name: "AI, ML and LLM".to_owned(),
/// };
/// assert_eq!(category.category_id.number(), 21);
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanCategory {
    /// Identifier of the category.
    pub category_id: CategoryId,
    /// Human-readable category name.
    pub name: String,
}

/// What a control does.
///
/// # Examples
///
/// ```
/// use luigi_core::plans::plan::ControlType;
///
/// assert!(ControlType::Prevent < ControlType::Detect);
/// assert_eq!("detect".parse::<ControlType>()?, ControlType::Detect);
/// # Ok::<(), luigi_core::plans::plan::PlanModelError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ControlType {
    /// Stops the attack.
    Prevent,
    /// Notices the attack.
    Detect,
    /// Reacts to the attack.
    Respond,
}

impl ControlType {
    /// Returns the canonical label.
    const fn label(self) -> &'static str {
        match self {
            Self::Prevent => "Prevent",
            Self::Detect => "Detect",
            Self::Respond => "Respond",
        }
    }
}

impl fmt::Display for ControlType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

impl FromStr for ControlType {
    type Err = PlanModelError;

    fn from_str(label: &str) -> Result<Self, Self::Err> {
        [Self::Prevent, Self::Detect, Self::Respond]
            .into_iter()
            .find(|candidate| candidate.label().eq_ignore_ascii_case(label.trim()))
            .ok_or_else(|| PlanModelError::InvalidControlType {
                label: label.to_owned(),
            })
    }
}

/// A non-empty, ordered set of control types such as `Prevent/Detect`.
///
/// Built by [`ControlTypes::parse`], so it holds at least one type. Types are
/// kept sorted and deduplicated, so the canonical order is Prevent, Detect,
/// Respond.
///
/// # Examples
///
/// ```
/// use luigi_core::plans::plan::{ControlType, ControlTypes};
///
/// let types = ControlTypes::parse("Detect / prevent")?;
/// assert!(types.contains(ControlType::Prevent));
/// assert_eq!(types.to_string(), "Prevent/Detect");
/// # Ok::<(), luigi_core::plans::plan::PlanModelError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ControlTypes(Vec<ControlType>);

impl ControlTypes {
    /// Parses a label such as `Prevent`, `Prevent/Detect` or `Respond / Prevent`.
    ///
    /// # Errors
    ///
    /// Returns [`PlanModelError::InvalidControlType`] when any part of the
    /// label is not a known control type.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::plans::plan::ControlTypes;
    ///
    /// assert!(ControlTypes::parse("Prevent/Respond").is_ok());
    /// assert!(ControlTypes::parse("Ignore").is_err());
    /// ```
    pub fn parse(label: &str) -> Result<Self, PlanModelError> {
        let mut types = label
            .split('/')
            .map(|part| {
                part.parse::<ControlType>()
                    .map_err(|_| PlanModelError::InvalidControlType {
                        label: label.to_owned(),
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        types.sort();
        types.dedup();
        Ok(Self(types))
    }

    /// Returns true when the set holds `control_type`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::plans::plan::{ControlType, ControlTypes};
    ///
    /// let types = ControlTypes::parse("Detect")?;
    /// assert!(types.contains(ControlType::Detect));
    /// assert!(!types.contains(ControlType::Respond));
    /// # Ok::<(), luigi_core::plans::plan::PlanModelError>(())
    /// ```
    #[must_use]
    pub fn contains(&self, control_type: ControlType) -> bool {
        self.0.contains(&control_type)
    }

    /// Iterates the types in canonical order.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::plans::plan::{ControlType, ControlTypes};
    ///
    /// let types = ControlTypes::parse("Respond/Prevent")?;
    /// let all: Vec<ControlType> = types.iter().collect();
    /// assert_eq!(all, vec![ControlType::Prevent, ControlType::Respond]);
    /// # Ok::<(), luigi_core::plans::plan::PlanModelError>(())
    /// ```
    pub fn iter(&self) -> impl Iterator<Item = ControlType> + '_ {
        self.0.iter().copied()
    }
}

impl fmt::Display for ControlTypes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let labels: Vec<&str> = self.0.iter().map(|item| item.label()).collect();
        formatter.write_str(&labels.join("/"))
    }
}

/// How urgent a control is. P1 is the highest priority (variant `Priority1`, because names need 3 characters).
///
/// # Examples
///
/// ```
/// use luigi_core::plans::plan::ControlPriority;
///
/// assert!(ControlPriority::Priority1 < ControlPriority::Priority3);
/// assert_eq!("P2".parse::<ControlPriority>()?.to_string(), "P2");
/// # Ok::<(), luigi_core::plans::plan::PlanModelError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ControlPriority {
    /// Highest priority.
    Priority1,
    /// Medium priority.
    Priority2,
    /// Lowest priority.
    Priority3,
}

impl fmt::Display for ControlPriority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Priority1 => "P1",
            Self::Priority2 => "P2",
            Self::Priority3 => "P3",
        })
    }
}

impl FromStr for ControlPriority {
    type Err = PlanModelError;

    fn from_str(label: &str) -> Result<Self, Self::Err> {
        [Self::Priority1, Self::Priority2, Self::Priority3]
            .into_iter()
            .find(|priority| priority.to_string() == label)
            .ok_or_else(|| PlanModelError::InvalidPriority {
                label: label.to_owned(),
            })
    }
}

/// One row of a plan's controls table.
///
/// # Examples
///
/// ```
/// use luigi_core::{
///     primitives::ids::{ControlId, PlanId},
///     plans::plan::{Control, ControlPriority, ControlTypes},
/// };
///
/// let control = Control {
///     control_id: ControlId::new("use-hmac")?,
///     plan_id: PlanId::new("15-cryptography-data/13-hash-length-extension")?,
///     layer: "Crypto".to_owned(),
///     description: "Use HMAC".to_owned(),
///     control_types: ControlTypes::parse("Prevent")?,
///     priority: ControlPriority::Priority1,
/// };
/// assert_eq!(control.priority, ControlPriority::Priority1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Control {
    /// Identifier derived from the description.
    pub control_id: ControlId,
    /// The plan this control belongs to.
    pub plan_id: PlanId,
    /// The layer the control works at.
    pub layer: String,
    /// What the control does.
    pub description: String,
    /// The control types.
    pub control_types: ControlTypes,
    /// The priority.
    pub priority: ControlPriority,
}

/// One entry of a plan's standards line with the references found in it.
///
/// # Examples
///
/// ```
/// use luigi_core::plans::plan::StandardEntry;
/// use luigi_core::plans::standards::StandardReference;
///
/// let entry = StandardEntry::from_text("CWE-79");
/// assert_eq!(entry.references, vec![StandardReference::Cwe(79)]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandardEntry {
    /// The entry text as written in the plan.
    pub text: String,
    /// References extracted from the text.
    pub references: Vec<StandardReference>,
}

impl StandardEntry {
    /// Builds an entry and extracts its references.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::plans::plan::StandardEntry;
    ///
    /// assert!(StandardEntry::from_text("PCI DSS").references.is_empty());
    /// ```
    #[must_use]
    pub fn from_text(text: impl Into<String>) -> Self {
        let text = text.into();
        let references = extract_standard_references(&text);
        Self { text, references }
    }
}

/// A short summary of one numbered section of a plan.
///
/// # Examples
///
/// ```
/// use luigi_core::{primitives::content_hash::ContentHash, plans::plan::PlanSectionSummary};
///
/// let section = PlanSectionSummary {
///     number: 1,
///     title: "Summary".to_owned(),
///     content_hash: ContentHash::of_text("body"),
/// };
/// assert_eq!(section.number, 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanSectionSummary {
    /// The section number.
    pub number: u8,
    /// The section title without its number.
    pub title: String,
    /// Hash of the section text.
    pub content_hash: ContentHash,
}

/// A parsed attack plan.
///
/// # Examples
///
/// ```
/// use luigi_core::{
///     primitives::content_hash::ContentHash,
///     primitives::ids::{CategoryId, PlanId},
///     plans::plan::{AttackPlan, CatalogPart, PlanCategory},
///     plans::severity::Severity,
/// };
///
/// let plan = AttackPlan {
///     plan_id: PlanId::new("01-recon/01-dns")?,
///     title: "DNS".to_owned(),
///     category: PlanCategory {
///         category_id: CategoryId::new("01-recon")?,
///         name: "Recon".to_owned(),
///     },
///     part: CatalogPart::LowLevel,
///     severity: Severity::High,
///     related_plan_ids: Vec::new(),
///     standards: Vec::new(),
///     controls: Vec::new(),
///     sections: Vec::new(),
///     content_hash: ContentHash::of_text("file"),
/// };
/// assert!(plan.owasp_llm_categories().is_empty());
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackPlan {
    /// Identifier of the plan.
    pub plan_id: PlanId,
    /// The plan title.
    pub title: String,
    /// The category of the plan.
    pub category: PlanCategory,
    /// The catalog part.
    pub part: CatalogPart,
    /// The severity of a failed control.
    pub severity: Severity,
    /// Plans related to this one.
    pub related_plan_ids: Vec<PlanId>,
    /// Standards entries.
    pub standards: Vec<StandardEntry>,
    /// The controls table.
    pub controls: Vec<Control>,
    /// Summaries of the numbered sections.
    pub sections: Vec<PlanSectionSummary>,
    /// Hash of the whole plan file.
    pub content_hash: ContentHash,
}

impl AttackPlan {
    /// Finds a control by identifier.
    ///
    /// # Examples
    ///
    /// ```
    /// # use luigi_core::{primitives::content_hash::ContentHash, primitives::ids::{CategoryId, ControlId, PlanId}, plans::plan::*, plans::severity::Severity};
    /// # let plan = AttackPlan {
    /// #     plan_id: PlanId::new("01-recon/01-dns")?,
    /// #     title: String::new(),
    /// #     category: PlanCategory { category_id: CategoryId::new("01-recon")?, name: String::new() },
    /// #     part: CatalogPart::LowLevel,
    /// #     severity: Severity::Low,
    /// #     related_plan_ids: vec![],
    /// #     standards: vec![],
    /// #     controls: vec![],
    /// #     sections: vec![],
    /// #     content_hash: ContentHash::of_text(""),
    /// # };
    /// assert!(plan.control(&ControlId::new("missing")?).is_none());
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn control(&self, control_id: &ControlId) -> Option<&Control> {
        self.controls
            .iter()
            .find(|control| &control.control_id == control_id)
    }

    /// Returns the OWASP LLM categories mentioned in the standards, without
    /// duplicates, in first-seen order.
    ///
    /// # Examples
    ///
    /// ```
    /// # use luigi_core::{primitives::content_hash::ContentHash, primitives::ids::{CategoryId, PlanId}, plans::plan::*, plans::severity::Severity};
    /// # let plan = AttackPlan {
    /// #     plan_id: PlanId::new("21-ai-ml-llm/01-x")?,
    /// #     title: String::new(),
    /// #     category: PlanCategory { category_id: CategoryId::new("21-ai-ml-llm")?, name: String::new() },
    /// #     part: CatalogPart::SpecializedDomains,
    /// #     severity: Severity::Low,
    /// #     related_plan_ids: vec![],
    /// #     standards: vec![StandardEntry::from_text("LLM01 / LLM01")],
    /// #     controls: vec![],
    /// #     sections: vec![],
    /// #     content_hash: ContentHash::of_text(""),
    /// # };
    /// assert_eq!(plan.owasp_llm_categories().len(), 1);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn owasp_llm_categories(&self) -> Vec<OwaspLlmCategory> {
        let mut found: Vec<OwaspLlmCategory> = Vec::new();
        for reference in self.standards.iter().flat_map(|entry| &entry.references) {
            if let StandardReference::OwaspLlm(category) = reference
                && !found.contains(category)
            {
                found.push(*category);
            }
        }
        found
    }

    /// Returns the MITRE ATLAS techniques mentioned in the standards, without
    /// duplicates, in first-seen order.
    ///
    /// # Examples
    ///
    /// ```
    /// # use luigi_core::{primitives::content_hash::ContentHash, primitives::ids::{CategoryId, PlanId}, plans::plan::*, plans::severity::Severity};
    /// # let plan = AttackPlan {
    /// #     plan_id: PlanId::new("21-ai-ml-llm/01-x")?,
    /// #     title: String::new(),
    /// #     category: PlanCategory { category_id: CategoryId::new("21-ai-ml-llm")?, name: String::new() },
    /// #     part: CatalogPart::SpecializedDomains,
    /// #     severity: Severity::Low,
    /// #     related_plan_ids: vec![],
    /// #     standards: vec![StandardEntry::from_text("MITRE ATLAS AML.T0051, AML.T0051")],
    /// #     controls: vec![],
    /// #     sections: vec![],
    /// #     content_hash: ContentHash::of_text(""),
    /// # };
    /// assert_eq!(plan.atlas_techniques().len(), 1);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn atlas_techniques(&self) -> Vec<AtlasTechniqueId> {
        let mut found: Vec<AtlasTechniqueId> = Vec::new();
        for reference in self.standards.iter().flat_map(|entry| &entry.references) {
            if let StandardReference::Atlas(technique) = reference
                && !found.contains(technique)
            {
                found.push(technique.clone());
            }
        }
        found
    }
}

/// Turns control text into a slug usable as a control identifier.
///
/// ASCII letters are lowercased and digits kept; every run of other
/// characters becomes one `-`; dashes at both ends are trimmed. The result is
/// cut to 48 bytes at the last `-` at or before byte 48 (a hard cut when there
/// is none). Empty results become `control`.
///
/// # Examples
///
/// ```
/// use luigi_core::plans::plan::slugify_control_text;
///
/// assert_eq!(slugify_control_text("Use `HMAC`!"), "use-hmac");
/// assert_eq!(slugify_control_text("???"), "control");
/// ```
#[must_use]
pub fn slugify_control_text(text: &str) -> String {
    let mut slug = String::new();
    let mut pending_dash = false;
    for character in text.chars() {
        let lower = character.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
            if pending_dash && !slug.is_empty() {
                slug.push('-');
            }
            pending_dash = false;
            slug.push(lower);
        } else {
            pending_dash = true;
        }
    }
    if slug.len() > MAX_SLUG_BYTES {
        let cut = slug
            .char_indices()
            .take(MAX_SLUG_BYTES.saturating_add(1))
            .filter(|(_, character)| *character == '-')
            .map(|(position, _)| position)
            .last()
            .unwrap_or(MAX_SLUG_BYTES);
        slug.truncate(cut);
        let trimmed = slug.trim_end_matches('-').len();
        slug.truncate(trimmed);
    }
    if slug.is_empty() {
        FALLBACK_SLUG.to_owned()
    } else {
        slug
    }
}

/// Validates a slug as a control identifier.
fn control_id_from_slug(slug: String) -> Result<ControlId, PlanModelError> {
    Ok(ControlId::new(slug)?)
}

/// Derives one control identifier per description, in order.
///
/// A repeated slug gets the suffix `-2`, `-3` and so on. Slugs are at most 48
/// bytes, so identifiers stay far below the 96-byte limit. All returned
/// identifiers are unique.
///
/// # Errors
///
/// Returns [`PlanModelError::InvalidControlId`] when an identifier is rejected.
///
/// # Examples
///
/// ```
/// use luigi_core::plans::plan::derive_control_ids;
///
/// let ids = derive_control_ids(&["Use HMAC", "use hmac"])?;
/// assert_eq!(ids[0].as_str(), "use-hmac");
/// assert_eq!(ids[1].as_str(), "use-hmac-2");
/// # Ok::<(), luigi_core::plans::plan::PlanModelError>(())
/// ```
pub fn derive_control_ids(descriptions: &[&str]) -> Result<Vec<ControlId>, PlanModelError> {
    let mut used: HashSet<String> = HashSet::new();
    let mut slugs = Vec::with_capacity(descriptions.len());
    for description in descriptions {
        let base = slugify_control_text(description);
        let mut candidate = base.clone();
        let mut counter: usize = 1;
        while used.contains(&candidate) {
            counter = counter.saturating_add(1);
            candidate = format!("{base}-{counter}");
        }
        used.insert(candidate.clone());
        slugs.push(candidate);
    }
    slugs.into_iter().map(control_id_from_slug).collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn sample_plan(standards: Vec<StandardEntry>, controls: Vec<Control>) -> AttackPlan {
        AttackPlan {
            plan_id: PlanId::new("21-ai-ml-llm/01-x").unwrap(),
            title: "Title".to_owned(),
            category: PlanCategory {
                category_id: CategoryId::new("21-ai-ml-llm").unwrap(),
                name: "AI".to_owned(),
            },
            part: CatalogPart::SpecializedDomains,
            severity: Severity::High,
            related_plan_ids: vec![PlanId::new("21-ai-ml-llm/02-y").unwrap()],
            standards,
            controls,
            sections: vec![PlanSectionSummary {
                number: 1,
                title: "Summary".to_owned(),
                content_hash: ContentHash::of_text("s"),
            }],
            content_hash: ContentHash::of_text("file"),
        }
    }

    fn sample_control(name: &str) -> Control {
        Control {
            control_id: ControlId::new(name).unwrap(),
            plan_id: PlanId::new("21-ai-ml-llm/01-x").unwrap(),
            layer: "Layer".to_owned(),
            description: name.to_owned(),
            control_types: ControlTypes::parse("Prevent/Detect").unwrap(),
            priority: ControlPriority::Priority2,
        }
    }

    #[test]
    fn catalog_part_from_str_known_labels_roundtrip() {
        // Arrange
        let labels = [
            ("Part I — Low-level", CatalogPart::LowLevel),
            ("Part II — Common", CatalogPart::Common),
            (
                "Part III — Specialized domains",
                CatalogPart::SpecializedDomains,
            ),
        ];

        for (label, expected) in labels {
            // Act
            let part: CatalogPart = label.parse().unwrap();

            // Assert
            assert_eq!(part, expected);
            assert_eq!(part.to_string(), label);
        }
    }

    #[test]
    fn catalog_part_from_str_unknown_label_is_rejected() {
        // Arrange
        let label = "Part IV";

        // Act
        let error = label.parse::<CatalogPart>().unwrap_err();

        // Assert
        assert_eq!(
            error,
            PlanModelError::InvalidPart {
                label: label.to_owned()
            }
        );
        assert!(error.to_string().contains("Part IV"));
    }

    #[test]
    fn control_types_parse_catalog_labels_give_canonical_display() {
        // Arrange
        let cases = [
            ("Prevent", "Prevent"),
            ("Prevent/Detect", "Prevent/Detect"),
            ("Prevent / Detect", "Prevent/Detect"),
            ("Detect/Prevent", "Prevent/Detect"),
            ("Detect/Respond", "Detect/Respond"),
            ("Prevent/Respond", "Prevent/Respond"),
            ("Respond/Prevent", "Prevent/Respond"),
            ("detect", "Detect"),
            ("PREVENT/prevent", "Prevent"),
        ];

        for (label, expected) in cases {
            // Act
            let types = ControlTypes::parse(label).unwrap();

            // Assert
            assert_eq!(types.to_string(), expected);
        }
    }

    #[test]
    fn control_types_contains_and_iter_reflect_members() {
        // Arrange
        let types = ControlTypes::parse("Respond/Prevent").unwrap();

        // Act
        let members: Vec<ControlType> = types.iter().collect();

        // Assert
        assert_eq!(members, vec![ControlType::Prevent, ControlType::Respond]);
        assert!(types.contains(ControlType::Respond));
        assert!(!types.contains(ControlType::Detect));
    }

    #[test]
    fn control_types_parse_invalid_or_empty_is_rejected() {
        for label in ["", "Ignore", "Prevent/", "Prevent/Nope"] {
            // Act
            let error = ControlTypes::parse(label).unwrap_err();

            // Assert
            assert_eq!(
                error,
                PlanModelError::InvalidControlType {
                    label: label.to_owned()
                }
            );
        }
        assert!("x".parse::<ControlType>().is_err());
        assert_eq!(ControlType::Detect.to_string(), "Detect");
    }

    #[test]
    fn control_priority_from_str_known_and_unknown() {
        // Arrange
        let known = [
            ControlPriority::Priority1,
            ControlPriority::Priority2,
            ControlPriority::Priority3,
        ];

        for priority in known {
            // Act
            let parsed: ControlPriority = priority.to_string().parse().unwrap();

            // Assert
            assert_eq!(parsed, priority);
        }
        assert!(ControlPriority::Priority1 < ControlPriority::Priority2);
        let error = "P4".parse::<ControlPriority>().unwrap_err();
        assert_eq!(
            error,
            PlanModelError::InvalidPriority {
                label: "P4".to_owned()
            }
        );
        assert!(error.to_string().contains("P4"));
    }

    #[test]
    fn standard_entry_from_text_extracts_references() {
        // Arrange
        let text = "CWE-79 / LLM01";

        // Act
        let entry = StandardEntry::from_text(text);

        // Assert
        assert_eq!(entry.text, text);
        assert_eq!(entry.references.len(), 2);
    }

    #[test]
    fn attack_plan_control_lookup_finds_and_misses() {
        // Arrange
        let plan = sample_plan(
            vec![],
            vec![sample_control("first"), sample_control("second")],
        );

        // Act
        let found = plan.control(&ControlId::new("second").unwrap());
        let missing = plan.control(&ControlId::new("third").unwrap());

        // Assert
        assert_eq!(found.unwrap().description, "second");
        assert!(missing.is_none());
    }

    #[test]
    fn attack_plan_owasp_llm_categories_are_deduplicated() {
        // Arrange
        let plan = sample_plan(
            vec![
                StandardEntry::from_text("LLM01 / CWE-79"),
                StandardEntry::from_text("LLM02 · LLM01"),
            ],
            vec![],
        );

        // Act
        let categories = plan.owasp_llm_categories();

        // Assert
        assert_eq!(
            categories,
            vec![OwaspLlmCategory::Llm01, OwaspLlmCategory::Llm02]
        );
    }

    #[test]
    fn attack_plan_atlas_techniques_are_deduplicated_in_first_seen_order() {
        // Arrange
        let plan = sample_plan(
            vec![
                StandardEntry::from_text("MITRE ATLAS AML.T0054, AML.T0051.000 / LLM01"),
                StandardEntry::from_text("AML.T0051.000 / CWE-79"),
            ],
            vec![],
        );

        // Act
        let techniques = plan.atlas_techniques();

        // Assert
        assert_eq!(
            techniques,
            vec![
                AtlasTechniqueId::new("AML.T0054").unwrap(),
                AtlasTechniqueId::new("AML.T0051.000").unwrap(),
            ]
        );
    }

    #[test]
    fn attack_plan_serde_roundtrip_keeps_value() {
        // Arrange
        let plan = sample_plan(
            vec![StandardEntry::from_text("LLM01")],
            vec![sample_control("first")],
        );
        let category = plan.category.clone();

        // Act
        let json = serde_json::to_string(&plan).unwrap();
        let back: AttackPlan = serde_json::from_str(&json).unwrap();

        // Assert
        assert_eq!(back, plan);
        assert_eq!(back.category, category);
    }

    #[test]
    fn slugify_control_text_long_sentence_cuts_at_word_boundary() {
        // Arrange
        let text = "Enforce authz, data scoping and tool permissions outside the model";

        // Act
        let slug = slugify_control_text(text);

        // Assert
        assert_eq!(slug, "enforce-authz-data-scoping-and-tool-permissions");
        assert_eq!(slug.len(), 47);
    }

    #[test]
    fn slugify_control_text_code_span_and_symbols_collapse() {
        // Arrange
        let text = "Replace `H(key || data)` with HMAC-SHA-256 or stronger";

        // Act
        let slug = slugify_control_text(text);

        // Assert
        assert_eq!(slug, "replace-h-key-data-with-hmac-sha-256-or-stronger");
    }

    #[test]
    fn slugify_control_text_non_ascii_becomes_separator() {
        assert_eq!(
            slugify_control_text("Naïve Ünïcode ✓ ok"),
            "na-ve-n-code-ok"
        );
        assert_eq!(slugify_control_text("日本語"), "control");
        assert_eq!(slugify_control_text(""), "control");
        assert_eq!(slugify_control_text("--a--b--"), "a-b");
    }

    #[test]
    fn slugify_control_text_without_dash_is_hard_cut_at_48() {
        // Arrange
        let text = "a".repeat(80);

        // Act
        let slug = slugify_control_text(&text);

        // Assert
        assert_eq!(slug.len(), 48);
    }

    #[test]
    fn slugify_control_text_dash_at_byte_48_cuts_there() {
        // Arrange
        let text = format!("{} tail", "b".repeat(48));

        // Act
        let slug = slugify_control_text(&text);

        // Assert
        assert_eq!(slug, "b".repeat(48));
    }

    #[test]
    fn derive_control_ids_duplicates_get_numeric_suffixes() {
        // Arrange
        let descriptions = ["Use HMAC", "use hmac", "USE-HMAC!", "Other"];

        // Act
        let ids = derive_control_ids(&descriptions).unwrap();

        // Assert
        let texts: Vec<&str> = ids.iter().map(ControlId::as_str).collect();
        assert_eq!(texts, vec!["use-hmac", "use-hmac-2", "use-hmac-3", "other"]);
    }

    #[test]
    fn derive_control_ids_suffix_collision_with_real_slug_stays_unique() {
        // Arrange
        let descriptions = ["a", "a", "a 2"];

        // Act
        let ids = derive_control_ids(&descriptions).unwrap();

        // Assert
        let texts: Vec<&str> = ids.iter().map(ControlId::as_str).collect();
        assert_eq!(texts, vec!["a", "a-2", "a-2-2"]);
    }

    #[test]
    fn derive_control_ids_long_duplicates_respect_length_limit() {
        // Arrange
        let long = "word ".repeat(40);
        let descriptions = [long.as_str(), long.as_str()];

        // Act
        let ids = derive_control_ids(&descriptions).unwrap();

        // Assert
        assert!(ids.iter().all(|id| id.as_str().len() <= 96));
        assert_ne!(ids[0], ids[1]);
    }

    #[test]
    fn control_id_from_slug_invalid_slug_maps_to_plan_model_error() {
        // Arrange
        let slug = "-bad".to_owned();

        // Act
        let error = control_id_from_slug(slug).unwrap_err();

        // Assert
        assert!(matches!(error, PlanModelError::InvalidControlId { .. }));
        assert!(error.to_string().contains("invalid control id"));
    }

    proptest! {
        #[test]
        fn slugify_control_text_arbitrary_input_is_valid_control_id(text in any::<String>()) {
            let slug = slugify_control_text(&text);
            prop_assert!(ControlId::new(slug.clone()).is_ok());
            prop_assert!(slug.len() <= 48);
        }

        #[test]
        fn derive_control_ids_arbitrary_inputs_are_unique(
            descriptions in proptest::collection::vec("[a-c 2-]{0,6}", 0..12)
        ) {
            let refs: Vec<&str> = descriptions.iter().map(String::as_str).collect();
            let ids = derive_control_ids(&refs).unwrap();
            let unique: HashSet<&str> = ids.iter().map(ControlId::as_str).collect();
            prop_assert_eq!(ids.len(), refs.len());
            prop_assert_eq!(unique.len(), ids.len());
        }
    }
}
