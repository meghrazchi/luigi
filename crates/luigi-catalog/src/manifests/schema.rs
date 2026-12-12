//! JSON Schema export for the scenario manifest (ADR-0025).
//!
//! The schema is generated from the Rust types of `luigi-core`, so it cannot drift from the
//! parser. Writing it to a stable file is the job of the CLI in a later phase (ADR-0050).

use luigi_core::scenarios::manifest::ScenarioManifest;

/// Returns the JSON Schema of the scenario manifest.
///
/// # Examples
///
/// ```
/// use luigi_catalog::manifests::schema::scenario_manifest_json_schema;
///
/// let schema = scenario_manifest_json_schema();
/// assert_eq!(schema["additionalProperties"], false);
/// ```
#[must_use]
pub fn scenario_manifest_json_schema() -> serde_json::Value {
    schemars::schema_for!(ScenarioManifest).to_value()
}

/// Returns the JSON Schema as pretty-printed text that ends with a newline.
///
/// # Errors
///
/// Returns the `serde_json` error when the schema cannot be serialized.
///
/// # Examples
///
/// ```
/// use luigi_catalog::manifests::schema::scenario_manifest_json_schema_text;
///
/// let text = scenario_manifest_json_schema_text()?;
/// assert!(text.ends_with("}\n"));
/// # Ok::<(), serde_json::Error>(())
/// ```
pub fn scenario_manifest_json_schema_text() -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&scenario_manifest_json_schema()).map(|text| text + "\n")
}

#[cfg(test)]
mod tests {
    use super::{scenario_manifest_json_schema, scenario_manifest_json_schema_text};

    #[test]
    fn scenario_manifest_json_schema_matches_snapshot() {
        // Arrange / Act
        let schema = scenario_manifest_json_schema();

        // Assert
        insta::assert_json_snapshot!(schema);
    }

    #[test]
    fn scenario_manifest_json_schema_top_level_rejects_unknown_properties() {
        // Arrange / Act
        let schema = scenario_manifest_json_schema();

        // Assert
        assert_eq!(schema["additionalProperties"], false);
    }

    #[test]
    fn scenario_manifest_json_schema_requires_the_identity_and_review_fields() {
        // Arrange
        let schema = scenario_manifest_json_schema();

        // Act
        let required: Vec<&str> = schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect();

        // Assert
        for field in [
            "schema_version",
            "scenario_id",
            "plan_id",
            "plan_content_hash",
            "control_ids",
            "accuracy_review",
        ] {
            assert!(required.contains(&field), "{field} is not required");
        }
    }

    #[test]
    fn scenario_manifest_json_schema_live_impact_lists_the_three_classes() {
        // Arrange
        let schema = scenario_manifest_json_schema();

        // Act
        let text = serde_json::to_string(&schema["$defs"]["LiveImpact"]).unwrap();

        // Assert
        for class in ["read-only", "reversible", "sandbox-only"] {
            assert!(text.contains(class), "{class} is missing in {text}");
        }
    }

    #[test]
    fn scenario_manifest_json_schema_text_is_pretty_and_ends_with_newline() {
        // Arrange / Act
        let text = scenario_manifest_json_schema_text().unwrap();

        // Assert
        assert!(text.ends_with("}\n"));
        assert!(text.contains("\n  \"properties\""));
        let reparsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(reparsed, scenario_manifest_json_schema());
    }
}
