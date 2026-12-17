//! The `OpenAPI` document: the committed file matches the generated one, every route is in it
//! with its role, and every schema reference resolves.

use std::path::Path;

use luigi_api::{
    openapi::{document, document_text},
    routes::Route,
};
use serde_json::Value;

/// The committed document.
fn committed_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("openapi.json")
}

#[test]
fn committed_document_when_compared_matches_the_generated_one() {
    let committed = std::fs::read_to_string(committed_path()).unwrap();
    assert!(
        committed == document_text(),
        "crates/luigi-api/openapi.json is stale: run `cargo test -p luigi-api --test api -- \
         --ignored write_openapi_document` and commit the file"
    );
}

#[test]
#[ignore = "writes crates/luigi-api/openapi.json; run it after changing a route or a schema"]
fn write_openapi_document() {
    std::fs::write(committed_path(), document_text()).unwrap();
}

#[test]
fn document_when_built_has_every_route_with_its_role_and_operation() {
    let document = document();
    for route in Route::ALL {
        let method = route.method().as_str().to_ascii_lowercase();
        let operation = &document["paths"][route.path()][&method];
        assert_eq!(operation["operationId"], route.operation_id(), "{route:?}");
        assert_eq!(operation["x-required-role"], route.required_role().slug());
        assert!(operation["responses"]["401"].is_object());
    }
}

/// Every `$ref` in `value`.
fn references(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::Object(fields) => {
            for (key, field) in fields {
                match (key.as_str(), field) {
                    ("$ref", Value::String(reference)) => found.push(reference.clone()),
                    _ => references(field, found),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| references(item, found)),
        _ => {}
    }
}

#[test]
fn document_when_built_resolves_every_schema_reference() {
    let document = document();
    let mut found = Vec::new();
    references(document, &mut found);
    assert_ne!(found, Vec::<String>::new());
    for reference in found {
        let name = reference
            .strip_prefix("#/components/schemas/")
            .unwrap_or_else(|| panic!("unexpected reference {reference}"));
        assert!(
            document["components"]["schemas"][name].is_object()
                || document["components"]["schemas"][name].is_boolean(),
            "{reference} does not resolve"
        );
    }
}
