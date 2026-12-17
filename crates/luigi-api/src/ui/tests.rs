use super::*;

#[test]
fn content_type_when_the_extension_is_known_names_its_media_type() {
    let cases = [
        ("index.html", "text/html; charset=utf-8"),
        ("app.JS", "text/javascript; charset=utf-8"),
        ("app.mjs", "text/javascript; charset=utf-8"),
        ("site.css", "text/css; charset=utf-8"),
        ("data.json", "application/json"),
        ("app.js.map", "application/json"),
        ("logo.svg", "image/svg+xml"),
        ("logo.png", "image/png"),
        ("favicon.ico", "image/x-icon"),
        ("font.woff2", "font/woff2"),
        ("robots.txt", "text/plain; charset=utf-8"),
        ("blob.bin", "application/octet-stream"),
        ("no-extension", "application/octet-stream"),
    ];
    for (name, expected) in cases {
        assert_eq!(content_type(name), expected, "{name}");
    }
}

/// Two files, sorted by path.
const FIXTURE: FileTable = &[
    ("app.js", b"let shown = 1;"),
    ("index.html", b"<!DOCTYPE html>"),
];

#[test]
fn find_file_when_the_path_is_listed_returns_its_bytes_and_otherwise_none() {
    assert_eq!(
        find_file(FIXTURE, "index.html").unwrap().as_ref(),
        b"<!DOCTYPE html>"
    );
    assert_eq!(
        find_file(FIXTURE, "app.js").unwrap().as_ref(),
        b"let shown = 1;"
    );
    assert!(find_file(FIXTURE, "missing.css").is_none());
}

#[test]
fn built_ui_file_when_the_ui_is_not_built_finds_nothing() {
    // The UI is not built in the repository's test runs; a built one is tested by the router.
    assert!(built_ui_file("no-such-file.txt").is_none());
    assert!(UI_NOT_BUILT_PAGE.contains("pnpm --dir ui build"));
}

/// Two policies, sorted by path.
const POLICY_FIXTURE: PolicyTable = &[
    ("index.html", "default-src 'none'"),
    ("runs/index.html", "default-src 'self'"),
];

#[test]
fn find_policy_when_the_path_is_listed_returns_its_policy_and_otherwise_none() {
    assert_eq!(
        find_policy(POLICY_FIXTURE, "index.html"),
        Some("default-src 'none'")
    );
    assert_eq!(
        find_policy(POLICY_FIXTURE, "runs/index.html"),
        Some("default-src 'self'")
    );
    assert_eq!(find_policy(POLICY_FIXTURE, "app.js"), None);
    assert_eq!(find_policy(&[], "index.html"), None);
}

#[test]
fn built_ui_policy_when_the_file_is_not_listed_finds_nothing() {
    // Holds with or without a built UI: the manifest lists HTML files only.
    assert_eq!(built_ui_policy("no-such-file.txt"), None);
    assert_eq!((BUILT_UI.policy)("no-such-file.txt"), None);
    assert!((BUILT_UI.file)("no-such-file.txt").is_none());
}
