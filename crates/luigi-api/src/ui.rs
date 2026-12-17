//! The web UI: the static export in `ui/out`, built into the binary (ADR-0065).
//!
//! The folder is read when the crate is built (`build.rs`). Without it every page is a short "UI not built"
//! page that says how to build it; the API works either way.
//!
//! A path is served as the file, then as `<path>.html`, then as `<path>/index.html`; any other
//! page path gets `index.html`, so the UI's own router can show it. The pages carry the strict
//! headers of every answer: scripts, styles and connections only from this server, and never
//! in a frame. An HTML file with an entry in the UI build's `csp-manifest.json` gets that
//! policy, which also allows the file's inline scripts and style attributes by their hashes
//! (ADR-0064); any other page, and the "UI not built" page, gets the fixed policy. The pages need
//! no token; the UI asks the person for it and sends it as a bearer header on API requests.

use std::borrow::Cow;

use axum::{
    extract::Request,
    http::{HeaderValue, Method, StatusCode, header::CONTENT_TYPE},
    response::{IntoResponse, Response},
};

use crate::security::PagePolicy;

/// The tables `build.rs` writes from `ui/out`.
mod built {
    include!(concat!(env!("OUT_DIR"), "/ui_files.rs"));
}

/// How the server finds a UI file by its path.
pub type AssetLookup = fn(&str) -> Option<Cow<'static, [u8]>>;

/// How the server finds the Content-Security-Policy of a UI file by its path.
pub type PolicyLookup = fn(&str) -> Option<&'static str>;

/// The files of a UI and their policies.
#[derive(Clone, Copy, Debug)]
pub struct UiAssets {
    /// The file at a path.
    pub file: AssetLookup,
    /// The policy of the file at a path, from the UI build's `csp-manifest.json`.
    pub policy: PolicyLookup,
}

/// The UI built into this binary.
pub const BUILT_UI: UiAssets = UiAssets {
    file: built_ui_file,
    policy: built_ui_policy,
};

/// A table of files: (path, bytes), sorted by path.
pub type FileTable = &'static [(&'static str, &'static [u8])];

/// A table of policies: (path of an HTML file, Content-Security-Policy), sorted by path.
pub type PolicyTable = &'static [(&'static str, &'static str)];

/// The file at `path` in `files`.
#[must_use]
pub fn find_file(files: FileTable, path: &str) -> Option<Cow<'static, [u8]>> {
    files
        .binary_search_by_key(&path, |&(name, _)| name)
        .ok()
        .and_then(|index| files.get(index))
        .map(|&(_, bytes)| Cow::Borrowed(bytes))
}

/// A file of the UI built into this binary; with no UI built, none.
#[must_use]
pub fn built_ui_file(path: &str) -> Option<Cow<'static, [u8]>> {
    find_file(built::UI_FILES, path)
}

/// The policy of the file at `path` in `policies`.
#[must_use]
pub fn find_policy(policies: PolicyTable, path: &str) -> Option<&'static str> {
    policies
        .binary_search_by_key(&path, |&(name, _)| name)
        .ok()
        .and_then(|index| policies.get(index))
        .map(|&(_, policy)| policy)
}

/// The policy of a file of the UI built into this binary; with no UI built, or for a file the
/// manifest does not list, none.
#[must_use]
pub fn built_ui_policy(path: &str) -> Option<&'static str> {
    find_policy(built::UI_POLICIES, path)
}

/// The page shown when the UI was not built into this binary.
pub const UI_NOT_BUILT_PAGE: &str = "<!DOCTYPE html>\n<html lang=\"en\"><head><meta \
     charset=\"utf-8\"><title>Luigi: UI not built</title></head><body><main><h1>The Luigi web UI \
     is not built into this binary</h1><p>The API is running at <code>/api/v1</code>; its \
     description is at <code>/api/v1/openapi.json</code>.</p><p>To get the UI, build it \
     (<code>pnpm --dir ui build</code>, which writes <code>ui/out</code>), then rebuild Luigi \
     (<code>touch crates/luigi-api/build.rs</code>, then <code>cargo build --release -p \
     luigi-cli</code>) and start <code>luigi serve</code> \
     again.</p></main></body></html>\n";

/// The media type of a file name.
#[must_use]
pub fn content_type(path: &str) -> &'static str {
    let extension = path.rsplit_once('.').map_or("", |(_, extension)| extension);
    match extension.to_ascii_lowercase().as_str() {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// A file with its media type and, when `assets` has a safe one for it, its own policy.
fn file_response(assets: UiAssets, name: &str, bytes: Cow<'static, [u8]>) -> Response {
    let mut response = bytes.into_owned().into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type(name)));
    if let Some(page_policy) = (assets.policy)(name).and_then(PagePolicy::checked) {
        response.extensions_mut().insert(page_policy);
    }
    response
}

/// The answer to `method` on `path`, from the files of `assets`.
#[must_use]
pub fn ui_response(assets: UiAssets, method: &Method, path: &str) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let path = path.trim_start_matches('/');
    let candidates = [
        path.to_owned(),
        format!("{path}.html"),
        format!("{}/index.html", path.trim_end_matches('/')),
    ];
    if let Some((name, bytes)) = candidates
        .iter()
        .filter(|name| !name.is_empty() && !name.starts_with('/'))
        .find_map(|name| (assets.file)(name).map(|bytes| (name, bytes)))
    {
        return file_response(assets, name, bytes);
    }
    let is_page = !path.rsplit('/').next().unwrap_or_default().contains('.');
    match (assets.file)("index.html") {
        Some(index) if is_page => file_response(assets, "index.html", index),
        Some(_) => StatusCode::NOT_FOUND.into_response(),
        None => {
            let mut response = UI_NOT_BUILT_PAGE.into_response();
            response.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static(content_type("index.html")),
            );
            response
        }
    }
}

/// The fallback handler of every path outside `/api`, with the files of `assets`.
pub async fn serve_ui(assets: UiAssets, request: Request) -> Response {
    ui_response(assets, request.method(), request.uri().path())
}

#[cfg(test)]
mod tests;
