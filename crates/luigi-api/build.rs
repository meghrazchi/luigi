//! Builds the web UI's static export (`ui/out`) into the crate as a sorted table of
//! `include_bytes!` entries (ADR-0065), and the per-page Content-Security-Policy of
//! `ui/out/csp-manifest.json` (ADR-0064) as a second sorted table, so the server parses no JSON.
//! Without the folder both tables are empty and the server shows its "UI not built" page.
//!
//! Every manifest policy must pass the page-policy check of `src/security/policy.rs` (no
//! `'unsafe-inline'`, `'unsafe-eval'`, wildcard or other host in `script-src`, and so on); the
//! build fails on one that does not. The manifest itself is not served: the browser gets each
//! policy as a header and has no use for the file.
//!
//! Cargo reruns this script when a file under `ui/out` changes. When the folder is missing
//! there is nothing to watch: after the first UI build, `touch crates/luigi-api/build.rs` (or
//! `cargo clean -p luigi-api`) so the next build picks it up.

use std::{
    collections::BTreeMap,
    env,
    error::Error,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

/// The page-policy check the server also runs; it is public in the library and private here.
#[path = "src/security/policy.rs"]
#[allow(unreachable_pub)]
mod policy;

/// The UI's static export, from this crate's folder.
const UI_OUT: &str = "../../ui/out";

/// The file of `ui/out` that holds a Content-Security-Policy per HTML file.
const CSP_MANIFEST: &str = "csp-manifest.json";

/// Adds every file under `folder` to `files` as (path relative to `root`, absolute path).
fn collect(
    root: &Path,
    folder: &Path,
    files: &mut Vec<(String, PathBuf)>,
) -> Result<(), Box<dyn Error>> {
    for entry in fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            collect(root, &path, files)?;
        } else {
            let relative = path
                .strip_prefix(root)?
                .to_string_lossy()
                .replace('\\', "/");
            if relative != CSP_MANIFEST {
                files.push((relative, path.canonicalize()?));
            }
        }
    }
    Ok(())
}

/// The policies of `ui/out/csp-manifest.json` by file path relative to `ui/out` (the manifest
/// writes `/index.html`, the table `index.html`). Every policy is checked; none without a
/// manifest.
fn read_policies(ui_out: &Path) -> Result<BTreeMap<String, String>, Box<dyn Error>> {
    let manifest_path = ui_out.join(CSP_MANIFEST);
    if !manifest_path.is_file() {
        println!(
            "cargo:warning=ui/out has no {CSP_MANIFEST}; every UI page gets the fixed policy, \
             which blocks its inline scripts. Build the UI with `pnpm --dir ui build`."
        );
        return Ok(BTreeMap::new());
    }
    let manifest: BTreeMap<String, String> =
        serde_json::from_str(&fs::read_to_string(&manifest_path)?).map_err(|error| {
            format!(
                "ui/out/{CSP_MANIFEST} is not a JSON object of path to policy ({error}); \
                 rebuild the UI with `pnpm --dir ui build`"
            )
        })?;
    let mut policies = BTreeMap::new();
    for (path, page_policy) in manifest {
        if let Some(problem) = policy::policy_problem(&page_policy) {
            return Err(format!(
                "ui/out/{CSP_MANIFEST}: the Content-Security-Policy of {path} is not safe to \
                 send: {problem}. Fix ui/scripts/write-csp.mjs (or the page) and rebuild the UI \
                 with `pnpm --dir ui build`."
            )
            .into());
        }
        policies.insert(path.trim_start_matches('/').to_owned(), page_policy);
    }
    Ok(policies)
}

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let ui_out = manifest_dir.join(UI_OUT);
    let mut files = Vec::new();
    let policies = if ui_out.is_dir() {
        println!("cargo:rerun-if-changed={UI_OUT}");
        collect(&ui_out, &ui_out, &mut files)?;
        read_policies(&ui_out)?
    } else {
        BTreeMap::new()
    };
    files.sort();
    let mut table = String::from(
        "/// The files of `ui/out`, sorted by path, written by `build.rs`.\n\
         pub(super) static UI_FILES: &[(&str, &[u8])] = &[\n",
    );
    for (relative, absolute) in &files {
        writeln!(
            table,
            "    ({relative:?}, include_bytes!({:?})),",
            absolute.to_string_lossy()
        )?;
    }
    table.push_str(
        "];\n\n/// The Content-Security-Policy of each HTML file of `ui/out`, sorted by path, from \
         `csp-manifest.json`, written by `build.rs`.\n\
         pub(super) static UI_POLICIES: &[(&str, &str)] = &[\n",
    );
    for (relative, page_policy) in &policies {
        writeln!(table, "    ({relative:?}, {page_policy:?}),")?;
    }
    table.push_str("];\n");
    fs::write(
        PathBuf::from(env::var("OUT_DIR")?).join("ui_files.rs"),
        table,
    )?;
    println!("cargo:rerun-if-changed=build.rs");
    Ok(())
}
