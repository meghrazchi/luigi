//! Builds the web UI's static export (`ui/out`) into the crate as a sorted table of
//! `include_bytes!` entries (ADR-0065). Without the folder the table is empty and the server
//! shows its "UI not built" page.
//!
//! Cargo reruns this script when a file under `ui/out` changes. When the folder is missing
//! there is nothing to watch: after the first UI build, `touch crates/luigi-api/build.rs` (or
//! `cargo clean -p luigi-api`) so the next build picks it up.

use std::{
    env,
    error::Error,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

/// The UI's static export, from this crate's folder.
const UI_OUT: &str = "../../ui/out";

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
            files.push((relative, path.canonicalize()?));
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let ui_out = manifest_dir.join(UI_OUT);
    let mut files = Vec::new();
    if ui_out.is_dir() {
        println!("cargo:rerun-if-changed={UI_OUT}");
        collect(&ui_out, &ui_out, &mut files)?;
    }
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
    table.push_str("];\n");
    fs::write(
        PathBuf::from(env::var("OUT_DIR")?).join("ui_files.rs"),
        table,
    )?;
    println!("cargo:rerun-if-changed=build.rs");
    Ok(())
}
