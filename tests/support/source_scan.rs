//! Source-scan helpers shared by integration tests.
//!
//! Several ABI/regression tests assert on production source text. Modules that
//! have been split into child files (`src/detect.rs` + `src/detect/*.rs`,
//! `src/cloud_sync.rs` + `src/cloud_sync/*.rs` + `src/crypto.rs`, `src/loader.rs` +
//! `src/loader/*.rs`) must present the
//! same search space those tests were written against: the module root plus
//! every production child module, without inline test files.

use std::path::{Path, PathBuf};

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn is_test_only_file(path: &Path) -> bool {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| text.lines().next().map(str::to_owned))
        .is_some_and(|first| first.trim() == "#![cfg(test)]")
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Strip the trailing `#[cfg(test)] mod tests;` declaration a root module keeps
/// after its tests were extracted into a test-only child file. The original
/// inline file did not include the following test source in production scans.
fn strip_trailing_test_module_decl(mut text: String) -> String {
    if let Some(pos) = text.rfind("\n#[cfg(test)]\n") {
        let tail = &text[pos + 1..];
        let is_test_mod_decl = tail == "#[cfg(test)]\nmod tests;\n"
            || tail == "#[cfg(test)]\nmod tests;"
            || tail.starts_with("#[cfg(test)]\n#[path = ");
        if is_test_mod_decl {
            text.truncate(pos + 1);
        }
    }
    text
}

/// Concatenate the production source of a Rust module: the root file followed by
/// all non-test child modules under `src/<module-stem>/`. For `src/cloud_sync.rs`
/// the extracted Ed25519 boundary (`src/crypto.rs`) is included so scan tests see
/// helpers that used to live inline in `cloud_sync.rs`.
pub fn module_source(rel: &str) -> String {
    let root = manifest_dir();
    let path = root.join(rel);
    let mut out =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    out = strip_trailing_test_module_decl(out);

    if let (Some(stem), Some(parent)) = (path.file_stem().and_then(|s| s.to_str()), path.parent()) {
        let child_dir = parent.join(stem);
        if child_dir.is_dir() {
            let mut files = Vec::new();
            collect_rs_files(&child_dir, &mut files);
            files.sort();
            for file in files {
                if is_test_only_file(&file) {
                    continue;
                }
                let child = std::fs::read_to_string(&file)
                    .unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
                out.push('\n');
                out.push_str(&child);
            }
        }
    }

    if rel == "src/cloud_sync.rs" {
        let crypto = root.join("src/crypto.rs");
        if crypto.is_file() {
            let crypto_src = std::fs::read_to_string(&crypto)
                .unwrap_or_else(|e| panic!("read {}: {e}", crypto.display()));
            out.push('\n');
            out.push_str(&crypto_src);
        }
    }

    out
}
