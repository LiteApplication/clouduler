//! Exposes the `clouduler` crate's version to [`crate::legacy`] so legacy
//! cleanups can be compiled out by release. Only that crate's version is read:
//! it is bumped in every release (see `release.sh`), the other crates are not.

use std::fs;

fn main() {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../clouduler/Cargo.toml");
    println!("cargo:rerun-if-changed={}", manifest.display());
    let text = fs::read_to_string(&manifest).expect("read crates/clouduler/Cargo.toml");
    let mut in_package = false;
    let mut version = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
        } else if in_package {
            if let Some(rest) = line.strip_prefix("version") {
                if let Some(v) = rest.trim_start().strip_prefix('=') {
                    version = Some(v.trim().trim_matches('"').to_string());
                    break;
                }
            }
        }
    }
    let version = version.expect("crates/clouduler/Cargo.toml has a literal [package] version");
    println!("cargo:rustc-env=CLOULUDER_CRATE_VERSION={version}");
}
