//! Embeds the client integrity manifest in the service.
//!
//! Release builds set `XGUARD_CLIENT_MANIFEST` to a file of `sha256sum` lines (`<64 hex>  <file
//! name>`) for the UI and CLI binaries, generated after those were built (see
//! `scripts/client-manifest.sh`). Without it (development builds) the manifest is empty and the
//! service reports the client's integrity as unknown.

use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=XGUARD_CLIENT_MANIFEST");
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("client-manifest.txt");
    let manifest = match env::var("XGUARD_CLIENT_MANIFEST") {
        Ok(path) if !path.is_empty() => {
            println!("cargo:rerun-if-changed={path}");
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|err| panic!("cannot read XGUARD_CLIENT_MANIFEST {path}: {err}"));
            let mut lines = Vec::new();
            for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                let (hash, name) = line
                    .split_once(char::is_whitespace)
                    .unwrap_or_else(|| panic!("bad manifest line: {line}"));
                let name = name.trim().trim_start_matches('*');
                let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
                assert!(
                    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
                    "bad manifest hash: {line}"
                );
                assert!(
                    !name.is_empty()
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
                    "bad manifest file name: {line}"
                );
                lines.push(format!("{}  {name}", hash.to_ascii_lowercase()));
            }
            assert!(!lines.is_empty(), "XGUARD_CLIENT_MANIFEST {path} is empty");
            lines.join("\n")
        }
        _ => String::new(),
    };
    fs::write(out, manifest).expect("write client manifest");
}
