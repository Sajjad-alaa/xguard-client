//! Client self-integrity for posture checks.
//!
//! The release build embeds a SHA-256 manifest of the UI and CLI binaries in the service
//! (`build.rs`). The service, which runs privileged and outside the user's reach, compares the
//! installed binaries with it, and reports whether a debugger is attached to itself. A
//! development build has no manifest and reports "unknown".
//!
//! Hashes are cached by file size and modification time, so a scan every minute does not
//! re-read binaries that did not change.

use std::{
    collections::HashMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex},
    time::SystemTime,
};

use sha2::{Digest, Sha256};

/// `<sha256>  <file name>` lines; empty in development builds.
const MANIFEST: &str = include_str!(concat!(env!("OUT_DIR"), "/client-manifest.txt"));

/// Largest binary hashed.
const MAX_BINARY: u64 = 512 * 1024 * 1024;

/// The manifest entries: file name and expected hash.
#[must_use]
pub fn parse_manifest(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let (hash, name) = line.trim().split_once(char::is_whitespace)?;
            Some((name.trim().to_owned(), hash.to_ascii_lowercase()))
        })
        .collect()
}

/// Where the UI and CLI are installed: next to the service first, then the platform's
/// install folders.
fn search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
    {
        dirs.push(dir);
    }
    #[cfg(target_os = "linux")]
    dirs.extend(["/usr/bin", "/usr/local/bin"].map(PathBuf::from));
    #[cfg(target_os = "macos")]
    dirs.push(PathBuf::from("/Applications/XGuard.app/Contents/MacOS"));
    dirs
}

type CacheKey = (PathBuf, u64, Option<SystemTime>);
static HASH_CACHE: LazyLock<Mutex<HashMap<CacheKey, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn sha256_file(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_BINARY {
        return None;
    }
    let key = (path.to_path_buf(), meta.len(), meta.modified().ok());
    if let Some(hash) = HASH_CACHE.lock().ok()?.get(&key) {
        return Some(hash.clone());
    }
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let hash: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if let Ok(mut cache) = HASH_CACHE.lock() {
        if cache.len() > 64 {
            cache.clear();
        }
        cache.insert(key, hash.clone());
    }
    Some(hash)
}

/// Checks `manifest` against the files found in `dirs`: `None` without a manifest, otherwise
/// whether every entry matches and the names that are missing or differ.
#[must_use]
pub fn verify(manifest: &[(String, String)], dirs: &[PathBuf]) -> (Option<bool>, Vec<String>) {
    if manifest.is_empty() {
        return (None, Vec::new());
    }
    let mut mismatched = Vec::new();
    for (name, expected) in manifest {
        let found = dirs
            .iter()
            .map(|dir| dir.join(name))
            .find(|path| path.is_file());
        let ok = found
            .and_then(|path| sha256_file(&path))
            .is_some_and(|hash| hash == *expected);
        if !ok {
            mismatched.push(name.clone());
        }
    }
    (Some(mismatched.is_empty()), mismatched)
}

/// Verifies the installed client against the embedded manifest.
#[must_use]
pub fn verify_installed() -> (Option<bool>, Vec<String>) {
    verify(&parse_manifest(MANIFEST), &search_dirs())
}

/// Whether a debugger is attached to the service.
#[must_use]
pub fn service_traced() -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        let status = fs::read_to_string("/proc/self/status").ok()?;
        status.lines().find_map(|line| {
            let pid: u32 = line.strip_prefix("TracerPid:")?.trim().parse().ok()?;
            Some(pid != 0)
        })
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentProcess() -> isize;
            fn CheckRemoteDebuggerPresent(process: isize, present: *mut i32) -> i32;
            fn IsDebuggerPresent() -> i32;
        }
        let mut present = 0;
        // SAFETY: plain Win32 calls on the pseudo handle of this process.
        unsafe {
            if IsDebuggerPresent() != 0 {
                return Some(true);
            }
            (CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut present) != 0)
                .then_some(present != 0)
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_is_checked_against_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("xguard-client"), b"ui binary").unwrap();
        fs::write(dir.path().join("dg"), b"cli binary").unwrap();
        let hash = |data: &[u8]| -> String {
            Sha256::digest(data)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        let manifest = parse_manifest(&format!(
            "{}  xguard-client\n{}  dg\n",
            hash(b"ui binary"),
            hash(b"cli binary")
        ));
        let dirs = vec![PathBuf::from("/nonexistent"), dir.path().to_path_buf()];
        assert_eq!(verify(&manifest, &dirs), (Some(true), Vec::new()));

        // A modified binary (different size, so the cache sees a new key).
        fs::write(dir.path().join("dg"), b"patched cli binary").unwrap();
        assert_eq!(
            verify(&manifest, &dirs),
            (Some(false), vec!["dg".to_string()])
        );
        // A missing binary.
        fs::remove_file(dir.path().join("xguard-client")).unwrap();
        assert_eq!(
            verify(&manifest, &dirs).1,
            ["xguard-client".to_string(), "dg".to_string()]
        );
        // No manifest (development build): unknown.
        assert_eq!(verify(&[], &dirs), (None, Vec::new()));
    }

    #[test]
    fn development_builds_have_no_manifest() {
        // The tests are built without XGUARD_CLIENT_MANIFEST.
        assert_eq!(verify_installed(), (None, Vec::new()));
        #[cfg(target_os = "linux")]
        assert_eq!(service_traced(), Some(false));
    }
}
