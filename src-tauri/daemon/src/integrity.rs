//! Client self-integrity for posture checks.
//!
//! The release build embeds a SHA-256 manifest of the UI and CLI binaries in the service
//! (`build.rs`). The service, which runs privileged and outside the user's reach, compares the
//! installed binaries with it, and reports whether a debugger is attached to itself. A
//! development build has no manifest and reports "unknown".
//!
//! On Unix, hashes are cached by device, inode, size, modification and change time (`ctime`,
//! which a file's owner cannot set back), so a scan every minute does not
//! re-read binaries that did not change.
//!
//! Limits, stated plainly:
//! - [`verify_installed`] hashes the files found on disk (next to the service, then the
//!   install folders), not the processes that run. A user can run a modified copy from
//!   elsewhere while the installed files stay intact.
//! - So when the UI or CLI calls the service, the service also hashes the caller's running
//!   executable ([`sha256_of_running_exe`], from the socket's `SO_PEERCRED` pid through
//!   `/proc/<pid>/exe`, Linux only) and checks its debugger state. This catches a modified or
//!   foreign binary, not code injected into a genuine binary at run time (`LD_PRELOAD`,
//!   `ptrace` by the same user), and the pid is checked shortly after the connection was made.
//! - Windows: the caller's image must be an executable in the service's install folder and,
//!   in a release build, match the manifest (hashed on every check: Windows offers no change
//!   counter the file's writer cannot reset, so nothing is cached). macOS: not checked.

#[cfg(unix)]
use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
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

#[cfg(unix)]
type CacheKey = (PathBuf, u64, u64, u64, i64, i64, i64, i64);

#[cfg(unix)]
type CacheEntry = String;

#[cfg(unix)]
static HASH_CACHE: LazyLock<Mutex<HashMap<CacheKey, CacheEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn open_for_hash(path: &Path) -> Option<(fs::File, fs::Metadata)> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nix::libc::O_NONBLOCK);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_BINARY {
        return None;
    }
    Some((file, meta))
}

#[cfg(unix)]
fn unix_cache_key(path: PathBuf, meta: &fs::Metadata) -> CacheKey {
    use std::os::unix::fs::MetadataExt;
    (
        path,
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}

fn sha256_file(path: &Path) -> Option<String> {
    let (file, meta) = open_for_hash(path)?;
    #[cfg(unix)]
    {
        let key = unix_cache_key(path.to_path_buf(), &meta);
        if let Some(hash) = HASH_CACHE.lock().ok()?.get(&key) {
            return Some(hash.clone());
        }
        let hash = hash_reader(file)?;
        if let Ok(mut cache) = HASH_CACHE.lock() {
            if cache.len() > 64 {
                cache.clear();
            }
            cache.insert(key, hash.clone());
        }
        Some(hash)
    }
    #[cfg(not(unix))]
    {
        // Windows has no cheap change counter that a file's writer cannot reset (size and
        // timestamps can be restored with SetFileTime), so the file is hashed on every read.
        let _ = meta;
        hash_reader(file)
    }
}

/// SHA-256 of a file (Windows: the caller's executable image, which cannot be modified while
/// the process runs).
#[must_use]
pub fn sha256_of_file(path: &Path) -> Option<String> {
    sha256_file(path)
}

/// Checks `manifest` against the files found in `dirs`: `None` without a manifest, otherwise
/// whether every named file matches and the names that are missing or differ. A name listed more
/// than once (the UI binary, once per package format) must match one of its entries.
#[must_use]
pub fn verify(manifest: &[(String, String)], dirs: &[PathBuf]) -> (Option<bool>, Vec<String>) {
    if manifest.is_empty() {
        return (None, Vec::new());
    }
    let mut names: Vec<&String> = Vec::new();
    for (name, _) in manifest {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    let mut mismatched = Vec::new();
    for name in names {
        let found = dirs
            .iter()
            .map(|dir| dir.join(name))
            .find(|path| path.is_file());
        let ok = found
            .and_then(|path| sha256_file(&path))
            .is_some_and(|hash| {
                manifest
                    .iter()
                    .any(|(entry, expected)| entry == name && *expected == hash)
            });
        if !ok {
            mismatched.push(name.clone());
        }
    }
    (Some(mismatched.is_empty()), mismatched)
}

/// Verifies the installed client against the embedded manifest.
#[must_use]
pub fn verify_installed() -> (Option<bool>, Vec<String>) {
    verify(&manifest(), &search_dirs())
}

/// The manifest embedded at build time (empty in development builds).
#[must_use]
pub fn manifest() -> Vec<(String, String)> {
    parse_manifest(MANIFEST)
}

#[cfg(target_os = "linux")]
type ExeKey = (u64, u64, u64, i64, i64, i64, i64);
#[cfg(target_os = "linux")]
static EXE_CACHE: LazyLock<Mutex<HashMap<ExeKey, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// SHA-256 of the executable process `pid` runs (`/proc/<pid>/exe`: the file the process was
/// started from, even if it was replaced or deleted since). Cached by device, inode, size,
/// modification time, and change time (`ctime`).
#[cfg(target_os = "linux")]
#[must_use]
pub fn sha256_of_running_exe(pid: i32) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let path = PathBuf::from(format!("/proc/{pid}/exe"));
    let (file, meta) = open_for_hash(&path)?;
    let key = (
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    );
    if let Some(hash) = EXE_CACHE.lock().ok()?.get(&key) {
        return Some(hash.clone());
    }
    let hash = hash_reader(file)?;
    if let Ok(mut cache) = EXE_CACHE.lock() {
        if cache.len() > 64 {
            cache.clear();
        }
        cache.insert(key, hash.clone());
    }
    Some(hash)
}

fn hash_reader(mut reader: impl Read) -> Option<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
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

    /// The deb and the rpm carry the same UI binary with a different packager marker, so the
    /// manifest names it twice; either one is genuine and anything else is not.
    #[test]
    fn a_file_may_match_any_entry_with_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let hash = |data: &[u8]| hash_reader(data).unwrap();
        let manifest = parse_manifest(&format!(
            "{}  xguard-client\n{}  xguard-client\n{}  dg\n",
            hash(b"ui DEB"),
            hash(b"ui RPM!"),
            hash(b"cli binary")
        ));
        let dirs = vec![dir.path().to_path_buf()];
        fs::write(dir.path().join("dg"), b"cli binary").unwrap();
        for genuine in [b"ui DEB".as_slice(), b"ui RPM!"] {
            fs::write(dir.path().join("xguard-client"), genuine).unwrap();
            assert_eq!(verify(&manifest, &dirs), (Some(true), Vec::new()));
        }
        // Not a listed hash, or the hash of another file name.
        for other in [b"ui tampered".as_slice(), b"cli binary"] {
            fs::write(dir.path().join("xguard-client"), other).unwrap();
            assert_eq!(
                verify(&manifest, &dirs),
                (Some(false), vec!["xguard-client".to_string()])
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn running_executable_is_hashed_from_proc() {
        let pid = i32::try_from(std::process::id()).unwrap();
        let expected = hash_reader(fs::File::open(std::env::current_exe().unwrap()).unwrap());
        assert_eq!(sha256_of_running_exe(pid), expected);
        // Cached the second time, same answer.
        assert_eq!(sha256_of_running_exe(pid), expected);
        assert_eq!(sha256_of_running_exe(i32::MAX), None);
    }

    #[cfg(unix)]
    #[test]
    fn cache_detects_mtime_preserving_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("xguard-client");
        fs::write(&bin, b"binary_v1").unwrap();
        let orig_mtime = fs::metadata(&bin).unwrap().modified().unwrap();
        let first_hash = sha256_file(&bin).unwrap();

        // Wait briefly so the filesystem advances ctime, then overwrite with the exact same length
        // and restore the original mtime.
        std::thread::sleep(std::time::Duration::from_millis(15));
        let file = fs::OpenOptions::new().write(true).open(&bin).unwrap();
        std::io::Write::write_all(&mut &file, b"binary_v2").unwrap();
        file.set_modified(orig_mtime).unwrap();
        drop(file);

        let second_hash = sha256_file(&bin).unwrap();
        assert_ne!(first_hash, second_hash);
    }

    #[test]
    fn development_builds_have_no_manifest() {
        // The tests are built without XGUARD_CLIENT_MANIFEST.
        assert_eq!(verify_installed(), (None, Vec::new()));
        #[cfg(target_os = "linux")]
        assert_eq!(service_traced(), Some(false));
    }
}
