//! Custom posture check evaluators, dynamic catalog AV/EDR matchers, and Windows AV status parsers.
//!
//! Safety guarantees:
//! - Zero admin- or server-provided values are ever passed to shell commands or command arguments.
//! - Paths are expanded only for a fixed set of standard prefixes, reject `..` segments, and must
//!   resolve to an absolute path.
//! - Windows Registry reads are restricted to `HKLM` and `HKCU` using native Win32 APIs.
//! - Clients report only one outcome per requested check (`True` / `False` / `Unknown`) plus a
//!   short matched detail string, never full directory, process, or application inventories.

use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Read,
    path::Path,
};

use sha2::{Digest, Sha256};
use xguard_client_proto::xguard::client_types::{
    PostureCatalogProduct, PostureCheckOutcome, PostureCustomCheck, PostureCustomCheckKind,
    PostureCustomCheckResult, PostureRegistryOperator, PostureServiceState, PostureWindowsAvStatus,
};

use super::probe_parse::{self, RunningProcess};

const MAX_HASH_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PLIST_BYTES: u64 = 2 * 1024 * 1024;
#[cfg(any(target_os = "macos", windows))]
const MAX_DETAIL_LEN: usize = 512;

#[cfg(any(target_os = "macos", windows))]
fn cap_detail(s: impl Into<String>) -> String {
    let s = s.into();
    s.chars().take(MAX_DETAIL_LEN).collect()
}

/// Canonical lowercase probe ID matching Core's `CustomCheckCondition::canonical_probe_id`
/// byte-for-byte (`cc_<16 hex chars>`).
#[must_use]
pub fn canonical_probe_id(check: &PostureCustomCheck) -> String {
    let mut hasher = Sha256::new();
    let kind_str = match PostureCustomCheckKind::try_from(check.kind).ok() {
        Some(PostureCustomCheckKind::Process) => "process",
        Some(PostureCustomCheckKind::FileExists) => "file_exists",
        Some(PostureCustomCheckKind::FileHash) => "file_hash",
        Some(PostureCustomCheckKind::FileVersion) => "file_version",
        Some(PostureCustomCheckKind::Registry) => "registry",
        Some(PostureCustomCheckKind::Service) => "service",
        Some(PostureCustomCheckKind::Application) => "application",
        Some(PostureCustomCheckKind::ConfigProfile) => "config_profile",
        Some(PostureCustomCheckKind::Unspecified) | None => "",
    };
    hasher.update(kind_str.as_bytes());
    let registry_op =
        check
            .registry_op
            .and_then(|op| match PostureRegistryOperator::try_from(op).ok()? {
                PostureRegistryOperator::Exists => Some("exists"),
                PostureRegistryOperator::Equals => Some("equals"),
                PostureRegistryOperator::Contains => Some("contains"),
                PostureRegistryOperator::AtLeast => Some("at_least"),
                PostureRegistryOperator::Unspecified => None,
            });
    let service_state =
        check
            .service_state
            .and_then(|st| match PostureServiceState::try_from(st).ok()? {
                PostureServiceState::Installed => Some("installed"),
                PostureServiceState::Running => Some("running"),
                PostureServiceState::Unspecified => None,
            });
    for field in [
        check.name.as_deref(),
        check.path.as_deref(),
        check.signer.as_deref(),
        check.sha256.as_deref(),
        check.min_version.as_deref(),
        check.registry_value_name.as_deref(),
        registry_op,
        check.registry_expected.as_deref(),
        service_state,
        check.profile_id.as_deref(),
    ] {
        hasher.update(b"\x1f");
        if let Some(value) = field {
            hasher.update(value.as_bytes());
        }
    }
    let digest = hasher.finalize();
    format!("cc_{}", hex::encode(&digest[..8]))
}

/// Canonical lowercase hex SHA-256 digest of a slice of [`PostureCatalogProduct`] definitions
/// matching Core's `catalog::catalog_digest` byte-for-byte.
#[must_use]
pub fn catalog_digest(products: &[PostureCatalogProduct]) -> String {
    let mut sorted: Vec<&PostureCatalogProduct> = products.iter().collect();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    sorted.dedup_by(|a, b| a.id == b.id);

    let mut hasher = Sha256::new();
    for (idx, product) in sorted.iter().enumerate() {
        if idx > 0 {
            hasher.update(b"\x1e");
        }
        hasher.update(product.id.as_bytes());
        for list in [
            &product.process_names,
            &product.service_names,
            &product.install_paths,
            &product.bundle_ids,
            &product.package_names,
            &product.linux_packages,
        ] {
            let mut items: Vec<&str> = list.iter().map(String::as_str).collect();
            items.sort_unstable();
            items.dedup();
            hasher.update(b"\x1f");
            for (j, item) in items.iter().enumerate() {
                if j > 0 {
                    hasher.update(b"\x1d");
                }
                hasher.update(item.as_bytes());
            }
        }
        for opt in [
            product.windows_signer.as_deref(),
            product.macos_team_id.as_deref(),
        ] {
            hasher.update(b"\x1f");
            if let Some(value) = opt {
                hasher.update(value.as_bytes());
            }
        }
    }
    hex::encode(hasher.finalize())
}

/// Parses a dotted numeric version (`"10.0.22631"`) into up to 6 numeric components.
#[must_use]
pub fn parse_dotted_version(raw: &str) -> Option<Vec<u64>> {
    let trimmed = raw.trim().trim_start_matches('v');
    // Take only numeric prefix up to release suffix like `-1ubuntu1` or `+dfsg` or ` `.
    let prefix = trimmed
        .split(['-', '+', ' ', '~', ':'])
        .next()
        .unwrap_or_default()
        .trim();
    if prefix.is_empty() {
        return None;
    }
    let parts: Vec<u64> = prefix
        .split('.')
        .map(|seg| seg.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    (!parts.is_empty() && parts.len() <= 8).then_some(parts)
}

/// Whether `actual` is at least `minimum` under dotted numeric ordering (trailing `.0` padded).
#[must_use]
pub fn dotted_version_at_least(actual: &str, minimum: &str) -> Option<bool> {
    let a = parse_dotted_version(actual)?;
    let b = parse_dotted_version(minimum)?;
    let len = a.len().max(b.len());
    for idx in 0..len {
        let av = a.get(idx).copied().unwrap_or(0);
        let bv = b.get(idx).copied().unwrap_or(0);
        if av != bv {
            return Some(av > bv);
        }
    }
    Some(true)
}

/// Returns `true` when running inside a privileged service account (`root` on Unix, `SYSTEM` on
/// Windows) where per-user paths (`~/`, `$HOME/`, `%USERPROFILE%`, `%LOCALAPPDATA%`, `%APPDATA%`)
/// and `HKCU\` would resolve to the wrong profile/hive.
#[must_use]
pub fn is_service_context() -> bool {
    #[cfg(unix)]
    {
        nix::unistd::geteuid().is_root()
    }
    #[cfg(windows)]
    {
        is_windows_local_system()
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

#[cfg(windows)]
fn is_windows_local_system() -> bool {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{
            CreateWellKnownSid, EqualSid, GetTokenInformation, TokenUser, WinLocalSystemSid,
            SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    let mut token: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let _guard = HandleGuard(token);

    let mut needed = 0u32;
    unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
    if needed == 0 || needed > 4096 {
        return false;
    }
    let mut buf = vec![0u8; needed as usize];
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return false;
    }
    let token_user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };

    let mut sys_sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut sys_sid_len = u32::try_from(sys_sid.len()).unwrap_or(68);
    if unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            std::ptr::null_mut(),
            sys_sid.as_mut_ptr().cast(),
            &mut sys_sid_len,
        )
    } == 0
    {
        return false;
    }
    unsafe { EqualSid(token_user.User.Sid, sys_sid.as_mut_ptr().cast()) != 0 }
}

/// Expands safe standard path prefixes (`%ProgramFiles%`, `%SystemRoot%`, `~`, `$HOME`) and
/// rejects `..` traversal, UNC/device namespaces, non-absolute paths, and user-profile prefixes
/// when running in a service context.
#[must_use]
pub fn expand_safe_path(raw: &str) -> Option<String> {
    expand_safe_path_with_context(raw, is_service_context())
}

#[must_use]
pub fn expand_safe_path_with_context(raw: &str, service_context: bool) -> Option<String> {
    expand_safe_path_for_os(raw, service_context, cfg!(windows))
}

/// Validates and expands a server-delivered path for the given OS family.
///
/// Rules (both before and after environment expansion):
/// - no control characters, no `..` segment, at most 512 bytes;
/// - never two leading separators in any combination (`\\`, `//`, `/\`, `\/`): Windows treats
///   all of them as UNC or device-namespace prefixes (`\\host\share`, `\\.\pipe\x`,
///   `\\?\`), which would make the SYSTEM service authenticate to a remote host or open a
///   pipe that impersonates it;
/// - no NT object-manager prefix (`\??\`);
/// - Windows: only a drive-letter path `X:\...` (forward slashes are normalised to `\`), and
///   no legacy DOS device name (`CON`, `NUL`, `COM1`, ...) as a path segment;
/// - Unix: only an absolute `/...` path.
#[must_use]
pub fn expand_safe_path_for_os(raw: &str, service_context: bool, windows: bool) -> Option<String> {
    expand_safe_path_impl(raw, service_context, windows, &|var| {
        std::env::var(var).ok()
    })
}

fn expand_safe_path_impl(
    raw: &str,
    service_context: bool,
    windows: bool,
    env: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(char::is_control)
        || has_disallowed_prefix(trimmed)
    {
        return None;
    }
    if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
        return None;
    }

    let upper = trimmed.to_ascii_uppercase();
    if service_context
        && (trimmed.starts_with("~/")
            || trimmed.starts_with("~\\")
            || trimmed.starts_with("$HOME/")
            || trimmed.starts_with("$HOME\\")
            || upper.starts_with("%USERPROFILE%\\")
            || upper.starts_with("%USERPROFILE%/")
            || upper.starts_with("%LOCALAPPDATA%\\")
            || upper.starts_with("%LOCALAPPDATA%/")
            || upper.starts_with("%APPDATA%\\")
            || upper.starts_with("%APPDATA%/"))
    {
        return None;
    }

    let expanded = if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        let home = home_dir_string()?;
        join_clean(&home, rest)
    } else if let Some(rest) = trimmed
        .strip_prefix("$HOME/")
        .or_else(|| trimmed.strip_prefix("$HOME\\"))
    {
        let home = home_dir_string()?;
        join_clean(&home, rest)
    } else {
        expand_windows_env_prefix(trimmed, env)
    };

    if expanded.len() > 1024
        || expanded.chars().any(char::is_control)
        || expanded.split(['/', '\\']).any(|seg| seg == "..")
        || has_disallowed_prefix(&expanded)
    {
        return None;
    }
    if windows {
        let normalized = expanded.replace('/', "\\");
        (is_windows_drive_path(&normalized) && !has_dos_device_segment(&normalized))
            .then_some(normalized)
    } else {
        expanded.starts_with('/').then_some(expanded)
    }
}

const fn is_separator(c: u8) -> bool {
    c == b'/' || c == b'\\'
}

/// True for any path Windows would parse as UNC, device namespace or NT object path.
fn has_disallowed_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    (bytes.len() >= 2 && is_separator(bytes[0]) && is_separator(bytes[1]))
        || path.starts_with(r"\??\")
        || path.starts_with(r"/??/")
        || path.starts_with(r"\??/")
        || path.starts_with(r"/??\")
}

/// `X:\` followed by a path, where `X` is an ASCII letter.
fn is_windows_drive_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
        && !path[2..].contains(':')
        && !(bytes.len() >= 4 && is_separator(bytes[3]))
}

/// Legacy DOS device names resolve to `\\.\<name>` in any directory on older Windows.
fn has_dos_device_segment(path: &str) -> bool {
    path.split('\\').skip(1).any(|seg| {
        let base = seg
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end_matches([' ', ':'])
            .to_ascii_uppercase();
        matches!(
            base.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
        ) || ((base.starts_with("COM") || base.starts_with("LPT"))
            && base.len() == 4
            && base.as_bytes()[3].is_ascii_digit())
    })
}

fn home_dir_string() -> Option<String> {
    dirs_next::home_dir()
        .and_then(|p| p.into_os_string().into_string().ok())
        .or_else(|| std::env::var("HOME").ok())
        .or_else(|| std::env::var("USERPROFILE").ok())
}

fn join_clean(base: &str, rest: &str) -> String {
    let base = base.trim_end_matches(['/', '\\']);
    let sep = if cfg!(windows) { '\\' } else { '/' };
    format!("{base}{sep}{rest}")
}

fn expand_windows_env_prefix(raw: &str, env: &dyn Fn(&str) -> Option<String>) -> String {
    let upper = raw.to_ascii_uppercase();
    let table: &[(&str, &str, &str)] = &[
        ("%PROGRAMFILES%\\", "ProgramFiles", r"C:\Program Files"),
        (
            "%PROGRAMFILES(X86)%\\",
            "ProgramFiles(x86)",
            r"C:\Program Files (x86)",
        ),
        ("%PROGRAMDATA%\\", "ProgramData", r"C:\ProgramData"),
        ("%SYSTEMROOT%\\", "SystemRoot", r"C:\Windows"),
        ("%WINDIR%\\", "WINDIR", r"C:\Windows"),
        (
            "%LOCALAPPDATA%\\",
            "LOCALAPPDATA",
            r"C:\Users\Default\AppData\Local",
        ),
        (
            "%APPDATA%\\",
            "APPDATA",
            r"C:\Users\Default\AppData\Roaming",
        ),
        ("%USERPROFILE%\\", "USERPROFILE", r"C:\Users\Default"),
    ];
    for &(prefix, var, fallback) in table {
        if upper.starts_with(prefix) {
            let val = env(var).unwrap_or_else(|| fallback.to_owned());
            return join_clean(&val, &raw[prefix.len()..]);
        }
    }
    raw.to_owned()
}

/// Decodes Windows Security Center `AntiVirusProduct.productState` DWORD into
/// `(enabled, definitions_up_to_date)`.
///
/// Bit layout documented in Microsoft WMI SecurityCenter2:
/// - `0x1000` (nibble 3): real-time scanner enabled (`0x10` / `0x11` => true, `0x00` / `0x01` => false).
/// - `0x0010` (bit 4): signature status (`0x00` => up to date, `0x10` => out of date).
#[must_use]
pub const fn decode_windows_product_state(state: u32) -> (bool, bool) {
    let enabled = (state & 0x1000) != 0;
    let up_to_date = (state & 0x0010) == 0;
    (enabled, up_to_date)
}

/// Parses `wsc=<name>|<productState>`, `defender_rt=<bool>`, and `defender_sig_age=<days>`
/// lines from the Windows report script.
#[must_use]
pub fn parse_windows_av_status(report: &str) -> (Vec<PostureWindowsAvStatus>, Option<u32>) {
    let mut products: Vec<PostureWindowsAvStatus> = Vec::new();
    let mut defender_rt: Option<bool> = None;
    let mut defender_sig_age: Option<u32> = None;

    for line in report.lines().map(str::trim) {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key {
            "wsc" => {
                if let Some((name, state_str)) = value.split_once('|') {
                    let name = name.trim();
                    if !name.is_empty() {
                        if let Ok(state) = state_str.trim().parse::<u32>() {
                            let (enabled, defs_ok) = decode_windows_product_state(state);
                            products.push(PostureWindowsAvStatus {
                                product_name: name.to_owned(),
                                product_state: Some(state),
                                enabled,
                                definitions_up_to_date: defs_ok,
                                realtime_protection_enabled: None,
                                signature_age_days: None,
                            });
                        }
                    }
                }
            }
            "defender_rt" => {
                defender_rt = match value.to_ascii_lowercase().as_str() {
                    "true" | "1" => Some(true),
                    "false" | "0" => Some(false),
                    _ => None,
                };
            }
            "defender_sig_age" => {
                defender_sig_age = value.parse::<u32>().ok().filter(|&d| d <= 3650);
            }
            _ => {}
        }
    }

    if defender_rt.is_some() || defender_sig_age.is_some() {
        if let Some(def) = products.iter_mut().find(|p| {
            let low = p.product_name.to_ascii_lowercase();
            low.contains("windows defender") || low.contains("microsoft defender")
        }) {
            def.realtime_protection_enabled = defender_rt;
            def.signature_age_days = defender_sig_age;
        } else {
            products.push(PostureWindowsAvStatus {
                product_name: "Windows Defender".into(),
                product_state: None,
                enabled: defender_rt == Some(true),
                definitions_up_to_date: defender_sig_age.is_some_and(|d| d <= 7),
                realtime_protection_enabled: defender_rt,
                signature_age_days: defender_sig_age,
            });
        }
    }

    (products, defender_sig_age)
}

/// Parses `FileVersion` / `ProductVersion` from a Windows PE binary's `VS_FIXEDFILEINFO`
/// resource structure (searching for signature `0xBD 0x04 0xEF 0xFE` aligned in UTF-16LE).
#[must_use]
pub fn parse_pe_file_version(bytes: &[u8]) -> Option<String> {
    // VS_FIXEDFILEINFO starts with dwSignature = 0xFEEF04BD (little-endian: BD 04 EF FE)
    const SIG: [u8; 4] = [0xBD, 0x04, 0xEF, 0xFE];
    let pos = bytes.windows(4).position(|w| w == SIG)?;
    if bytes.len() < pos + 16 {
        return None;
    }
    let ms = u32::from_le_bytes(bytes[pos + 8..pos + 12].try_into().ok()?);
    let ls = u32::from_le_bytes(bytes[pos + 12..pos + 16].try_into().ok()?);
    let major = ms >> 16;
    let minor = ms & 0xFFFF;
    let build = ls >> 16;
    let rev = ls & 0xFFFF;
    Some(format!("{major}.{minor}.{build}.{rev}"))
}

/// Parses `CFBundleShortVersionString` or `CFBundleVersion` from a macOS `Info.plist` buffer.
#[must_use]
pub fn parse_plist_bundle_version(bytes: &[u8]) -> Option<(Option<String>, Option<String>)> {
    let val = plist::Value::from_reader(std::io::Cursor::new(bytes)).ok()?;
    let dict = val.as_dictionary()?;
    let id = dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .map(str::to_owned);
    let ver = dict
        .get("CFBundleShortVersionString")
        .and_then(|v| v.as_string())
        .or_else(|| dict.get("CFBundleVersion").and_then(|v| v.as_string()))
        .map(str::to_owned);
    Some((id, ver))
}

/// Parses `launchctl list` output into `{label -> running}` (`PID != "-"`).
#[must_use]
pub fn parse_launchctl_list(output: &str) -> HashMap<String, bool> {
    let mut map = HashMap::new();
    for line in output.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(pid) = cols.next() else { continue };
        let Some(_status) = cols.next() else { continue };
        let Some(label) = cols.next() else { continue };
        let running = pid != "-" && pid.bytes().all(|b| b.is_ascii_digit());
        map.insert(label.to_ascii_lowercase(), running);
    }
    map
}

/// Parses `systemctl list-units --type=service --all --no-pager --no-legend` output into
/// `{unit_name_without_suffix -> active_running}`.
#[must_use]
pub fn parse_systemctl_units(output: &str) -> HashMap<String, bool> {
    let mut map = HashMap::new();
    for line in output.lines() {
        let trimmed = line.trim().trim_start_matches(['●', '*', ' ']);
        let mut cols = trimmed.split_whitespace();
        let Some(unit) = cols.next() else { continue };
        let Some(_load) = cols.next() else { continue };
        let Some(active) = cols.next() else { continue };
        let sub = cols.next().unwrap_or_default();
        let key = unit.trim_end_matches(".service").to_ascii_lowercase();
        let running = active.eq_ignore_ascii_case("active") || sub.eq_ignore_ascii_case("running");
        map.insert(key, running);
    }
    map
}

/// Parses `systemctl list-unit-files --type=service --no-pager --no-legend` output into a set of
/// installed unit names (without `.service`, lowercase).
#[must_use]
pub fn parse_systemctl_unit_files(output: &str) -> HashSet<String> {
    output
        .lines()
        .filter_map(|line| {
            let unit = line.split_whitespace().next()?;
            Some(unit.trim_end_matches(".service").to_ascii_lowercase())
        })
        .collect()
}

/// Parses `dpkg-query -W -f='${Package}\t${Version}\t${Status}\n'` lines.
#[must_use]
pub fn parse_dpkg_apps(output: &str) -> HashMap<String, String> {
    let mut apps = HashMap::new();
    for line in output.lines() {
        let mut parts = line.split('\t');
        let (Some(pkg), Some(ver), Some(status)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if status.contains("installed") {
            apps.insert(pkg.trim().to_ascii_lowercase(), ver.trim().to_owned());
        }
    }
    apps
}

/// Parses `rpm -qa --qf '%{NAME}\t%{VERSION}\n'` lines.
#[must_use]
pub fn parse_rpm_apps(output: &str) -> HashMap<String, String> {
    let mut apps = HashMap::new();
    for line in output.lines() {
        if let Some((pkg, ver)) = line.split_once('\t') {
            apps.insert(pkg.trim().to_ascii_lowercase(), ver.trim().to_owned());
        }
    }
    apps
}

/// Parses `profiles list` / `profiles status` output for installed configuration profile IDs.
#[must_use]
pub fn parse_macos_profiles(output: &str) -> HashSet<String> {
    let mut ids = HashSet::new();
    for line in output.lines().map(str::trim) {
        if let Some((_, val)) = line.split_once("profileIdentifier:") {
            let id = val.trim().to_ascii_lowercase();
            if !id.is_empty() {
                ids.insert(id);
            }
        }
    }
    ids
}

/// Parses `app=<DisplayName>|<DisplayVersion>` and `svc=<Name>|<State>` lines from the Windows report.
#[derive(Debug, Default)]
pub struct WindowsInventory {
    /// Service name (lowercase) -> state (`"Running"`, `"Stopped"`, ...).
    pub services: HashMap<String, String>,
    /// Application display name (lowercase) -> optional version string.
    pub apps: HashMap<String, String>,
}

#[must_use]
pub fn parse_windows_inventory(report: &str) -> WindowsInventory {
    let mut inv = WindowsInventory::default();
    for line in report.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("svc=") {
            if let Some((name, state)) = rest.split_once('|') {
                let name = name.trim().to_ascii_lowercase();
                if !name.is_empty() {
                    inv.services.insert(name, state.trim().to_owned());
                }
            }
        } else if let Some(rest) = line.strip_prefix("app=") {
            let (name, ver) = rest.split_once('|').unwrap_or((rest, ""));
            let name = name.trim().to_ascii_lowercase();
            if !name.is_empty() {
                inv.apps.insert(name, ver.trim().to_owned());
            }
        }
    }
    inv
}

/// Evaluates a registry value comparison cleanly for unit tests and Windows Registry reader.
/// Never echoes the underlying registry value back in `matched_detail`.
#[must_use]
pub fn eval_registry_match(
    actual: Option<&str>,
    op: i32,
    expected: Option<&str>,
) -> (PostureCheckOutcome, Option<String>) {
    let Ok(op) = PostureRegistryOperator::try_from(op) else {
        return (PostureCheckOutcome::Unknown, None);
    };
    match op {
        PostureRegistryOperator::Exists => match actual {
            Some(_) => (PostureCheckOutcome::True, None),
            None => (PostureCheckOutcome::False, None),
        },
        PostureRegistryOperator::Equals => match (actual, expected) {
            (Some(val), Some(exp)) if val.eq_ignore_ascii_case(exp.trim()) => {
                (PostureCheckOutcome::True, None)
            }
            (Some(_), _) | (None, _) => (PostureCheckOutcome::False, None),
        },
        PostureRegistryOperator::Contains => match (actual, expected) {
            (Some(val), Some(exp))
                if val
                    .to_ascii_lowercase()
                    .contains(&exp.trim().to_ascii_lowercase()) =>
            {
                (PostureCheckOutcome::True, None)
            }
            _ => (PostureCheckOutcome::False, None),
        },
        PostureRegistryOperator::AtLeast => match (actual, expected) {
            (Some(val), Some(exp)) if dotted_version_at_least(val, exp) == Some(true) => {
                (PostureCheckOutcome::True, None)
            }
            (Some(_), _) | (None, _) => (PostureCheckOutcome::False, None),
        },
        PostureRegistryOperator::Unspecified => (PostureCheckOutcome::Unknown, None),
    }
}

enum SafeOpenError {
    NotFound,
    InvalidOrUnreadable,
}

/// Windows: only local drives (fixed, removable, CD-ROM, RAM disk). A mapped network drive
/// would make the service authenticate to the remote host.
#[cfg(windows)]
fn windows_drive_is_local(path: &Path) -> bool {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_CDROM: u32 = 5;
    const DRIVE_RAMDISK: u32 = 6;
    let Some(s) = path.to_str() else {
        return false;
    };
    let bytes = s.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return false;
    }
    let root: Vec<u16> = [u16::from(bytes[0]), u16::from(b':'), u16::from(b'\\'), 0].to_vec();
    let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
    matches!(
        kind,
        DRIVE_REMOVABLE | DRIVE_FIXED | DRIVE_CDROM | DRIVE_RAMDISK
    )
}

/// Opens `path` without following a final reparse point and, on Windows, with an anonymous
/// security quality of service (so a named-pipe server reached through the path cannot
/// impersonate the service) and only on local drives. `metadata_only` opens with
/// `FILE_READ_ATTRIBUTES` and backup semantics, which also opens directories.
fn open_path_safe(path: &Path, metadata_only: bool) -> Result<fs::File, SafeOpenError> {
    if expand_safe_path_for_os(&path.to_string_lossy(), false, cfg!(windows)).is_none() {
        return Err(SafeOpenError::InvalidOrUnreadable);
    }
    #[cfg(windows)]
    if !windows_drive_is_local(path) {
        return Err(SafeOpenError::InvalidOrUnreadable);
    }
    let mut opts = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        let _ = metadata_only;
        use std::os::unix::fs::OpenOptionsExt;
        opts.read(true);
        opts.custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, SECURITY_ANONYMOUS,
            SECURITY_SQOS_PRESENT,
        };
        let mut flags = FILE_FLAG_OPEN_REPARSE_POINT | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS;
        if metadata_only {
            opts.access_mode(FILE_READ_ATTRIBUTES);
            flags |= FILE_FLAG_BACKUP_SEMANTICS;
        } else {
            opts.read(true);
        }
        opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
        opts.custom_flags(flags);
    }
    opts.open(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            SafeOpenError::NotFound
        } else {
            SafeOpenError::InvalidOrUnreadable
        }
    })
}

/// Metadata of `path` read through [`open_path_safe`] on Windows. On Unix a plain `stat`
/// (no open, so device nodes and FIFOs are never opened just to test existence).
fn safe_metadata(path: &Path) -> Result<fs::Metadata, SafeOpenError> {
    #[cfg(windows)]
    {
        open_path_safe(path, true)?
            .metadata()
            .map_err(|_| SafeOpenError::InvalidOrUnreadable)
    }
    #[cfg(not(windows))]
    {
        if expand_safe_path_for_os(&path.to_string_lossy(), false, false).is_none() {
            return Err(SafeOpenError::InvalidOrUnreadable);
        }
        fs::metadata(path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                SafeOpenError::NotFound
            } else {
                SafeOpenError::InvalidOrUnreadable
            }
        })
    }
}

fn open_regular_file_safe(path: &Path, max_bytes: u64) -> Result<fs::File, SafeOpenError> {
    let file = open_path_safe(path, false)?;
    let meta = file
        .metadata()
        .map_err(|_| SafeOpenError::InvalidOrUnreadable)?;
    if !meta.file_type().is_file() || meta.len() > max_bytes {
        return Err(SafeOpenError::InvalidOrUnreadable);
    }
    Ok(file)
}

/// Pure file-exists evaluator.
#[must_use]
pub fn check_file_exists(raw_path: &str) -> (PostureCheckOutcome, Option<String>) {
    let Some(expanded) = expand_safe_path(raw_path) else {
        return (PostureCheckOutcome::Unknown, None);
    };
    match safe_metadata(Path::new(&expanded)) {
        Ok(_) => (PostureCheckOutcome::True, None),
        Err(SafeOpenError::NotFound) => (PostureCheckOutcome::False, None),
        Err(SafeOpenError::InvalidOrUnreadable) => (PostureCheckOutcome::Unknown, None),
    }
}

/// Pure file SHA-256 evaluator (streams up to 64 MiB from a single verified regular-file handle).
#[must_use]
pub fn check_file_hash(
    raw_path: &str,
    expected_hex: &str,
) -> (PostureCheckOutcome, Option<String>) {
    let Some(expanded) = expand_safe_path(raw_path) else {
        return (PostureCheckOutcome::Unknown, None);
    };
    let path = Path::new(&expanded);
    let file = match open_regular_file_safe(path, MAX_HASH_FILE_BYTES) {
        Ok(file) => file,
        Err(SafeOpenError::NotFound) => return (PostureCheckOutcome::False, None),
        Err(SafeOpenError::InvalidOrUnreadable) => return (PostureCheckOutcome::Unknown, None),
    };
    let mut reader = file.take(MAX_HASH_FILE_BYTES + 1);
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0u8; 8192];
    loop {
        let Ok(n) = reader.read(&mut buf) else {
            return (PostureCheckOutcome::Unknown, None);
        };
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_HASH_FILE_BYTES {
            return (PostureCheckOutcome::Unknown, None);
        }
        hasher.update(&buf[..n]);
    }
    let digest: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if digest.eq_ignore_ascii_case(expected_hex.trim()) {
        (PostureCheckOutcome::True, None)
    } else {
        (PostureCheckOutcome::False, None)
    }
}

/// Pure file version evaluator (reads PE `VS_FIXEDFILEINFO` on `.exe`/`.dll` or macOS `Info.plist`).
#[must_use]
pub fn check_file_version(
    raw_path: &str,
    min_version: &str,
) -> (PostureCheckOutcome, Option<String>) {
    let Some(expanded) = expand_safe_path(raw_path) else {
        return (PostureCheckOutcome::Unknown, None);
    };
    let path = Path::new(&expanded);
    let meta = match safe_metadata(path) {
        Ok(meta) => meta,
        Err(SafeOpenError::NotFound) => return (PostureCheckOutcome::False, None),
        Err(SafeOpenError::InvalidOrUnreadable) => return (PostureCheckOutcome::Unknown, None),
    };
    let is_regular = |p: &Path| safe_metadata(p).is_ok_and(|m| m.file_type().is_file());
    // macOS bundle directory: `<app>.app/Contents/Info.plist`
    let plist_candidate = if meta.is_dir() {
        let contents_plist = path.join("Contents").join("Info.plist");
        if is_regular(&contents_plist) {
            Some(contents_plist)
        } else {
            let direct = path.join("Info.plist");
            is_regular(&direct).then_some(direct)
        }
    } else if !meta.file_type().is_file() {
        // Special files (FIFOs, sockets, device nodes, Windows reparse points) are never read.
        return (PostureCheckOutcome::Unknown, None);
    } else if path.file_name().is_some_and(|n| n == "Info.plist") {
        Some(path.to_path_buf())
    } else {
        None
    };

    if let Some(plist_path) = plist_candidate {
        let Ok(bytes) = read_capped_bytes(&plist_path, MAX_PLIST_BYTES) else {
            return (PostureCheckOutcome::Unknown, None);
        };
        let Some((_, Some(ver))) = parse_plist_bundle_version(&bytes) else {
            return (PostureCheckOutcome::Unknown, None);
        };
        return match dotted_version_at_least(&ver, min_version) {
            Some(true) => (PostureCheckOutcome::True, None),
            Some(false) => (PostureCheckOutcome::False, None),
            None => (PostureCheckOutcome::Unknown, None),
        };
    }

    let Ok(bytes) = read_capped_bytes(path, MAX_HASH_FILE_BYTES) else {
        return (PostureCheckOutcome::Unknown, None);
    };
    let Some(ver) = parse_pe_file_version(&bytes) else {
        return (PostureCheckOutcome::Unknown, None);
    };
    match dotted_version_at_least(&ver, min_version) {
        Some(true) => (PostureCheckOutcome::True, None),
        Some(false) => (PostureCheckOutcome::False, None),
        None => (PostureCheckOutcome::Unknown, None),
    }
}

fn read_capped_bytes(path: &Path, cap: u64) -> std::io::Result<Vec<u8>> {
    let file = open_regular_file_safe(path, cap).map_err(|err| match err {
        SafeOpenError::NotFound => std::io::Error::from(std::io::ErrorKind::NotFound),
        SafeOpenError::InvalidOrUnreadable => std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a bounded regular file",
        ),
    })?;
    let mut bytes = Vec::new();
    file.take(cap + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeded size cap",
        ));
    }
    Ok(bytes)
}

#[cfg(windows)]
fn read_windows_registry_value(key_path: &str, value_name: Option<&str>) -> Option<String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ,
    };

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    let (root, subkey): (HKEY, &str) = if let Some(rest) = key_path.strip_prefix("HKLM\\") {
        (HKEY_LOCAL_MACHINE, rest)
    } else if let Some(rest) = key_path.strip_prefix("HKCU\\") {
        if is_service_context() {
            return None;
        }
        (HKEY_CURRENT_USER, rest)
    } else {
        return None;
    };

    let subkey_w = wide(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    // SAFETY: valid NUL-terminated UTF-16 subkey and KEY_READ flag.
    let status = unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if status != 0 {
        return None;
    }

    struct Guard(HKEY);
    impl Drop for Guard {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
    let _guard = Guard(hkey);

    let val_w = value_name.filter(|s| !s.is_empty()).map(wide);
    let val_ptr = val_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());

    let mut reg_type = 0u32;
    let mut buf = vec![0u8; 4096];
    let mut size = u32::try_from(buf.len()).ok()?;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            val_ptr,
            std::ptr::null_mut(),
            &mut reg_type,
            buf.as_mut_ptr(),
            &mut size,
        )
    };
    if rc != 0 {
        return None;
    }
    buf.truncate(size as usize);
    match reg_type {
        REG_DWORD if buf.len() >= 4 => {
            Some(u32::from_le_bytes(buf[..4].try_into().ok()?).to_string())
        }
        REG_QWORD if buf.len() >= 8 => {
            Some(u64::from_le_bytes(buf[..8].try_into().ok()?).to_string())
        }
        REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ => {
            let u16s: Vec<u16> = buf
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let text = String::from_utf16_lossy(&u16s);
            Some(text.trim_matches('\0').replace('\0', ", "))
        }
        _ => Some(format!("<binary:{size}>")),
    }
}

#[cfg(not(windows))]
fn read_windows_registry_value(_key_path: &str, _value_name: Option<&str>) -> Option<String> {
    None
}

/// Evaluates all received `PostureCustomCheck` conditions on the current desktop OS.
pub(crate) async fn evaluate_custom_checks(
    checks: &[PostureCustomCheck],
    processes: Option<&[RunningProcess]>,
    windows_report: Option<&str>,
) -> Vec<PostureCustomCheckResult> {
    if checks.is_empty() {
        return Vec::new();
    }

    let win_inv = windows_report.map(parse_windows_inventory);

    #[cfg(target_os = "linux")]
    let (sys_units, sys_files, dpkg_out, rpm_out) = {
        let need_svc = checks
            .iter()
            .any(|c| c.kind == PostureCustomCheckKind::Service as i32);
        let need_app = checks
            .iter()
            .any(|c| c.kind == PostureCustomCheckKind::Application as i32);
        let (units, files) = if need_svc && Path::new("/usr/bin/systemctl").exists() {
            tokio::join!(
                super::collect::run_capped(
                    "/usr/bin/systemctl",
                    &[
                        "list-units",
                        "--type=service",
                        "--all",
                        "--no-pager",
                        "--no-legend"
                    ],
                    super::collect::COMMAND_TIMEOUT,
                    512 * 1024
                ),
                super::collect::run_capped(
                    "/usr/bin/systemctl",
                    &[
                        "list-unit-files",
                        "--type=service",
                        "--no-pager",
                        "--no-legend"
                    ],
                    super::collect::COMMAND_TIMEOUT,
                    512 * 1024
                )
            )
        } else {
            (None, None)
        };
        let dpkg = if need_app && Path::new("/usr/bin/dpkg-query").exists() {
            super::collect::run_capped(
                "/usr/bin/dpkg-query",
                &["-W", "-f=${Package}\t${Version}\t${Status}\n"],
                super::collect::COMMAND_TIMEOUT,
                2 * 1024 * 1024,
            )
            .await
        } else {
            None
        };
        let rpm = if need_app && dpkg.is_none() && Path::new("/usr/bin/rpm").exists() {
            super::collect::run_capped(
                "/usr/bin/rpm",
                &["-qa", "--qf", "%{NAME}\t%{VERSION}\n"],
                super::collect::COMMAND_TIMEOUT,
                2 * 1024 * 1024,
            )
            .await
        } else {
            None
        };
        (
            units.as_deref().map(parse_systemctl_units),
            files.as_deref().map(parse_systemctl_unit_files),
            dpkg.as_deref().map(parse_dpkg_apps),
            rpm.as_deref().map(parse_rpm_apps),
        )
    };

    #[cfg(target_os = "macos")]
    let (launchctl_map, mac_profiles, mac_apps) = {
        let need_svc = checks
            .iter()
            .any(|c| c.kind == PostureCustomCheckKind::Service as i32);
        let need_prof = checks
            .iter()
            .any(|c| c.kind == PostureCustomCheckKind::ConfigProfile as i32);
        let need_app = checks
            .iter()
            .any(|c| c.kind == PostureCustomCheckKind::Application as i32);
        let (lc, prof) = tokio::join!(
            async {
                if need_svc {
                    super::collect::run("/bin/launchctl", &["list"])
                        .await
                        .map(|o| parse_launchctl_list(&o))
                } else {
                    None
                }
            },
            async {
                if need_prof {
                    super::collect::run("/usr/bin/profiles", &["list"])
                        .await
                        .map(|o| parse_macos_profiles(&o))
                } else {
                    None
                }
            }
        );
        let apps = if need_app {
            tokio::task::spawn_blocking(scan_macos_applications)
                .await
                .ok()
        } else {
            None
        };
        (lc, prof, apps)
    };

    let mut out = Vec::with_capacity(checks.len());
    for check in checks {
        let expected_id = canonical_probe_id(check);
        if !check.id.is_empty() && check.id != expected_id {
            out.push(PostureCustomCheckResult {
                id: expected_id,
                outcome: PostureCheckOutcome::Unknown as i32,
                matched_detail: None,
            });
            continue;
        }
        let Ok(kind) = PostureCustomCheckKind::try_from(check.kind) else {
            out.push(PostureCustomCheckResult {
                id: expected_id,
                outcome: PostureCheckOutcome::Unknown as i32,
                matched_detail: None,
            });
            continue;
        };

        let (outcome, _detail) = match kind {
            PostureCustomCheckKind::Process => evaluate_process_check(check, processes).await,
            PostureCustomCheckKind::FileExists => {
                let p = check.path.clone().unwrap_or_default();
                tokio::task::spawn_blocking(move || check_file_exists(&p))
                    .await
                    .unwrap_or((PostureCheckOutcome::Unknown, None))
            }
            PostureCustomCheckKind::FileHash => {
                let p = check.path.clone().unwrap_or_default();
                let h = check.sha256.clone().unwrap_or_default();
                tokio::task::spawn_blocking(move || check_file_hash(&p, &h))
                    .await
                    .unwrap_or((PostureCheckOutcome::Unknown, None))
            }
            PostureCustomCheckKind::FileVersion => {
                let p = check.path.clone().unwrap_or_default();
                let v = check.min_version.clone().unwrap_or_default();
                tokio::task::spawn_blocking(move || check_file_version(&p, &v))
                    .await
                    .unwrap_or((PostureCheckOutcome::Unknown, None))
            }
            PostureCustomCheckKind::Registry => {
                let key_path = check.path.clone().unwrap_or_default();
                if !cfg!(windows)
                    || (is_service_context()
                        && key_path
                            .get(..5)
                            .is_some_and(|p| p.eq_ignore_ascii_case("HKCU\\")))
                {
                    (PostureCheckOutcome::Unknown, None)
                } else {
                    let val_name = check.registry_value_name.clone();
                    let op = check.registry_op.unwrap_or(1);
                    let expected = check.registry_expected.clone();
                    let actual = read_windows_registry_value(&key_path, val_name.as_deref());
                    eval_registry_match(actual.as_deref(), op, expected.as_deref())
                }
            }
            PostureCustomCheckKind::Service => {
                let target_name = check
                    .name
                    .as_deref()
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase();
                let installed_only =
                    check.service_state == Some(PostureServiceState::Installed as i32);
                #[cfg(windows)]
                {
                    if let Some(inv) = win_inv.as_ref() {
                        match inv.services.get(&target_name) {
                            Some(state)
                                if installed_only || state.eq_ignore_ascii_case("Running") =>
                            {
                                (PostureCheckOutcome::True, Some(cap_detail(state)))
                            }
                            _ => (PostureCheckOutcome::False, None),
                        }
                    } else {
                        (PostureCheckOutcome::Unknown, None)
                    }
                }
                #[cfg(target_os = "linux")]
                {
                    let key = target_name.trim_end_matches(".service");
                    if let (Some(units), Some(files)) = (sys_units.as_ref(), sys_files.as_ref()) {
                        let running = units.get(key).copied().unwrap_or(false);
                        let installed = units.contains_key(key) || files.contains(key);
                        if (installed_only && installed) || (!installed_only && running) {
                            (PostureCheckOutcome::True, None)
                        } else {
                            (PostureCheckOutcome::False, None)
                        }
                    } else {
                        (PostureCheckOutcome::Unknown, None)
                    }
                }
                #[cfg(target_os = "macos")]
                {
                    if let Some(lc) = launchctl_map.as_ref() {
                        match lc.get(&target_name) {
                            Some(&running) if installed_only || running => {
                                (PostureCheckOutcome::True, None)
                            }
                            _ => (PostureCheckOutcome::False, None),
                        }
                    } else {
                        (PostureCheckOutcome::Unknown, None)
                    }
                }
                #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
                {
                    let _ = (target_name, installed_only, &win_inv);
                    (PostureCheckOutcome::Unknown, None)
                }
            }
            PostureCustomCheckKind::Application => {
                let target_name = check
                    .name
                    .as_deref()
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase();
                let min_ver = check.min_version.as_deref();
                #[cfg(windows)]
                {
                    if let Some(inv) = win_inv.as_ref() {
                        evaluate_app_map(&inv.apps, &target_name, min_ver)
                    } else {
                        (PostureCheckOutcome::Unknown, None)
                    }
                }
                #[cfg(target_os = "linux")]
                {
                    if let Some(apps) = dpkg_out.as_ref().or(rpm_out.as_ref()) {
                        evaluate_app_map(apps, &target_name, min_ver)
                    } else {
                        (PostureCheckOutcome::Unknown, None)
                    }
                }
                #[cfg(target_os = "macos")]
                {
                    if let Some(apps) = mac_apps.as_ref() {
                        evaluate_app_map(apps, &target_name, min_ver)
                    } else {
                        (PostureCheckOutcome::Unknown, None)
                    }
                }
                #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
                {
                    let _ = (target_name, min_ver, &win_inv);
                    (PostureCheckOutcome::Unknown, None)
                }
            }
            PostureCustomCheckKind::ConfigProfile => {
                #[cfg(target_os = "macos")]
                {
                    let target_id = check
                        .profile_id
                        .as_deref()
                        .or(check.name.as_deref())
                        .unwrap_or_default()
                        .trim()
                        .to_ascii_lowercase();
                    if let Some(profs) = mac_profiles.as_ref() {
                        if profs.contains(&target_id) {
                            (PostureCheckOutcome::True, None)
                        } else {
                            (PostureCheckOutcome::False, None)
                        }
                    } else {
                        (PostureCheckOutcome::Unknown, None)
                    }
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = &win_inv;
                    (PostureCheckOutcome::Unknown, None)
                }
            }
            PostureCustomCheckKind::Unspecified => (PostureCheckOutcome::Unknown, None),
        };

        out.push(PostureCustomCheckResult {
            id: expected_id,
            outcome: outcome as i32,
            matched_detail: None,
        });
    }
    out
}

fn evaluate_app_map(
    apps: &HashMap<String, String>,
    target: &str,
    min_version: Option<&str>,
) -> (PostureCheckOutcome, Option<String>) {
    let Some(actual_ver) = apps.get(target) else {
        return (PostureCheckOutcome::False, None);
    };
    if let Some(min_v) = min_version {
        match dotted_version_at_least(actual_ver, min_v) {
            Some(true) => (PostureCheckOutcome::True, None),
            Some(false) => (PostureCheckOutcome::False, None),
            None => (PostureCheckOutcome::Unknown, None),
        }
    } else {
        (PostureCheckOutcome::True, None)
    }
}

#[cfg(target_os = "macos")]
fn scan_macos_applications() -> HashMap<String, String> {
    let mut apps = HashMap::new();
    let mut dirs = vec![PathBuf::from("/Applications")];
    if let Some(home) = dirs_next::home_dir() {
        dirs.push(home.join("Applications"));
    }
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten().take(512) {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("app") {
                continue;
            }
            let plist_path = path.join("Contents").join("Info.plist");
            if let Ok(bytes) = read_capped_bytes(&plist_path, MAX_PLIST_BYTES) {
                if let Some((Some(bundle_id), ver)) = parse_plist_bundle_version(&bytes) {
                    apps.insert(bundle_id.to_ascii_lowercase(), ver.unwrap_or_default());
                }
            }
        }
    }
    apps
}

async fn evaluate_process_check(
    check: &PostureCustomCheck,
    processes: Option<&[RunningProcess]>,
) -> (PostureCheckOutcome, Option<String>) {
    let Some(processes) = processes else {
        return (PostureCheckOutcome::Unknown, None);
    };
    let expected_name =
        probe_parse::canonical_process_name(check.name.as_deref().unwrap_or_default());
    if expected_name.is_empty() {
        return (PostureCheckOutcome::Unknown, None);
    }
    let expected_path = check.path.as_deref().and_then(expand_safe_path);
    let expected_signer = check
        .signer
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let matched: Vec<&RunningProcess> = processes
        .iter()
        .filter(|p| {
            let pname = probe_parse::canonical_process_name(&p.name);
            let pexe = p
                .path
                .as_deref()
                .and_then(|path| path.rsplit(['/', '\\']).next())
                .map(probe_parse::canonical_process_name);
            let name_ok = pname == expected_name || pexe.as_deref() == Some(expected_name.as_str());
            if !name_ok {
                return false;
            }
            if let Some(ref exp_path) = expected_path {
                let actual = p.path.as_deref().unwrap_or_default();
                if cfg!(windows) {
                    if !actual.eq_ignore_ascii_case(exp_path) {
                        return false;
                    }
                } else if actual != exp_path {
                    return false;
                }
            }
            true
        })
        .collect();

    if matched.is_empty() {
        return (PostureCheckOutcome::False, None);
    }

    if let Some(signer_req) = expected_signer {
        #[cfg(target_os = "macos")]
        {
            for p in matched {
                if let Some(ref exe_path) = p.path {
                    let p_ref = Path::new(exe_path);
                    let info = run_codesign_on_path(p_ref, &["-dv", "--verbose=4"]).await;
                    let verify = run_codesign_on_path(p_ref, &["--verify", "--strict"]).await;
                    if let (Some(info), Some(verify)) = (info, verify) {
                        if verify.trim().is_empty() {
                            let parsed = probe_parse::codesign_info(&info);
                            let ok = parsed
                                .team_id
                                .as_deref()
                                .is_some_and(|t| t.eq_ignore_ascii_case(signer_req))
                                || parsed
                                    .authorities
                                    .iter()
                                    .any(|a| a.eq_ignore_ascii_case(signer_req));
                            if ok {
                                return (
                                    PostureCheckOutcome::True,
                                    Some(cap_detail(format!(
                                        "{exe_path} ({})",
                                        parsed.team_id.unwrap_or_else(|| signer_req.to_owned())
                                    ))),
                                );
                            }
                        }
                    }
                }
            }
            return (PostureCheckOutcome::False, None);
        }
        #[cfg(windows)]
        {
            let _ = signer_req;
            // Authenticode verification for arbitrary paths stays read-only/uncommanded unless in fixed report.
            return (PostureCheckOutcome::Unknown, None);
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            let _ = signer_req;
            return (PostureCheckOutcome::Unknown, None);
        }
    }

    let _ = matched[0].name.as_str();
    (PostureCheckOutcome::True, None)
}

/// Evaluates catalog products sent dynamically by Core beyond the built-in 6-agent table.
pub(crate) async fn collect_catalog_agent(
    product: &PostureCatalogProduct,
    processes: Option<&[RunningProcess]>,
    win_inv: Option<&WindowsInventory>,
    win_services: Option<&[(String, String, String, String)]>,
) -> Option<xguard_client_proto::xguard::client_types::PostureEdrAgent> {
    let process_running = processes.is_some_and(|procs| {
        procs.iter().any(|p| {
            let pnorm = probe_parse::canonical_process_name(&p.name);
            product
                .process_names
                .iter()
                .any(|cand| probe_parse::canonical_process_name(cand) == pnorm)
        })
    });

    #[cfg(windows)]
    {
        if let Some(services) = win_services {
            if let Some((_, state, status, subject)) = services.iter().find(|(svc, ..)| {
                product
                    .service_names
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(svc))
            }) {
                let running = state.eq_ignore_ascii_case("Running") || process_running;
                let signed = product.windows_signer.as_deref().and_then(|req| {
                    let req_low = req.to_ascii_lowercase();
                    probe_parse::authenticode_vendor_signed(status, subject, &[req_low.as_str()])
                });
                let signer = probe_parse::subject_field(subject, "CN").map(str::to_owned);
                return Some(xguard_client_proto::xguard::client_types::PostureEdrAgent {
                    id: product.id.clone(),
                    running,
                    vendor_signed: signed,
                    signer,
                });
            }
        }
        if let Some(inv) = win_inv {
            let svc_running = product.service_names.iter().any(|s| {
                inv.services
                    .get(&s.to_ascii_lowercase())
                    .is_some_and(|st| st.eq_ignore_ascii_case("Running"))
            });
            return Some(xguard_client_proto::xguard::client_types::PostureEdrAgent {
                id: product.id.clone(),
                running: svc_running || process_running,
                vendor_signed: if !(svc_running || process_running) {
                    None
                } else {
                    // Without Authenticode report line, cannot prove signer.
                    None
                },
                signer: None,
            });
        }
        return None;
    }

    #[cfg(target_os = "macos")]
    {
        let _ = (win_inv, win_services);
        let Some(procs) = processes else {
            return None;
        };
        let matched = procs.iter().find(|p| {
            let pnorm = probe_parse::canonical_process_name(&p.name);
            product
                .process_names
                .iter()
                .any(|cand| probe_parse::canonical_process_name(cand) == pnorm)
        });
        let running = matched.is_some();
        let (mut signed, mut signer) = (None, None);
        if running {
            let exe = matched
                .and_then(|p| p.path.as_deref())
                .filter(|p| p.starts_with('/') && Path::new(p).exists())
                .map(str::to_owned)
                .or_else(|| {
                    product
                        .install_paths
                        .iter()
                        .filter_map(|p| expand_safe_path(p))
                        .find(|p| p.starts_with('/') && Path::new(p).exists())
                });
            if let Some(path) = exe {
                let p_ref = Path::new(&path);
                let (info, verify) = tokio::join!(
                    run_codesign_on_path(p_ref, &["-dv", "--verbose=4"]),
                    run_codesign_on_path(p_ref, &["--verify", "--strict"]),
                );
                if let (Some(info), Some(verify)) = (info, verify) {
                    let parsed = probe_parse::codesign_info(&info);
                    signer = parsed.team_id.clone();
                    signed = Some(
                        verify.trim().is_empty()
                            && parsed.authorities.last().map(String::as_str)
                                == Some("Apple Root CA")
                            && product
                                .macos_team_id
                                .as_deref()
                                .is_some_and(|team| parsed.team_id.as_deref() == Some(team)),
                    );
                }
            }
        }
        return Some(xguard_client_proto::xguard::client_types::PostureEdrAgent {
            id: product.id.clone(),
            running,
            vendor_signed: signed,
            signer,
        });
    }

    #[cfg(target_os = "linux")]
    {
        let _ = (win_inv, win_services);
        let running = process_running;
        let (mut signed, mut signer) = (None, None);
        if running {
            let proc_path = processes.and_then(|procs| {
                procs.iter().find_map(|p| {
                    let pnorm = probe_parse::canonical_process_name(&p.name);
                    let hit = product
                        .process_names
                        .iter()
                        .any(|cand| probe_parse::canonical_process_name(cand) == pnorm);
                    hit.then_some(p.path.as_deref())
                        .flatten()
                        .filter(|path| path.starts_with('/'))
                        .map(str::to_owned)
                })
            });
            if let Some(bin_path) = proc_path {
                (signed, signer) =
                    verify_linux_catalog_binary(&bin_path, &product.linux_packages).await;
            }
        }
        Some(xguard_client_proto::xguard::client_types::PostureEdrAgent {
            id: product.id.clone(),
            running,
            vendor_signed: signed,
            signer,
        })
    }

    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = (processes, win_inv, win_services);
        None
    }
}

#[cfg(target_os = "macos")]
async fn run_codesign_on_path(path: &Path, args: &[&'static str]) -> Option<String> {
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;

    if !path.is_absolute() || !path.is_file() {
        return None;
    }
    let mut cmd = tokio::process::Command::new("/usr/bin/codesign");
    cmd.args(args)
        .arg("--")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let mut stderr = child.stderr.take()?;
    tokio::time::timeout(super::collect::COMMAND_TIMEOUT, async {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let cap = 256 * 1024 + 1;
        let _ = (&mut stdout).take(cap).read_to_end(&mut out).await;
        let _ = (&mut stderr).take(cap).read_to_end(&mut err).await;
        let _ = child.wait().await;
        if !err.is_empty() {
            if !out.is_empty() && !out.ends_with(b"\n") {
                out.push(b'\n');
            }
            out.extend_from_slice(&err);
        }
        Some(String::from_utf8_lossy(&out).into_owned())
    })
    .await
    .ok()
    .flatten()
}

#[cfg(target_os = "linux")]
async fn verify_linux_catalog_binary(
    bin_path: &str,
    allowed_packages: &[String],
) -> (Option<bool>, Option<String>) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let path = Path::new(bin_path);
    let safe = |p: &Path| {
        fs::metadata(p).is_ok_and(|m| m.uid() == 0 && m.permissions().mode() & 0o022 == 0)
    };
    if !safe(path) || !path.parent().is_none_or(safe) {
        return (Some(false), None);
    }
    if Path::new("/var/lib/dpkg/status").exists() {
        // Pure-Rust ownership check against `/var/lib/dpkg/info/<pkg>.list` (never passes runtime paths to commands).
        let owner = allowed_packages.iter().find(|pkg| {
            pkg.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'+'))
                && [
                    format!("/var/lib/dpkg/info/{pkg}.list"),
                    format!("/var/lib/dpkg/info/{pkg}:amd64.list"),
                    format!("/var/lib/dpkg/info/{pkg}:arm64.list"),
                ]
                .into_iter()
                .any(|list_path| {
                    fs::read_to_string(list_path)
                        .is_ok_and(|list| list.lines().any(|line| line.trim() == bin_path))
                })
        });
        let Some(owner) = owner else {
            return (Some(false), None);
        };
        let verify = super::collect::run_capped(
            "/usr/bin/dpkg",
            &["--verify"],
            super::collect::COMMAND_TIMEOUT,
            2 * 1024 * 1024,
        )
        .await;
        let signed = verify.map(|out| !probe_parse::package_file_modified(&out, bin_path));
        return (signed, Some(owner.clone()));
    }
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_security_center_product_state_decoding() {
        // Windows Defender enabled + up-to-date: 397568 (0x61100)
        assert_eq!(decode_windows_product_state(397_568), (true, true));
        // Windows Defender disabled + up-to-date: 393472 (0x60100)
        assert_eq!(decode_windows_product_state(393_472), (false, true));
        // Third-party AV enabled + out-of-date definitions: 266256 (0x41010)
        assert_eq!(decode_windows_product_state(266_256), (true, false));
        // Third-party AV enabled + up-to-date definitions: 266240 (0x41000)
        assert_eq!(decode_windows_product_state(266_240), (true, true));
    }

    #[test]
    fn parses_windows_av_and_mp_computer_status() {
        let report = "\
wsc=Bitdefender Antivirus|266240\n\
wsc=Windows Defender|393472\n\
defender_rt=False\n\
defender_sig_age=2\n";
        let (products, sig_age) = parse_windows_av_status(report);
        assert_eq!(products.len(), 2);
        assert_eq!(products[0].product_name, "Bitdefender Antivirus");
        assert!(products[0].enabled);
        assert!(products[0].definitions_up_to_date);
        assert_eq!(products[1].product_name, "Windows Defender");
        assert!(!products[1].enabled);
        assert_eq!(products[1].realtime_protection_enabled, Some(false));
        assert_eq!(sig_age, Some(2));
    }

    #[test]
    fn dotted_version_and_path_expansion_rules() {
        assert_eq!(
            dotted_version_at_least("4.18.24090.11", "4.18.24000"),
            Some(true)
        );
        assert_eq!(dotted_version_at_least("4.18.1", "4.18.1.0"), Some(true));
        assert_eq!(dotted_version_at_least("4.17.9", "4.18"), Some(false));

        assert!(expand_safe_path("/etc/corp/../shadow").is_none());
        assert!(expand_safe_path("relative/path").is_none());
        // UNC / device-namespace paths must be rejected.
        for bad in [
            r"\\server\share\file.exe",
            "//server/share/file",
            r"\\?\C:\Windows\System32\cmd.exe",
            r"\\.\PhysicalDrive0",
            r"\??\C:\Windows\System32\cmd.exe",
        ] {
            assert!(expand_safe_path(bad).is_none(), "expected None for {bad:?}");
        }
        // User profile prefixes are rejected in service context, expanded in non-service context.
        for user_path in [
            "~/bin/agent",
            r"~\agent.exe",
            "$HOME/bin/agent",
            r"%USERPROFILE%\agent.exe",
            r"%LOCALAPPDATA%\Corp\agent.exe",
            r"%APPDATA%\Corp\agent.exe",
        ] {
            assert!(
                expand_safe_path_with_context(user_path, true).is_none(),
                "expected None in service context for {user_path:?}"
            );
            // `%VAR%` prefixes are Windows paths; `~` and `$HOME` expand to this OS's home.
            let windows = user_path.starts_with('%');
            assert!(
                expand_safe_path_for_os(user_path, false, windows).is_some(),
                "expected Some in user context for {user_path:?}"
            );
        }
        let expanded =
            expand_safe_path_for_os("%ProgramFiles%\\Corp\\agent.exe", false, true).unwrap();
        assert!(expanded.ends_with("Corp\\agent.exe"));
        assert!(!expanded.contains('/'));
        assert_eq!(
            expand_safe_path("/usr/bin/falcon-sensor").as_deref(),
            Some("/usr/bin/falcon-sensor")
        );
    }

    #[test]
    fn file_exists_and_sha256_checks() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("marker.txt");
        fs::write(&file, b"xguard-posture").unwrap();
        let path_str = file.to_str().unwrap();

        let (outcome, detail) = check_file_exists(path_str);
        assert_eq!(outcome, PostureCheckOutcome::True);
        assert!(detail.is_none());

        let expected: String = Sha256::digest(b"xguard-posture")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let (h_ok, _) = check_file_hash(path_str, &expected);
        assert_eq!(h_ok, PostureCheckOutcome::True);
        let (h_bad, _) = check_file_hash(path_str, &"00".repeat(32));
        assert_eq!(h_bad, PostureCheckOutcome::False);

        let missing = dir.path().join("missing.txt");
        assert_eq!(
            check_file_exists(missing.to_str().unwrap()).0,
            PostureCheckOutcome::False
        );
    }

    #[cfg(unix)]
    #[test]
    fn fifo_does_not_hang_hash_or_version_checks() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("pipe");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let fifo_str = fifo.to_str().unwrap();
        assert_eq!(
            check_file_hash(fifo_str, &"00".repeat(32)).0,
            PostureCheckOutcome::Unknown
        );
        assert_eq!(
            check_file_version(fifo_str, "1.0.0").0,
            PostureCheckOutcome::Unknown
        );
    }

    /// Attack: a server (or a local caller) delivers `/\attacker\share\x` or `/\.\pipe\x`.
    /// Windows parses any two leading separators as UNC / device namespace, so the SYSTEM
    /// service would authenticate to the attacker (NTLM coercion) or connect to a pipe whose
    /// server impersonates it.
    #[test]
    fn custom_check_paths_reject_mixed_separator_unc_and_device_bypasses() {
        let attacks = [
            r"/\attacker\share\x.exe",
            r"\/attacker/share/x.exe",
            r"/\.\pipe\xguard_daemon",
            r"\/.\pipe\x",
            r"/\?\C:\Windows\System32\cmd.exe",
            r"/\?\UNC\attacker\share",
            r"\\attacker\share",
            r"//attacker/share",
            r"\\.\pipe\x",
            r"\\?\C:\x",
            r"\??\C:\x",
            r"/??/C:/x",
            r"  /\attacker\share",
        ];
        for windows in [true, false] {
            for service in [true, false] {
                for bad in attacks {
                    assert!(
                        expand_safe_path_for_os(bad, service, windows).is_none(),
                        "accepted {bad:?} (windows={windows}, service={service})"
                    );
                }
            }
        }
        // Windows accepts only drive-letter paths, normalised to backslashes.
        assert_eq!(
            expand_safe_path_for_os("C:/Program Files/Corp/agent.exe", true, true).as_deref(),
            Some(r"C:\Program Files\Corp\agent.exe")
        );
        for bad in [
            "/etc/passwd",
            r"\Windows\System32\cmd.exe",
            "C:relative.exe",
            r"C:\\attacker\share",
            r"C:\x\file.txt:stream",
            r"C:\Users\Public\CON",
            r"C:\Temp\nul.txt",
            r"C:\Temp\COM1",
            r"C:\Temp\lpt9.log",
            r"1:\x",
        ] {
            assert!(
                expand_safe_path_for_os(bad, true, true).is_none(),
                "windows accepted {bad:?}"
            );
        }
        // Unix accepts only absolute paths.
        assert!(expand_safe_path_for_os(r"C:\x", true, false).is_none());
        assert!(expand_safe_path_for_os(r"/\x", true, false).is_none());
        assert_eq!(
            expand_safe_path_for_os("/opt/corp/agent", true, false).as_deref(),
            Some("/opt/corp/agent")
        );
        // An environment variable that expands to a UNC or device path is rejected too.
        for evil in [r"\\attacker\share", r"/\attacker\share", r"\\.\pipe"] {
            let env = |var: &str| (var == "ProgramData").then(|| evil.to_owned());
            assert!(
                expand_safe_path_impl(r"%ProgramData%\Corp\x.exe", true, true, &env).is_none(),
                "accepted expansion to {evil:?}"
            );
        }
        let env = |var: &str| (var == "ProgramData").then(|| r"D:\Data".to_owned());
        assert_eq!(
            expand_safe_path_impl(r"%ProgramData%\Corp\x.exe", true, true, &env).as_deref(),
            Some(r"D:\Data\Corp\x.exe")
        );
        // None of the evaluators touches such a path: the result is Unknown, never False.
        for bad in [r"/\attacker\share\x.exe", r"/\.\pipe\x"] {
            assert_eq!(check_file_exists(bad).0, PostureCheckOutcome::Unknown);
            assert_eq!(
                check_file_hash(bad, &"00".repeat(32)).0,
                PostureCheckOutcome::Unknown
            );
            assert_eq!(
                check_file_version(bad, "1.0").0,
                PostureCheckOutcome::Unknown
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn file_version_reads_bundle_plist_through_safe_open() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("Corp.app");
        fs::create_dir_all(app.join("Contents")).unwrap();
        fs::write(
            app.join("Contents").join("Info.plist"),
            br#"<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleShortVersionString</key><string>5.2.1</string></dict></plist>"#,
        )
        .unwrap();
        let app_str = app.to_str().unwrap();
        assert_eq!(
            check_file_version(app_str, "5.0").0,
            PostureCheckOutcome::True
        );
        assert_eq!(
            check_file_version(app_str, "6.0").0,
            PostureCheckOutcome::False
        );
        let missing = dir.path().join("Missing.app");
        assert_eq!(
            check_file_version(missing.to_str().unwrap(), "1.0").0,
            PostureCheckOutcome::False
        );
        // A directory with no plist is Unknown, not readable as a PE file.
        let empty = dir.path().join("Empty.app");
        fs::create_dir_all(&empty).unwrap();
        assert_eq!(
            check_file_version(empty.to_str().unwrap(), "1.0").0,
            PostureCheckOutcome::Unknown
        );
    }

    #[test]
    fn canonical_probe_id_and_catalog_digest_match_core_vectors() {
        let acme = PostureCatalogProduct {
            id: "acme_edr".into(),
            name: "Acme EDR".into(),
            process_names: vec!["acmed".into(), "acme-agent".into(), "acmed".into()],
            service_names: vec!["AcmeSvc".into()],
            install_paths: vec![r"C:\Program Files\Acme".into()],
            bundle_ids: vec!["com.acme.edr".into()],
            package_names: vec!["com.acme.mobile".into()],
            windows_signer: Some("Acme Security Inc.".into()),
            macos_team_id: Some("TEAM123456".into()),
            linux_packages: vec!["acme-edr".into()],
        };
        assert_eq!(
            catalog_digest(&[acme]),
            "cd06f58e89bffc7c5368e1804ed313aa9ed2b149d2fed26f6a9557f3816322df"
        );

        let check = PostureCustomCheck {
            id: String::new(),
            kind: PostureCustomCheckKind::FileExists as i32,
            path: Some("/usr/bin/true".into()),
            ..Default::default()
        };
        let pid = canonical_probe_id(&check);
        assert!(pid.starts_with("cc_") && pid.len() == 19);
    }

    #[tokio::test]
    async fn evaluate_custom_checks_rejects_spoofed_ids_and_strips_details() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("marker.txt");
        fs::write(&file, b"ok").unwrap();

        let mut real_check = PostureCustomCheck {
            id: String::new(),
            kind: PostureCustomCheckKind::FileExists as i32,
            path: Some(file.to_str().unwrap().into()),
            ..Default::default()
        };
        let expected_id = canonical_probe_id(&real_check);
        real_check.id = expected_id.clone();

        let spoofed = PostureCustomCheck {
            id: "cc_0000000000000000".into(),
            kind: PostureCustomCheckKind::FileExists as i32,
            path: Some(file.to_str().unwrap().into()),
            ..Default::default()
        };

        let results = evaluate_custom_checks(&[real_check, spoofed], None, None).await;
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].id, expected_id);
        assert_eq!(results[0].outcome, PostureCheckOutcome::True as i32);
        assert!(results[0].matched_detail.is_none());

        assert_eq!(results[1].id, expected_id);
        assert_eq!(results[1].outcome, PostureCheckOutcome::Unknown as i32);
        assert!(results[1].matched_detail.is_none());
    }

    #[test]
    fn pe_and_plist_version_parsers() {
        // Synthetic VS_FIXEDFILEINFO block: signature 0xFEEF04BD, strucVersion, fileVersionMS=0x00020004 (2.4), LS=0x00010002 (1.2)
        let mut pe = vec![0x4D, 0x5A, 0x00, 0x00];
        pe.extend_from_slice(&[0xBD, 0x04, 0xEF, 0xFE]); // dwSignature
        pe.extend_from_slice(&1u32.to_le_bytes()); // dwStrucVersion
        pe.extend_from_slice(&((2u32 << 16) | 4).to_le_bytes()); // dwFileVersionMS
        pe.extend_from_slice(&((1u32 << 16) | 2).to_le_bytes()); // dwFileVersionLS
        assert_eq!(parse_pe_file_version(&pe).as_deref(), Some("2.4.1.2"));

        let plist_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.crowdstrike.falcon.App</string>
<key>CFBundleShortVersionString</key><string>7.14.18201</string>
</dict></plist>"#;
        let (bid, ver) = parse_plist_bundle_version(plist_xml).unwrap();
        assert_eq!(bid.as_deref(), Some("com.crowdstrike.falcon.App"));
        assert_eq!(ver.as_deref(), Some("7.14.18201"));
    }

    #[test]
    fn os_inventory_and_registry_parsers() {
        let launchd =
            "PID\tStatus\tLabel\n123\t0\tcom.crowdstrike.falcon.Agent\n-\t0\tcom.corp.stopped\n";
        let lc = parse_launchctl_list(launchd);
        assert_eq!(lc.get("com.crowdstrike.falcon.agent"), Some(&true));
        assert_eq!(lc.get("com.corp.stopped"), Some(&false));

        let systemd = "  falcon-sensor.service   loaded active   running CrowdStrike Falcon\n\
                         wazuh-agent.service     loaded inactive dead    Wazuh agent\n";
        let units = parse_systemctl_units(systemd);
        assert_eq!(units.get("falcon-sensor"), Some(&true));
        assert_eq!(units.get("wazuh-agent"), Some(&false));

        let unit_files = "falcon-sensor.service enabled\nclamav-daemon.service disabled\n";
        assert!(parse_systemctl_unit_files(unit_files).contains("clamav-daemon"));

        let dpkg =
            "mdatp\t101.24072.0005\tinstall ok installed\nbadpkg\t1.0\tdeinstall ok config-files\n";
        let d_apps = parse_dpkg_apps(dpkg);
        assert_eq!(
            d_apps.get("mdatp").map(String::as_str),
            Some("101.24072.0005")
        );
        assert!(!d_apps.contains_key("badpkg"));

        let rpm = "falcon-sensor\t7.10.0\n";
        assert_eq!(
            parse_rpm_apps(rpm).get("falcon-sensor").map(String::as_str),
            Some("7.10.0")
        );

        let profiles = "_computerlevel[1] attribute: profileIdentifier: com.corp.mdm.edr\n";
        assert!(parse_macos_profiles(profiles).contains("com.corp.mdm.edr"));

        assert_eq!(
            eval_registry_match(Some("1"), PostureRegistryOperator::Exists as i32, None),
            (PostureCheckOutcome::True, None)
        );
        assert_eq!(
            eval_registry_match(
                Some("Corp"),
                PostureRegistryOperator::Equals as i32,
                Some("corp")
            ),
            (PostureCheckOutcome::True, None)
        );
        assert_eq!(
            eval_registry_match(
                Some("Version 10.2"),
                PostureRegistryOperator::Contains as i32,
                Some("10.2")
            ),
            (PostureCheckOutcome::True, None)
        );
        assert_eq!(
            eval_registry_match(
                Some("10.0.22631"),
                PostureRegistryOperator::AtLeast as i32,
                Some("10.0.19045")
            ),
            (PostureCheckOutcome::True, None)
        );
        assert_eq!(
            eval_registry_match(
                Some("10.0.18000"),
                PostureRegistryOperator::AtLeast as i32,
                Some("10.0.19045")
            ),
            (PostureCheckOutcome::False, None)
        );
    }
}
