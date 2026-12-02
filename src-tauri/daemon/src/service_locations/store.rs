//! Validated, root-only storage of service locations: one JSON file per instance.

use std::{
    collections::HashSet,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    str::FromStr,
};

use serde::{Deserialize, Serialize};
use xguard_client_proto::xguard::client::v1::{
    SaveServiceLocationsRequest, ServiceLocationMode as ProtoMode,
};
use xguard_wireguard_rs::{key::Key, net::IpAddrMask};

/// Format version of the stored files.
pub const SCHEMA_VERSION: u32 = 1;
/// Limits keeping one misbehaving caller from filling the disk or the routing table.
pub const MAX_LOCATIONS_PER_INSTANCE: usize = 32;
pub const MAX_INSTANCES: usize = 16;
const MAX_FILE_SIZE: u64 = 256 * 1024;
const MAX_NAME_LENGTH: usize = 128;
const MAX_LIST_LENGTH: usize = 4096;
const MAX_HOST_LENGTH: usize = 253;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StoreError {
    #[error("invalid {field}: {reason}")]
    Invalid { field: &'static str, reason: String },
    #[error("too many service locations (at most {MAX_LOCATIONS_PER_INSTANCE} per instance)")]
    TooManyLocations,
    #[error("too many instances with service locations (at most {MAX_INSTANCES})")]
    TooManyInstances,
    #[error("storage error: {0}")]
    Io(String),
}

impl From<std::io::Error> for StoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

fn invalid(field: &'static str, reason: impl Into<String>) -> StoreError {
    StoreError::Invalid {
        field,
        reason: reason.into(),
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Up only while no user is signed in.
    PreLogon,
    /// Always up.
    AlwaysOn,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct StoredLocation {
    pub network_id: i64,
    pub name: String,
    pub address: String,
    pub pubkey: String,
    pub endpoint: String,
    pub allowed_ips: String,
    pub dns: Option<String>,
    pub keepalive_interval: u16,
    pub mtu: Option<u32>,
    pub mode: Mode,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct StoredInstance {
    pub schema_version: u32,
    pub instance_id: String,
    pub private_key: String,
    pub locations: Vec<StoredLocation>,
}

impl std::fmt::Debug for StoredInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredInstance")
            .field("instance_id", &self.instance_id)
            .field("private_key", &"***")
            .field("locations", &self.locations)
            .finish()
    }
}

/// A UUID in canonical lowercase form (it names the file, so nothing else is accepted).
pub fn validate_instance_id(id: &str) -> Result<String, StoreError> {
    let id = id.trim().to_ascii_lowercase();
    let valid = id.len() == 36
        && id.char_indices().all(|(index, c)| match index {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        });
    if valid {
        Ok(id)
    } else {
        Err(invalid("instance_id", "not a UUID"))
    }
}

fn validate_key(field: &'static str, key: &str) -> Result<(), StoreError> {
    Key::from_str(key.trim())
        .map(|_| ())
        .map_err(|_| invalid(field, "not a WireGuard key"))
}

fn validate_name(name: &str) -> Result<String, StoreError> {
    let name = name.trim();
    if name.is_empty()
        || name.chars().count() > MAX_NAME_LENGTH
        || name.chars().any(char::is_control)
    {
        return Err(invalid(
            "name",
            "empty, too long or contains control characters",
        ));
    }
    Ok(name.to_owned())
}

fn validate_addresses(field: &'static str, list: &str) -> Result<String, StoreError> {
    if list.len() > MAX_LIST_LENGTH {
        return Err(invalid(field, "too long"));
    }
    let parsed: Vec<String> = list
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            IpAddrMask::from_str(entry)
                .map(|_| entry.to_owned())
                .map_err(|_| invalid(field, format!("{entry:?} is not an address")))
        })
        .collect::<Result<_, _>>()?;
    if parsed.is_empty() {
        return Err(invalid(field, "empty"));
    }
    Ok(parsed.join(","))
}

/// `host:port` or `[v6]:port`, syntax only: the host is resolved when the tunnel comes up.
pub fn validate_endpoint(endpoint: &str) -> Result<String, StoreError> {
    let endpoint = endpoint.trim();
    let (host, port) = endpoint
        .rsplit_once(':')
        .ok_or_else(|| invalid("endpoint", "missing port"))?;
    port.parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| invalid("endpoint", "bad port"))?;
    let host_ok = if let Some(v6) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        v6.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        !host.is_empty()
            && host.len() <= MAX_HOST_LENGTH
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    };
    if !host_ok {
        return Err(invalid("endpoint", "bad host"));
    }
    Ok(endpoint.to_owned())
}

pub(crate) fn validate_dns(dns: &str) -> Result<Option<String>, StoreError> {
    xguard_client_common::validate_dns(dns).map_err(|reason| invalid("dns", reason))
}

impl StoredInstance {
    /// Validates and canonicalizes a save request from the app.
    pub fn from_request(request: &SaveServiceLocationsRequest) -> Result<Self, StoreError> {
        let instance_id = validate_instance_id(&request.instance_id)?;
        validate_key("private_key", &request.private_key)?;
        if request.service_locations.len() > MAX_LOCATIONS_PER_INSTANCE {
            return Err(StoreError::TooManyLocations);
        }
        let mut locations = Vec::with_capacity(request.service_locations.len());
        for location in &request.service_locations {
            validate_key("pubkey", &location.pubkey)?;
            let mode = match ProtoMode::try_from(location.mode) {
                Ok(ProtoMode::PreLogon) => Mode::PreLogon,
                Ok(ProtoMode::AlwaysOn) => Mode::AlwaysOn,
                Err(_) => return Err(invalid("mode", "unknown")),
            };
            if location.posture_check_required {
                return Err(invalid(
                    "posture_check_required",
                    "service locations cannot use posture checks",
                ));
            }
            locations.push(StoredLocation {
                network_id: location.core_location_id,
                name: validate_name(&location.name)?,
                address: validate_addresses("address", &location.address)?,
                pubkey: location.pubkey.trim().to_owned(),
                endpoint: validate_endpoint(&location.endpoint)?,
                allowed_ips: validate_addresses("allowed_ips", &location.allowed_ips)?,
                dns: validate_dns(&location.dns)?,
                keepalive_interval: u16::try_from(location.keepalive_interval.min(3600))
                    .unwrap_or(25),
                mtu: location.mtu.filter(|mtu| (576..=9200).contains(mtu)),
                mode,
            });
        }
        locations.sort_by_key(|location| location.network_id);
        locations.dedup_by_key(|location| location.network_id);
        Ok(Self {
            schema_version: SCHEMA_VERSION,
            instance_id,
            private_key: request.private_key.trim().to_owned(),
            locations,
        })
    }

    /// Re-checks a file read from disk.
    fn validate_loaded(&self) -> Result<(), StoreError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(invalid("schema_version", "unsupported"));
        }
        validate_instance_id(&self.instance_id)?;
        validate_key("private_key", &self.private_key)?;
        if self.locations.len() > MAX_LOCATIONS_PER_INSTANCE {
            return Err(StoreError::TooManyLocations);
        }
        let mut seen_ids = HashSet::with_capacity(self.locations.len());
        for location in &self.locations {
            if !seen_ids.insert(location.network_id) {
                return Err(invalid("network_id", "duplicate"));
            }
            validate_key("pubkey", &location.pubkey)?;
            validate_name(&location.name)?;
            validate_addresses("address", &location.address)?;
            validate_addresses("allowed_ips", &location.allowed_ips)?;
            validate_endpoint(&location.endpoint)?;
            if let Some(dns) = &location.dns {
                validate_dns(dns)?;
            }
            if location.keepalive_interval > 3600 {
                return Err(invalid("keepalive_interval", "too large"));
            }
            if location.mtu.is_some_and(|mtu| !(576..=9200).contains(&mtu)) {
                return Err(invalid("mtu", "out of range"));
            }
        }
        Ok(())
    }
}

/// What Core configured for one location of the device, as the service polled it from Edge.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerLocation {
    pub address: String,
    pub pubkey: String,
    pub endpoint: String,
    pub allowed_ips: String,
    pub dns: Option<String>,
    /// `client_types::ServiceLocationMode` (1 disabled, 2 pre-logon, 3 always-on).
    pub service_location_mode: Option<i32>,
}

/// Canonical form of an address list: parsed, deduplicated and sorted.
fn address_set(list: &str) -> Option<Vec<String>> {
    let mut set: Vec<String> = list
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            IpAddrMask::from_str(entry)
                .ok()
                .map(|mask| mask.to_string())
        })
        .collect::<Option<_>>()?;
    set.sort();
    set.dedup();
    Some(set)
}

/// `0.0.0.0/0` and `::/0`, the routes the app sends when the instance forces all traffic.
fn is_default_route_set(set: &[String]) -> bool {
    !set.is_empty()
        && set
            .iter()
            .all(|entry| entry == "0.0.0.0/0" || entry == "::/0")
}

impl StoredInstance {
    /// Checks service locations sent by an unprivileged caller against the configuration the
    /// service polled from Edge itself: every location must be one Core configured for this
    /// device as a service location in the same mode, with the same key, endpoint, address,
    /// routes and DNS. Routes for all traffic (`0.0.0.0/0`, `::/0`) are accepted only where
    /// the server configured them, or when the instance's traffic policy forces all traffic.
    pub fn check_against_server(
        &self,
        server: &std::collections::HashMap<i64, ServerLocation>,
        force_all_traffic: bool,
    ) -> Result<(), StoreError> {
        for location in &self.locations {
            let Some(config) = server.get(&location.network_id) else {
                return Err(invalid(
                    "core_location_id",
                    format!("{} is not a location of this device", location.network_id),
                ));
            };
            let mode = match location.mode {
                Mode::PreLogon => 2,
                Mode::AlwaysOn => 3,
            };
            if config.service_location_mode != Some(mode) {
                return Err(invalid(
                    "mode",
                    "the server does not configure this location as such a service location",
                ));
            }
            if config.pubkey.trim() != location.pubkey
                || config.endpoint.trim() != location.endpoint
            {
                return Err(invalid("pubkey", "differs from the server's configuration"));
            }
            if address_set(&config.address) != address_set(&location.address) {
                return Err(invalid(
                    "address",
                    "differs from the server's configuration",
                ));
            }
            let requested = address_set(&location.allowed_ips)
                .ok_or_else(|| invalid("allowed_ips", "not addresses"))?;
            let configured = address_set(&config.allowed_ips).unwrap_or_default();
            let forced = force_all_traffic && is_default_route_set(&requested);
            if requested != configured && !forced {
                return Err(invalid(
                    "allowed_ips",
                    "differs from the server's configuration (routes for all traffic need the \
                     server's force-all-traffic policy)",
                ));
            }
            let configured_dns = validate_dns(config.dns.as_deref().unwrap_or_default())?;
            if configured_dns != location.dns {
                return Err(invalid("dns", "differs from the server's configuration"));
            }
        }
        Ok(())
    }
}

/// One directory, readable only by the service account.
#[derive(Clone, Debug)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Default location: `/etc/xguard/service_locations` on Unix; on Windows the service
    /// account's local app data (`SYSTEM` profile), which users cannot read.
    #[must_use]
    pub fn default_dir() -> PathBuf {
        #[cfg(windows)]
        {
            std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    PathBuf::from(r"C:\Windows\System32\config\systemprofile\AppData\Local")
                })
                .join("XGuard")
                .join("service_locations")
        }
        #[cfg(not(windows))]
        {
            PathBuf::from("/etc/xguard/service_locations")
        }
    }

    fn ensure_dir(&self) -> Result<(), StoreError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            match fs::symlink_metadata(&self.dir) {
                Ok(meta) => {
                    if !meta.file_type().is_dir() {
                        return Err(StoreError::Io("not a directory".into()));
                    }
                    if meta.uid() != nix::unistd::geteuid().as_raw() {
                        return Err(StoreError::Io("unexpected directory owner".into()));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir_all(&self.dir)?;
                }
                Err(err) => return Err(err.into()),
            }
            fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))?;
            check_dir_private(&self.dir)?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(&self.dir)?;
        Ok(())
    }

    fn path(&self, instance_id: &str) -> Result<PathBuf, StoreError> {
        Ok(self
            .dir
            .join(format!("{}.json", validate_instance_id(instance_id)?)))
    }

    /// Saves an instance's locations; an empty list removes the file. Returns whether anything
    /// changed on disk.
    pub fn save(&self, instance: &StoredInstance) -> Result<bool, StoreError> {
        if instance.locations.is_empty() {
            return self.delete(&instance.instance_id);
        }
        self.ensure_dir()?;
        let path = self.path(&instance.instance_id)?;
        let json = serde_json::to_string_pretty(instance)
            .map_err(|err| StoreError::Io(err.to_string()))?;
        if read_private_file_bytes(&path)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .is_some_and(|existing| existing == json)
        {
            return Ok(false);
        }
        if !path.exists() && self.instance_files()?.len() >= MAX_INSTANCES {
            return Err(StoreError::TooManyInstances);
        }
        // Write a private temporary file, then rename over the old one: readers never see a
        // partial file and the secret is never world-readable, even briefly.
        let tmp = path.with_extension("json.tmp");
        let _ = fs::remove_file(&tmp);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(json.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &path)?;
        Ok(true)
    }

    /// Removes an instance's locations. Returns whether a file was removed.
    pub fn delete(&self, instance_id: &str) -> Result<bool, StoreError> {
        #[cfg(unix)]
        match fs::symlink_metadata(&self.dir) {
            Ok(_) => check_dir_private(&self.dir)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err.into()),
        }
        match fs::remove_file(self.path(instance_id)?) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    fn instance_files(&self) -> Result<Vec<PathBuf>, StoreError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err.into()),
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension().is_some_and(|ext| ext == "json")
                    && path
                        .file_stem()
                        .and_then(|stem| stem.to_str())
                        .is_some_and(|stem| validate_instance_id(stem).is_ok())
            })
            .collect();
        files.sort();
        Ok(files)
    }

    /// Everything stored. Files that are unreadable, oversized, links or invalid are skipped.
    pub fn load_all(&self) -> Vec<StoredInstance> {
        #[cfg(unix)]
        match fs::symlink_metadata(&self.dir) {
            Ok(_) => {
                if let Err(err) = check_dir_private(&self.dir) {
                    tracing::error!(
                        "Refusing service locations directory {}: {err}",
                        self.dir.display()
                    );
                    return Vec::new();
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
            Err(err) => {
                tracing::error!(
                    "Failed to stat service locations directory {}: {err}",
                    self.dir.display()
                );
                return Vec::new();
            }
        }
        let files = match self.instance_files() {
            Ok(files) => files,
            Err(err) => {
                tracing::error!("Failed to list service locations: {err}");
                return Vec::new();
            }
        };
        files
            .into_iter()
            .take(MAX_INSTANCES)
            .filter_map(|path| match load_file(&path) {
                Ok(instance) => Some(instance),
                Err(err) => {
                    tracing::warn!("Ignoring service location file {}: {err}", path.display());
                    None
                }
            })
            .collect()
    }
}

#[cfg(unix)]
fn check_dir_private(dir: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::symlink_metadata(dir)?;
    if !metadata.file_type().is_dir() {
        return Err(StoreError::Io("not a directory".into()));
    }
    if metadata.uid() != nix::unistd::geteuid().as_raw() {
        return Err(StoreError::Io("unexpected directory owner".into()));
    }
    if metadata.mode() & 0o077 != 0 {
        return Err(StoreError::Io("directory permissions too open".into()));
    }
    Ok(())
}

fn read_private_file_bytes(path: &Path) -> Result<Vec<u8>, StoreError> {
    let file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
                .open(path)?;
            let metadata = file.metadata()?;
            if !metadata.file_type().is_file() {
                return Err(StoreError::Io("not a regular file".into()));
            }
            if metadata.uid() != nix::unistd::geteuid().as_raw() {
                return Err(StoreError::Io("unexpected file owner".into()));
            }
            if metadata.mode() & 0o077 != 0 {
                return Err(StoreError::Io("file permissions too open".into()));
            }
            if metadata.len() > MAX_FILE_SIZE {
                return Err(StoreError::Io("file too large".into()));
            }
            file
        }
        #[cfg(not(unix))]
        {
            let metadata = fs::symlink_metadata(path)?;
            if !metadata.file_type().is_file() {
                return Err(StoreError::Io("not a regular file".into()));
            }
            if metadata.len() > MAX_FILE_SIZE {
                return Err(StoreError::Io("file too large".into()));
            }
            fs::File::open(path)?
        }
    };
    let mut raw = Vec::new();
    file.take(MAX_FILE_SIZE + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_FILE_SIZE {
        return Err(StoreError::Io("file too large".into()));
    }
    Ok(raw)
}

fn load_file(path: &Path) -> Result<StoredInstance, StoreError> {
    let raw = read_private_file_bytes(path)?;
    let instance: StoredInstance =
        serde_json::from_slice(&raw).map_err(|err| StoreError::Io(err.to_string()))?;
    instance.validate_loaded()?;
    let expected = path.file_stem().and_then(|stem| stem.to_str());
    if expected != Some(instance.instance_id.as_str()) {
        return Err(invalid("instance_id", "does not match the file name"));
    }
    Ok(instance)
}
