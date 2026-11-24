//! Pure parsers and tables for the enterprise posture probes (facts revision 3): named EDR
//! agents and their vendor signatures, the forbidden-process watchlist, root CA thumbprints,
//! MDM enrollment, IP forwarding, debugger state and the joined directory domain.
//!
//! Like [`super::parse`], every parser returns `None` (or "not verified") when the output is
//! not what it expects, so a surprising output never turns into a passing fact.

use base64::Engine;
use sha2::{Digest, Sha256};
use xguard_client_proto::xguard::client_types::PostureProcessMatch;

/// How the client finds and verifies one named EDR agent on each platform.
///
/// The IDs match Core's catalog (`crates/xguard_core/src/posture/probes.rs`). Paths, service
/// names and signer identities follow the vendors' documented install layouts; they are not
/// verified on real machines with every agent (see `device-posture.md`).
#[derive(Debug)]
pub struct AgentIdentity {
    pub id: &'static str,
    /// Windows service names.
    pub windows_services: &'static [&'static str],
    /// Lowercase words, one of which the Authenticode signer's CN or O must contain.
    pub windows_signers: &'static [&'static str],
    /// macOS process names (file name of the executable).
    pub macos_processes: &'static [&'static str],
    /// macOS binary or bundle checked with `codesign`, first one that exists.
    pub macos_paths: &'static [&'static str],
    /// Apple Developer Team IDs of the vendor.
    pub macos_team_ids: &'static [&'static str],
    /// Linux process names (`comm`, cut to 15 bytes by the kernel).
    pub linux_processes: &'static [&'static str],
    /// Linux binaries, first one that exists.
    pub linux_paths: &'static [&'static str],
    /// Packages (deb or rpm) the binary must belong to.
    pub linux_packages: &'static [&'static str],
}

pub const AGENTS: &[AgentIdentity] = &[
    AgentIdentity {
        id: "crowdstrike_falcon",
        windows_services: &["CSFalconService"],
        windows_signers: &["crowdstrike"],
        macos_processes: &["com.crowdstrike.falcon.Agent"],
        macos_paths: &["/Applications/Falcon.app"],
        macos_team_ids: &["X9E956P446"],
        linux_processes: &["falcon-sensor"],
        linux_paths: &["/opt/CrowdStrike/falcon-sensor", "/opt/CrowdStrike/falcond"],
        linux_packages: &["falcon-sensor"],
    },
    AgentIdentity {
        id: "sentinelone",
        windows_services: &["SentinelAgent"],
        windows_signers: &["sentinel labs", "sentinelone"],
        macos_processes: &["sentineld"],
        macos_paths: &["/Library/Sentinel/sentinel-agent.bundle"],
        macos_team_ids: &["4AYE5J54KN"],
        linux_processes: &["s1-agent"],
        linux_paths: &[
            "/opt/sentinelone/bin/s1-agent",
            "/opt/sentinelone/bin/sentinelone-agent",
        ],
        linux_packages: &["SentinelAgent", "sentinelagent"],
    },
    AgentIdentity {
        id: "defender_endpoint",
        windows_services: &["Sense"],
        windows_signers: &["microsoft"],
        macos_processes: &["wdavdaemon", "wdavdaemon_enterprise"],
        macos_paths: &["/Applications/Microsoft Defender.app"],
        macos_team_ids: &["UBF8T346G9"],
        linux_processes: &["wdavdaemon"],
        linux_paths: &["/opt/microsoft/mdatp/sbin/wdavdaemon"],
        linux_packages: &["mdatp"],
    },
    AgentIdentity {
        id: "wazuh",
        windows_services: &["WazuhSvc"],
        windows_signers: &["wazuh"],
        macos_processes: &["wazuh-agentd"],
        macos_paths: &["/Library/Ossec/bin/wazuh-agentd"],
        // Not known here: any Developer ID signature naming Wazuh is accepted.
        macos_team_ids: &[],
        linux_processes: &["wazuh-agentd"],
        linux_paths: &["/var/ossec/bin/wazuh-agentd"],
        linux_packages: &["wazuh-agent"],
    },
    AgentIdentity {
        id: "osquery",
        windows_services: &["osqueryd"],
        windows_signers: &["osquery"],
        macos_processes: &["osqueryd"],
        macos_paths: &["/opt/osquery/lib/osquery.app"],
        macos_team_ids: &["3522FA9PXF"],
        linux_processes: &["osqueryd"],
        linux_paths: &["/opt/osquery/bin/osqueryd", "/usr/bin/osqueryd"],
        linux_packages: &["osquery"],
    },
    AgentIdentity {
        id: "clamav",
        windows_services: &[],
        windows_signers: &[],
        macos_processes: &[],
        macos_paths: &[],
        macos_team_ids: &[],
        linux_processes: &["clamd"],
        linux_paths: &["/usr/sbin/clamd", "/usr/bin/clamd"],
        linux_packages: &["clamav-daemon", "clamd", "clamav", "clamav-server"],
    },
];

/// Developer ID vendor names for agents without a known Team ID.
fn macos_vendor_word(id: &str) -> Option<&'static str> {
    match id {
        "wazuh" => Some("wazuh"),
        _ => None,
    }
}

/// Linux cuts process names to this many bytes.
pub const LINUX_COMM_LEN: usize = 15;

/// Whether a process name matches `expected`, allowing for the kernel's 15-byte cut.
#[must_use]
pub fn comm_matches(comm: &str, expected: &str, truncated_at: Option<usize>) -> bool {
    comm == expected
        || truncated_at.is_some_and(|len| comm.len() == len && expected.starts_with(comm))
}

/// A field (`CN`, `O`) of an X.500 subject such as `CN=CrowdStrike, Inc., O=CrowdStrike, Inc.,
/// L=Irvine, C=US`. Values may contain commas, so the next `, KEY=` ends a value.
#[must_use]
pub fn subject_field<'a>(subject: &'a str, key: &str) -> Option<&'a str> {
    let mut rest = subject;
    loop {
        let (name, value) = rest.split_once('=')?;
        let value_end = find_next_key(value).unwrap_or(value.len());
        if name.trim().eq_ignore_ascii_case(key) {
            return Some(value[..value_end].trim().trim_matches('"'));
        }
        rest = value.get(value_end..)?.trim_start_matches([',', ' ']);
        if rest.is_empty() {
            return None;
        }
    }
}

/// Byte offset of the next `, KEY=` in a subject value.
fn find_next_key(value: &str) -> Option<usize> {
    let bytes = value.as_bytes();
    let mut index = 0;
    while let Some(offset) = value[index..].find(", ") {
        let start = index + offset;
        let key: String = value[start + 2..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '.')
            .collect();
        if !key.is_empty() && bytes.get(start + 2 + key.len()) == Some(&b'=') {
            return Some(start);
        }
        index = start + 2;
    }
    None
}

/// Whether a `Get-AuthenticodeSignature` result is a valid signature by the vendor: status
/// `Valid` and a signer CN or O containing one of `signers`.
#[must_use]
pub fn authenticode_vendor_signed(status: &str, subject: &str, signers: &[&str]) -> Option<bool> {
    match status.trim() {
        "" => None,
        "Valid" => {
            let names = [subject_field(subject, "CN"), subject_field(subject, "O")];
            Some(names.into_iter().flatten().any(|name| {
                let name = name.to_ascii_lowercase();
                signers.iter().any(|signer| name.contains(signer))
            }))
        }
        // NotSigned, HashMismatch, NotTrusted, UnknownError, Incompatible.
        _ => Some(false),
    }
}

/// What `codesign -dv --verbose=4 <path>` prints (on stderr).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CodesignInfo {
    pub team_id: Option<String>,
    /// `Authority=` lines, leaf first.
    pub authorities: Vec<String>,
}

#[must_use]
pub fn codesign_info(output: &str) -> CodesignInfo {
    let mut info = CodesignInfo::default();
    for line in output.lines().map(str::trim) {
        if let Some(team) = line.strip_prefix("TeamIdentifier=") {
            let team = team.trim();
            if !team.is_empty() && team != "not set" {
                info.team_id = Some(team.to_owned());
            }
        } else if let Some(authority) = line.strip_prefix("Authority=") {
            info.authorities.push(authority.trim().to_owned());
        }
    }
    info
}

/// Whether a macOS agent is signed by its vendor: `codesign --verify --strict` printed nothing
/// (a valid signature), the chain ends at Apple's root, and the Team ID is the vendor's (or,
/// for agents without a known Team ID, the Developer ID certificate names the vendor).
#[must_use]
pub fn macos_vendor_signed(agent: &AgentIdentity, info: &str, verify: &str) -> Option<bool> {
    if verify.contains("No such file or directory") || info.contains("No such file or directory") {
        return None;
    }
    if !verify.trim().is_empty() {
        // "invalid signature", "code object is not signed at all", "a sealed resource is
        // missing or invalid", …
        return Some(false);
    }
    let info = codesign_info(info);
    if info.authorities.last().map(String::as_str) != Some("Apple Root CA") {
        return Some(false);
    }
    if info
        .team_id
        .as_deref()
        .is_some_and(|team| agent.macos_team_ids.contains(&team))
    {
        return Some(true);
    }
    if agent.macos_team_ids.is_empty() {
        if let (Some(word), Some(leaf)) = (macos_vendor_word(agent.id), info.authorities.first()) {
            let leaf = leaf.to_ascii_lowercase();
            return Some(leaf.starts_with("developer id application:") && leaf.contains(word));
        }
    }
    Some(false)
}

/// The package named by `dpkg -S <path>`: `falcon-sensor: /opt/CrowdStrike/falcon-sensor` (or
/// `pkg:amd64: …`). `None` when no package owns the path.
#[must_use]
pub fn dpkg_owner(output: &str, path: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let (packages, owned) = line.rsplit_once(": ")?;
        (owned.trim() == path).then(|| {
            let first = packages.split(',').next().unwrap_or_default().trim();
            first.split(':').next().unwrap_or_default().to_owned()
        })
    })
}

/// The package named by `rpm -qf --qf '%{NAME}\n' <path>`; `None` for "not owned".
#[must_use]
pub fn rpm_owner(output: &str) -> Option<String> {
    let line = output
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())?;
    (!line.contains(' ') && !line.contains("not owned")).then(|| line.to_owned())
}

/// Whether `dpkg --verify` or `rpm -V` reports `path` as changed (digest flag `5` in the third
/// column) or missing.
#[must_use]
pub fn package_file_modified(verify_output: &str, path: &str) -> bool {
    verify_output.lines().any(|line| {
        let line = line.trim();
        if !line.ends_with(path) {
            return false;
        }
        let flags = line.split_whitespace().next().unwrap_or_default();
        flags == "missing" || flags.as_bytes().get(2) == Some(&b'5')
    })
}

/// The canonical form of a process name: lowercase, without `.exe`.
#[must_use]
pub fn canonical_process_name(name: &str) -> String {
    let name = name.trim().to_ascii_lowercase();
    match name.strip_suffix(".exe") {
        Some(stem) if !stem.is_empty() => stem.to_owned(),
        _ => name,
    }
}

/// SHA-256 (lowercase hex) of a watchlist: sorted, de-duplicated names joined with `\n`, as
/// Core computes it.
#[must_use]
pub fn watchlist_digest(names: &[String]) -> String {
    let mut sorted: Vec<&str> = names.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();
    hex_lower(&Sha256::digest(sorted.join("\n").as_bytes()))
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// A running process: its name (`comm` on Linux, image name on Windows, executable name on
/// macOS) and the executable path when it can be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunningProcess {
    pub name: String,
    pub path: Option<String>,
}

fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// The running processes that match the watchlist, by process name or executable file name,
/// case-insensitive and ignoring `.exe`. `truncated_at` allows Linux's cut process names.
#[must_use]
pub fn watchlist_matches(
    processes: &[RunningProcess],
    watchlist: &[String],
    truncated_at: Option<usize>,
) -> Vec<PostureProcessMatch> {
    let mut found: Vec<PostureProcessMatch> = Vec::new();
    for process in processes {
        let name = canonical_process_name(&process.name);
        let exe = process
            .path
            .as_deref()
            .map(|path| canonical_process_name(file_name(path)));
        let hit = watchlist.iter().find(|entry| {
            comm_matches(&name, entry, truncated_at) || exe.as_deref() == Some(entry.as_str())
        });
        let Some(entry) = hit else {
            continue;
        };
        if !found
            .iter()
            .any(|m| m.name == *entry && m.path == process.path)
        {
            found.push(PostureProcessMatch {
                name: entry.clone(),
                path: process.path.clone(),
                signer: None,
            });
        }
    }
    found.truncate(32);
    found
}

/// SHA-256 thumbprints (lowercase hex) of the certificates in a PEM bundle, hashed over the
/// DER bytes like a certificate fingerprint. Blocks that are not valid base64 are skipped.
#[must_use]
pub fn pem_thumbprints(pem: &str) -> Vec<String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut thumbprints = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let body = &rest[start + BEGIN.len()..];
        let Some(end) = body.find(END) else {
            break;
        };
        let base64: String = body[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(base64) {
            thumbprints.push(hex_lower(&Sha256::digest(&der)));
        }
        rest = &body[end + END.len()..];
    }
    thumbprints
}

/// The requested thumbprints that are in the store, lowercase.
#[must_use]
pub fn roots_present(store: &[String], requested: &[String]) -> Vec<String> {
    requested
        .iter()
        .map(|r| r.to_ascii_lowercase())
        .filter(|r| store.iter().any(|s| s.eq_ignore_ascii_case(r)))
        .collect()
}

/// The host of a URL (`https://mdm.example.com/x` → `mdm.example.com`), lowercase.
#[must_use]
pub fn url_host(value: &str) -> Option<String> {
    let value = value.trim();
    let url = if value.contains("://") {
        url::Url::parse(value).ok()?
    } else {
        url::Url::parse(&format!("https://{value}")).ok()?
    };
    url.host_str()
        .map(|host| host.trim_matches(['[', ']']).to_ascii_lowercase())
        .filter(|host| !host.is_empty())
}

/// `profiles status -type enrollment`: enrollment and the MDM server host when shown.
///
/// ```text
/// Enrolled via DEP: Yes
/// MDM enrollment: Yes (User Approved)
/// MDM server: https://mdm.example.com/mdm/checkin
/// ```
#[must_use]
pub fn macos_profiles_enrollment(output: &str) -> (Option<bool>, Option<String>) {
    let mut enrolled = None;
    let mut host = None;
    for line in output.lines().map(str::trim) {
        if let Some(value) = line.strip_prefix("MDM enrollment:") {
            enrolled = Some(value.trim().starts_with("Yes"));
        } else if let Some(value) = line.strip_prefix("MDM server:") {
            host = url_host(value);
        }
    }
    (enrolled, host)
}

/// `ORBIT_FLEET_URL=…` in Fleet's `/etc/default/orbit`.
#[must_use]
pub fn orbit_fleet_host(env: &str) -> Option<String> {
    env.lines().map(str::trim).find_map(|line| {
        let value = line.strip_prefix("ORBIT_FLEET_URL=")?;
        url_host(value.trim_matches(['"', '\'']))
    })
}

/// `--tls_hostname=fleet.example.com:443` in an osquery flags file.
#[must_use]
pub fn osquery_tls_host(flags: &str) -> Option<String> {
    flags.lines().map(str::trim).find_map(|line| {
        let value = line.strip_prefix("--tls_hostname=")?;
        url_host(value.trim_matches(['"', '\'']))
    })
}

/// `TracerPid:` in `/proc/<pid>/status`: whether a debugger (ptrace) is attached.
#[must_use]
pub fn traced(status: &str) -> Option<bool> {
    status.lines().find_map(|line| {
        let pid: u32 = line.strip_prefix("TracerPid:")?.trim().parse().ok()?;
        Some(pid != 0)
    })
}

/// Linux `/proc/sys/net/ipv4/ip_forward` and `…/ipv6/conf/all/forwarding`. The IPv6 file is
/// missing when IPv6 is off, which counts as not forwarding.
#[must_use]
pub fn linux_ip_forwarding(ipv4: Option<&str>, ipv6: Option<&str>) -> Option<bool> {
    let flag = |value: &str| match value.trim() {
        "0" => Some(false),
        "" => None,
        _ => Some(true),
    };
    let v4 = flag(ipv4?)?;
    let v6 = ipv6.map_or(Some(false), flag)?;
    Some(v4 || v6)
}

/// `sysctl -n net.inet.ip.forwarding net.inet6.ip6.forwarding` on macOS: one number per line.
#[must_use]
pub fn sysctl_forwarding(output: &str) -> Option<bool> {
    let values: Vec<u32> = output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    (!values.is_empty()).then(|| values.iter().any(|v| *v != 0))
}

/// A domain name as reported, lowercase; `None` when empty or not a DNS name.
fn domain(value: &str) -> Option<String> {
    let value = value.trim().trim_end_matches('.').to_ascii_lowercase();
    (!value.is_empty()
        && value.len() <= 253
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
    .then_some(value)
}

/// `Active Directory Domain = corp.example.com` in `dsconfigad -show`.
#[must_use]
pub fn dsconfigad_domain(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "Active Directory Domain")
            .then(|| domain(value))
            .flatten()
    })
}

/// The domain of the first configured realm in `realm list`.
#[must_use]
pub fn realm_list_domain(output: &str) -> Option<String> {
    let mut name: Option<String> = None;
    let mut configured = false;
    let mut found = None;
    let finish =
        |name: &Option<String>, configured: bool| configured.then(|| name.clone()).flatten();
    for line in output.lines() {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            if let Some(domain) = finish(&name, configured) {
                found = Some(domain);
                break;
            }
            name = domain(line);
            configured = false;
            continue;
        }
        let Some((key, value)) = line.trim().split_once(':') else {
            continue;
        };
        match key.trim() {
            "domain-name" => name = domain(value).or(name),
            "configured" => configured = value.trim() != "no",
            _ => {}
        }
    }
    found.or_else(|| finish(&name, configured))
}

/// `domain = example.com` in FreeIPA's `/etc/ipa/default.conf`.
#[must_use]
pub fn ipa_domain(conf: &str) -> Option<String> {
    conf.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "domain").then(|| domain(value)).flatten()
    })
}

/// `default_realm = CORP.EXAMPLE.COM` in `/etc/krb5.conf`, lowercase.
#[must_use]
pub fn krb5_default_realm(conf: &str) -> Option<String> {
    conf.lines().find_map(|line| {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') {
            return None;
        }
        let (key, value) = line.split_once('=')?;
        (key.trim() == "default_realm")
            .then(|| domain(value))
            .flatten()
    })
}

/// The enterprise probe lines of the Windows report (see `collect::WINDOWS_SCRIPT`).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WindowsProbes {
    /// `edr=<service>|<state>|<signature status>|<signer subject>`.
    pub services: Vec<(String, String, String, String)>,
    /// `proc=<image name>|<executable path>`.
    pub processes: Vec<RunningProcess>,
    /// The process list was printed (`procs_checked=1`).
    pub processes_checked: bool,
    /// `root=<SHA-256 hex>` of LocalMachine\Root.
    pub roots: Vec<String>,
    pub roots_checked: bool,
    /// Enrolled in an MDM and the discovery server host.
    pub mdm_enrolled: Option<bool>,
    pub mdm_host: Option<String>,
    pub ip_router: Option<bool>,
    pub ics: Option<bool>,
    pub domain_name: Option<String>,
}

/// Parses the enterprise probe lines of the Windows report.
#[must_use]
pub fn windows_probes(report: &str) -> WindowsProbes {
    let mut probes = WindowsProbes::default();
    let mut mdm_checked = false;
    for line in report.lines().map(str::trim) {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key {
            "edr" => {
                let mut parts = value.splitn(4, '|');
                let mut next = || parts.next().unwrap_or_default().trim().to_owned();
                let service = next();
                let (state, status, subject) = (next(), next(), next());
                if !service.is_empty() {
                    probes.services.push((service, state, status, subject));
                }
            }
            "proc" => {
                let (name, path) = value.split_once('|').unwrap_or((value, ""));
                if !name.trim().is_empty() {
                    probes.processes.push(RunningProcess {
                        name: name.trim().to_owned(),
                        path: Some(path.trim().to_owned()).filter(|p| !p.is_empty()),
                    });
                }
            }
            "procs_checked" => probes.processes_checked = value == "1",
            "root" => {
                if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
                    probes.roots.push(value.to_ascii_lowercase());
                }
            }
            "roots_checked" => probes.roots_checked = value == "1",
            "mdm" => {
                probes.mdm_enrolled = Some(true);
                let url = value.split_once('|').map_or("", |(_, url)| url);
                if probes.mdm_host.is_none() {
                    probes.mdm_host = url_host(url);
                }
            }
            "mdm_checked" => mdm_checked = value == "1",
            "ip_router" => probes.ip_router = value.parse::<u32>().ok().map(|v| v != 0),
            "ics" => probes.ics = value.parse::<u32>().ok().map(|v| v != 0),
            "domain_name" => probes.domain_name = domain(value),
            _ => {}
        }
    }
    if mdm_checked && probes.mdm_enrolled.is_none() {
        probes.mdm_enrolled = Some(false);
    }
    probes
}

/// Windows IP forwarding: `IPEnableRouter` or Internet Connection Sharing on. Unknown when the
/// router setting was not read.
#[must_use]
pub fn windows_ip_forwarding(probes: &WindowsProbes) -> Option<bool> {
    match (probes.ip_router, probes.ics) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(id: &str) -> &'static AgentIdentity {
        AGENTS.iter().find(|a| a.id == id).unwrap()
    }

    #[test]
    fn agent_ids_match_core_catalog() {
        let ids: Vec<&str> = AGENTS.iter().map(|a| a.id).collect();
        assert_eq!(
            ids,
            [
                "crowdstrike_falcon",
                "sentinelone",
                "defender_endpoint",
                "wazuh",
                "osquery",
                "clamav"
            ]
        );
        for agent in AGENTS {
            for path in agent.linux_paths.iter().chain(agent.macos_paths) {
                assert!(path.starts_with('/'), "{path}");
            }
        }
    }

    #[test]
    fn x500_subject_fields() {
        let subject = "CN=CrowdStrike, Inc., O=CrowdStrike, Inc., L=Irvine, S=California, C=US";
        assert_eq!(subject_field(subject, "CN"), Some("CrowdStrike, Inc."));
        assert_eq!(subject_field(subject, "O"), Some("CrowdStrike, Inc."));
        assert_eq!(subject_field(subject, "C"), Some("US"));
        assert_eq!(subject_field(subject, "OU"), None);
        assert_eq!(
            subject_field(
                "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
                "O"
            ),
            Some("Microsoft Corporation")
        );
    }

    #[test]
    fn authenticode_results() {
        let falcon = agent("crowdstrike_falcon").windows_signers;
        let subject =
            "CN=\"CrowdStrike, Inc.\", O=\"CrowdStrike, Inc.\", L=Sunnyvale, S=California, C=US";
        assert_eq!(
            authenticode_vendor_signed("Valid", subject, falcon),
            Some(true)
        );
        // Valid, but someone else's certificate.
        assert_eq!(
            authenticode_vendor_signed("Valid", "CN=Evil Corp, O=Evil Corp, C=US", falcon),
            Some(false)
        );
        assert_eq!(
            authenticode_vendor_signed("HashMismatch", subject, falcon),
            Some(false)
        );
        assert_eq!(
            authenticode_vendor_signed("NotSigned", "", falcon),
            Some(false)
        );
        assert_eq!(authenticode_vendor_signed("", "", falcon), None);
        let s1 =
            "CN=Sentinel Labs, Inc., O=Sentinel Labs, Inc., L=Mountain View, S=California, C=US";
        assert_eq!(
            authenticode_vendor_signed("Valid", s1, agent("sentinelone").windows_signers),
            Some(true)
        );
    }

    const CODESIGN_FALCON: &str = "Executable=/Applications/Falcon.app/Contents/MacOS/Falcon
Identifier=com.crowdstrike.falcon.App
Format=app bundle with Mach-O universal (x86_64 arm64)
CodeDirectory v=20500 size=2145 flags=0x10000(runtime) hashes=56+7 location=embedded
Hash type=sha256 size=32
CandidateCDHash sha256=3f1c0c4a1e2b
Signature size=9045
Authority=Developer ID Application: CrowdStrike Inc. (X9E956P446)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
Timestamp=12 Sep 2025 at 10:11:12
Info.plist entries=29
TeamIdentifier=X9E956P446
Runtime Version=14.2.0
Sealed Resources version=2 rules=13 files=91
Internal requirements count=1 size=216
";

    #[test]
    fn codesign_team_ids() {
        let falcon = agent("crowdstrike_falcon");
        let info = codesign_info(CODESIGN_FALCON);
        assert_eq!(info.team_id.as_deref(), Some("X9E956P446"));
        assert_eq!(info.authorities.len(), 3);
        assert_eq!(macos_vendor_signed(falcon, CODESIGN_FALCON, ""), Some(true));
        // Another vendor's Team ID.
        assert_eq!(
            macos_vendor_signed(agent("sentinelone"), CODESIGN_FALCON, ""),
            Some(false)
        );
        // A broken signature.
        assert_eq!(
            macos_vendor_signed(
                falcon,
                CODESIGN_FALCON,
                "/Applications/Falcon.app: a sealed resource is missing or invalid"
            ),
            Some(false)
        );
        // Ad-hoc signed: no Team ID, no Apple chain.
        let adhoc = "Executable=/x\nSignature=adhoc\nTeamIdentifier=not set\n";
        assert_eq!(macos_vendor_signed(falcon, adhoc, ""), Some(false));
        // Not installed.
        let missing = "/Applications/Falcon.app: No such file or directory";
        assert_eq!(macos_vendor_signed(falcon, missing, missing), None);
        // An agent without a known Team ID: the Developer ID must name the vendor.
        let wazuh = "Authority=Developer ID Application: Wazuh, Inc. (ABCDE12345)\n\
                     Authority=Developer ID Certification Authority\nAuthority=Apple Root CA\n\
                     TeamIdentifier=ABCDE12345\n";
        assert_eq!(macos_vendor_signed(agent("wazuh"), wazuh, ""), Some(true));
        let other = wazuh.replace("Wazuh, Inc.", "Someone Else");
        assert_eq!(macos_vendor_signed(agent("wazuh"), &other, ""), Some(false));
    }

    #[test]
    fn package_ownership_and_verification() {
        let path = "/opt/CrowdStrike/falcon-sensor";
        assert_eq!(
            dpkg_owner("falcon-sensor: /opt/CrowdStrike/falcon-sensor\n", path).as_deref(),
            Some("falcon-sensor")
        );
        assert_eq!(
            dpkg_owner(
                "osquery:amd64: /opt/osquery/bin/osqueryd\n",
                "/opt/osquery/bin/osqueryd"
            )
            .as_deref(),
            Some("osquery")
        );
        assert_eq!(
            dpkg_owner(
                "dpkg-query: no path found matching pattern /opt/CrowdStrike/falcon-sensor\n",
                path
            ),
            None
        );
        assert_eq!(
            rpm_owner("falcon-sensor\n").as_deref(),
            Some("falcon-sensor")
        );
        assert_eq!(
            rpm_owner("file /opt/CrowdStrike/falcon-sensor is not owned by any package\n"),
            None
        );

        // rpm -V: size, digest and mtime changed.
        let rpm_verify = "S.5....T.    /opt/CrowdStrike/falcon-sensor\n\
                          .......T.  c /opt/CrowdStrike/falconstore\n";
        assert!(package_file_modified(rpm_verify, path));
        assert!(!package_file_modified(
            ".......T.    /opt/CrowdStrike/falcon-sensor\n",
            path
        ));
        assert!(package_file_modified(
            "missing     /opt/CrowdStrike/falcon-sensor\n",
            path
        ));
        // dpkg --verify: only changed files are listed.
        let dpkg_verify = "??5??????   /opt/CrowdStrike/falcon-sensor\n";
        assert!(package_file_modified(dpkg_verify, path));
        assert!(!package_file_modified(
            "??5?????? c /etc/default/falcon\n",
            path
        ));
        assert!(!package_file_modified("", path));
    }

    #[test]
    fn watchlist_matching() {
        let watchlist: Vec<String> = ["chisel", "ligolo-ng", "ngrok", "teamviewer"]
            .map(String::from)
            .to_vec();
        let processes = [
            RunningProcess {
                name: "ngrok.exe".into(),
                path: Some(r"C:\Users\u\Downloads\ngrok.exe".into()),
            },
            // Renamed binary: the executable file name still matches.
            RunningProcess {
                name: "svchost-helper".into(),
                path: Some("/tmp/chisel".into()),
            },
            RunningProcess {
                name: "TeamViewer".into(),
                path: None,
            },
            RunningProcess {
                name: "bash".into(),
                path: Some("/usr/bin/bash".into()),
            },
            // Duplicate process: reported once.
            RunningProcess {
                name: "TeamViewer".into(),
                path: None,
            },
        ];
        let found = watchlist_matches(&processes, &watchlist, None);
        let names: Vec<&str> = found.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["ngrok", "chisel", "teamviewer"]);
        assert_eq!(found[1].path.as_deref(), Some("/tmp/chisel"));

        // Linux cuts long names to 15 bytes.
        let long: Vec<String> = vec!["averyveryverylongtool".into()];
        let cut = [RunningProcess {
            name: "averyveryverylo".into(),
            path: None,
        }];
        assert_eq!(
            watchlist_matches(&cut, &long, Some(LINUX_COMM_LEN)).len(),
            1
        );
        assert!(watchlist_matches(&cut, &long, None).is_empty());

        // Core's digest of the same list.
        assert_eq!(
            watchlist_digest(&["ngrok".into(), "chisel".into(), "ngrok".into()]),
            hex_lower(&Sha256::digest(b"chisel\nngrok"))
        );
    }

    /// The ISRG Root X1 certificate (Let's Encrypt), as shipped in distribution CA bundles.
    const ISRG_ROOT_X1: &str = "-----BEGIN CERTIFICATE-----
MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw
TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh
cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4
WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJu
ZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBY
MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygc
h77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+
0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6U
A5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sW
T8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyH
B5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UC
B5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUv
KBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWn
OlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTn
jh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbw
qHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CI
rU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNV
HRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkq
hkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZL
ubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ
3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KK
NFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5
ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7Ur
TkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdC
jNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVc
oyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq
4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPA
mRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57d
emyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=
-----END CERTIFICATE-----
";

    #[test]
    fn pem_bundle_thumbprints() {
        // The published SHA-256 fingerprint of ISRG Root X1.
        let isrg = "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6";
        let bundle = format!(
            "# ISRG Root X1\n{ISRG_ROOT_X1}\n# broken\n-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n{ISRG_ROOT_X1}"
        );
        let thumbprints = pem_thumbprints(&bundle);
        assert_eq!(thumbprints, [isrg, isrg]);
        assert_eq!(
            roots_present(&thumbprints, &[isrg.to_uppercase(), "00".repeat(32)]),
            [isrg]
        );
        assert!(pem_thumbprints("no certificates").is_empty());
    }

    #[test]
    fn macos_profiles_output() {
        let enrolled = "Enrolled via DEP: Yes\nMDM enrollment: Yes (User Approved)\n\
                        MDM server: https://MDM.Example.com/mdm/checkin\n";
        assert_eq!(
            macos_profiles_enrollment(enrolled),
            (Some(true), Some("mdm.example.com".into()))
        );
        assert_eq!(
            macos_profiles_enrollment("Enrolled via DEP: No\nMDM enrollment: No\n"),
            (Some(false), None)
        );
        assert_eq!(macos_profiles_enrollment("profiles: error\n"), (None, None));
    }

    #[test]
    fn fleet_and_osquery_hosts() {
        assert_eq!(
            orbit_fleet_host(
                "ORBIT_ENROLL_SECRET=xyz\nORBIT_FLEET_URL=https://fleet.corp.example:8080\n"
            )
            .as_deref(),
            Some("fleet.corp.example")
        );
        assert_eq!(
            osquery_tls_host("--tls_hostname=fleet.example.com:443\n--host_identifier=uuid\n")
                .as_deref(),
            Some("fleet.example.com")
        );
        assert_eq!(osquery_tls_host("--disable_events=false\n"), None);
    }

    #[test]
    fn proc_status_tracer() {
        let status = "Name:\txguard-client\nState:\tS (sleeping)\nTgid:\t4242\nPid:\t4242\n\
                      PPid:\t1\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(traced(status), Some(false));
        assert_eq!(
            traced(&status.replace("TracerPid:\t0", "TracerPid:\t4711")),
            Some(true)
        );
        assert_eq!(traced("Name:\tx\n"), None);
    }

    #[test]
    fn forwarding_flags() {
        assert_eq!(linux_ip_forwarding(Some("0\n"), Some("0\n")), Some(false));
        assert_eq!(linux_ip_forwarding(Some("1\n"), Some("0\n")), Some(true));
        assert_eq!(linux_ip_forwarding(Some("0\n"), Some("1\n")), Some(true));
        assert_eq!(linux_ip_forwarding(Some("0\n"), None), Some(false));
        assert_eq!(linux_ip_forwarding(None, Some("0")), None);
        assert_eq!(sysctl_forwarding("0\n0\n"), Some(false));
        assert_eq!(sysctl_forwarding("1\n0\n"), Some(true));
        assert_eq!(sysctl_forwarding("sysctl: unknown oid\n"), None);
    }

    #[test]
    fn directory_domains() {
        let dsconfigad = "Active Directory Forest          = corp.example.com\n\
                          Active Directory Domain          = CORP.example.com\n\
                          Computer Account                 = mac01$\n";
        assert_eq!(
            dsconfigad_domain(dsconfigad).as_deref(),
            Some("corp.example.com")
        );
        let realm = "corp.example.com\n  type: kerberos\n  realm-name: CORP.EXAMPLE.COM\n  \
                     domain-name: corp.example.com\n  configured: kerberos-member\n  \
                     server-software: active-directory\n  client-software: sssd\n";
        assert_eq!(
            realm_list_domain(realm).as_deref(),
            Some("corp.example.com")
        );
        let discovered = "lab.example.com\n  type: kerberos\n  domain-name: lab.example.com\n  \
                          configured: no\n";
        assert_eq!(realm_list_domain(discovered), None);
        assert_eq!(
            realm_list_domain(&format!("{discovered}{realm}")).as_deref(),
            Some("corp.example.com")
        );
        assert_eq!(
            ipa_domain("[global]\nbasedn = dc=ipa,dc=example,dc=com\nrealm = IPA.EXAMPLE.COM\ndomain = ipa.example.com\n")
                .as_deref(),
            Some("ipa.example.com")
        );
        assert_eq!(
            krb5_default_realm(
                "[libdefaults]\n  # default_realm = OLD\n  default_realm = CORP.EXAMPLE.COM\n"
            )
            .as_deref(),
            Some("corp.example.com")
        );
    }

    #[test]
    fn windows_probe_report() {
        let report = "bitlocker=1\n\
            domain_name=corp.example.com\n\
            edr=CSFalconService|Running|Valid|CN=CrowdStrike, Inc., O=CrowdStrike, Inc., C=US\n\
            edr=Sense|Stopped|Valid|CN=Microsoft Windows, O=Microsoft Corporation, C=US\n\
            proc=System|\n\
            proc=ngrok.exe|C:\\Users\\u\\ngrok.exe\n\
            procs_checked=1\n\
            root=CABD2A79A1076A31F21D253635CB039D4329A5E8\n\
            root=96BCEC06264976F37460779ACF28C5A7CFE8A3C0AAE11A8FFCEE05C0BDDF08C6\n\
            roots_checked=1\n\
            ip_router=0\n\
            ics=0\n\
            mdm=MS DM Server|https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc\n\
            mdm_checked=1\n";
        let probes = windows_probes(report);
        assert_eq!(probes.services.len(), 2);
        assert_eq!(probes.services[0].0, "CSFalconService");
        assert_eq!(probes.services[0].1, "Running");
        assert_eq!(probes.processes.len(), 2);
        assert_eq!(probes.processes[0].path, None);
        assert!(probes.processes_checked);
        // SHA-1 lengths are ignored.
        assert_eq!(
            probes.roots,
            ["96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6"]
        );
        assert!(probes.roots_checked);
        assert_eq!(probes.mdm_enrolled, Some(true));
        assert_eq!(
            probes.mdm_host.as_deref(),
            Some("enrollment.manage.microsoft.com")
        );
        assert_eq!(windows_ip_forwarding(&probes), Some(false));
        assert_eq!(probes.domain_name.as_deref(), Some("corp.example.com"));

        let none = windows_probes("mdm_checked=1\nip_router=1\n");
        assert_eq!(none.mdm_enrolled, Some(false));
        assert_eq!(windows_ip_forwarding(&none), Some(true));
        assert_eq!(
            windows_ip_forwarding(&windows_probes("ics=1\n")),
            Some(true)
        );
        assert_eq!(windows_ip_forwarding(&windows_probes("")), None);
    }
}
