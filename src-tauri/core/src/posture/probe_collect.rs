//! Collectors for the enterprise posture probes (facts revision 3), per platform.
//!
//! Same rules as [`super::collect`]: read-only, files read directly where possible, commands
//! run with absolute paths and arguments that are `&'static str` from this crate (the agent
//! tables in [`super::probe_parse`]), with time limits and output caps. Lists from Core (the
//! watchlist and root CA thumbprints) are only compared with locally; they never reach a
//! command line. Only matches are reported.

use xguard_client_proto::xguard::client_types::{
    PostureCustomCheckResult, PostureEdrAgent, PostureProbeConfig, PostureProcessMatch,
    PostureWindowsAvStatus,
};

#[allow(unused_imports)]
use super::{
    collect::{run, run_capped},
    custom_checks,
    probe_parse::{self, AgentIdentity, RunningProcess, AGENTS},
};

/// Enterprise probe facts of this device.
#[derive(Debug, Default)]
pub(crate) struct EnterpriseFacts {
    pub edr_agents: Vec<PostureEdrAgent>,
    pub process_watchlist_checked: Option<bool>,
    pub process_watchlist_digest: Option<String>,
    pub forbidden_processes: Vec<PostureProcessMatch>,
    pub trust_store_checked: Option<bool>,
    pub trusted_roots_present: Vec<String>,
    pub mdm_enrolled: Option<bool>,
    pub mdm_server_host: Option<String>,
    pub debugger_attached: Option<bool>,
    pub ip_forwarding_enabled: Option<bool>,
    pub domain_name: Option<String>,
    pub custom_check_results: Vec<PostureCustomCheckResult>,
    pub windows_av_products: Vec<PostureWindowsAvStatus>,
    pub catalog_version: Option<String>,
    pub av_signature_age_days: Option<u32>,
    pub catalog_digest: Option<String>,
}

impl EnterpriseFacts {
    /// Compares the running processes with the watchlist; `None` when they could not be read.
    #[allow(dead_code)]
    fn set_watchlist(
        &mut self,
        probes: &PostureProbeConfig,
        processes: Option<&[RunningProcess]>,
        truncated_at: Option<usize>,
    ) {
        if probes.forbidden_processes.is_empty() {
            return;
        }
        let Some(processes) = processes else {
            self.process_watchlist_checked = Some(false);
            return;
        };
        self.process_watchlist_checked = Some(true);
        self.process_watchlist_digest =
            Some(probe_parse::watchlist_digest(&probes.forbidden_processes));
        self.forbidden_processes =
            probe_parse::watchlist_matches(processes, &probes.forbidden_processes, truncated_at);
    }

    /// Compares a trust store with the requested root CAs; `None` when it could not be read.
    #[allow(dead_code)]
    fn set_trust_store(&mut self, probes: &PostureProbeConfig, store: Option<&[String]>) {
        if probes.trusted_root_sha256.is_empty() {
            return;
        }
        match store {
            Some(store) => {
                self.trust_store_checked = Some(true);
                self.trusted_roots_present =
                    probe_parse::roots_present(store, &probes.trusted_root_sha256);
            }
            None => self.trust_store_checked = Some(false),
        }
    }
}

fn agent_fact(
    agent: &AgentIdentity,
    running: bool,
    signed: Option<bool>,
    signer: Option<String>,
) -> PostureEdrAgent {
    PostureEdrAgent {
        id: agent.id.to_owned(),
        running,
        vendor_signed: signed,
        signer,
    }
}

/// Whether a debugger is attached to this process.
#[cfg(target_os = "linux")]
pub(crate) fn self_traced() -> Option<bool> {
    probe_parse::traced(&std::fs::read_to_string("/proc/self/status").ok()?)
}

/// Whether a debugger is attached to this process (`P_TRACED` from `sysctl kern.proc.pid`).
#[cfg(target_os = "macos")]
pub(crate) fn self_traced() -> Option<bool> {
    const P_TRACED: libc::c_int = 0x0000_0800;
    // SAFETY: `info` is a plain C struct the kernel fills; `size` holds its size.
    unsafe {
        let mut info: libc::kinfo_proc = std::mem::zeroed();
        let mut size = std::mem::size_of::<libc::kinfo_proc>();
        let mut mib = [
            libc::CTL_KERN,
            libc::KERN_PROC,
            libc::KERN_PROC_PID,
            libc::getpid(),
        ];
        let rc = libc::sysctl(
            mib.as_mut_ptr(),
            4,
            std::ptr::addr_of_mut!(info).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        );
        (rc == 0 && size > 0).then_some(info.kp_proc.p_flag & P_TRACED != 0)
    }
}

/// Whether a debugger is attached to this process (`CheckRemoteDebuggerPresent`).
#[cfg(windows)]
pub(crate) fn self_traced() -> Option<bool> {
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
        (CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut present) != 0).then_some(present != 0)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) fn self_traced() -> Option<bool> {
    None
}

#[cfg(target_os = "linux")]
pub(crate) async fn enterprise_facts(
    probes: &PostureProbeConfig,
    _windows_report: Option<&str>,
) -> EnterpriseFacts {
    use std::{
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt},
        path::Path,
    };

    use super::collect::COMMAND_TIMEOUT;

    /// Largest CA bundle read.
    const MAX_BUNDLE: u64 = 8 * 1024 * 1024;
    const MAX_PROCESSES: usize = 65_536;
    const BUNDLES: &[&str] = &[
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ];

    fn read_capped(path: &str, cap: u64) -> Option<String> {
        use std::io::Read;
        let mut text = String::new();
        fs::File::open(path)
            .ok()?
            .take(cap)
            .read_to_string(&mut text)
            .ok()?;
        Some(text)
    }

    struct Proc {
        uid: u32,
        comm: String,
        process: RunningProcess,
    }

    /// Every process: owner, `comm`, and the executable (`/proc/<pid>/exe` when readable,
    /// else the first argument when it is an absolute path).
    fn processes() -> Option<Vec<Proc>> {
        let entries = fs::read_dir("/proc").ok()?;
        Some(
            entries
                .flatten()
                .filter(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .bytes()
                        .all(|b| b.is_ascii_digit())
                })
                .take(MAX_PROCESSES)
                .filter_map(|e| {
                    let dir = e.path();
                    let uid = fs::metadata(&dir).ok()?.uid();
                    let comm = fs::read_to_string(dir.join("comm")).ok()?.trim().to_owned();
                    let exe = fs::read_link(dir.join("exe"))
                        .ok()
                        .map(|p| {
                            p.to_string_lossy()
                                .trim_end_matches(" (deleted)")
                                .to_owned()
                        })
                        .or_else(|| {
                            let cmdline = fs::read(dir.join("cmdline")).ok()?;
                            let first = cmdline.split(|b| *b == 0).next()?;
                            let first = String::from_utf8_lossy(first).into_owned();
                            first.starts_with('/').then_some(first)
                        });
                    Some(Proc {
                        uid,
                        process: RunningProcess {
                            name: comm.clone(),
                            path: exe.map(|p| p.chars().take(512).collect()),
                        },
                        comm,
                    })
                })
                .collect(),
        )
    }

    /// Root-owned and not writable by group or others (the file and its directory).
    fn root_owned(path: &Path) -> bool {
        let safe = |p: &Path| {
            fs::metadata(p).is_ok_and(|m| m.uid() == 0 && m.permissions().mode() & 0o022 == 0)
        };
        safe(path) && path.parent().is_none_or(safe)
    }

    /// The vendor package owns `path`, the package's copy of it is unmodified, and it is
    /// root-owned and not writable by others.
    async fn package_verified(
        agent: &AgentIdentity,
        path: &'static str,
    ) -> (Option<bool>, Option<String>) {
        if !root_owned(Path::new(path)) {
            return (Some(false), None);
        }
        let debian = Path::new("/var/lib/dpkg/status").exists();
        let owner = if debian {
            run("/usr/bin/dpkg", &["-S", path])
                .await
                .and_then(|out| probe_parse::dpkg_owner(&out, path))
        } else if Path::new("/usr/bin/rpm").exists() {
            run("/usr/bin/rpm", &["-qf", "--qf", "%{NAME}\\n", path])
                .await
                .and_then(|out| probe_parse::rpm_owner(&out))
        } else {
            return (None, None);
        };
        let Some(owner) = owner else {
            return (Some(false), None);
        };
        let Some(package) = agent.linux_packages.iter().copied().find(|p| *p == owner) else {
            return (Some(false), Some(owner));
        };
        let verify = if debian {
            run_capped(
                "/usr/bin/dpkg",
                &["--verify", package],
                COMMAND_TIMEOUT,
                1024 * 1024,
            )
            .await
        } else {
            run_capped(
                "/usr/bin/rpm",
                &["-V", package],
                COMMAND_TIMEOUT,
                1024 * 1024,
            )
            .await
        };
        let signed = verify.map(|out| !probe_parse::package_file_modified(&out, path));
        (signed, Some(package.to_owned()))
    }

    let mut facts = EnterpriseFacts::default();
    let procs = tokio::task::spawn_blocking(processes).await.ok().flatten();

    if let Some(procs) = &procs {
        let root_running = |names: &[&str]| {
            procs.iter().any(|p| {
                p.uid == 0
                    && names.iter().any(|n| {
                        probe_parse::comm_matches(&p.comm, n, Some(probe_parse::LINUX_COMM_LEN))
                    })
            })
        };
        for agent in AGENTS.iter().filter(|a| !a.linux_processes.is_empty()) {
            let running = root_running(agent.linux_processes);
            let path = agent
                .linux_paths
                .iter()
                .copied()
                .find(|p| Path::new(p).exists());
            let (signed, signer) = match (running, path) {
                (true, Some(path)) => package_verified(agent, path).await,
                (true, None) => (Some(false), None),
                (false, _) => (None, None),
            };
            facts
                .edr_agents
                .push(agent_fact(agent, running, signed, signer));
        }

        // Fleet's orbit, or osqueryd enrolled to a TLS server.
        let orbit = root_running(&["orbit"]);
        let osquery_host = ["/etc/osquery/osquery.flags", "/opt/orbit/osquery.flags"]
            .iter()
            .find_map(|path| {
                read_capped(path, 64 * 1024).and_then(|f| probe_parse::osquery_tls_host(&f))
            });
        let osquery = root_running(&["osqueryd"]) && osquery_host.is_some();
        facts.mdm_enrolled = Some(orbit || osquery);
        facts.mdm_server_host = read_capped("/etc/default/orbit", 64 * 1024)
            .and_then(|env| probe_parse::orbit_fleet_host(&env))
            .or(osquery_host);
    }
    let running: Option<Vec<RunningProcess>> = procs
        .as_ref()
        .map(|procs| procs.iter().map(|p| p.process.clone()).collect());
    facts.set_watchlist(
        probes,
        running.as_deref(),
        Some(probe_parse::LINUX_COMM_LEN),
    );

    if !probes.trusted_root_sha256.is_empty() {
        let store = tokio::task::spawn_blocking(|| {
            BUNDLES
                .iter()
                .find_map(|path| read_capped(path, MAX_BUNDLE))
                .map(|pem| probe_parse::pem_thumbprints(&pem))
                .filter(|thumbprints| !thumbprints.is_empty())
        })
        .await
        .ok()
        .flatten();
        facts.set_trust_store(probes, store.as_deref());
    }

    facts.ip_forwarding_enabled = probe_parse::linux_ip_forwarding(
        read_capped("/proc/sys/net/ipv4/ip_forward", 64).as_deref(),
        read_capped("/proc/sys/net/ipv6/conf/all/forwarding", 64).as_deref(),
    );
    facts.debugger_attached = self_traced();

    facts.domain_name = match read_capped("/etc/ipa/default.conf", 64 * 1024)
        .and_then(|conf| probe_parse::ipa_domain(&conf))
    {
        Some(domain) => Some(domain),
        None => {
            let realm = if Path::new("/usr/sbin/realm").exists() {
                run("/usr/sbin/realm", &["list"])
                    .await
                    .and_then(|out| probe_parse::realm_list_domain(&out))
            } else {
                None
            };
            realm.or_else(|| {
                read_capped("/etc/krb5.conf", 64 * 1024)
                    .and_then(|conf| probe_parse::krb5_default_realm(&conf))
            })
        }
    };
    for product in &probes.catalog_products {
        if !facts.edr_agents.iter().any(|a| a.id == product.id) {
            if let Some(agent) =
                custom_checks::collect_catalog_agent(product, running.as_deref(), None, None).await
            {
                facts.edr_agents.push(agent);
            }
        }
    }
    if !probes.catalog_products.is_empty() {
        facts.catalog_digest = Some(custom_checks::catalog_digest(&probes.catalog_products));
    }
    facts.custom_check_results =
        custom_checks::evaluate_custom_checks(&probes.custom_checks, running.as_deref(), None)
            .await;
    facts
}

#[cfg(target_os = "macos")]
pub(crate) async fn enterprise_facts(
    probes: &PostureProbeConfig,
    _windows_report: Option<&str>,
) -> EnterpriseFacts {
    use super::collect::COMMAND_TIMEOUT;

    /// System accounts on macOS have uids below 500.
    const SYSTEM_UID_LIMIT: u32 = 500;

    /// `ps -axo uid=,comm=`: owner and executable path of every process.
    fn processes(output: &str) -> Vec<(u32, RunningProcess)> {
        output
            .lines()
            .filter_map(|line| {
                let line = line.trim_start();
                let (uid, comm) = line.split_once(char::is_whitespace)?;
                let comm = comm.trim();
                let name = comm.rsplit('/').next().unwrap_or(comm).to_owned();
                Some((
                    uid.parse().ok()?,
                    RunningProcess {
                        name,
                        path: comm.starts_with('/').then(|| comm.to_owned()),
                    },
                ))
            })
            .collect()
    }

    let mut facts = EnterpriseFacts::default();
    let ps = run_capped(
        "/bin/ps",
        &["-axo", "uid=,comm="],
        COMMAND_TIMEOUT,
        1024 * 1024,
    )
    .await;
    let procs = ps.as_deref().map(processes);

    if let Some(procs) = &procs {
        for agent in AGENTS.iter().filter(|a| !a.macos_processes.is_empty()) {
            let running = procs.iter().any(|(uid, p)| {
                *uid < SYSTEM_UID_LIMIT && agent.macos_processes.contains(&p.name.as_str())
            });
            let mut signed = None;
            let mut signer = None;
            if let Some(path) = agent.macos_paths.first().copied().filter(|_| running) {
                let (info, verify) = tokio::join!(
                    run("/usr/bin/codesign", &["-dv", "--verbose=4", path]),
                    run("/usr/bin/codesign", &["--verify", "--strict", path]),
                );
                if let (Some(info), Some(verify)) = (info, verify) {
                    signed = probe_parse::macos_vendor_signed(agent, &info, &verify);
                    signer = probe_parse::codesign_info(&info).team_id;
                }
            }
            facts
                .edr_agents
                .push(agent_fact(agent, running, signed, signer));
        }
    }
    let running: Option<Vec<RunningProcess>> = procs
        .as_ref()
        .map(|procs| procs.iter().map(|(_, p)| p.clone()).collect());
    facts.set_watchlist(probes, running.as_deref(), None);

    if !probes.trusted_root_sha256.is_empty() {
        let pem = run_capped(
            "/usr/bin/security",
            &[
                "export",
                "-k",
                "/Library/Keychains/System.keychain",
                "-t",
                "certs",
                "-f",
                "pemseq",
            ],
            COMMAND_TIMEOUT,
            8 * 1024 * 1024,
        )
        .await;
        let store = pem
            .map(|pem| probe_parse::pem_thumbprints(&pem))
            .filter(|thumbprints| !thumbprints.is_empty());
        facts.set_trust_store(probes, store.as_deref());
    }

    let (profiles, forwarding, ad) = tokio::join!(
        run("/usr/bin/profiles", &["status", "-type", "enrollment"]),
        run(
            "/usr/sbin/sysctl",
            &["-n", "net.inet.ip.forwarding", "net.inet6.ip6.forwarding"]
        ),
        run("/usr/sbin/dsconfigad", &["-show"]),
    );
    if let Some(profiles) = profiles {
        (facts.mdm_enrolled, facts.mdm_server_host) =
            probe_parse::macos_profiles_enrollment(&profiles);
    }
    facts.ip_forwarding_enabled = forwarding
        .as_deref()
        .and_then(probe_parse::sysctl_forwarding);
    facts.domain_name = ad.as_deref().and_then(probe_parse::dsconfigad_domain);
    facts.debugger_attached = self_traced();
    for product in &probes.catalog_products {
        if !facts.edr_agents.iter().any(|a| a.id == product.id) {
            if let Some(agent) =
                custom_checks::collect_catalog_agent(product, running.as_deref(), None, None).await
            {
                facts.edr_agents.push(agent);
            }
        }
    }
    if !probes.catalog_products.is_empty() {
        facts.catalog_digest = Some(custom_checks::catalog_digest(&probes.catalog_products));
    }
    facts.custom_check_results =
        custom_checks::evaluate_custom_checks(&probes.custom_checks, running.as_deref(), None)
            .await;
    facts
}

#[cfg(windows)]
pub(crate) async fn enterprise_facts(
    probes: &PostureProbeConfig,
    windows_report: Option<&str>,
) -> EnterpriseFacts {
    let mut facts = EnterpriseFacts::default();
    let report = probe_parse::windows_probes(windows_report.unwrap_or_default());
    if windows_report.is_some() {
        for agent in AGENTS.iter().filter(|a| !a.windows_services.is_empty()) {
            let service = report.services.iter().find(|(name, ..)| {
                agent
                    .windows_services
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(name))
            });
            let fact = match service {
                Some((_, state, status, subject)) => agent_fact(
                    agent,
                    state.eq_ignore_ascii_case("Running"),
                    probe_parse::authenticode_vendor_signed(status, subject, agent.windows_signers),
                    probe_parse::subject_field(subject, "CN").map(str::to_owned),
                ),
                None => agent_fact(agent, false, None, None),
            };
            facts.edr_agents.push(fact);
        }
    }
    facts.set_watchlist(
        probes,
        report
            .processes_checked
            .then_some(report.processes.as_slice()),
        None,
    );
    facts.set_trust_store(
        probes,
        report.roots_checked.then_some(report.roots.as_slice()),
    );
    facts.mdm_enrolled = report.mdm_enrolled;
    facts.mdm_server_host = report.mdm_host.clone();
    facts.ip_forwarding_enabled = probe_parse::windows_ip_forwarding(&report);
    facts.domain_name = report.domain_name.clone();
    facts.debugger_attached = self_traced();
    let win_inv = windows_report.map(custom_checks::parse_windows_inventory);
    let win_procs = report
        .processes_checked
        .then_some(report.processes.as_slice());
    let win_svcs = (!report.services.is_empty()).then_some(report.services.as_slice());
    for product in &probes.catalog_products {
        if !facts.edr_agents.iter().any(|a| a.id == product.id) {
            if let Some(agent) =
                custom_checks::collect_catalog_agent(product, win_procs, win_inv.as_ref(), win_svcs)
                    .await
            {
                facts.edr_agents.push(agent);
            }
        }
    }
    if !probes.catalog_products.is_empty() {
        facts.catalog_digest = Some(custom_checks::catalog_digest(&probes.catalog_products));
    }
    if probes.collect_windows_av_status {
        if let Some(raw) = windows_report {
            let (av_products, sig_age) = custom_checks::parse_windows_av_status(raw);
            facts.windows_av_products = av_products;
            facts.av_signature_age_days = sig_age;
        }
    }
    facts.custom_check_results =
        custom_checks::evaluate_custom_checks(&probes.custom_checks, win_procs, windows_report)
            .await;
    facts
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) async fn enterprise_facts(
    _probes: &PostureProbeConfig,
    _windows_report: Option<&str>,
) -> EnterpriseFacts {
    EnterpriseFacts::default()
}
