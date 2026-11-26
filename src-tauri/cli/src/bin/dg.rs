use std::{
    fmt,
    fs::{create_dir_all, OpenOptions},
    path::{Path, PathBuf},
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use clap::{builder::FalseyValueParser, command, value_parser, Arg, Command};
use common::{dns_borrow, find_free_tcp_port, get_interface_name, validate_dns};
use proto::xguard::client_types::{
    Device, DeviceConfig, DeviceConfigResponse, EnrollmentStartRequest, EnrollmentStartResponse,
    InstanceInfo, InstanceInfoRequest, InstanceInfoResponse, NewDevice,
};
use reqwest::{Client, StatusCode, Url};
use serde::{Deserialize, Serialize};
use thiserror::Error;
#[cfg(unix)]
use tokio::signal::unix::{signal, SignalKind};
#[cfg(not(unix))]
use tokio::time::sleep;
use tokio::{select, signal::ctrl_c, sync::Notify, time::interval};
use tracing::{debug, error, info, level_filters::LevelFilter, trace, warn};
use tracing_subscriber::EnvFilter;
use xguard_client_proto::conversions::normalize_allowed_ips;
#[cfg(not(target_os = "macos"))]
use xguard_wireguard_rs::Kernel;
#[cfg(target_os = "macos")]
use xguard_wireguard_rs::Userspace;
use xguard_wireguard_rs::{
    error::WireguardInterfaceError, key::Key, net::IpAddrMask, peer::Peer, InterfaceConfiguration,
    WGApi, WireguardInterfaceApi,
};

mod proto {
    pub mod xguard {
        #[allow(clippy::enum_variant_names, dead_code)]
        pub mod client_types {
            include!(concat!(env!("OUT_DIR"), "/xguard.client_types.rs"));
        }

        pub mod proxy {
            pub mod v1 {
                include!(concat!(env!("OUT_DIR"), "/xguard.proxy.v1.rs"));
            }
        }
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
struct CliConfig {
    private_key: Key,
    device: Device,
    device_config: DeviceConfig,
    instance_info: InstanceInfo,
    // polling token used for further client-core communication
    token: Option<String>,
}

impl fmt::Debug for CliConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CliConfig")
            .field("private_key", &"<HIDDEN>")
            .field("device", &self.device)
            .field("device_config", &self.device_config)
            .field("instance_info", &self.instance_info)
            .field("token", &self.token.as_ref().map(|_| "<HIDDEN>"))
            .finish()
    }
}

impl CliConfig {
    /// Load configuration from a file at `path`.
    fn load(path: &Path) -> Result<Self, CliError> {
        let file = match OpenOptions::new().read(true).open(path) {
            Ok(file) => file,
            Err(err) => {
                debug!("Failed to open configuration file at {path:?}. Error details: {err}");
                return Err(CliError::ConfigNotFound(path.to_string_lossy().to_string()));
            }
        };
        match serde_json::from_reader::<_, Self>(file) {
            Ok(config) => Ok(config),
            Err(err) => Err(CliError::ConfigParse(
                path.to_string_lossy().to_string(),
                err.to_string(),
            )),
        }
    }

    /// Save configuration to a file at `path`.
    fn save(&self, path: &Path) -> Result<(), CliError> {
        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if parent != Path::new(".") {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            if let Err(err) = builder.create(parent) {
                return Err(CliError::ConfigSave(
                    path.to_string_lossy().to_string(),
                    format!("Failed to create configuration directory: {err}"),
                ));
            }
        }
        if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(CliError::ConfigSave(
                path.to_string_lossy().to_string(),
                "Refusing to overwrite symlinked configuration file".into(),
            ));
        }
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("config.json");
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_path = parent.join(format!(".{file_name}.{}.{nonce}.tmp", std::process::id()));
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = match opts.open(&tmp_path) {
            Ok(file) => file,
            Err(err) => {
                return Err(CliError::ConfigSave(
                    path.to_string_lossy().to_string(),
                    format!("Failed to open temporary configuration file for saving: {err}"),
                ));
            }
        };
        if let Err(err) = serde_json::to_writer(&mut file, &self) {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(CliError::ConfigSave(
                path.to_string_lossy().to_string(),
                err.to_string(),
            ));
        }
        if let Err(err) = std::io::Write::flush(&mut file).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(CliError::ConfigSave(
                path.to_string_lossy().to_string(),
                format!("Failed to sync configuration file: {err}"),
            ));
        }
        drop(file);
        if let Err(err) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(CliError::ConfigSave(
                path.to_string_lossy().to_string(),
                format!("Failed to persist configuration file: {err}"),
            ));
        }
        debug!(
            "Configuration file has been saved to {}",
            path.to_string_lossy()
        );

        Ok(())
    }
}

#[derive(Debug, Error)]
enum CliError {
    #[error("Error while communicating with XGuard: {0}")]
    XGuardApi(String),
    #[error("Missing data")]
    MissingData,
    #[error(transparent)]
    Reqwest(#[from] reqwest::Error),
    #[error("Expected to receive 1 device config, found {0}")]
    TooManyDevices(usize),
    #[error(transparent)]
    WireGuard(#[from] WireguardInterfaceError),
    #[error("Couldn't open CLI configuration at path: \"{0}\".")]
    ConfigNotFound(String),
    #[error("Couldn't parse CLI configuration at \"{0}\". Error details: {1}")]
    ConfigParse(String, String),
    #[error("XGuard core does not serve configuration polling")]
    PollingUnsupported,
    #[error("Failed to save configuration at {0}: {1}")]
    ConfigSave(String, String),
    #[error("Invalid configuration from XGuard: {0}")]
    InvalidConfig(String),
    #[error("Failed to find free TCP port")]
    FreeTCPPort,
}

/// Connect to XGuard Gateway.
async fn connect(config: CliConfig, ifname: String, trigger: Arc<Notify>) -> Result<(), CliError> {
    let network_name = config.device_config.network_name.clone();
    debug!("Connecting to network {network_name}.");

    let sanitized_dns = match config.device_config.dns.as_deref() {
        Some(raw) if !raw.trim().is_empty() => validate_dns(raw)
            .map_err(|err| CliError::InvalidConfig(format!("invalid DNS config: {err}")))?,
        _ => None,
    };

    let peer_key = Key::from_str(&config.device_config.pubkey)
        .map_err(|err| CliError::InvalidConfig(format!("invalid peer public key: {err}")))?;
    let mut peer = Peer::new(peer_key);
    peer.set_endpoint(&config.device_config.endpoint)
        .map_err(|err| CliError::InvalidConfig(format!("invalid peer endpoint: {err}")))?;
    peer.persistent_keepalive_interval = Some(25);

    #[cfg(not(target_os = "macos"))]
    let mut wgapi = WGApi::<Kernel>::new(ifname.clone())?;
    #[cfg(target_os = "macos")]
    let mut wgapi = WGApi::<Userspace>::new(ifname.clone())?;

    // Create new interface.
    debug!("Creating new interface {ifname}");
    wgapi.create_interface()?;

    debug!("Preparing DNS configuration for interface {ifname}");
    // We assume that every entry that can't be parsed as an IP address is a domain name.
    let (dns, search_domains) = dns_borrow(&sanitized_dns);
    debug!(
        "DNS configuration for interface {ifname}: DNS: {dns:?}, Search domains: \
        {search_domains:?}"
    );
    // TODO:
    // if let Some(psk) = preshared_key {
    //     debug!("Decoding location {location} preshared key.");
    //     let peer_psk = Key::from_str(&psk)?;
    //     info!("Location {location} preshared key decoded.");
    //     peer.preshared_key = Some(peer_psk);
    // }

    let ip_addr_parser = |addr: &str| {
        let ipaddrmask = addr.parse::<IpAddrMask>();
        if let Err(err) = &ipaddrmask {
            error!(
                "Error parsing IP address `{addr}` while setting up interface: {err}. \
                Trying to parse the remaining addresses if any."
            );
        }
        ipaddrmask.ok()
    };

    peer.allowed_ips =
        //if location.route_all_traffic {
        //     eprintln!("Using all traffic routing for location {location}: {DEFAULT_ROUTE_IPV4} {DEFAULT_ROUTE_IPV6}");
        //     vec![DEFAULT_ROUTE_IPV4.into(), DEFAULT_ROUTE_IPV6.into()]
        // } else {
        config
            .device_config
            .allowed_ips
            .split(',')
            .filter_map(ip_addr_parser)
            .collect::<Vec<_>>();
    debug!("Parsed allowed IPs: {:?}", peer.allowed_ips);

    let addresses = config
        .device_config
        .assigned_ip
        .split(',')
        .filter_map(ip_addr_parser)
        .collect::<Vec<_>>();
    debug!("Parsed assigned IPs: {addresses:?}");

    let Some(port) = find_free_tcp_port() else {
        let _ = wgapi.remove_interface();
        return Err(CliError::FreeTCPPort);
    };
    let mut wg_config = InterfaceConfiguration {
        name: config.instance_info.name.clone(),
        prvkey: config.private_key.to_string(),
        addresses,
        port,
        peers: vec![peer.clone()],
        mtu: None,
        fwmark: None,
    };
    normalize_allowed_ips(&mut wg_config);
    if let Err(err) = wgapi.configure_interface(&wg_config) {
        let _ = wgapi.remove_interface();
        return Err(err.into());
    }

    #[cfg(not(windows))]
    {
        debug!("Configuring interface {ifname} routing");
        if let Err(err) = wgapi.configure_peer_routing(&wg_config.peers) {
            let _ = wgapi.remove_interface();
            return Err(err.into());
        }
    }
    if dns.is_empty() {
        debug!("No DNS configuration provided for interface {ifname}, skipping DNS configuration");
    } else {
        debug!(
            "The following DNS servers will be set: {dns:?}, search domains: \
            {search_domains:?}"
        );
        if let Err(err) = wgapi.configure_dns(&dns, &search_domains) {
            #[cfg(not(windows))]
            for peer in &wg_config.peers {
                if let Some(ep) = peer.endpoint {
                    let _ = wgapi.remove_endpoint_routing(&ep.to_string());
                }
            }
            let _ = wgapi.remove_interface();
            return Err(err.into());
        }
    }

    debug!("Finished creating a new interface {ifname}");
    info!("Connected to network {network_name}.");

    trigger.notified().await;
    debug!(
        "Closing the interface {ifname} for network {network_name} because of a received signal."
    );
    if let Err(err) = wgapi.remove_interface() {
        error!(
            "Failed to close the interface {ifname} for network {network_name}: {err}. The \
            interface may've been already closed or it's not available."
        );
    } else {
        info!("Connection to the network {network_name} has been terminated.");
    }
    // Send cleanup ack to a task that may've cancelled the connection.
    trigger.notify_one();

    Ok(())
}

#[derive(Deserialize)]
struct ApiError {
    error: String,
}

/// Enroll device.
async fn enroll(base_url: &Url, token: String) -> Result<CliConfig, CliError> {
    let base = validated_proxy_base_url(base_url.as_str())?;
    debug!("Starting enrollment through XGuard Proxy at {base}.");
    let client = Client::builder()
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(HTTP_REQ_TIMEOUT)
        .timeout(Duration::from_secs(30))
        .build()?;
    let url = base
        .join("api/v1/enrollment/start")
        .map_err(|err| CliError::XGuardApi(format!("Failed to build enrollment URL: {err}")))?;
    let result = client
        .post(url)
        .json(&EnrollmentStartRequest { token })
        .send()
        .await?;

    let response: EnrollmentStartResponse = if result.status() == StatusCode::OK {
        let result = result.json().await?;
        debug!(
            "Enrollment start request has been successfully sent to XGuard Proxy. Received a \
            response, proceeding with the device configuration."
        );
        trace!("Received response: {result:?}");
        result
    } else {
        let error: ApiError = result.json().await?;
        error!("Failed to start enrolment: {}", error.error);
        return Err(CliError::XGuardApi(error.error));
    };

    if response.instance.is_none() {
        error!("InstanceInfo is missing from the received enrollment start response: {response:?}");
        return Err(CliError::MissingData);
    }

    // Generate a pair of WireGuard keys.
    let prvkey = Key::generate();
    let pubkey = prvkey.public_key();

    let url = base
        .join("api/v1/enrollment/create_device")
        .map_err(|err| CliError::XGuardApi(format!("Failed to build create_device URL: {err}")))?;
    let result = client
        .post(url)
        .json(&NewDevice {
            // The name is ignored by the server as it's set by the user before the enrollment.
            name: String::new(),
            pubkey: pubkey.to_string(),
            token: None, //Some(config.token.clone()),
        })
        .send()
        .await?;

    let response: DeviceConfigResponse = if result.status() == StatusCode::OK {
        let result = result.json().await?;
        debug!(
            "The device public key has been successfully sent to XGuard Proxy. The device should \
            be now configured on the server's end."
        );
        result
    } else {
        let error: ApiError = result.json().await?;
        return Err(CliError::XGuardApi(format!(
            "Failed to start enrolment: {}",
            error.error
        )));
    };

    let count = response.configs.len();
    if count != 1 {
        return Err(CliError::TooManyDevices(count));
    }
    let Some(instance_info) = response.instance else {
        error!("Missing InstanceInfo in the configuration received from XGuard Proxy.");
        return Err(CliError::MissingData);
    };
    let Some(device) = response.device else {
        error!("Missing Device in the configuration received from XGuard Proxy.");
        return Err(CliError::MissingData);
    };

    let config = CliConfig {
        private_key: prvkey,
        device,
        device_config: response.configs[0].clone(),
        instance_info,
        token: response.token,
    };
    debug!("Enrollment done, returning the received configuration.");

    Ok(config)
}

const INTERVAL_SECONDS: Duration = Duration::from_secs(30);
const HTTP_REQ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

fn validated_proxy_base_url(proxy_url: &str) -> Result<Url, CliError> {
    let mut url = Url::parse(proxy_url)
        .map_err(|err| CliError::XGuardApi(format!("Invalid proxy URL ({proxy_url}): {err}")))?;
    let loopback = match url.host_str() {
        Some(host) => {
            host.eq_ignore_ascii_case("localhost")
                || host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        }
        None => {
            return Err(CliError::XGuardApi(format!(
                "Proxy URL missing host: {proxy_url}"
            )));
        }
    };
    let secure = url.scheme() == "https" || (url.scheme() == "http" && loopback);
    if !secure || !url.username().is_empty() || url.password().is_some() {
        return Err(CliError::XGuardApi(format!(
            "Refusing unsafe proxy URL: {proxy_url}"
        )));
    }
    url.set_query(None);
    url.set_fragment(None);
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Ok(url)
}

fn poll_endpoint_url(proxy_url: &str) -> Result<Url, CliError> {
    validated_proxy_base_url(proxy_url)?
        .join("api/v1/poll")
        .map_err(|err| CliError::XGuardApi(format!("Failed to build poll URL: {err}")))
}

/// Fetch configuration from XGuard proxy. Returns `None` when it is unchanged since `revision`,
/// which is updated from the response.
async fn fetch_config(
    client: &Client,
    url: Url,
    token: String,
    revision: &mut Option<String>,
) -> Result<Option<DeviceConfig>, CliError> {
    let mut result = client
        .post(url.clone())
        .json(&InstanceInfoRequest {
            token,
            config_revision: revision.clone(),
        })
        .timeout(HTTP_REQ_TIMEOUT)
        .send()
        .await?;

    let instance_response: InstanceInfoResponse = if result.status() == StatusCode::OK {
        if result
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
        {
            return Err(CliError::XGuardApi(
                "Configuration polling response exceeded size limit.".into(),
            ));
        }
        let mut body = Vec::new();
        while let Some(chunk) = result.chunk().await? {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(CliError::XGuardApi(
                    "Configuration polling response exceeded size limit.".into(),
                ));
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body)
            .map_err(|err| CliError::XGuardApi(format!("Invalid JSON response: {err}")))?
    } else if result.status() == StatusCode::TOO_MANY_REQUESTS {
        return Err(CliError::XGuardApi("polling too often".into()));
    } else if matches!(
        result.status(),
        StatusCode::PAYMENT_REQUIRED | StatusCode::PRECONDITION_REQUIRED
    ) {
        // 428: XGuard core doesn't serve configuration polling; 402: pre-fork servers without
        // the feature enabled. Either way there is nothing to apply.
        return Err(CliError::PollingUnsupported);
    } else {
        return Err(CliError::XGuardApi(format!(
            "Received an unexpected status code {}. Expected 200 OK.",
            result.status()
        )));
    };

    if instance_response.not_modified == Some(true) {
        if instance_response.config_revision.is_some() {
            *revision = instance_response.config_revision;
        }
        return Ok(None);
    }
    let new_revision = instance_response.config_revision.clone();
    let Some(response) = instance_response.device_config else {
        return Err(CliError::XGuardApi(
            "Missing `DeviceConfigResponse` in the configuration polling response.".into(),
        ));
    };

    let count = response.configs.len();
    if count != 1 {
        error!("Expected one device config, found {count}.");
        return Err(CliError::TooManyDevices(count));
    }
    // let Some(instance_info) = response.instance else {
    //     eprintln!("Missing InstanceInfo");
    //     return Err(CliError::MissingData);
    // };
    // let Some(device) = response.device else {
    //     eprintln!("Missing Device");
    //     return Err(CliError::MissingData);
    // };
    let Some(device_config) = response.configs.into_iter().next() else {
        // This should not happen.
        return Err(CliError::MissingData);
    };
    if new_revision.is_some() {
        *revision = new_revision;
    }

    Ok(Some(device_config))
}

/// Poll configuration from XGuard proxy in regular intervals.
/// Exit when `DeviceConfig` differs from the current one.
async fn poll_config(config: &mut CliConfig) {
    debug!("Starting the configuration polling task.");
    // sanity check
    let Some(token) = config.clone().token else {
        debug!(
            "No polling token found in the CLI configuration. Make sure you are using the latest \
            XGuard version. Exiting."
        );
        return;
    };
    // Never follow redirects: the polling token must not travel to another host.
    let client = match Client::builder()
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(client) => client,
        Err(err) => {
            error!("Failed to create a new HTTP client for config polling: {err}");
            return;
        }
    };
    let url = match poll_endpoint_url(&config.instance_info.proxy_url) {
        Ok(url) => url,
        Err(err) => {
            error!("Refusing config polling URL: {err}");
            return;
        }
    };
    debug!("Config polling setup done, starting the polling loop.");
    let mut interval = interval(INTERVAL_SECONDS);
    let mut revision = None;
    loop {
        interval.tick().await;
        debug!("Polling network configuration from proxy.");
        match fetch_config(&client, url.clone(), token.clone(), &mut revision).await {
            Ok(None) => debug!("Network configuration has not changed. Continuing."),
            Ok(Some(device_config)) => {
                if config.device_config != device_config {
                    debug!("Network configuration has changed, re-configuring.");
                    trace!(
                        "Old configuration: {:?}. New configuration: {device_config:?}.",
                        config.device_config,
                    );
                    config.device_config = device_config;
                    debug!("New configuration has been successfully applied.");
                    break;
                }
                debug!("Network configuration has not changed. Continuing.");
            }
            Err(CliError::PollingUnsupported) => {
                debug!("This XGuard instance does not serve configuration polling. Skipping.");
            }
            Err(CliError::Reqwest(err)) => {
                warn!(
                    "Failed to make network request to proxy ({url}): {err}. Check your network \
                    connection."
                );
            }
            Err(err) => {
                warn!("Failed to fetch configuration from proxy ({url}): {err}");
            }
        }
    }
}

/// Wait for hangup (HUP) signal.
#[cfg(unix)]
async fn wait_for_hangup() {
    if let Ok(mut hangup) = signal(SignalKind::hangup()) {
        hangup.recv().await;
    }
}

/// Dummy version of the above function for non-UNIX systems.
#[cfg(not(unix))]
async fn wait_for_hangup() {
    sleep(Duration::new(u64::MAX, 0)).await;
}

use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
#[tokio::main]
async fn main() {
    // Define command line arguments.
    let config_opt = Arg::new("config")
        .help("Configuration file path")
        .long("config")
        .short('c')
        .value_name("CONFIG")
        .env("DG_CONFIG")
        .value_parser(value_parser!(PathBuf));
    let debug_opt = Arg::new("debug")
        .help("Enable debug logs")
        .long("debug")
        .short('d')
        .value_parser(FalseyValueParser::new())
        .env("DG_DEBUG")
        .global(true)
        .action(clap::ArgAction::SetTrue);
    let verbose_opt = Arg::new("verbose")
        .help("Enable logging everything")
        .long("verbose")
        .short('v')
        .value_parser(FalseyValueParser::new())
        .env("DG_VERBOSE")
        .global(true)
        .action(clap::ArgAction::SetTrue);
    let token_opt = Arg::new("token")
        .help("Enrollment token")
        .long("token")
        .required(true)
        .short('t')
        .value_name("TOKEN");
    let url_opt = Arg::new("url")
        .help("Enrollment URL")
        .long("url")
        .required(true)
        .short('u')
        .value_name("URL")
        .value_parser(value_parser!(Url));

    // Handle --version / -V before clap parsing.
    common::check_version_flag("dg");

    let matches = command!()
        .arg(config_opt)
        .arg(debug_opt)
        .arg(verbose_opt)
        .arg_required_else_help(false)
        .subcommand_required(false)
        .subcommand(
            Command::new("enroll")
                .about(
                    "Perform the enrollment and configuration. Use this first to set up the \
                    device.",
                )
                .arg(token_opt)
                .arg(url_opt),
        )
        .get_matches();

    let log_level = if matches.get_flag("verbose") {
        LevelFilter::TRACE
    } else if matches.get_flag("debug") {
        LevelFilter::DEBUG
    } else {
        LevelFilter::INFO
    };

    tracing_subscriber::registry()
        .with(
            EnvFilter::builder()
                .with_default_directive(log_level.into())
                .from_env_lossy()
                .add_directive("hyper_util=error".parse().unwrap())
                .add_directive("reqwest=error".parse().unwrap()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    debug!("Starting CLI.");
    debug!("Getting configuration path.");
    // Obtain configuration file path.
    let config_path = match matches.get_one::<PathBuf>("config") {
        Some(path) => path.clone(),
        None => {
            if let Some(mut path) = dirs_next::data_dir() {
                path.push("local.xguard.cli");
                if !path.exists() {
                    if let Err(err) = create_dir_all(&path) {
                        error!("Failed to create default configuration path: {err}");
                        return;
                    }
                }
                path.push("config.json");
                path
            } else {
                error!(
                    "Default configuration path is not available on this platform. Please, \
                    specify it explicitly."
                );
                return;
            }
        }
    };
    debug!("The following configuration will be used: {config_path:?}");

    if let Some(("enroll", submatches)) = matches.subcommand() {
        debug!("Enrollment command has been selected, starting enrollment.");
        let token = submatches
            .get_one::<String>("token")
            .expect("No enrollment token was provided or it's invalid")
            .clone();
        let url = submatches
            .get_one::<Url>("url")
            .expect("No enrollment URL was provided or it's invalid");
        debug!("Successfully parsed enrollment token and URL");
        let config = match enroll(url, token).await {
            Ok(cfg) => cfg,
            Err(err) => {
                error!("Enrollment process failed with error: {err}");
                return;
            }
        };
        debug!("Successfully enrolled the device, saving the configuration.");
        if let Err(err) = config.save(&config_path) {
            error!("{err}");
            return;
        }
        info!(
            "Device has been successfully enrolled and the CLI configuration has been saved to \
            {config_path:?}"
        );
    } else {
        debug!("No command has been selected, trying to proceed with establishing a connection.");
        let mut config = match CliConfig::load(&config_path) {
            Ok(config) => config,
            Err(err) => {
                if let CliError::ConfigNotFound(path) = err {
                    error!(
                        "No CLI configuration file found at \"{path}\". Proceed with \
                        enrollment first using \"dg enroll -t <TOKEN> -u <URL>\" or pass a valid \
                        configuration file path using the \"--config\" option. Use \"dg --help\" \
                        to display all options."
                    );
                    return;
                }
                error!("Failed to load CLI configuration: {err}");
                return;
            }
        };
        info!("Using the following CLI configuration: {config_path:?}");
        debug!("Successfully loaded CLI configuration");
        trace!("CLI configuration: {config:?}");
        let trigger = Arc::new(Notify::new());
        let mut perpetuum = true;

        // Network interface name should not change in the loop below.
        let ifname = get_interface_name(&config.device.name);

        debug!("Starting the main CLI loop.");
        while perpetuum {
            debug!("Starting the connection task.");
            // Must be spawned as a separate task, otherwise trigger won't reach it.
            let task = tokio::spawn(connect(config.clone(), ifname.clone(), trigger.clone()));
            debug!("Connection task has been spawned.");
            // After cancelling the connection a given task should wait for cleanup confirmation.
            select! {
                biased;
                () = wait_for_hangup() => {
                    info!("Re-configuring.");
                    trigger.notify_one();
                    match CliConfig::load(&config_path) {
                        Ok(new_config) => {
                            info!("Configuration has been reloaded, resetting the connection.");
                            config = new_config;
                        }
                        Err(err) => {
                          error!("Failed to load configuration: {err}");
                            perpetuum = false;
                        }
                    }
                    trigger.notified().await;
                },
                _ = ctrl_c() => {
                    trigger.notify_one();
                    debug!("Quitting and shutting down the connection.");
                    perpetuum = false;
                    trigger.notified().await;
                },
                () = poll_config(&mut config), if config.token.is_some() => {
                    info!("Location configuration has changed, re-configuring and resetting the \
                        connection.");
                    trigger.notify_one();
                    trigger.notified().await;
                },
                Err(err) = task => {
                    error!("Failed to operate: {err}");
                    trigger.notify_one();
                    break;
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validated_proxy_base_url_preserves_prefix_and_rejects_remote_http() {
        let base = validated_proxy_base_url("https://proxy.example/edge?x=1").unwrap();
        assert_eq!(
            base.join("api/v1/enrollment/start").unwrap().as_str(),
            "https://proxy.example/edge/api/v1/enrollment/start"
        );
        assert_eq!(
            poll_endpoint_url("https://proxy.example/edge?x=1")
                .unwrap()
                .as_str(),
            "https://proxy.example/edge/api/v1/poll"
        );
        assert!(validated_proxy_base_url("http://proxy.example").is_err());
        assert!(validated_proxy_base_url("http://127.0.0.1:8080/edge").is_ok());
    }
}
