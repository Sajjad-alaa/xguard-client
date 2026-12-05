//! Continuous device posture: the scan loop that runs while a session to a location with
//! posture policies is up.
//!
//! The privileged background service runs it ([`Monitors`] in `xguard-service`), so it keeps
//! running when the window is closed and can read what the signed-in user cannot; on macOS,
//! where the service does not manage the tunnel, the app runs it. Either way the app only shows
//! the status.
//!
//! Protocol (see `PostureChallengeRequest` / `PostureReportRequest` in the proto): ask Edge for
//! a challenge (`POST /api/v1/posture/challenge`), then every interval (±jitter) scan the device
//! and answer the nonce with a larger sequence number (`POST /api/v1/posture/report`). When the
//! facts are unchanged since the last full report only the digest Core returned is sent; full
//! facts go out when they changed, when Core asks, and at least every full-report period. Every
//! request carries the device's polling token, like posture connect.

use std::{
    collections::HashMap,
    future::Future,
    hash::{BuildHasher, RandomState},
    pin::Pin,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

use chrono::Utc;
use prost::Message;
use reqwest::{StatusCode, Url};
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};
use tokio::{select, sync::watch, task::JoinHandle, time::sleep};
use tokio_util::sync::CancellationToken;
use xguard_client_proto::xguard::{
    client::v1::{PostureMonitorState, PostureMonitorStatus},
    client_types::{
        DevicePostureFacts, PostureChallenge, PostureChallengeRequest, PostureProbeConfig,
        PostureReportRequest, PostureReportResponse, PostureReportStatus,
    },
};

use super::{
    collect_with,
    hwkey::{report_message, HwKeySigner},
    posture_endpoint, probe_store, read_limited, MAX_POSTURE_RESPONSE_BYTES, POSTURE_HTTP_CLIENT,
    POSTURE_REQUEST_TIMEOUT,
};
use crate::{
    proxy::construct_platform_header,
    version::{CLIENT_PLATFORM_HEADER, CLIENT_VERSION_HEADER, PKG_VERSION},
};

/// Edge error codes the loop acts on.
const CODE_NONCE_INVALID: &str = "posture_nonce_invalid";
const CODE_RATE_LIMITED: &str = "posture_rate_limited";
/// Facts collected less than this long ago are reused (several locations, retries).
const FACTS_CACHE_TTL: Duration = Duration::from_secs(30);
/// A challenge refused this many times in a row (no session yet, for example) stops the loop.
const MAX_CHALLENGE_REFUSALS: u32 = 3;
/// Bounds on the interval Core sends.
const MIN_INTERVAL: Duration = Duration::from_secs(1);
const MAX_INTERVAL: Duration = Duration::from_hours(1);
/// Upper bound on monitors one service runs.
pub const MAX_MONITORS: usize = 32;
const MAX_TOKEN_LEN: usize = 256;
const MAX_NAME_LEN: usize = 128;

/// Where and as whom to report.
#[derive(Clone)]
pub struct MonitorTarget {
    pub instance_id: String,
    pub location_id: i64,
    pub location_name: String,
    pub proxy_url: Url,
    pub pubkey: String,
    pub token: String,
    /// The interface carrying the session; empty when not managed by this process.
    pub interface_name: String,
    /// Enterprise probe inputs (forbidden process watchlist and corporate root CA thumbprints).
    pub probes: PostureProbeConfig,
}

impl std::fmt::Debug for MonitorTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MonitorTarget")
            .field("instance_id", &self.instance_id)
            .field("location_id", &self.location_id)
            .field("location_name", &self.location_name)
            .field("proxy_url", &self.proxy_url.as_str())
            .field("token", &"***")
            .field("interface_name", &self.interface_name)
            .finish_non_exhaustive()
    }
}

impl MonitorTarget {
    /// Validates a target received from the app (over the service's local socket).
    pub fn validate(&self) -> Result<(), String> {
        if self.instance_id.is_empty() || self.instance_id.len() > 64 {
            return Err("invalid instance ID".into());
        }
        if self.location_id <= 0 {
            return Err("invalid location ID".into());
        }
        if self.token.is_empty() || self.token.len() > MAX_TOKEN_LEN {
            return Err("invalid device token".into());
        }
        if self.pubkey.is_empty() || self.pubkey.len() > MAX_NAME_LEN {
            return Err("invalid device key".into());
        }
        if self.location_name.len() > MAX_NAME_LEN || self.interface_name.len() > MAX_NAME_LEN {
            return Err("name too long".into());
        }
        if self.probes.forbidden_processes.len() > 512
            || self.probes.trusted_root_sha256.len() > 512
            || self.probes.custom_checks.len() > 200
            || self.probes.catalog_products.len() > 128
            || self
                .probes
                .forbidden_processes
                .iter()
                .chain(&self.probes.trusted_root_sha256)
                .any(|entry| entry.len() > MAX_NAME_LEN)
        {
            return Err("posture probe config too large".into());
        }
        posture_endpoint(&self.proxy_url, "challenge")
            .map(|_| ())
            .map_err(|err| err.to_string())
    }
}

/// Where the facts come from (the real probes, or a fake in tests).
pub trait FactsSource: Send + Sync {
    fn collect(
        &self,
        probes: PostureProbeConfig,
    ) -> Pin<Box<dyn Future<Output = DevicePostureFacts> + Send + '_>>;
}

/// The device's real facts, shared by monitors with the same probe config for [`FACTS_CACHE_TTL`].
pub struct SystemFacts;

type FactsCacheKey = Vec<u8>;
type FactsCache = HashMap<FactsCacheKey, (Instant, DevicePostureFacts)>;

static FACTS_CACHE: LazyLock<tokio::sync::Mutex<FactsCache>> =
    LazyLock::new(|| tokio::sync::Mutex::new(HashMap::new()));

/// Collects posture facts using a short-lived cache keyed by the normalized probe config so
/// multiple monitored locations do not cross-contaminate probe results.
pub async fn cached_collect<F, Fut>(probes: PostureProbeConfig, collect_fn: F) -> DevicePostureFacts
where
    F: FnOnce(PostureProbeConfig) -> Fut,
    Fut: Future<Output = DevicePostureFacts>,
{
    let probes = probe_store::sanitize(&probes);
    let key = probes.encode_to_vec();
    {
        let cache = FACTS_CACHE.lock().await;
        if let Some((at, facts)) = cache.get(&key) {
            if at.elapsed() < FACTS_CACHE_TTL {
                let mut facts = facts.clone();
                facts.collected_at = Utc::now().timestamp();
                return facts;
            }
        }
    }
    // Never hold the global FACTS_CACHE lock across async subprocess/filesystem collection.
    let facts = collect_fn(probes).await;
    {
        let mut cache = FACTS_CACHE.lock().await;
        cache.retain(|_, (at, _)| at.elapsed() < FACTS_CACHE_TTL);
        if cache.len() >= 32 {
            cache.clear();
        }
        cache.insert(key, (Instant::now(), facts.clone()));
    }
    facts
}

impl FactsSource for SystemFacts {
    fn collect(
        &self,
        probes: PostureProbeConfig,
    ) -> Pin<Box<dyn Future<Output = DevicePostureFacts> + Send + '_>> {
        Box::pin(cached_collect(
            probes,
            |p| async move { collect_with(&p).await },
        ))
    }
}

/// The digest of the canonical facts: SHA-256 of their protobuf encoding with `collected_at`
/// set to 0, lowercase hex. The same function as Core's, so the digest Core returns for a full
/// report equals this one when client and Core know the same facts.
#[must_use]
pub fn facts_digest(facts: &DevicePostureFacts) -> String {
    let mut canonical = facts.clone();
    canonical.collected_at = 0;
    let hash = Sha256::digest(canonical.encode_to_vec());
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A wait of `interval` ± `jitter_percent`.
#[must_use]
pub fn jittered(interval: Duration, jitter_percent: u32) -> Duration {
    let spread = interval.as_secs_f64() * f64::from(jitter_percent.min(50)) / 100.0;
    // Not security relevant: only spreads reports over time.
    let random = RandomState::new().hash_one(Instant::now());
    #[allow(clippy::cast_precision_loss)]
    let unit = (random % 10_001) as f64 / 10_000.0; // 0..=1
    let offset = spread * (unit * 2.0 - 1.0);
    Duration::from_secs_f64((interval.as_secs_f64() + offset).max(0.0))
}

/// How a request to Edge failed.
#[derive(Debug, PartialEq, Eq)]
enum EdgeError {
    /// Edge or Core unreachable, or a server error: retry later.
    Unreachable(String),
    /// A refusal: status, `code` and message from the body.
    Refused {
        status: u16,
        code: Option<String>,
        message: String,
    },
}

async fn post<Req: Serialize, Resp: DeserializeOwned>(
    proxy_url: &Url,
    endpoint: &str,
    body: &Req,
) -> Result<Resp, EdgeError> {
    let url = posture_endpoint(proxy_url, endpoint).map_err(|err| EdgeError::Refused {
        status: 0,
        code: None,
        message: err.to_string(),
    })?;
    let response = POSTURE_HTTP_CLIENT
        .post(url)
        .header(CLIENT_VERSION_HEADER, PKG_VERSION)
        .header(CLIENT_PLATFORM_HEADER, construct_platform_header())
        .timeout(POSTURE_REQUEST_TIMEOUT)
        .json(body)
        .send()
        .await
        .map_err(|err| EdgeError::Unreachable(err.without_url().to_string()))?;
    let status = response.status();
    let raw = read_limited(response, MAX_POSTURE_RESPONSE_BYTES)
        .await
        .map_err(EdgeError::Unreachable)?;
    if status.is_success() {
        return serde_json::from_slice(&raw)
            .map_err(|err| EdgeError::Unreachable(format!("invalid response: {err}")));
    }
    if status.is_server_error() || status.is_redirection() {
        return Err(EdgeError::Unreachable(format!("HTTP {status}")));
    }
    let body: serde_json::Value = serde_json::from_slice(&raw).unwrap_or_default();
    Err(EdgeError::Refused {
        status: status.as_u16(),
        code: body
            .get("code")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        message: body
            .get("error")
            .and_then(serde_json::Value::as_str)
            .map_or_else(
                || format!("HTTP {status}"),
                |m| m.chars().take(512).collect(),
            ),
    })
}

/// Timing knobs (shortened in tests).
#[derive(Clone, Copy, Debug)]
pub struct MonitorOptions {
    /// Wait after a network error or a rate-limit refusal.
    pub retry_delay: Duration,
}

impl Default for MonitorOptions {
    fn default() -> Self {
        Self {
            retry_delay: Duration::from_secs(30),
        }
    }
}

fn status_now(target: &MonitorTarget, state: PostureMonitorState) -> PostureMonitorStatus {
    PostureMonitorStatus {
        instance_id: target.instance_id.clone(),
        location_id: target.location_id,
        location_name: target.location_name.clone(),
        state: state as i32,
        ..Default::default()
    }
}

/// Runs the scan loop until the session ends, Core refuses the device, or `cancel` fires.
/// Every change is published on `status`.
pub async fn run_monitor(
    target: MonitorTarget,
    facts: Arc<dyn FactsSource>,
    status: watch::Sender<PostureMonitorStatus>,
    cancel: CancellationToken,
    options: MonitorOptions,
) {
    run_monitor_with_signer(target, facts, status, cancel, options, None).await;
}

/// Receives the probe config Core sent with a challenge: instance, Core location id, probes.
/// The service keeps it as the only probe set it evaluates for that location.
pub type ProbeSink = Arc<dyn Fn(&str, i64, &PostureProbeConfig) + Send + Sync>;

/// Runs the continuous posture scan loop with an optional hardware key signer.
pub async fn run_monitor_with_signer(
    target: MonitorTarget,
    facts: Arc<dyn FactsSource>,
    status: watch::Sender<PostureMonitorStatus>,
    cancel: CancellationToken,
    options: MonitorOptions,
    signer: Option<Arc<dyn HwKeySigner>>,
) {
    run_monitor_with_sink(target, facts, status, cancel, options, signer, None).await;
}

/// [`run_monitor_with_signer`], also reporting every probe config Core sends to `sink`.
pub async fn run_monitor_with_sink(
    mut target: MonitorTarget,
    facts: Arc<dyn FactsSource>,
    status: watch::Sender<PostureMonitorStatus>,
    cancel: CancellationToken,
    options: MonitorOptions,
    signer: Option<Arc<dyn HwKeySigner>>,
    sink: Option<ProbeSink>,
) {
    let record = |target: &MonitorTarget| {
        if let Some(sink) = &sink {
            sink(&target.instance_id, target.location_id, &target.probes);
        }
    };
    let update = |f: &dyn Fn(&mut PostureMonitorStatus)| status.send_modify(|s| f(s));
    let stop = |message: &str| {
        let message = message.to_owned();
        status.send_modify(|s| {
            s.state = PostureMonitorState::Stopped as i32;
            s.next_report_at = 0;
            s.message.clone_from(&message);
        });
    };
    let sleep_or_cancel = |wait: Duration| {
        let cancel = cancel.clone();
        async move {
            select! {
                () = sleep(wait) => true,
                () = cancel.cancelled() => false,
            }
        }
    };

    let mut sequence: u64 = 0;
    let mut challenge: Option<PostureChallenge> = None;
    // Digest Core returned for the facts it holds, and the local digest of those facts.
    let mut server_digest: Option<String> = None;
    let mut last_local: Option<String> = None;
    let mut last_full: Option<Instant> = None;
    let mut send_now = false;
    let mut retry = false;
    let mut refusals = 0;
    info!(
        "Continuous posture monitor started for location {}",
        target.location_name
    );
    loop {
        if cancel.is_cancelled() {
            stop("stopped");
            return;
        }
        let current = if let Some(current) = challenge.take() {
            if let Some(updated_probes) = current.probes.as_ref() {
                target.probes = probe_store::sanitize(updated_probes);
                record(&target);
            }
            current
        } else {
            let request = PostureChallengeRequest {
                location_id: target.location_id,
                pubkey: target.pubkey.clone(),
                token: target.token.clone(),
            };
            match post::<_, PostureChallenge>(&target.proxy_url, "challenge", &request).await {
                Ok(fresh) => {
                    refusals = 0;
                    sequence = sequence.max(fresh.last_sequence);
                    if let Some(updated_probes) = fresh.probes.as_ref() {
                        target.probes = probe_store::sanitize(updated_probes);
                        record(&target);
                    }
                    fresh
                }
                Err(EdgeError::Unreachable(message)) => {
                    warn!(
                        "Posture challenge for {} failed: {message}",
                        target.location_name
                    );
                    update(&|s| {
                        s.state = PostureMonitorState::Unreachable as i32;
                        s.message.clone_from(&message);
                    });
                    if !sleep_or_cancel(options.retry_delay).await {
                        stop("stopped");
                        return;
                    }
                    continue;
                }
                Err(EdgeError::Refused {
                    status,
                    code,
                    message,
                }) => {
                    let retryable = code.as_deref() == Some(CODE_RATE_LIMITED)
                        || status == StatusCode::PRECONDITION_REQUIRED.as_u16();
                    refusals += 1;
                    if retryable && refusals < MAX_CHALLENGE_REFUSALS {
                        debug!("Posture challenge refused ({status}): {message}; retrying");
                        if !sleep_or_cancel(options.retry_delay).await {
                            stop("stopped");
                            return;
                        }
                        continue;
                    }
                    warn!(
                        "Posture monitor for {} stops: {message}",
                        target.location_name
                    );
                    stop(&message);
                    return;
                }
            }
        };
        let interval =
            Duration::from_secs(u64::from(current.interval_secs)).clamp(MIN_INTERVAL, MAX_INTERVAL);
        let wait = if send_now {
            Duration::ZERO
        } else if retry {
            options.retry_delay
        } else {
            jittered(interval, current.jitter_percent)
        };
        update(&|s| {
            s.interval_secs = current.interval_secs;
            s.next_report_at =
                Utc::now().timestamp() + i64::try_from(wait.as_secs()).unwrap_or(i64::MAX / 2);
        });
        if !wait.is_zero() && !sleep_or_cancel(wait).await {
            stop("stopped");
            return;
        }
        let facts_now = facts.collect(target.probes.clone()).await;
        let local = facts_digest(&facts_now);
        let full_period = Duration::from_secs(u64::from(current.full_report_period_secs));
        let full = send_now
            || current.full_report_required
            || server_digest.is_none()
            || last_local.as_deref() != Some(local.as_str())
            || last_full.is_none_or(|at| full_period.is_zero() || at.elapsed() >= full_period);
        sequence += 1;
        let digest = if full {
            String::new()
        } else {
            server_digest.clone().unwrap_or_default()
        };
        let (hardware_key_signature, hardware_key_fingerprint) =
            if let Some(signer) = signer.as_ref() {
                let effective_digest = if full {
                    local.as_str()
                } else {
                    digest.as_str()
                };
                let payload = report_message(
                    target.location_id,
                    &target.pubkey,
                    &current.nonce,
                    sequence,
                    effective_digest,
                );
                match signer.sign(&target.instance_id, &payload).await {
                    Ok(sig) => (Some(sig.signature), Some(sig.fingerprint)),
                    Err(err) => {
                        debug!(
                            "Posture report hardware signature skipped for {}: {err}",
                            target.location_name
                        );
                        (None, None)
                    }
                }
            } else {
                (None, None)
            };
        let request = PostureReportRequest {
            location_id: target.location_id,
            pubkey: target.pubkey.clone(),
            token: target.token.clone(),
            nonce: current.nonce.clone(),
            sequence,
            client_version: PKG_VERSION.to_string(),
            facts: full.then(|| facts_now.clone()),
            digest,
            hardware_key_signature,
            hardware_key_fingerprint,
        };
        send_now = false;
        retry = false;
        match post::<_, PostureReportResponse>(&target.proxy_url, "report", &request).await {
            Ok(response) => {
                let report_status = PostureReportStatus::try_from(response.status)
                    .unwrap_or(PostureReportStatus::Unspecified);
                if report_status == PostureReportStatus::FullReportRequired {
                    debug!("Core asked for full posture facts");
                    server_digest = None;
                    send_now = true;
                } else {
                    if full {
                        last_full = Some(Instant::now());
                        last_local = Some(local);
                        server_digest = Some(response.digest.clone()).filter(|d| !d.is_empty());
                    }
                    let compliant = report_status == PostureReportStatus::Compliant;
                    let state = if response.quarantined {
                        PostureMonitorState::Quarantined
                    } else if compliant {
                        PostureMonitorState::Compliant
                    } else {
                        PostureMonitorState::NonCompliant
                    };
                    let failed = response.failed_checks.clone();
                    update(&|s| {
                        s.state = state as i32;
                        s.failed_checks.clone_from(&failed);
                        s.last_report_at = Utc::now().timestamp();
                        s.message.clear();
                    });
                    if response.session_ended && !response.quarantined {
                        let message = if compliant {
                            "the device complies; connect again"
                        } else {
                            "disconnected: the device no longer meets the posture policies"
                        };
                        info!("Posture monitor for {}: {message}", target.location_name);
                        status.send_modify(|s| {
                            s.state = if compliant {
                                PostureMonitorState::Stopped as i32
                            } else {
                                PostureMonitorState::NonCompliant as i32
                            };
                            s.next_report_at = 0;
                            s.message = message.into();
                        });
                        return;
                    }
                }
                challenge = response.next;
                if challenge.is_none() {
                    stop("Core ended the posture monitoring");
                    return;
                }
            }
            Err(EdgeError::Unreachable(message)) => {
                warn!(
                    "Posture report for {} failed: {message}",
                    target.location_name
                );
                update(&|s| {
                    s.state = PostureMonitorState::Unreachable as i32;
                    s.message.clone_from(&message);
                });
                // The nonce may still be valid: retry it soon; Core refuses it if it was used.
                challenge = Some(current);
                retry = true;
            }
            Err(EdgeError::Refused { code, message, .. })
                if code.as_deref() == Some(CODE_NONCE_INVALID) =>
            {
                debug!("Posture report refused ({message}); asking for a new challenge");
            }
            Err(EdgeError::Refused { code, .. }) if code.as_deref() == Some(CODE_RATE_LIMITED) => {
                if !sleep_or_cancel(options.retry_delay).await {
                    stop("stopped");
                    return;
                }
            }
            Err(EdgeError::Refused { message, .. }) => {
                warn!(
                    "Posture monitor for {} stops: {message}",
                    target.location_name
                );
                stop(&message);
                return;
            }
        }
    }
}

struct Running {
    cancel: CancellationToken,
    status: watch::Receiver<PostureMonitorStatus>,
    interface_name: String,
    task: JoinHandle<()>,
}

/// The monitors of one process (the service, or the app on macOS), keyed by instance and
/// location.
pub struct Monitors {
    running: Mutex<HashMap<(String, i64), Running>>,
    facts: Arc<dyn FactsSource>,
    options: MonitorOptions,
    signer: Option<Arc<dyn HwKeySigner>>,
    sink: Option<ProbeSink>,
}

impl Default for Monitors {
    fn default() -> Self {
        Self::new(Arc::new(SystemFacts), MonitorOptions::default())
    }
}

impl Monitors {
    #[must_use]
    pub fn new(facts: Arc<dyn FactsSource>, options: MonitorOptions) -> Self {
        Self {
            running: Mutex::new(HashMap::new()),
            facts,
            options,
            signer: None,
            sink: None,
        }
    }

    #[must_use]
    pub fn new_with_signer(
        facts: Arc<dyn FactsSource>,
        options: MonitorOptions,
        signer: Option<Arc<dyn HwKeySigner>>,
    ) -> Self {
        Self {
            running: Mutex::new(HashMap::new()),
            facts,
            options,
            signer,
            sink: None,
        }
    }

    /// Reports the probe configs Core sends with challenges to `sink`.
    #[must_use]
    pub fn with_probe_sink(mut self, sink: ProbeSink) -> Self {
        self.sink = Some(sink);
        self
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<(String, i64), Running>> {
        self.running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Starts monitoring a location, replacing an earlier monitor for it. Must be called inside
    /// a Tokio runtime.
    pub fn start(&self, target: MonitorTarget) -> Result<(), String> {
        target.validate()?;
        let key = (target.instance_id.clone(), target.location_id);
        let mut running = self.lock();
        running.retain(|_, monitor| !monitor.task.is_finished());
        if let Some(old) = running.remove(&key) {
            old.cancel.cancel();
        }
        if running.len() >= MAX_MONITORS {
            return Err("too many posture monitors".into());
        }
        let (status_tx, status_rx) =
            watch::channel(status_now(&target, PostureMonitorState::Starting));
        let cancel = CancellationToken::new();
        let interface_name = target.interface_name.clone();
        let task = tokio::spawn(run_monitor_with_sink(
            target,
            Arc::clone(&self.facts),
            status_tx,
            cancel.clone(),
            self.options,
            self.signer.as_ref().map(Arc::clone),
            self.sink.as_ref().map(Arc::clone),
        ));
        running.insert(
            key,
            Running {
                cancel,
                status: status_rx,
                interface_name,
                task,
            },
        );
        Ok(())
    }

    /// Stops the monitor of a location; returns whether one ran.
    pub fn stop(&self, instance_id: &str, location_id: i64) -> bool {
        let removed = self.lock().remove(&(instance_id.to_owned(), location_id));
        removed.is_some_and(|monitor| {
            monitor.cancel.cancel();
            true
        })
    }

    /// Stops the monitors of a removed interface, except quarantined ones, which keep
    /// reporting to lift the quarantine.
    pub fn interface_removed(&self, interface_name: &str) {
        if interface_name.is_empty() {
            return;
        }
        self.lock().retain(|_, monitor| {
            let quarantined =
                monitor.status.borrow().state == PostureMonitorState::Quarantined as i32;
            let keep = monitor.interface_name != interface_name || quarantined;
            if !keep {
                monitor.cancel.cancel();
            }
            keep
        });
    }

    /// The status of every monitor, including ones that stopped since they were started.
    #[must_use]
    pub fn list(&self) -> Vec<PostureMonitorStatus> {
        let mut statuses: Vec<_> = self
            .lock()
            .values()
            .map(|monitor| monitor.status.borrow().clone())
            .collect();
        statuses.sort_by(|a, b| {
            (a.instance_id.as_str(), a.location_id).cmp(&(b.instance_id.as_str(), b.location_id))
        });
        statuses
    }

    /// Stops every monitor.
    pub fn stop_all(&self) {
        for (_, monitor) in self.lock().drain() {
            monitor.cancel.cancel();
        }
    }
}

/// The app's side: hands a connected location to the service (or, on macOS, to the app's own
/// monitors), stops it, and reads the status for the UI.
pub mod app {
    #[cfg(target_os = "macos")]
    use std::sync::LazyLock;

    use reqwest::Url;
    use xguard_client_proto::xguard::client::v1::PostureMonitorStatus;
    #[cfg(not(target_os = "macos"))]
    use xguard_client_proto::xguard::client::v1::{
        PostureMonitorRequest, StopPostureMonitorRequest,
    };

    use super::MonitorTarget;
    #[cfg(target_os = "macos")]
    use super::Monitors;
    use crate::database::{
        models::{instance::Instance, location::Location, wireguard_keys::WireguardKeys, Id},
        DbPool,
    };

    /// On macOS the service does not manage tunnels, so the app runs the monitors itself.
    #[cfg(target_os = "macos")]
    static LOCAL: LazyLock<Monitors> = LazyLock::new(|| {
        Monitors::new_with_signer(
            Arc::new(super::SystemFacts),
            super::MonitorOptions::default(),
            Some(super::hwkey::client::app_key_store()),
        )
    });

    async fn target(
        pool: &DbPool,
        location: &Location<Id>,
        interface_name: &str,
    ) -> Result<MonitorTarget, String> {
        let instance = Instance::find_by_id(pool, location.instance_id)
            .await
            .map_err(|err| err.to_string())?
            .ok_or("instance not found")?;
        let token = instance
            .token
            .clone()
            .filter(|token| !token.is_empty())
            .ok_or("the instance has no device token")?;
        let keys = WireguardKeys::find_by_instance_id(pool, instance.id)
            .await
            .map_err(|err| err.to_string())?
            .ok_or("WireGuard keys not found")?;
        let proxy_url = Url::parse(&instance.proxy_url).map_err(|err| err.to_string())?;
        let probes = super::probe_store::load(pool, location.id).await;
        Ok(MonitorTarget {
            instance_id: instance.uuid,
            location_id: location.network_id,
            location_name: location.name.clone(),
            proxy_url,
            pubkey: keys.pubkey,
            token,
            interface_name: interface_name.to_owned(),
            probes,
        })
    }

    /// Starts continuous posture monitoring for a location that was just connected. Errors are
    /// logged, not returned: the connection itself succeeded, and Core treats a device that does
    /// not report as non-compliant after the grace period.
    pub async fn start(pool: &DbPool, location: &Location<Id>, interface_name: &str) {
        if !location.posture_check_required {
            return;
        }
        let target = match target(pool, location, interface_name).await {
            Ok(target) => target,
            Err(err) => {
                error!(
                    "Cannot start posture monitoring for {}: {err}",
                    location.name
                );
                return;
            }
        };
        #[cfg(target_os = "macos")]
        let result = LOCAL.start(target);
        #[cfg(not(target_os = "macos"))]
        let result = crate::connection::daemon_client::DAEMON_CLIENT
            .clone()
            .start_posture_monitor(PostureMonitorRequest {
                instance_id: target.instance_id,
                location_id: target.location_id,
                location_name: target.location_name,
                proxy_url: target.proxy_url.to_string(),
                device_pubkey: target.pubkey,
                token: target.token,
                interface_name: target.interface_name,
                probes: Some(target.probes),
            })
            .await
            .map(|_| ())
            .map_err(|status| status.message().to_owned());
        match result {
            Ok(()) => info!(
                "Continuous posture monitoring started for {}",
                location.name
            ),
            Err(err) => error!(
                "Failed to start posture monitoring for {}: {err}",
                location.name
            ),
        }
    }

    /// Stops monitoring a location the user disconnected.
    pub async fn stop(pool: &DbPool, location: &Location<Id>) {
        if !location.posture_check_required {
            return;
        }
        let Ok(Some(instance)) = Instance::find_by_id(pool, location.instance_id).await else {
            return;
        };
        #[cfg(target_os = "macos")]
        LOCAL.stop(&instance.uuid, location.network_id);
        #[cfg(not(target_os = "macos"))]
        if let Err(status) = crate::connection::daemon_client::DAEMON_CLIENT
            .clone()
            .stop_posture_monitor(StopPostureMonitorRequest {
                instance_id: instance.uuid,
                location_id: location.network_id,
            })
            .await
        {
            warn!(
                "Failed to stop posture monitoring for {}: {}",
                location.name,
                status.message()
            );
        }
    }

    /// The status of every monitor, for the UI.
    pub async fn statuses() -> Vec<PostureMonitorStatus> {
        #[cfg(target_os = "macos")]
        return LOCAL.list();
        #[cfg(not(target_os = "macos"))]
        match crate::connection::daemon_client::DAEMON_CLIENT
            .clone()
            .list_posture_monitors(())
            .await
        {
            Ok(response) => response.into_inner().monitors,
            Err(status) => {
                debug!("Failed to read posture monitors: {}", status.message());
                Vec::new()
            }
        }
    }
}

#[cfg(test)]
mod tests;
