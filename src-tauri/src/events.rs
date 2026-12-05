use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, Url};
use tauri_plugin_notification::NotificationExt;
pub use xguard_client_core::events::EventKey;

use crate::{
    appstate::AppState,
    commands::LocationInfo,
    database::models::{instance::InstanceInfo, location::LocationMfaMethod, Id},
    window_manager::{WindowManager, COMPACT_WINDOW_ID},
    ConnectionType,
};

/// Used as payload for [`DEAD_CONNECTION_DROPPED`] event
#[derive(Clone, Serialize)]
pub struct DeadConnDroppedOut {
    pub(crate) name: String,
    pub(crate) con_type: ConnectionType,
    pub(crate) peer_alive_period: i64,
}

impl DeadConnDroppedOut {
    /// Emits [`DEAD_CONNECTION_DROPPED`] event with corresponding side effects.
    pub(crate) fn emit(self, app_handle: &AppHandle) {
        if let Err(err) = app_handle
            .notification()
            .builder()
            // .id(&app_handle.config().identifier)
            .title(format!("{} {} disconnected", self.con_type, self.name))
            .body("Connection activity timeout.")
            .show()
        {
            warn!("Dead connection dropped notification not shown. Reason: {err}");
        }
        if let Err(err) = app_handle.emit(EventKey::DeadConnectionDropped.into(), self) {
            error!("Event Dead Connection Dropped was not emitted. Reason: {err}");
        }
    }
}

/// Used as payload for [`DEAD_CONNECTION_RECONNECTED`] event
#[derive(Clone, Serialize)]
pub struct DeadConnReconnected {
    pub(crate) name: String,
    pub(crate) con_type: ConnectionType,
    pub(crate) peer_alive_period: i64,
}

impl DeadConnReconnected {
    /// Emits [`DEAD_CONNECTION_RECONNECTED`] event with corresponding side effects.
    pub(crate) fn emit(self, app_handle: &AppHandle) {
        if let Err(err) = app_handle
            .notification()
            .builder()
            // .id(&app_handle.config().identifier)
            .title(format!("{} {} reconnected", self.con_type, self.name))
            .body("Connection activity timeout.")
            .show()
        {
            warn!("Dead connection reconnected notification not shown. Reason: {err}");
        }
        if let Err(err) = app_handle.emit(EventKey::DeadConnectionReconnected.into(), self) {
            error!("Event Dead Connection Reconnected was not emitted. Reason: {err}");
        }
    }
}

#[derive(Clone, Serialize)]
pub struct AddInstancePayload {
    pub token: String,
    pub url: String,
}

/// Payload for the `configure-factors-trigger` event. Mirrors `ConfigureFactorsPayload` in
/// `rust-api/types.ts`.
#[derive(Clone, Serialize)]
pub struct ConfigureFactorsPayload {
    /// Resolved here, so the screen has everything it needs without a lookup of its own.
    pub instance: InstanceInfo<Id>,
    /// Factors the caller already picked. Empty means the wizard asks, which is the usual case.
    pub methods: Vec<LocationMfaMethod>,
    /// Which entry point asked, passed through untouched - the UI owns the set of values.
    pub source: String,
    /// The location the request came from, so the screen can speak to what that location needs.
    /// `None` when the flow was not started from a location.
    pub location: Option<LocationInfo>,
}

#[derive(Clone, Serialize)]
pub struct TunnelsDisabledPayload {
    pub names: Vec<String>,
}

impl TunnelsDisabledPayload {
    pub fn emit(app_handle: &AppHandle, names: Vec<String>) {
        let payload = Self { names };
        for name in &payload.names {
            if let Err(err) = app_handle
                .notification()
                .builder()
                .title(format!("Tunnel {name} disconnected"))
                .body("WireGuard tunnels have been disabled by the administrator.")
                .show()
            {
                warn!("Tunnels disabled notification not shown. Reason: {err}");
            }
        }
        if let Err(err) = app_handle.emit(EventKey::TunnelsDisabled.into(), payload) {
            error!("Event TunnelsDisabled was not emitted. Reason: {err}");
        }
    }
}

#[derive(Clone, Serialize)]
pub struct TunnelsEnabledPayload;

impl TunnelsEnabledPayload {
    pub fn emit(app_handle: &AppHandle) {
        if let Err(err) = app_handle.emit(EventKey::TunnelsEnabled.into(), Self) {
            error!("Event TunnelsEnabled was not emitted. Reason: {err}");
        }
    }
}

/// Handle deep-link URLs.
pub fn handle_deep_link(app_handle: &AppHandle, urls: &[Url]) {
    debug!("Deep link received.");
    for link in urls {
        if link.host_str() == Some("addinstance") {
            let mut token = None;
            let mut url = None;
            for (key, value) in link.query_pairs() {
                match key.as_ref() {
                    "token" => token = Some(value.into_owned()),
                    "url" => url = Some(value.into_owned()),
                    _ => {}
                }
            }
            if let (Some(token), Some(url)) = (token, url) {
                if token.is_empty()
                    || token.len() > 512
                    || token.bytes().any(|b| b.is_ascii_control())
                {
                    warn!("Ignoring deep link with invalid provisioning token.");
                    continue;
                }
                let parsed = match Url::parse(&url) {
                    Ok(parsed) => parsed,
                    Err(err) => {
                        warn!("Ignoring deep link with unparseable proxy URL: {err}");
                        continue;
                    }
                };
                if let Err(err) = xguard_client_core::proxy::validate_proxy_url(&parsed) {
                    warn!("Ignoring deep link with unsafe proxy URL: {err}");
                    continue;
                }
                info!("Valid Deep link received.");
                let payload = AddInstancePayload { token, url };
                let app_state = app_handle.state::<AppState>();
                if let Ok(mut pending) = app_state.pending_add_instance.lock() {
                    *pending = Some(payload.clone());
                } else {
                    error!("Failed to store pending add-instance deep link.");
                }
                if let Some(tray_win) = app_handle.get_webview_window(COMPACT_WINDOW_ID) {
                    let _ = tray_win.hide();
                }
                if let Err(e) = WindowManager::open_full_view(app_handle) {
                    warn!("Deep link: failed to open main window: {e}");
                }
                if let Err(err) = app_handle.emit(EventKey::AddInstance.into(), payload) {
                    error!("Event AddInstance was not emitted. Reason: {err}");
                }
            }
        }
    }
}

/// Payload of `service-locations-error`: the background service refused or could not take an
/// instance's service locations (always-on / pre-logon tunnels), so they may be stale.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ServiceLocationsErrorPayload {
    pub instance: String,
    pub message: String,
}

/// The same failure is shown again at most this often (the periodic sync retries).
const SERVICE_LOCATIONS_ERROR_REPEAT: std::time::Duration = std::time::Duration::from_secs(600);

static SERVICE_LOCATIONS_ERRORS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, (String, std::time::Instant)>>,
> = std::sync::LazyLock::new(Default::default);

/// Whether a failure is new for `instance` (or was last shown long enough ago).
fn service_locations_error_is_new(instance: &str, message: &str, now: std::time::Instant) -> bool {
    let mut shown = SERVICE_LOCATIONS_ERRORS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fresh = shown.get(instance).is_none_or(|(last, at)| {
        last != message || now.duration_since(*at) >= SERVICE_LOCATIONS_ERROR_REPEAT
    });
    if fresh {
        if shown.len() > 64 {
            shown.clear();
        }
        shown.insert(instance.to_owned(), (message.to_owned(), now));
    }
    fresh
}

impl ServiceLocationsErrorPayload {
    /// Logs the failure and shows it in the UI (once per distinct failure and instance).
    pub fn report(app_handle: &AppHandle, instance: &str, err: &impl std::fmt::Display) {
        let message = err.to_string();
        warn!(
            "Failed to hand service locations of {instance} to the background service: {message}"
        );
        if !service_locations_error_is_new(instance, &message, std::time::Instant::now()) {
            return;
        }
        let payload = Self {
            instance: instance.to_owned(),
            message,
        };
        if let Err(err) = app_handle.emit(EventKey::ServiceLocationsError.into(), payload) {
            error!("Event ServiceLocationsError was not emitted. Reason: {err}");
        }
    }
}

#[cfg(test)]
mod service_locations_error_tests {
    use std::time::{Duration, Instant};

    use super::service_locations_error_is_new;

    #[test]
    fn repeated_failures_are_shown_once_per_window() {
        let start = Instant::now();
        assert!(service_locations_error_is_new("sl-office", "denied", start));
        assert!(!service_locations_error_is_new(
            "sl-office",
            "denied",
            start + Duration::from_secs(60)
        ));
        assert!(service_locations_error_is_new(
            "sl-office",
            "unavailable",
            start + Duration::from_secs(61)
        ));
        assert!(service_locations_error_is_new(
            "sl-office",
            "unavailable",
            start + Duration::from_secs(61 + 600)
        ));
        assert!(service_locations_error_is_new("sl-lab", "denied", start));
    }
}
