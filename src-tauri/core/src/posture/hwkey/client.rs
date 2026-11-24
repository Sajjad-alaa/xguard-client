//! The app's (and CLI's) side of the device hardware key.
//!
//! - Linux and Windows: the key lives in the service. The app asks the service to register it
//!   (`RegisterHardwareKey`) and, for a posture connect or MFA start, fetches a single-use nonce
//!   from Core and asks the service to collect the facts and sign them (`SignDeviceStart`). The
//!   app never signs and has no key of its own: when the service cannot be reached, the request
//!   goes out unsigned, which Core refuses for a device with a registered key, and the user
//!   tries again later.
//! - macOS: the service does not run the posture loop, so the app keeps its own software key
//!   (reported as `software`) and does the same steps in-process.

#[cfg(not(any(target_os = "linux", windows)))]
use std::sync::{Arc, LazyLock};

use reqwest::Url;
use xguard_client_proto::xguard::client_types::{DevicePostureFacts, HardwareKeySignature};

use super::{StartPurpose, register, store};
use crate::database::{
    DbPool,
    models::{Id, instance::Instance, location::Location},
};

/// Facts and signature for a posture connect or MFA start request.
#[derive(Clone, Debug, Default)]
pub struct SignedStart {
    pub facts: Option<DevicePostureFacts>,
    pub signature: Option<HardwareKeySignature>,
}

/// The app's own key store (macOS only).
#[cfg(not(any(target_os = "linux", windows)))]
pub fn app_key_store() -> Arc<super::PlatformHwKeyStore> {
    static STORE: LazyLock<Arc<super::PlatformHwKeyStore>> =
        LazyLock::new(|| Arc::new(super::PlatformHwKeyStore::open_user()));
    Arc::clone(&STORE)
}

/// Warns once about a user-level key left by an older app version on Linux or Windows. It is
/// never used to sign; [`migrate_legacy_key`] uses it once to rotate Core's binding to the
/// service's key.
#[cfg(any(target_os = "linux", windows))]
fn legacy_store() -> Option<super::software::SoftwareKeyStore> {
    super::legacy_user_key_dir()
        .map(|dir| super::software::SoftwareKeyStore::new(dir.join("software")))
}

/// Registers the device's hardware key for `instance` (through the service on Linux and
/// Windows). Returns whether Core holds this device's key, so requests must be signed.
pub async fn ensure_registered(
    pool: &DbPool,
    instance: &Instance<Id>,
    device_pubkey: &str,
) -> bool {
    let Some(token) = instance.token.as_deref().filter(|t| !t.is_empty()) else {
        return false;
    };
    let outcome = register_instance(instance, device_pubkey, token, None).await;
    #[cfg(any(target_os = "linux", windows))]
    let outcome = match outcome {
        register::RegisterOutcome::Conflict(reason) => {
            migrate_legacy_key(instance, device_pubkey, token)
                .await
                .unwrap_or(register::RegisterOutcome::Conflict(reason))
        }
        other => other,
    };
    match outcome {
        register::RegisterOutcome::Registered {
            fingerprint,
            backing,
        } => {
            if let Err(err) =
                store::save(pool, instance.id, &fingerprint, super::backing_as_str(backing)).await
            {
                debug!("Failed to record the hardware key registration: {err}");
            }
            true
        }
        register::RegisterOutcome::Conflict(reason) => {
            warn!(
                "The hardware key of this device is not used for {}: {reason}",
                instance.name
            );
            // A key that is not ours may be registered: requests go out unsigned and Core
            // decides.
            let _ = store::delete(pool, instance.id).await;
            false
        }
        register::RegisterOutcome::Unsupported(reason) => {
            debug!(
                "{} does not support hardware device keys: {reason}",
                instance.name
            );
            false
        }
        register::RegisterOutcome::Deferred(reason) => {
            warn!(
                "Hardware device key registration for {} deferred: {reason}",
                instance.name
            );
            false
        }
    }
}

/// Asks the service to register (or confirm, or rotate to) its key for `instance`.
#[cfg(any(target_os = "linux", windows))]
async fn register_instance(
    instance: &Instance<Id>,
    device_pubkey: &str,
    token: &str,
    rotation: Option<xguard_client_proto::xguard::client::v1::HardwareKeyRotation>,
) -> register::RegisterOutcome {
    use xguard_client_proto::xguard::{
        client::v1::{RegisterHardwareKeyRequest, RegisterHardwareKeyState},
        client_types::HardwareKeyBacking,
    };
    let response = crate::connection::daemon_client::daemon_client()
        .register_hardware_key(RegisterHardwareKeyRequest {
            instance_id: instance.uuid.clone(),
            proxy_url: instance.proxy_url.clone(),
            device_pubkey: device_pubkey.to_owned(),
            token: token.to_owned(),
            rotation,
        })
        .await;
    let response = match response {
        Ok(response) => response.into_inner(),
        Err(status) => {
            // No fallback to a key of the app's own: it would be exportable and would not
            // match the service's key later.
            return register::RegisterOutcome::Deferred(format!(
                "the XGuard service holds the device key and could not be asked: {}",
                status.message()
            ));
        }
    };
    match RegisterHardwareKeyState::try_from(response.state) {
        Ok(RegisterHardwareKeyState::Registered) => register::RegisterOutcome::Registered {
            fingerprint: response.fingerprint,
            backing: HardwareKeyBacking::try_from(response.backing)
                .unwrap_or(HardwareKeyBacking::Software),
        },
        Ok(RegisterHardwareKeyState::Conflict) => {
            register::RegisterOutcome::Conflict(response.message)
        }
        Ok(RegisterHardwareKeyState::Unsupported) => {
            register::RegisterOutcome::Unsupported(response.message)
        }
        Ok(RegisterHardwareKeyState::Deferred | RegisterHardwareKeyState::Unspecified) | Err(_) => {
            register::RegisterOutcome::Deferred(response.message)
        }
    }
}

/// Registers the app's own key for `instance` (macOS).
#[cfg(not(any(target_os = "linux", windows)))]
async fn register_instance(
    instance: &Instance<Id>,
    device_pubkey: &str,
    token: &str,
    _rotation: Option<()>,
) -> register::RegisterOutcome {
    let Ok(proxy_url) = Url::parse(&instance.proxy_url) else {
        return register::RegisterOutcome::Deferred("invalid proxy URL".into());
    };
    register::register_or_confirm(
        &proxy_url,
        device_pubkey,
        token,
        &instance.uuid,
        &*app_key_store(),
    )
    .await
}

/// Core holds another key for the device. If an older app left a user-level software key for
/// this instance, that key signs a rotation to the service's key, then is deleted.
#[cfg(any(target_os = "linux", windows))]
async fn migrate_legacy_key(
    instance: &Instance<Id>,
    device_pubkey: &str,
    token: &str,
) -> Option<register::RegisterOutcome> {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use xguard_client_proto::xguard::{
        client::v1::{GetHardwareKeyRequest, HardwareKeyRotation},
        client_types::{HardwareKeyBacking, HardwareKeySignaturePurpose},
    };

    let legacy = legacy_store()?;
    let old = legacy.existing_key(&instance.uuid).ok()??;
    let proxy_url = Url::parse(&instance.proxy_url).ok()?;
    let service_key = crate::connection::daemon_client::daemon_client()
        .get_hardware_key(GetHardwareKeyRequest {
            instance_id: instance.uuid.clone(),
        })
        .await
        .ok()?
        .into_inner();
    let backing =
        HardwareKeyBacking::try_from(service_key.backing).unwrap_or(HardwareKeyBacking::Software);
    let nonce = register::request_sign_challenge(
        &proxy_url,
        device_pubkey,
        token,
        0,
        HardwareKeySignaturePurpose::KeyRotate,
    )
    .await
    .ok()?;
    let msg = super::rotate_message(
        device_pubkey,
        &nonce,
        &old.fingerprint,
        &service_key.fingerprint,
        backing,
    );
    let (signature, _) = legacy.sign(&instance.uuid, &msg).ok()?;
    let outcome = register_instance(
        instance,
        device_pubkey,
        token,
        Some(HardwareKeyRotation {
            nonce,
            old_key_signature: BASE64.encode(signature),
        }),
    )
    .await;
    if matches!(outcome, register::RegisterOutcome::Registered { .. }) {
        info!(
            "Moved the hardware key binding of {} from the old user-level key to the XGuard \
             service's key",
            instance.name
        );
        if let Err(err) = legacy.delete(&instance.uuid) {
            warn!("Failed to delete the old user-level key: {err}");
        }
    }
    Some(outcome)
}

/// Collects the facts (when `collect_facts`) and the hardware key signature for a posture
/// connect (`PostureConnect`) or an MFA start to `location`.
///
/// Without a registered key the facts are collected by the app and nothing is signed. With
/// one, Core issues the nonce and the key holder (the service, or the app on macOS) collects
/// the facts and signs; any failure is returned, since Core refuses an unsigned request from a
/// device with a key.
pub async fn signed_start(
    pool: &DbPool,
    instance: &Instance<Id>,
    location: &Location<Id>,
    device_pubkey: &str,
    purpose: StartPurpose,
    collect_facts: bool,
) -> Result<SignedStart, String> {
    if !ensure_registered(pool, instance, device_pubkey).await {
        let facts = if collect_facts {
            Some(crate::posture::collect_for_location(pool, location).await)
        } else {
            None
        };
        return Ok(SignedStart {
            facts,
            signature: None,
        });
    }
    let token = instance
        .token
        .as_deref()
        .filter(|t| !t.is_empty())
        .ok_or("the instance has no device token")?;
    let proxy_url =
        Url::parse(&instance.proxy_url).map_err(|err| format!("Invalid proxy URL: {err}"))?;
    let nonce = register::request_sign_challenge(
        &proxy_url,
        device_pubkey,
        token,
        location.network_id,
        purpose.proto(),
    )
    .await
    .map_err(|err| format!("Failed to get a signing challenge from XGuard: {err}"))?;
    let probes = crate::posture::probe_store::load(pool, location.id).await;
    sign_with_key_holder(instance, location, device_pubkey, purpose, collect_facts, probes, nonce)
        .await
}

#[cfg(any(target_os = "linux", windows))]
async fn sign_with_key_holder(
    instance: &Instance<Id>,
    location: &Location<Id>,
    _device_pubkey: &str,
    purpose: StartPurpose,
    collect_facts: bool,
    probes: xguard_client_proto::xguard::client_types::PostureProbeConfig,
    nonce: String,
) -> Result<SignedStart, String> {
    use xguard_client_proto::xguard::client::v1::SignDeviceStartRequest;
    let response = crate::connection::daemon_client::daemon_client()
        .sign_device_start(SignDeviceStartRequest {
            instance_id: instance.uuid.clone(),
            location_id: location.network_id,
            purpose: purpose.proto() as i32,
            nonce,
            collect_facts,
            probes: Some(probes),
        })
        .await
        .map_err(|status| {
            format!(
                "The XGuard service could not sign the request with the device key: {}",
                status.message()
            )
        })?
        .into_inner();
    let signature = response
        .hardware_signature
        .ok_or("the XGuard service returned no signature")?;
    if collect_facts && response.facts.is_none() {
        return Err("the XGuard service returned no posture facts".into());
    }
    Ok(SignedStart {
        facts: response.facts,
        signature: Some(signature),
    })
}

#[cfg(not(any(target_os = "linux", windows)))]
async fn sign_with_key_holder(
    instance: &Instance<Id>,
    location: &Location<Id>,
    device_pubkey: &str,
    purpose: StartPurpose,
    collect_facts: bool,
    probes: xguard_client_proto::xguard::client_types::PostureProbeConfig,
    nonce: String,
) -> Result<SignedStart, String> {
    let facts = if collect_facts {
        Some(crate::posture::collect_with(&probes).await)
    } else {
        None
    };
    let digest = facts
        .as_ref()
        .map(crate::posture::monitor::facts_digest)
        .unwrap_or_default();
    let signature = super::sign_start(
        &*app_key_store(),
        &instance.uuid,
        purpose,
        location.network_id,
        device_pubkey,
        &nonce,
        &digest,
    )
    .await
    .map_err(|err| format!("Failed to sign with the device key: {err}"))?;
    Ok(SignedStart {
        facts,
        signature: Some(signature),
    })
}
