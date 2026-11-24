//! Enrollment & periodic challenge-response registration of the device hardware key.

use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use reqwest::{StatusCode, Url};
use serde::{de::DeserializeOwned, Serialize};
use xguard_client_proto::xguard::client_types::{
    DeviceKeyChallengeRequest, DeviceKeyChallengeResponse, DeviceKeyRegisterRequest,
    DeviceKeyRegisterResponse, HardwareKeyAttestation, HardwareKeyBacking,
};

use super::{HwKeyError, HwKeyPublic, HwKeySigner, backing_as_str, register_message, store};
use crate::{
    database::{DbPool, models::instance::Instance},
    mfa::MfaError,
    posture::{POSTURE_HTTP_CLIENT, posture_endpoint, read_limited},
    proxy::construct_platform_header,
    version::{CLIENT_PLATFORM_HEADER, CLIENT_VERSION_HEADER, PKG_VERSION},
};

const HWKEY_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HWKEY_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    #[error("{0}")]
    UnsupportedServer(String),
    #[error("device key already bound to a different hardware key")]
    Conflict,
    #[error("{0}")]
    Hardware(#[from] HwKeyError),
    #[error("{0}")]
    Network(String),
    #[error("{0}")]
    Protocol(String),
}

async fn post_key_json<Req: Serialize, Resp: DeserializeOwned>(
    proxy_url: &Url,
    endpoint: &str,
    body: &Req,
) -> Result<Resp, RegisterError> {
    let url = posture_endpoint(proxy_url, endpoint).map_err(|err| match err {
        MfaError::Other { message } => RegisterError::Protocol(message),
        other => RegisterError::Protocol(other.to_string()),
    })?;
    let response = POSTURE_HTTP_CLIENT
        .post(url)
        .timeout(HWKEY_REQUEST_TIMEOUT)
        .header(CLIENT_VERSION_HEADER, PKG_VERSION)
        .header(CLIENT_PLATFORM_HEADER, construct_platform_header())
        .json(body)
        .send()
        .await
        .map_err(|err| RegisterError::Network(err.without_url().to_string()))?;

    let status = response.status();
    let raw = read_limited(response, MAX_HWKEY_RESPONSE_BYTES)
        .await
        .map_err(RegisterError::Network)?;

    if status.is_success() {
        return serde_json::from_slice(&raw)
            .map_err(|err| RegisterError::Protocol(format!("invalid key response: {err}")));
    }

    let message = serde_json::from_slice::<serde_json::Value>(&raw)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
        .unwrap_or_else(|| format!("HTTP {status}"));

    match status {
        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED => {
            Err(RegisterError::UnsupportedServer(message))
        }
        StatusCode::CONFLICT => Err(RegisterError::Conflict),
        _ if status.is_server_error() => Err(RegisterError::Network(message)),
        _ => Err(RegisterError::Protocol(message)),
    }
}

/// Requests a registration challenge nonce and registers the device's hardware P-256 public key
/// with Core via Edge.
pub async fn register_hardware_key(
    proxy_url: &Url,
    device_pubkey: &str,
    token: &str,
    instance_uuid: &str,
    signer: &dyn HwKeySigner,
) -> Result<DeviceKeyRegisterResponse, RegisterError> {
    let key_info: HwKeyPublic = signer.get_key(instance_uuid).await?;
    let challenge: DeviceKeyChallengeResponse = post_key_json(
        proxy_url,
        "key/challenge",
        &DeviceKeyChallengeRequest {
            pubkey: device_pubkey.to_owned(),
            token: token.to_owned(),
        },
    )
    .await?;

    let proof_msg = register_message(
        device_pubkey,
        &challenge.nonce,
        key_info.backing,
        &key_info.fingerprint,
    );
    let sig = signer.sign(instance_uuid, &proof_msg).await?;
    let req = DeviceKeyRegisterRequest {
        pubkey: device_pubkey.to_owned(),
        token: token.to_owned(),
        nonce: challenge.nonce,
        public_key_spki_b64: BASE64.encode(&key_info.spki_der),
        backing: key_info.backing as i32,
        proof_signature: sig.signature,
        attestation: key_info.attestation.map(|att| HardwareKeyAttestation {
            format: att.format,
            certificate_chain_b64: att.certificate_chain_b64,
            attestation_object_b64: att.attestation_object_b64,
        }),
    };
    post_key_json(proxy_url, "key/register", &req).await
}

/// Ensures the local hardware key for `instance` has been registered with Core once (recorded in
/// `instance_hardware_key`). Returns the fingerprint if registered or `None` on older servers or
/// transient errors without blocking the caller.
pub async fn ensure_registered(
    pool: &DbPool,
    instance: &Instance<crate::database::models::Id>,
    device_pubkey: &str,
    signer: &dyn HwKeySigner,
) -> Option<String> {
    let token = instance.token.as_deref().filter(|t| !t.is_empty())?;
    let key_info = match signer.get_key(&instance.uuid).await {
        Ok(info) => info,
        Err(err) => {
            warn!(
                "Failed to load hardware device key for {}: {err}",
                instance.name
            );
            return None;
        }
    };

    if let Some(existing) = store::load(pool, instance.id).await {
        if existing.fingerprint == key_info.fingerprint {
            return Some(existing.fingerprint);
        }
    }

    let Ok(proxy_url) = Url::parse(&instance.proxy_url) else {
        return None;
    };

    match register_hardware_key(&proxy_url, device_pubkey, token, &instance.uuid, signer).await {
        Ok(resp) => {
            let backing = HardwareKeyBacking::try_from(resp.backing)
                .map(backing_as_str)
                .unwrap_or_else(|_| backing_as_str(key_info.backing));
            if let Err(err) = store::save(pool, instance.id, &resp.fingerprint, backing).await {
                warn!("Failed persisting registered hardware key fingerprint: {err}");
            }
            Some(resp.fingerprint)
        }
        Err(RegisterError::UnsupportedServer(_)) => {
            // Older Core/Edge without Wave B key routes; do not treat as failure.
            None
        }
        Err(RegisterError::Conflict) => {
            warn!(
                "Server already has a different hardware key bound for instance {}",
                instance.name
            );
            None
        }
        Err(err) => {
            warn!(
                "Hardware device key registration for {} deferred: {err}",
                instance.name
            );
            None
        }
    }
}
