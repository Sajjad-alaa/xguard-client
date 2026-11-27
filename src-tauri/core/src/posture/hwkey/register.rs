//! Talking to Core (through Edge) about the device hardware key: registration, possession
//! confirmation, rotation, and Core-issued signing challenges.
//!
//! On Linux and Windows these run inside the service with the service's own key store; the app
//! only asks the service (`RegisterHardwareKey`). On macOS the app runs them with its own
//! software key.

use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use reqwest::{StatusCode, Url};
use serde::{Serialize, de::DeserializeOwned};
use xguard_client_proto::xguard::client_types::{
    DeviceKeyChallengeRequest, DeviceKeyChallengeResponse, DeviceKeyRegisterRequest,
    DeviceKeyRegisterResponse, DeviceKeyRotateRequest, DeviceSignChallengeRequest,
    DeviceSignChallengeResponse, HardwareKeyAttestation, HardwareKeyBacking,
    HardwareKeySignaturePurpose,
};

use super::{
    HwKeyAttestationData, HwKeyError, HwKeyPublic, HwKeySigner, is_server_nonce, register_message,
    rotate_message,
};
use crate::{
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
    #[error("the device or its hardware key was revoked by an administrator")]
    Revoked,
    #[error("hardware key signature refused: {0}")]
    SignatureRefused(String),
    #[error("{0}")]
    Hardware(#[from] HwKeyError),
    #[error("{0}")]
    Network(String),
    #[error("{0}")]
    Protocol(String),
}

/// The result of [`register_or_confirm`] and [`rotate_to`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegisterOutcome {
    /// Core holds this key for the device.
    Registered {
        fingerprint: String,
        backing: HardwareKeyBacking,
    },
    /// Core holds a different or revoked key: an administrator must revoke it, or the old key
    /// must sign a rotation.
    Conflict(String),
    /// Core or Edge has no hardware key support.
    Unsupported(String),
    /// A transient error; try again later.
    Deferred(String),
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

    let body = serde_json::from_slice::<serde_json::Value>(&raw).ok();
    let field = |name: &str| {
        body.as_ref()
            .and_then(|v| v.get(name))
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    };
    let message = field("error").unwrap_or_else(|| format!("HTTP {status}"));
    match (status, field("code").as_deref()) {
        (_, Some("device_revoked")) => Err(RegisterError::Revoked),
        (_, Some("posture_signature_invalid")) => Err(RegisterError::SignatureRefused(message)),
        (_, Some("device_key_already_registered")) | (StatusCode::CONFLICT, _) => {
            Err(RegisterError::Conflict)
        }
        (
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED,
            _,
        ) => Err(RegisterError::UnsupportedServer(message)),
        _ if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS => {
            Err(RegisterError::Network(message))
        }
        _ => Err(RegisterError::Protocol(message)),
    }
}

/// Asks Core for a single-use nonce to sign a posture connect, an MFA start or a key rotation.
pub async fn request_sign_challenge(
    proxy_url: &Url,
    device_pubkey: &str,
    token: &str,
    location_id: i64,
    purpose: HardwareKeySignaturePurpose,
) -> Result<String, RegisterError> {
    let response: DeviceSignChallengeResponse = post_key_json(
        proxy_url,
        "key/sign-challenge",
        &DeviceSignChallengeRequest {
            pubkey: device_pubkey.to_owned(),
            token: token.to_owned(),
            location_id,
            purpose: purpose as i32,
        },
    )
    .await?;
    if !is_server_nonce(&response.nonce) {
        return Err(RegisterError::Protocol(
            "invalid sign challenge nonce".into(),
        ));
    }
    Ok(response.nonce)
}

fn attestation_proto_opt(att: Option<&HwKeyAttestationData>) -> Option<HardwareKeyAttestation> {
    att.map(|att| HardwareKeyAttestation {
        format: att.format.clone(),
        certificate_chain_b64: att.certificate_chain_b64.clone(),
        attestation_object_b64: att.attestation_object_b64.clone(),
    })
}

async fn resolve_attestation(
    signer: &dyn HwKeySigner,
    instance_uuid: &str,
    nonce: &str,
    fallback: Option<&HwKeyAttestationData>,
) -> Option<HardwareKeyAttestation> {
    match signer.get_attestation(instance_uuid, nonce).await {
        Ok(Some(att)) => attestation_proto_opt(Some(&att)),
        Ok(None) => attestation_proto_opt(fallback),
        Err(err) => {
            log::warn!("Failed collecting challenge-bound platform attestation for {instance_uuid}: {err}");
            attestation_proto_opt(fallback)
        }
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
    if !is_server_nonce(&challenge.nonce) {
        return Err(RegisterError::Protocol("invalid registration nonce".into()));
    }

    let attestation = resolve_attestation(
        signer,
        instance_uuid,
        &challenge.nonce,
        key_info.attestation.as_ref(),
    )
    .await;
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
        attestation,
    };
    post_key_json(proxy_url, "key/register", &req).await
}

/// Sends a key rotation to Core: `signer`'s key (`new_key`) replaces the registered key.
/// `old_key_signature` is the old key's signature over [`rotate_message`] for `nonce` (a
/// `KEY_ROTATE` sign challenge); the new key's proof is built and signed here.
#[allow(clippy::too_many_arguments)]
pub async fn send_rotation(
    proxy_url: &Url,
    device_pubkey: &str,
    token: &str,
    instance_uuid: &str,
    signer: &dyn HwKeySigner,
    new_key: &HwKeyPublic,
    nonce: &str,
    old_key_signature: String,
) -> Result<DeviceKeyRegisterResponse, RegisterError> {
    if !is_server_nonce(nonce) {
        return Err(RegisterError::Protocol("invalid rotation nonce".into()));
    }
    let attestation = resolve_attestation(
        signer,
        instance_uuid,
        nonce,
        new_key.attestation.as_ref(),
    )
    .await;
    let proof_msg = register_message(device_pubkey, nonce, new_key.backing, &new_key.fingerprint);
    let proof = signer.sign(instance_uuid, &proof_msg).await?;
    post_key_json(
        proxy_url,
        "key/rotate",
        &DeviceKeyRotateRequest {
            pubkey: device_pubkey.to_owned(),
            token: token.to_owned(),
            nonce: nonce.to_owned(),
            public_key_spki_b64: BASE64.encode(&new_key.spki_der),
            backing: new_key.backing as i32,
            proof_signature: proof.signature,
            old_key_signature,
            attestation,
        },
    )
    .await
}

/// Proves to Core that the key it holds for the device is `signer`'s key: a rotation from the
/// key to itself, signed by it, which Core accepts without changing anything. Used when Core
/// answers "already registered" and there is no local record of the registration (for example
/// after an upgrade).
pub async fn confirm_registered(
    proxy_url: &Url,
    device_pubkey: &str,
    token: &str,
    instance_uuid: &str,
    signer: &dyn HwKeySigner,
) -> Result<DeviceKeyRegisterResponse, RegisterError> {
    let key = signer.get_key(instance_uuid).await?;
    let nonce = request_sign_challenge(
        proxy_url,
        device_pubkey,
        token,
        0,
        HardwareKeySignaturePurpose::KeyRotate,
    )
    .await?;
    let rotate_msg = rotate_message(
        device_pubkey,
        &nonce,
        &key.fingerprint,
        &key.fingerprint,
        key.backing,
    );
    let old_sig = signer.sign(instance_uuid, &rotate_msg).await?;
    send_rotation(
        proxy_url,
        device_pubkey,
        token,
        instance_uuid,
        signer,
        &key,
        &nonce,
        old_sig.signature,
    )
    .await
}

fn outcome_from_response(response: &DeviceKeyRegisterResponse, key: &HwKeyPublic) -> RegisterOutcome {
    if response.fingerprint != key.fingerprint {
        return RegisterOutcome::Conflict("Core registered another key".into());
    }
    RegisterOutcome::Registered {
        fingerprint: response.fingerprint.clone(),
        backing: HardwareKeyBacking::try_from(response.backing).unwrap_or(key.backing),
    }
}

fn outcome_from_error(err: RegisterError) -> RegisterOutcome {
    match err {
        RegisterError::UnsupportedServer(message) => RegisterOutcome::Unsupported(message),
        RegisterError::Conflict => RegisterOutcome::Conflict(
            "Core holds a different hardware key for this device; an administrator must revoke it"
                .into(),
        ),
        RegisterError::Revoked => RegisterOutcome::Conflict(
            "the device's hardware key was revoked; enroll the device again".into(),
        ),
        RegisterError::SignatureRefused(message) => RegisterOutcome::Conflict(format!(
            "Core holds a different hardware key for this device ({message}); an administrator \
             must revoke it"
        )),
        RegisterError::Hardware(err) => RegisterOutcome::Deferred(err.to_string()),
        RegisterError::Network(message) | RegisterError::Protocol(message) => {
            RegisterOutcome::Deferred(message)
        }
    }
}

/// Registers `signer`'s key for the device, or confirms that Core already holds it.
pub async fn register_or_confirm(
    proxy_url: &Url,
    device_pubkey: &str,
    token: &str,
    instance_uuid: &str,
    signer: &dyn HwKeySigner,
) -> RegisterOutcome {
    let key = match signer.get_key(instance_uuid).await {
        Ok(key) => key,
        Err(err) => return RegisterOutcome::Deferred(err.to_string()),
    };
    match register_hardware_key(proxy_url, device_pubkey, token, instance_uuid, signer).await {
        Ok(response) => outcome_from_response(&response, &key),
        Err(RegisterError::Conflict) => {
            match confirm_registered(proxy_url, device_pubkey, token, instance_uuid, signer).await
            {
                Ok(response) => outcome_from_response(&response, &key),
                Err(err) => outcome_from_error(err),
            }
        }
        Err(err) => outcome_from_error(err),
    }
}

/// Completes a rotation prepared by the holder of the old key: it signed [`rotate_message`]
/// for `nonce` and `signer`'s key; this adds the new key's proof and sends it.
pub async fn rotate_to(
    proxy_url: &Url,
    device_pubkey: &str,
    token: &str,
    instance_uuid: &str,
    signer: &dyn HwKeySigner,
    nonce: &str,
    old_key_signature: String,
) -> RegisterOutcome {
    let key = match signer.get_key(instance_uuid).await {
        Ok(key) => key,
        Err(err) => return RegisterOutcome::Deferred(err.to_string()),
    };
    match send_rotation(
        proxy_url,
        device_pubkey,
        token,
        instance_uuid,
        signer,
        &key,
        nonce,
        old_key_signature,
    )
    .await
    {
        Ok(response) => outcome_from_response(&response, &key),
        Err(err) => outcome_from_error(err),
    }
}
