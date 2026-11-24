//! Client-side [`HwKeySigner`] delegating key access and signing to the background service
//! (`GetHardwareKey` / `SignWithHardwareKey`), with local fallback on macOS or older daemons.

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, OnceLock},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
#[cfg(not(target_os = "macos"))]
use tonic::Code;
use xguard_client_proto::xguard::client_types::HardwareKeyBacking;

use super::{
    HwKeyAttestationData, HwKeyError, HwKeyPublic, HwKeySig, HwKeySigner, PlatformHwKeyStore,
    spki_fingerprint, validate_instance_id, validate_signing_payload,
};

/// Signs with the daemon's hardware key service when available, falling back to a local store
/// on macOS or when running against an older daemon without Wave B RPCs.
pub struct DaemonHwKeySigner {
    fallback: OnceLock<Arc<PlatformHwKeyStore>>,
}

impl Default for DaemonHwKeySigner {
    fn default() -> Self {
        Self::new()
    }
}

impl DaemonHwKeySigner {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            fallback: OnceLock::new(),
        }
    }

    fn fallback_store(&self) -> &Arc<PlatformHwKeyStore> {
        self.fallback
            .get_or_init(|| Arc::new(PlatformHwKeyStore::open_user()))
    }
}

/// Shared singleton used by app commands and CLI flows.
pub static CLIENT_HWKEY_SIGNER: DaemonHwKeySigner = DaemonHwKeySigner::new();

impl HwKeySigner for DaemonHwKeySigner {
    fn get_key<'a>(
        &'a self,
        instance_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<HwKeyPublic, HwKeyError>> + Send + 'a>> {
        Box::pin(async move {
            validate_instance_id(instance_id)?;
            #[cfg(not(target_os = "macos"))]
            {
                use xguard_client_proto::xguard::client::v1::GetHardwareKeyRequest;
                let mut client = crate::connection::daemon_client::DAEMON_CLIENT.clone();
                match client
                    .get_hardware_key(GetHardwareKeyRequest {
                        instance_id: instance_id.to_owned(),
                    })
                    .await
                {
                    Ok(resp) => {
                        let info = resp.into_inner();
                        let spki_der = BASE64
                            .decode(info.public_key_spki_b64.trim())
                            .map_err(|_| HwKeyError::Daemon("invalid SPKI base64".into()))?;
                        let fingerprint = if info.fingerprint.is_empty() {
                            spki_fingerprint(&spki_der)
                        } else {
                            info.fingerprint
                        };
                        let backing = HardwareKeyBacking::try_from(info.backing)
                            .unwrap_or(HardwareKeyBacking::Software);
                        let attestation = info.attestation.map(|att| HwKeyAttestationData {
                            format: att.format,
                            certificate_chain_b64: att.certificate_chain_b64,
                            attestation_object_b64: att.attestation_object_b64,
                        });
                        return Ok(HwKeyPublic {
                            spki_der,
                            fingerprint,
                            backing,
                            attestation,
                        });
                    }
                    Err(status)
                        if matches!(status.code(), Code::Unimplemented | Code::Unavailable) =>
                    {
                        debug!("Daemon GetHardwareKey unavailable ({}); using local key store", status.code());
                    }
                    Err(status) => {
                        return Err(HwKeyError::Daemon(status.message().to_owned()));
                    }
                }
            }
            let _ = &BASE64;
            let _ = HardwareKeyBacking::Software;
            self.fallback_store().get_key(instance_id).await
        })
    }

    fn sign<'a>(
        &'a self,
        instance_id: &'a str,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<HwKeySig, HwKeyError>> + Send + 'a>> {
        Box::pin(async move {
            validate_instance_id(instance_id)?;
            validate_signing_payload(payload)?;
            #[cfg(not(target_os = "macos"))]
            {
                use xguard_client_proto::xguard::client::v1::SignWithHardwareKeyRequest;
                let mut client = crate::connection::daemon_client::DAEMON_CLIENT.clone();
                match client
                    .sign_with_hardware_key(SignWithHardwareKeyRequest {
                        instance_id: instance_id.to_owned(),
                        payload: payload.to_vec(),
                    })
                    .await
                {
                    Ok(resp) => {
                        let inner = resp.into_inner();
                        return Ok(HwKeySig {
                            signature: inner.signature,
                            fingerprint: inner.fingerprint,
                        });
                    }
                    Err(status)
                        if matches!(status.code(), Code::Unimplemented | Code::Unavailable) =>
                    {
                        debug!(
                            "Daemon SignWithHardwareKey unavailable ({}); using local key store",
                            status.code()
                        );
                    }
                    Err(status) => {
                        return Err(HwKeyError::Daemon(status.message().to_owned()));
                    }
                }
            }
            self.fallback_store().sign(instance_id, payload).await
        })
    }
}
