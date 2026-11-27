//! Platform WebAuthn (`webauthn.dll`) backend for FIDO2 security keys on Windows.
//!
//! Windows restricts direct USB HID access on FIDO2 devices to elevated processes, so normal
//! desktop sessions delegate both `MakeCredential` and `GetAssertion` to Windows' native
//! WebAuthn API (`webauthn.dll`), which collects the hardware key PIN and touch in the OS dialog.

use std::ptr::{null, null_mut};

use tokio::task;
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::{
    Foundation::HWND,
    Networking::WindowsWebServices::{
        WebAuthNAuthenticatorGetAssertion, WebAuthNAuthenticatorMakeCredential,
        WebAuthNCancelCurrentOperation, WebAuthNFreeAssertion, WebAuthNFreeCredentialAttestation,
        WebAuthNGetApiVersionNumber, WebAuthNGetCancellationId, WebAuthNGetErrorName,
        WEBAUTHN_ASSERTION, WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
        WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
        WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
        WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4,
        WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS,
        WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_3, WEBAUTHN_CLIENT_DATA,
        WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
        WEBAUTHN_COSE_CREDENTIAL_PARAMETER, WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
        WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION, WEBAUTHN_CREDENTIAL,
        WEBAUTHN_CREDENTIALS, WEBAUTHN_CREDENTIAL_ATTESTATION, WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
        WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, WEBAUTHN_HASH_ALGORITHM_SHA_256,
        WEBAUTHN_RP_ENTITY_INFORMATION, WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
        WEBAUTHN_USER_ENTITY_INFORMATION, WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
        WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
    },
    UI::WindowsAndMessaging::GetForegroundWindow,
};

use super::{
    protocol::{map_windows_hresult, validate_windows_auth_data, CreationOptions},
    Assertion, CEREMONY, CEREMONY_TIMEOUT, Fido2Error, PlatformContext,
};

struct AttestationGuard(*mut WEBAUTHN_CREDENTIAL_ATTESTATION);

impl Drop for AttestationGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WebAuthNFreeCredentialAttestation(self.0) };
        }
    }
}

struct AssertionGuard(*mut WEBAUTHN_ASSERTION);

impl Drop for AssertionGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WebAuthNFreeAssertion(self.0) };
        }
    }
}

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn resolve_hwnd(context: PlatformContext) -> HWND {
    match context.window_handle {
        Some(raw) if raw != 0 => raw as HWND,
        _ => unsafe { GetForegroundWindow() },
    }
}

fn hresult_to_error(hr: i32) -> Fido2Error {
    let err_name = unsafe {
        let ptr = WebAuthNGetErrorName(hr);
        if ptr.is_null() {
            None
        } else {
            let mut len = 0usize;
            while *ptr.add(len) != 0 && len < 128 {
                len += 1;
            }
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(
                ptr, len,
            )))
        }
    };
    map_windows_hresult(hr, err_name.as_deref())
}

async fn run_windows_ceremony<T, F>(
    cancel: CancellationToken,
    work: F,
) -> Result<T, Fido2Error>
where
    T: Send + 'static,
    F: FnOnce(Option<windows_sys::core::GUID>) -> Result<T, Fido2Error> + Send + 'static,
{
    if unsafe { WebAuthNGetApiVersionNumber() } < 1 {
        return Err(Fido2Error::Unsupported);
    }

    let deadline = tokio::time::sleep(CEREMONY_TIMEOUT);
    tokio::pin!(deadline);
    let permit = tokio::select! {
        () = cancel.cancelled() => return Err(Fido2Error::Cancelled),
        () = &mut deadline => return Err(Fido2Error::Timeout),
        permit = CEREMONY.clone().acquire_owned() => {
            permit.map_err(|_| Fido2Error::Device("ceremony lock closed".to_owned()))?
        }
    };

    let mut cancel_guid = windows_sys::core::GUID::from_u128(0);
    let has_cancel_id = unsafe { WebAuthNGetCancellationId(&mut cancel_guid) } == 0;
    let opt_guid = has_cancel_id.then_some(cancel_guid);

    let mut task = task::spawn_blocking(move || {
        let out = work(opt_guid);
        drop(permit);
        out
    });

    tokio::select! {
        () = cancel.cancelled() => {
            if let Some(ref guid) = opt_guid {
                unsafe {
                    let _ = WebAuthNCancelCurrentOperation(guid);
                }
            }
            Err(Fido2Error::Cancelled)
        }
        () = &mut deadline => {
            if let Some(ref guid) = opt_guid {
                unsafe {
                    let _ = WebAuthNCancelCurrentOperation(guid);
                }
            }
            Err(Fido2Error::Timeout)
        }
        res = &mut task => res.map_err(|err| Fido2Error::Device(err.to_string()))?,
    }
}

pub(super) async fn make_credential(
    options: CreationOptions,
    client_data: Vec<u8>,
    context: PlatformContext,
    cancel: CancellationToken,
) -> Result<(Vec<u8>, Vec<u8>), Fido2Error> {
    let hwnd = context.window_handle;
    run_windows_ceremony(cancel, move |mut cancel_guid| {
        let hwnd = resolve_hwnd(PlatformContext::new(hwnd));
        let rp_id_w = wide_null(&options.rp_id);
        let rp_info = WEBAUTHN_RP_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
            pwszId: rp_id_w.as_ptr(),
            pwszName: rp_id_w.as_ptr(),
            pwszIcon: null(),
        };

        let mut user_id_buf = options.user_id.clone();
        let user_name_w = wide_null(&options.user_name);
        let user_display_w = wide_null(&options.user_display_name);
        let user_info = WEBAUTHN_USER_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
            cbId: u32::try_from(user_id_buf.len())
                .map_err(|_| Fido2Error::MalformedChallenge("user id too large".into()))?,
            pbId: user_id_buf.as_mut_ptr(),
            pwszName: user_name_w.as_ptr(),
            pwszIcon: null(),
            pwszDisplayName: user_display_w.as_ptr(),
        };

        let mut cose_param = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
            dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            lAlg: WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
        };
        let cose_params = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
            cCredentialParameters: 1,
            pCredentialParameters: &mut cose_param,
        };

        let mut client_data_buf = client_data;
        let client_data_win = WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: u32::try_from(client_data_buf.len())
                .map_err(|_| Fido2Error::MalformedChallenge("clientData too large".into()))?,
            pbClientDataJSON: client_data_buf.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };

        let mut exclude_ids = options.exclude;
        let mut exclude_creds: Vec<WEBAUTHN_CREDENTIAL> = exclude_ids
            .iter_mut()
            .map(|id| WEBAUTHN_CREDENTIAL {
                dwVersion: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
                cbId: id.len() as u32,
                pbId: id.as_mut_ptr(),
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            })
            .collect();

        let make_opts = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
            dwVersion: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_3,
            dwTimeoutMilliseconds: CEREMONY_TIMEOUT.as_millis() as u32,
            CredentialList: WEBAUTHN_CREDENTIALS {
                cCredentials: exclude_creds.len() as u32,
                pCredentials: if exclude_creds.is_empty() {
                    null_mut()
                } else {
                    exclude_creds.as_mut_ptr()
                },
            },
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            bRequireResidentKey: 0,
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            pCancellationId: cancel_guid
                .as_mut()
                .map_or(null_mut(), std::ptr::from_mut),
            ..Default::default()
        };

        let mut out_ptr: *mut WEBAUTHN_CREDENTIAL_ATTESTATION = null_mut();
        let hr = unsafe {
            WebAuthNAuthenticatorMakeCredential(
                hwnd,
                &rp_info,
                &user_info,
                &cose_params,
                &client_data_win,
                &make_opts,
                &mut out_ptr,
            )
        };
        if hr != 0 || out_ptr.is_null() {
            return Err(hresult_to_error(hr));
        }
        let _guard = AttestationGuard(out_ptr);
        let att = unsafe { &*out_ptr };
        if att.pbCredentialId.is_null()
            || att.cbCredentialId == 0
            || att.pbAuthenticatorData.is_null()
            || att.cbAuthenticatorData == 0
        {
            return Err(Fido2Error::Device(
                "Windows WebAuthn returned no credential or authenticator data".into(),
            ));
        }
        let credential_id = unsafe {
            std::slice::from_raw_parts(att.pbCredentialId, att.cbCredentialId as usize).to_vec()
        };
        let auth_data = unsafe {
            std::slice::from_raw_parts(att.pbAuthenticatorData, att.cbAuthenticatorData as usize)
                .to_vec()
        };
        let used_transport = (att.dwVersion >= 3).then_some(att.dwUsedTransport);
        validate_windows_auth_data(&auth_data, used_transport, true)?;
        Ok((credential_id, auth_data))
    })
    .await
}

pub(super) async fn get_assertion(
    rp_id: String,
    client_data: Vec<u8>,
    credential_ids: Vec<Vec<u8>>,
    context: PlatformContext,
    cancel: CancellationToken,
) -> Result<Assertion, Fido2Error> {
    let hwnd = context.window_handle;
    run_windows_ceremony(cancel, move |mut cancel_guid| {
        let hwnd = resolve_hwnd(PlatformContext::new(hwnd));
        let rp_id_w = wide_null(&rp_id);

        let mut client_data_buf = client_data;
        let client_data_win = WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: u32::try_from(client_data_buf.len())
                .map_err(|_| Fido2Error::MalformedChallenge("clientData too large".into()))?,
            pbClientDataJSON: client_data_buf.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };

        let mut allow_ids = credential_ids;
        let mut allow_creds: Vec<WEBAUTHN_CREDENTIAL> = allow_ids
            .iter_mut()
            .map(|id| WEBAUTHN_CREDENTIAL {
                dwVersion: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
                cbId: id.len() as u32,
                pbId: id.as_mut_ptr(),
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            })
            .collect();

        let get_opts = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
            dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4,
            dwTimeoutMilliseconds: CEREMONY_TIMEOUT.as_millis() as u32,
            CredentialList: WEBAUTHN_CREDENTIALS {
                cCredentials: allow_creds.len() as u32,
                pCredentials: allow_creds.as_mut_ptr(),
            },
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            pCancellationId: cancel_guid
                .as_mut()
                .map_or(null_mut(), std::ptr::from_mut),
            ..Default::default()
        };

        let mut out_ptr: *mut WEBAUTHN_ASSERTION = null_mut();
        let hr = unsafe {
            WebAuthNAuthenticatorGetAssertion(
                hwnd,
                rp_id_w.as_ptr(),
                &client_data_win,
                &get_opts,
                &mut out_ptr,
            )
        };
        if hr != 0 || out_ptr.is_null() {
            return Err(hresult_to_error(hr));
        }
        let _guard = AssertionGuard(out_ptr);
        let assertion = unsafe { &*out_ptr };
        if assertion.pbAuthenticatorData.is_null()
            || assertion.cbAuthenticatorData == 0
            || assertion.pbSignature.is_null()
            || assertion.cbSignature == 0
        {
            return Err(Fido2Error::Device(
                "Windows WebAuthn returned an empty assertion".into(),
            ));
        }
        let auth_data = unsafe {
            std::slice::from_raw_parts(
                assertion.pbAuthenticatorData,
                assertion.cbAuthenticatorData as usize,
            )
            .to_vec()
        };
        let signature = unsafe {
            std::slice::from_raw_parts(assertion.pbSignature, assertion.cbSignature as usize)
                .to_vec()
        };
        let credential_id = if assertion.Credential.pbId.is_null() || assertion.Credential.cbId == 0
        {
            if allow_ids.len() == 1 {
                allow_ids[0].clone()
            } else {
                return Err(Fido2Error::NoCredentials);
            }
        } else {
            unsafe {
                std::slice::from_raw_parts(
                    assertion.Credential.pbId,
                    assertion.Credential.cbId as usize,
                )
                .to_vec()
            }
        };
        let used_transport = (assertion.dwVersion >= 3).then_some(assertion.dwUsedTransport);
        validate_windows_auth_data(&auth_data, used_transport, false)?;
        Ok(Assertion {
            credential_id,
            authenticator_data: auth_data,
            signature,
        })
    })
    .await
}
