//! macOS key store: prefers hardware-backed P-256 keys in the Secure Enclave via the Data
//! Protection Keychain (`kSecAttrTokenIDSecureEnclave`), falling back honestly to a per-instance
//! `SoftwareKeyStore` when Secure Enclave generation is unavailable (e.g. unsigned dev builds,
//! CI runners, or VMs without SEP).

use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr;

use core_foundation::base::{CFEqual, CFRelease, CFType, CFTypeRef, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::data::CFData;
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
use core_foundation::error::{CFError, CFErrorRef};
use core_foundation::number::CFNumber;
use core_foundation::string::{CFString, CFStringRef};
use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::key::SecKey;
use security_framework_sys::access_control::kSecAccessControlPrivateKeyUsage;
use security_framework_sys::base::{errSecItemNotFound, errSecSuccess};
use security_framework_sys::item::{
    kSecAttrAccessControl, kSecAttrApplicationLabel, kSecAttrIsPermanent, kSecAttrKeySizeInBits,
    kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom, kSecAttrLabel, kSecAttrTokenID,
    kSecAttrTokenIDSecureEnclave, kSecClass, kSecClassKey, kSecPrivateKeyAttrs,
    kSecReturnAttributes, kSecReturnRef, kSecUseDataProtectionKeychain, kSecValueRef,
};
use security_framework_sys::key::{
    SecKeyCopyExternalRepresentation, SecKeyCopyPublicKey, SecKeyCreateRandomKey,
    SecKeyCreateSignature, kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
};
use security_framework_sys::keychain_item::SecItemCopyMatching;
use xguard_client_proto::xguard::client_types::HardwareKeyBacking;

use super::{
    encode_p256_spki, software::SoftwareKeyStore, spki_fingerprint, HwKeyAttestationData,
    HwKeyError, HwKeyPublic,
};

#[derive(Clone, Debug)]
pub struct MacosKeyStore {
    software: SoftwareKeyStore,
}

impl MacosKeyStore {
    #[must_use]
    pub fn open(dir: PathBuf) -> Self {
        Self {
            software: SoftwareKeyStore::new(dir.join("software")),
        }
    }

    pub fn get_key(&self, instance_id: &str) -> Result<HwKeyPublic, HwKeyError> {
        // Preserve any already-generated software key unless explicit rotation creates a new one.
        if let Some(existing) = self.software.existing_key(instance_id)? {
            return Ok(existing);
        }

        match lookup_or_create_se_key(instance_id) {
            Ok((key, token_verified)) if token_verified => {
                let spki_der = export_se_public_spki(&key)?;
                let fingerprint = spki_fingerprint(&spki_der);
                return Ok(HwKeyPublic {
                    spki_der,
                    fingerprint,
                    backing: HardwareKeyBacking::SecureEnclave,
                    attestation: None,
                });
            }
            Ok(_) => {
                log::warn!(
                    "macOS key for {instance_id} returned without kSecAttrTokenIDSecureEnclave; falling back to software key"
                );
            }
            Err(err) => {
                log::warn!(
                    "Secure Enclave key unavailable for {instance_id} ({err}); falling back honestly to software key"
                );
            }
        }

        self.software.get_key(instance_id)
    }

    pub fn sign(&self, instance_id: &str, payload: &[u8]) -> Result<(Vec<u8>, String), HwKeyError> {
        if self.software.existing_key(instance_id)?.is_some() {
            return self.software.sign(instance_id, payload);
        }

        match lookup_se_key(instance_id)? {
            Some((key, true)) => {
                let spki_der = export_se_public_spki(&key)?;
                let fingerprint = spki_fingerprint(&spki_der);
                let der_sig = sign_with_se_key(&key, payload)?;
                Ok((der_sig, fingerprint))
            }
            Some((_, false)) => Err(HwKeyError::Crypto(
                "Keychain key does not report Secure Enclave token backing".into(),
            )),
            None => self.software.sign(instance_id, payload),
        }
    }

    /// macOS desktop does not provide Apple App Attest (App Attest requires iOS/macOS app bundle
    /// entitlement flows outside this daemon-less store); report no cryptographic attestation so
    /// Core records `secure_enclave` as self-reported backing rather than fabricating one.
    pub fn get_attestation(
        &self,
        _instance_id: &str,
        _challenge_nonce: &str,
    ) -> Result<Option<HwKeyAttestationData>, HwKeyError> {
        Ok(None)
    }
}

fn instance_tag(instance_id: &str) -> String {
    format!("local.xguard.hwkey.se.{instance_id}")
}

fn instance_label(instance_id: &str) -> String {
    format!("XGuard Device Hardware Key ({instance_id})")
}

unsafe fn cf_key(raw: CFStringRef) -> CFString {
    CFString::wrap_under_get_rule(raw)
}

unsafe fn cf_str_type(raw: CFStringRef) -> CFType {
    CFString::wrap_under_get_rule(raw).as_CFType()
}

fn take_cf_error(err: CFErrorRef) -> String {
    if err.is_null() {
        return "unknown CoreFoundation error".into();
    }
    let cf_err = unsafe { CFError::wrap_under_create_rule(err) };
    format!("{} ({}): {}", cf_err.domain(), cf_err.code(), cf_err)
}

fn lookup_se_key(instance_id: &str) -> Result<Option<(SecKey, bool)>, HwKeyError> {
    let tag_data = CFData::from_buffer(instance_tag(instance_id).as_bytes());
    let query = unsafe {
        CFDictionary::from_CFType_pairs(&[
            (cf_key(kSecClass), cf_str_type(kSecClassKey)),
            (
                cf_key(kSecAttrKeyType),
                cf_str_type(kSecAttrKeyTypeECSECPrimeRandom),
            ),
            (cf_key(kSecAttrApplicationLabel), tag_data.as_CFType()),
            (
                cf_key(kSecUseDataProtectionKeychain),
                CFBoolean::true_value().as_CFType(),
            ),
            (cf_key(kSecReturnRef), CFBoolean::true_value().as_CFType()),
            (
                cf_key(kSecReturnAttributes),
                CFBoolean::true_value().as_CFType(),
            ),
        ])
    };

    let mut result: CFTypeRef = ptr::null();
    let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) };
    if status == errSecItemNotFound {
        return Ok(None);
    }
    if status != errSecSuccess {
        return Err(HwKeyError::Storage(format!(
            "SecItemCopyMatching failed with OSStatus {status}"
        )));
    }
    if result.is_null() {
        return Ok(None);
    }

    let dict_type = unsafe { CFType::wrap_under_create_rule(result) };
    let dict = dict_type
        .downcast::<CFDictionary<*const c_void, *const c_void>>()
        .ok_or_else(|| {
            HwKeyError::Storage("SecItemCopyMatching did not return a CFDictionary".into())
        })?;

    let token_is_se = unsafe {
        dict.find(kSecAttrTokenID as *const c_void)
            .map(|token_ref| CFEqual(*token_ref, kSecAttrTokenIDSecureEnclave as CFTypeRef) != 0)
            .unwrap_or(false)
    };

    let value_ref = unsafe {
        dict.find(kSecValueRef as *const c_void).ok_or_else(|| {
            HwKeyError::Storage("Keychain item dictionary missing kSecValueRef".into())
        })?
    };
    let key = unsafe { SecKey::wrap_under_get_rule((*value_ref) as _) };
    Ok(Some((key, token_is_se)))
}

fn lookup_or_create_se_key(instance_id: &str) -> Result<(SecKey, bool), HwKeyError> {
    if let Some(found) = lookup_se_key(instance_id)? {
        return Ok(found);
    }

    let access_control = SecAccessControl::create_with_protection(
        Some(ProtectionMode::AccessibleAfterFirstUnlockThisDeviceOnly),
        kSecAccessControlPrivateKeyUsage,
    )
    .map_err(|e| HwKeyError::Storage(format!("SecAccessControl creation failed: {e}")))?;

    let tag_data = CFData::from_buffer(instance_tag(instance_id).as_bytes());
    let private_attrs = unsafe {
        CFDictionary::from_CFType_pairs(&[
            (
                cf_key(kSecAttrIsPermanent),
                CFBoolean::true_value().as_CFType(),
            ),
            (cf_key(kSecAttrApplicationLabel), tag_data.as_CFType()),
            (
                cf_key(kSecAttrAccessControl),
                access_control.as_CFType(),
            ),
        ])
    };

    let key_size = CFNumber::from(256_i32);
    let label = CFString::new(&instance_label(instance_id));
    let attrs = unsafe {
        CFDictionary::from_CFType_pairs(&[
            (
                cf_key(kSecAttrKeyType),
                cf_str_type(kSecAttrKeyTypeECSECPrimeRandom),
            ),
            (cf_key(kSecAttrKeySizeInBits), key_size.as_CFType()),
            (
                cf_key(kSecAttrTokenID),
                cf_str_type(kSecAttrTokenIDSecureEnclave),
            ),
            (
                cf_key(kSecUseDataProtectionKeychain),
                CFBoolean::true_value().as_CFType(),
            ),
            (cf_key(kSecAttrLabel), label.as_CFType()),
            (cf_key(kSecPrivateKeyAttrs), private_attrs.as_CFType()),
        ])
    };

    let mut cf_err: CFErrorRef = ptr::null_mut();
    let raw_key =
        unsafe { SecKeyCreateRandomKey(attrs.as_concrete_TypeRef() as CFDictionaryRef, &mut cf_err) };
    if raw_key.is_null() {
        return Err(HwKeyError::Storage(format!(
            "SecKeyCreateRandomKey failed: {}",
            take_cf_error(cf_err)
        )));
    }
    if !cf_err.is_null() {
        unsafe { CFRelease(cf_err as CFTypeRef) };
    }
    let _created = unsafe { SecKey::wrap_under_create_rule(raw_key) };

    // Confirm via Data Protection Keychain lookup that the stored handle carries
    // `kSecAttrTokenIDSecureEnclave` before advertising Secure Enclave backing.
    match lookup_se_key(instance_id)? {
        Some(found) => Ok(found),
        None => Err(HwKeyError::Storage(
            "Generated Secure Enclave key could not be re-read from Data Protection Keychain"
                .into(),
        )),
    }
}

fn export_se_public_spki(priv_key: &SecKey) -> Result<Vec<u8>, HwKeyError> {
    let raw_pub = unsafe { SecKeyCopyPublicKey(priv_key.as_concrete_TypeRef()) };
    if raw_pub.is_null() {
        return Err(HwKeyError::Crypto(
            "SecKeyCopyPublicKey returned null for Secure Enclave key".into(),
        ));
    }
    let pub_key = unsafe { SecKey::wrap_under_create_rule(raw_pub) };

    let mut cf_err: CFErrorRef = ptr::null_mut();
    let raw_ext =
        unsafe { SecKeyCopyExternalRepresentation(pub_key.as_concrete_TypeRef(), &mut cf_err) };
    if raw_ext.is_null() {
        return Err(HwKeyError::Crypto(format!(
            "SecKeyCopyExternalRepresentation failed: {}",
            take_cf_error(cf_err)
        )));
    }
    if !cf_err.is_null() {
        unsafe { CFRelease(cf_err as CFTypeRef) };
    }
    let cf_data = unsafe { CFData::wrap_under_create_rule(raw_ext) };
    encode_p256_spki(cf_data.bytes())
}

fn sign_with_se_key(priv_key: &SecKey, payload: &[u8]) -> Result<Vec<u8>, HwKeyError> {
    let data = CFData::from_buffer(payload);
    let mut cf_err: CFErrorRef = ptr::null_mut();
    let raw_sig = unsafe {
        SecKeyCreateSignature(
            priv_key.as_concrete_TypeRef(),
            kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
            data.as_concrete_TypeRef(),
            &mut cf_err,
        )
    };
    if raw_sig.is_null() {
        return Err(HwKeyError::Crypto(format!(
            "SecKeyCreateSignature failed: {}",
            take_cf_error(cf_err)
        )));
    }
    if !cf_err.is_null() {
        unsafe { CFRelease(cf_err as CFTypeRef) };
    }
    let sig_data = unsafe { CFData::wrap_under_create_rule(raw_sig) };
    Ok(sig_data.bytes().to_vec())
}
