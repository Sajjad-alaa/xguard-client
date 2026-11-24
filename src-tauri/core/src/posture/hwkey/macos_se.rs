//! macOS key store: a per-instance software P-256 key held by the app (macOS has no XGuard
//! service that runs the posture loop), reported to Core as `software`.
//!
//! The Secure Enclave (`kSecAttrTokenIDSecureEnclave`) is not implemented yet: it cannot be
//! built or tested here. Policies that require a hardware backing therefore fail on macOS.

use std::path::PathBuf;

use super::{HwKeyError, HwKeyPublic, software::SoftwareKeyStore};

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
        self.software.get_key(instance_id)
    }

    pub fn sign(&self, instance_id: &str, payload: &[u8]) -> Result<(Vec<u8>, String), HwKeyError> {
        self.software.sign(instance_id, payload)
    }
}
