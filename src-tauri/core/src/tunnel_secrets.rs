//! The secrets of a macOS tunnel (WireGuard private key and pre-shared keys), kept in the
//! Keychain and handed to the VPN extension through `NETunnelProviderProtocol.passwordReference`
//! instead of the provider configuration, which any process can read from the system's VPN
//! settings. Mirrors `TunnelSecrets` in `swift/plugin/Sources/XGuard/TunnelConfiguration.swift`
//! and the iOS app's `TunnelKeychainSecrets`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Keychain service of every tunnel secret.
pub const KEYCHAIN_SERVICE: &str = "local.xguard.tunnel";

#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelSecrets {
    pub private_key: String,
    /// Pre-shared key per peer public key (base64).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub preshared_keys: BTreeMap<String, String>,
}

impl std::fmt::Debug for TunnelSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelSecrets")
            .field("private_key", &"***")
            .field("preshared_keys", &self.preshared_keys.len())
            .finish()
    }
}

/// Keychain account of a tunnel: one item per location or WireGuard tunnel.
#[must_use]
pub fn keychain_account(location_id: Option<i64>, tunnel_id: Option<i64>) -> Option<String> {
    match (location_id, tunnel_id) {
        (Some(id), None) => Some(format!("location-{id}")),
        (None, Some(id)) => Some(format!("tunnel-{id}")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_use_the_swift_field_names_and_are_never_printed() {
        let secrets = TunnelSecrets {
            private_key: "cHJpdmF0ZQ==".into(),
            preshared_keys: BTreeMap::from([("cGVlcg==".into(), "cHNr".into())]),
        };
        let json = serde_json::to_string(&secrets).unwrap();
        assert_eq!(
            json,
            r#"{"privateKey":"cHJpdmF0ZQ==","presharedKeys":{"cGVlcg==":"cHNr"}}"#
        );
        assert_eq!(
            serde_json::from_str::<TunnelSecrets>(&json).unwrap(),
            secrets
        );
        assert!(!format!("{secrets:?}").contains("cHJpdmF0ZQ"));
        assert_eq!(
            keychain_account(Some(3), None).as_deref(),
            Some("location-3")
        );
        assert_eq!(keychain_account(None, Some(4)).as_deref(), Some("tunnel-4"));
        assert_eq!(keychain_account(None, None), None);
        assert_eq!(keychain_account(Some(1), Some(2)), None);
    }
}
