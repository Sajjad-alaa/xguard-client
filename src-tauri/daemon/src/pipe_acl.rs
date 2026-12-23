//! The named pipe's access control, kept free of Windows APIs so it is tested on every OS.

/// `FILE_CREATE_PIPE_INSTANCE` (the same bit as `FILE_APPEND_DATA`). Whoever holds it on the
/// pipe can create further server instances of `\\.\pipe\xguard_daemon` that inherit the
/// service's owner, and so impersonate the service to the app.
pub const FILE_CREATE_PIPE_INSTANCE: u32 = 0x0000_0004;

/// Interactive users: `FILE_GENERIC_READ | FILE_GENERIC_WRITE` without
/// `FILE_CREATE_PIPE_INSTANCE` (`0x0012019f & !0x4`).
pub const INTERACTIVE_USERS_MASK: u32 = 0x0012_019b;

/// SDDL of the pipe's DACL:
/// - `NU` (network logon): denied;
/// - `SY` (LocalSystem) and `BA` (Administrators): full control;
/// - `IU` (interactive users): read and write the pipe, but never create an instance.
pub const SDDL: &str = "D:P(D;;FA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;IU)";

/// Access mask granted to `trustee` by the allow ACEs of an SDDL DACL (`None` when the ACE
/// uses a generic or symbolic right that this parser does not expand).
#[must_use]
pub fn allowed_mask(sddl: &str, trustee: &str) -> Option<u32> {
    let mut mask = 0u32;
    for ace in sddl.split('(').skip(1) {
        let ace = ace.trim_end_matches(')');
        let fields: Vec<&str> = ace.split(';').collect();
        if fields.len() != 6 || fields[0] != "A" || fields[5] != trustee {
            continue;
        }
        let rights = fields[2];
        let hex = rights
            .strip_prefix("0x")
            .or_else(|| rights.strip_prefix("0X"))?;
        mask |= u32::from_str_radix(hex, 16).ok()?;
    }
    Some(mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Attack: another interactive user opens the pipe with `FILE_CREATE_PIPE_INSTANCE` and
    /// creates a server instance that inherits the SYSTEM owner. The app connects to it and
    /// hands it WireGuard private keys and device tokens.
    #[test]
    fn interactive_users_cannot_create_pipe_instances() {
        let iu = allowed_mask(SDDL, "IU").expect("the IU ACE must use an explicit hex mask");
        assert_eq!(iu, INTERACTIVE_USERS_MASK);
        assert_eq!(iu & FILE_CREATE_PIPE_INSTANCE, 0);
        // Read and write the pipe still work.
        assert_eq!(iu & 0x1, 0x1, "FILE_READ_DATA");
        assert_eq!(iu & 0x2, 0x2, "FILE_WRITE_DATA");
        assert_eq!(iu & 0x0010_0000, 0x0010_0000, "SYNCHRONIZE");
        // Regression (2.4.0): Windows refuses an open that asks for more than is granted, so
        // the app must request nothing beyond this mask.
        let requested = xguard_client_core::connection::pipe_server::PIPE_CLIENT_ACCESS;
        assert_eq!(
            requested & !iu,
            0,
            "the app requests rights it is not granted"
        );
        // The old GRGW ACE contained the create-instance bit.
        let old = "D:(D;;FA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
        assert!(allowed_mask(old, "IU").is_none());
        // Protected DACL: no inherited ACE can add rights, and no other trustee is allowed.
        assert!(SDDL.starts_with("D:P"));
        for trustee in ["WD", "AU", "BU", "AN", "NU"] {
            assert_eq!(
                allowed_mask(SDDL, trustee),
                Some(0),
                "{trustee} must not be allowed"
            );
        }
    }
}
