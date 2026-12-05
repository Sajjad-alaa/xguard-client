//! Verifies the identity of the process that serves the service's named pipe.
//!
//! An unprivileged user who manages to create `\\.\pipe\xguard_daemon` (for example while the
//! service is stopped) would receive WireGuard private keys and device tokens from the app.
//! The owner of the pipe object alone is not proof, so the app checks the server process:
//! it runs as LocalSystem, in session 0, from the installed `xguard-service.exe`.
//!
//! The decision is platform independent and tested everywhere; the Windows queries that
//! fill [`PipeServerIdentity`] live in `daemon_client.rs`.

/// What Windows reports about the server end of a connected pipe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipeServerIdentity {
    /// `GetNamedPipeServerProcessId`.
    pub pid: u32,
    /// `GetNamedPipeServerSessionId`.
    pub session_id: u32,
    /// The process token's user is `S-1-5-18` (LocalSystem).
    pub token_is_local_system: bool,
    /// `QueryFullProcessImageNameW` (Win32 format).
    pub image_path: String,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PipeServerError {
    #[error("the pipe server process id is invalid")]
    InvalidPid,
    #[error("the pipe server runs in session {0}, not in the services session 0")]
    NotSessionZero(u32),
    #[error("the pipe server does not run as LocalSystem")]
    NotLocalSystem,
    #[error("the pipe server image {0} is not the installed XGuard service")]
    WrongImage(String),
}

/// Normalises a Win32 path for comparison: strips `\\?\`, unifies separators and ASCII case.
#[must_use]
pub fn normalize_windows_path(path: &str) -> String {
    let path = path.trim();
    let path = path
        .strip_prefix(r"\\?\")
        .or_else(|| path.strip_prefix(r"\??\"))
        .unwrap_or(path);
    path.replace('/', "\\").to_ascii_lowercase()
}

/// Accepts the server only if every property matches; `expected_image` is the installed
/// service binary (next to the app).
pub fn verify_pipe_server(
    identity: &PipeServerIdentity,
    expected_image: &str,
) -> Result<(), PipeServerError> {
    // 0 is the idle process and 4 the kernel ("System"); neither serves a user-mode pipe.
    if identity.pid == 0 || identity.pid == 4 {
        return Err(PipeServerError::InvalidPid);
    }
    if identity.session_id != 0 {
        return Err(PipeServerError::NotSessionZero(identity.session_id));
    }
    if !identity.token_is_local_system {
        return Err(PipeServerError::NotLocalSystem);
    }
    let actual = normalize_windows_path(&identity.image_path);
    let expected = normalize_windows_path(expected_image);
    if actual.is_empty() || actual != expected || actual.starts_with("\\\\") {
        return Err(PipeServerError::WrongImage(identity.image_path.clone()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const INSTALLED: &str = r"C:\Program Files\XGuard\xguard-service.exe";

    fn genuine() -> PipeServerIdentity {
        PipeServerIdentity {
            pid: 1234,
            session_id: 0,
            token_is_local_system: true,
            image_path: INSTALLED.to_owned(),
        }
    }

    #[test]
    fn genuine_service_is_accepted() {
        assert_eq!(verify_pipe_server(&genuine(), INSTALLED), Ok(()));
        let mut id = genuine();
        id.image_path = r"\\?\c:\program files\xguard\XGUARD-SERVICE.EXE".to_owned();
        assert_eq!(verify_pipe_server(&id, INSTALLED), Ok(()));
    }

    /// Attack: another interactive user squats the pipe (or creates an extra instance) from
    /// their own session and process. Every property of the server must match.
    #[test]
    fn squatted_pipe_servers_are_rejected() {
        let mut same_session_user = genuine();
        same_session_user.session_id = 2;
        same_session_user.token_is_local_system = false;
        same_session_user.image_path = r"C:\Users\mallory\AppData\Local\Temp\evil.exe".to_owned();
        assert_eq!(
            verify_pipe_server(&same_session_user, INSTALLED),
            Err(PipeServerError::NotSessionZero(2))
        );

        let mut user_in_session_zero = genuine();
        user_in_session_zero.token_is_local_system = false;
        assert_eq!(
            verify_pipe_server(&user_in_session_zero, INSTALLED),
            Err(PipeServerError::NotLocalSystem)
        );

        // A copy of the genuine binary started from elsewhere (or another SYSTEM process).
        for image in [
            r"C:\Users\Public\xguard-service.exe",
            r"C:\Windows\System32\svchost.exe",
            r"\\attacker\share\xguard-service.exe",
            "",
        ] {
            let mut other = genuine();
            other.image_path = image.to_owned();
            assert!(
                matches!(
                    verify_pipe_server(&other, INSTALLED),
                    Err(PipeServerError::WrongImage(_))
                ),
                "accepted {image:?}"
            );
        }

        for pid in [0, 4] {
            let mut id = genuine();
            id.pid = pid;
            assert_eq!(
                verify_pipe_server(&id, INSTALLED),
                Err(PipeServerError::InvalidPid)
            );
        }
    }
}
