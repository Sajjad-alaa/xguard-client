//! Verifies the identity of the process that serves the service's named pipe.
//!
//! An unprivileged user who manages to create `\\.\pipe\xguard_daemon` (for example while the
//! service is stopped) would receive WireGuard private keys and device tokens from the app.
//! The owner of the pipe object alone is not proof, so the app checks the server process: it
//! must be the process the Service Control Manager runs for the installed XGuard service
//! (LocalSystem, session 0, `xguard-service.exe` next to the app).
//!
//! The service facts come from the Service Control Manager and not from the process itself: the
//! app normally runs without elevation, and Windows does not let it open a SYSTEM process or its
//! token. Only administrators can create or change a service, so the answer can be trusted.
//!
//! The decision is platform independent and tested everywhere; the Windows queries that
//! fill [`PipeServerIdentity`] live in `daemon_client.rs`.

/// Access the app requests when it opens the pipe: `FILE_GENERIC_READ | FILE_GENERIC_WRITE`
/// without `FILE_APPEND_DATA`, which on a pipe means `FILE_CREATE_PIPE_INSTANCE`.
///
/// The service's DACL does not grant that right to interactive users, and Windows refuses an open
/// that asks for more than is granted. `GENERIC_WRITE` contains it, so it must not be used.
pub const PIPE_CLIENT_ACCESS: u32 = 0x0012_019b;

/// What Windows reports about the server end of a connected pipe and the installed service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipeServerIdentity {
    /// `GetNamedPipeServerProcessId`.
    pub pid: u32,
    /// `GetNamedPipeServerSessionId`.
    pub session_id: u32,
    /// Process id of the running XGuard service (`QueryServiceStatusEx`); 0 when stopped.
    pub service_pid: u32,
    /// Account the service runs as (`lpServiceStartName`).
    pub service_account: String,
    /// Command line of the service (`lpBinaryPathName`), quoted or not, with or without arguments.
    pub service_command: String,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PipeServerError {
    #[error("the pipe server process id is invalid")]
    InvalidPid,
    #[error("the pipe server runs in session {0}, not in the services session 0")]
    NotSessionZero(u32),
    #[error("the pipe server (process {pid}) is not the XGuard service (process {service_pid})")]
    NotTheService { pid: u32, service_pid: u32 },
    #[error("the XGuard service does not run as LocalSystem but as {0}")]
    NotLocalSystem(String),
    #[error("the XGuard service runs {0}, which is not the installed binary")]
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

/// The executable of a service command line (`"C:\\dir\\svc.exe" --arg` or an unquoted path).
fn service_image(command: &str) -> &str {
    let command = command.trim();
    if let Some(rest) = command.strip_prefix('"') {
        return rest.split('"').next().unwrap_or_default();
    }
    match command.to_ascii_lowercase().find(".exe") {
        Some(end) => &command[..end + 4],
        None => command,
    }
}

fn is_local_system(account: &str) -> bool {
    ["localsystem", r".\localsystem", r"nt authority\system"]
        .iter()
        .any(|name| account.trim().eq_ignore_ascii_case(name))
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
    if identity.pid != identity.service_pid {
        return Err(PipeServerError::NotTheService {
            pid: identity.pid,
            service_pid: identity.service_pid,
        });
    }
    if !is_local_system(&identity.service_account) {
        return Err(PipeServerError::NotLocalSystem(
            identity.service_account.clone(),
        ));
    }
    let actual = normalize_windows_path(service_image(&identity.service_command));
    let expected = normalize_windows_path(expected_image);
    if actual.is_empty() || actual != expected || actual.starts_with("\\\\") {
        return Err(PipeServerError::WrongImage(
            identity.service_command.clone(),
        ));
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
            service_pid: 1234,
            service_account: "LocalSystem".to_owned(),
            service_command: format!("\"{INSTALLED}\""),
        }
    }

    #[test]
    fn genuine_service_is_accepted() {
        assert_eq!(verify_pipe_server(&genuine(), INSTALLED), Ok(()));
        for command in [
            INSTALLED,
            r"C:\Program Files\XGuard\xguard-service.exe --log-level debug",
            r#""C:\Program Files\XGuard\xguard-service.exe" --log-level debug"#,
            r"\\?\c:\program files\xguard\XGUARD-SERVICE.EXE",
        ] {
            let mut id = genuine();
            id.service_command = command.to_owned();
            assert_eq!(verify_pipe_server(&id, INSTALLED), Ok(()), "{command}");
        }
        for account in ["localsystem", r".\LocalSystem", r"NT AUTHORITY\SYSTEM"] {
            let mut id = genuine();
            id.service_account = account.to_owned();
            assert_eq!(verify_pipe_server(&id, INSTALLED), Ok(()), "{account}");
        }
    }

    /// Attack: another user squats the pipe (or creates an extra instance) from their own
    /// process, in their session or in session 0, while the service runs or is stopped.
    #[test]
    fn squatted_pipe_servers_are_rejected() {
        let mut other_session = genuine();
        other_session.pid = 999;
        other_session.session_id = 2;
        assert_eq!(
            verify_pipe_server(&other_session, INSTALLED),
            Err(PipeServerError::NotSessionZero(2))
        );

        for service_pid in [1234, 0] {
            let mut session_zero = genuine();
            session_zero.pid = 999;
            session_zero.service_pid = service_pid;
            assert_eq!(
                verify_pipe_server(&session_zero, INSTALLED),
                Err(PipeServerError::NotTheService {
                    pid: 999,
                    service_pid
                })
            );
        }

        for account in [r".\mallory", r"NT AUTHORITY\NetworkService", ""] {
            let mut id = genuine();
            id.service_account = account.to_owned();
            assert_eq!(
                verify_pipe_server(&id, INSTALLED),
                Err(PipeServerError::NotLocalSystem(account.to_owned()))
            );
        }

        for command in [
            r"C:\Users\Public\xguard-service.exe",
            r#""C:\Users\Public\evil.exe" "C:\Program Files\XGuard\xguard-service.exe""#,
            r"C:\Windows\System32\svchost.exe -k netsvcs",
            r"\\attacker\share\xguard-service.exe",
            r#""""#,
            "",
        ] {
            let mut id = genuine();
            id.service_command = command.to_owned();
            assert!(
                matches!(
                    verify_pipe_server(&id, INSTALLED),
                    Err(PipeServerError::WrongImage(_))
                ),
                "accepted {command:?}"
            );
        }

        for pid in [0, 4] {
            let mut id = genuine();
            id.pid = pid;
            id.service_pid = pid;
            assert_eq!(
                verify_pipe_server(&id, INSTALLED),
                Err(PipeServerError::InvalidPid)
            );
        }
    }

    /// Regression (2.4.0): the app asked for `GENERIC_WRITE`, which contains the right to create
    /// pipe instances, so every open by a non-administrator was refused.
    #[test]
    fn client_access_can_read_and_write_but_not_create_instances() {
        const FILE_GENERIC_READ: u32 = 0x0012_0089;
        const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
        const FILE_CREATE_PIPE_INSTANCE: u32 = 0x4;
        assert_eq!(
            PIPE_CLIENT_ACCESS,
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE) & !FILE_CREATE_PIPE_INSTANCE
        );
    }
}
