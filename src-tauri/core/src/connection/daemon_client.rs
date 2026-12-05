use std::sync::LazyLock;

use hyper_util::rt::TokioIo;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
#[cfg(windows)]
use tokio::net::windows::named_pipe::ClientOptions;
#[cfg(unix)]
use tokio::net::UnixStream;
use tonic::transport::channel::{Channel, Endpoint};
#[cfg(unix)]
use tonic::transport::Uri;
use tower::service_fn;
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{CloseHandle, LocalFree, ERROR_PIPE_BUSY, HANDLE, INVALID_HANDLE_VALUE},
    Security::{
        Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT},
        CreateWellKnownSid, EqualSid, GetTokenInformation, TokenUser, WinBuiltinAdministratorsSid,
        WinLocalSystemSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER,
    },
    System::{
        Pipes::{GetNamedPipeServerProcessId, GetNamedPipeServerSessionId},
        Threading::{
            OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
            PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

#[cfg(windows)]
use super::pipe_server::{verify_pipe_server, PipeServerIdentity};
use xguard_client_proto::xguard::client::v1::desktop_daemon_service_client::DesktopDaemonServiceClient;

#[cfg(unix)]
const DAEMON_SOCKET_PATH: &str = "/var/run/xguard.socket";

/// Returns the daemon socket path.  In test/debug builds the
/// `XGUARD_DAEMON_SOCKET` environment variable can override the default
/// (useful for integration tests).  In release builds the override is
/// disabled to prevent an undocumented channel-redirection surface.
#[cfg(unix)]
#[must_use]
pub fn daemon_socket_path() -> String {
    #[cfg(any(test, debug_assertions))]
    if let Ok(path) = std::env::var("XGUARD_DAEMON_SOCKET") {
        return path;
    }
    DAEMON_SOCKET_PATH.to_string()
}
#[cfg(windows)]
const PIPE_NAME: &str = r"\\.\pipe\xguard_daemon";

#[cfg(windows)]
fn verify_pipe_owner(handle: HANDLE) -> std::io::Result<()> {
    let mut owner_sid: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner_sid,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut sd,
        )
    };
    struct SdGuard(PSECURITY_DESCRIPTOR);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }
    let _sd_guard = SdGuard(sd);
    if rc != 0 || owner_sid.is_null() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "failed to query named pipe owner SID",
        ));
    }

    let is_well_known = |kind: i32| sid_is_well_known(owner_sid, kind);

    if is_well_known(WinLocalSystemSid) || is_well_known(WinBuiltinAdministratorsSid) {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "named pipe is not owned by SYSTEM or Administrators",
        ))
    }
}

#[cfg(windows)]
struct OwnedHandle(HANDLE);

#[cfg(windows)]
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Reads the pipe server's process id, session, token user and image path.
#[cfg(windows)]
fn query_pipe_server(pipe: HANDLE) -> std::io::Result<PipeServerIdentity> {
    let denied = |msg: &str| std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg);
    let mut pid = 0u32;
    if unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) } == 0 {
        return Err(denied("failed to query the named pipe server process"));
    }
    let mut session_id = u32::MAX;
    if unsafe { GetNamedPipeServerSessionId(pipe, &mut session_id) } == 0 {
        return Err(denied("failed to query the named pipe server session"));
    }
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() || process == INVALID_HANDLE_VALUE {
        return Err(denied("failed to open the named pipe server process"));
    }
    let process = OwnedHandle(process);

    let mut image = vec![0u16; 1024];
    let mut len = u32::try_from(image.len()).unwrap_or(1024);
    if unsafe {
        QueryFullProcessImageNameW(process.0, PROCESS_NAME_WIN32, image.as_mut_ptr(), &mut len)
    } == 0
    {
        return Err(denied("failed to query the named pipe server image"));
    }
    image.truncate(len as usize);
    let image_path = String::from_utf16_lossy(&image);

    let mut token: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
        return Err(denied("failed to open the named pipe server token"));
    }
    let token = OwnedHandle(token);
    let mut needed = 0u32;
    unsafe { GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
    if needed == 0 || needed > 4096 {
        return Err(denied("failed to query the named pipe server token"));
    }
    // u64 storage keeps TOKEN_USER (pointer-aligned) correctly aligned.
    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(denied("failed to query the named pipe server token"));
    }
    let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
    let token_is_local_system = sid_is_well_known(user.User.Sid, WinLocalSystemSid);
    Ok(PipeServerIdentity {
        pid,
        session_id,
        token_is_local_system,
        image_path,
    })
}

#[cfg(windows)]
fn sid_is_well_known(sid_to_check: PSID, kind: i32) -> bool {
    let mut sid = [0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut len = u32::try_from(sid.len()).unwrap_or(68);
    if unsafe {
        CreateWellKnownSid(
            kind,
            std::ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut len,
        )
    } == 0
    {
        return false;
    }
    unsafe { EqualSid(sid_to_check, sid.as_mut_ptr().cast()) != 0 }
}

/// The installed service binary: `xguard-service.exe` next to the app.
#[cfg(windows)]
fn expected_service_image() -> std::io::Result<String> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "app has no install folder")
    })?;
    Ok(dir
        .join("xguard-service.exe")
        .to_string_lossy()
        .into_owned())
}

/// The pipe must be owned by SYSTEM or Administrators and served by the installed service
/// running as LocalSystem in session 0.
#[cfg(windows)]
fn verify_pipe_server_process(pipe: HANDLE) -> std::io::Result<()> {
    verify_pipe_owner(pipe)?;
    let identity = query_pipe_server(pipe)?;
    verify_pipe_server(&identity, &expected_service_image()?)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::PermissionDenied, err.to_string()))
}

fn build_daemon_client() -> DesktopDaemonServiceClient<Channel> {
    debug!("Setting up gRPC client");
    let endpoint = Endpoint::from_static("http://localhost");
    let channel;
    #[cfg(unix)]
    {
        channel = endpoint.connect_with_connector_lazy(service_fn(|_: Uri| async {
            let stream = match UnixStream::connect(daemon_socket_path()).await {
                Ok(stream) => stream,
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                    error!(
                        "Permission denied for UNIX domain socket; please refer to \
                            https://docs.xguard.local/support-1/troubleshooting#\
                            unix-socket-permission-errors-when-desktop-client-attempts-to-connect-\
                            to-vpn-on-linux-machines"
                    );
                    return Err(err);
                }
                Err(err) => {
                    error!("Problem connecting to UNIX domain socket: {err}");
                    return Err(err);
                }
            };
            info!("Created unix gRPC client");
            Ok::<_, std::io::Error>(TokioIo::new(stream))
        }));
    };
    #[cfg(windows)]
    {
        channel = endpoint.connect_with_connector_lazy(service_fn(|_| async {
            let client = loop {
                match ClientOptions::new().open(PIPE_NAME) {
                    Ok(client) => break client,
                    Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => (),
                    Err(err) => {
                        error!("Problem connecting to named pipe: {err}");
                        return Err(err);
                    }
                }
            };
            verify_pipe_server_process(client.as_raw_handle() as HANDLE).map_err(|err| {
                error!("Refused connection to untrusted daemon named pipe: {err}");
                err
            })?;
            info!("Created windows gRPC client");
            Ok::<_, std::io::Error>(TokioIo::new(client))
        }));
    }
    DesktopDaemonServiceClient::new(channel)
}

pub static DAEMON_CLIENT: LazyLock<DesktopDaemonServiceClient<Channel>> =
    LazyLock::new(build_daemon_client);

/// Returns a client handle for the background service. When a debug/test process sets
/// `XGUARD_DAEMON_SOCKET`, builds a fresh channel on the caller's current Tokio runtime so
/// independent `#[sqlx::test]` runtimes do not outlive a process-global worker task.
#[must_use]
pub fn daemon_client() -> DesktopDaemonServiceClient<Channel> {
    #[cfg(all(unix, any(test, debug_assertions)))]
    if std::env::var_os("XGUARD_DAEMON_SOCKET").is_some() {
        return build_daemon_client();
    }
    DAEMON_CLIENT.clone()
}
