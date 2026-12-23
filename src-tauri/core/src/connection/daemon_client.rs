use std::sync::LazyLock;

use hyper_util::rt::TokioIo;
#[cfg(windows)]
use std::os::windows::io::{AsRawHandle, RawHandle};
#[cfg(windows)]
use tokio::net::windows::named_pipe::NamedPipeClient;
#[cfg(unix)]
use tokio::net::UnixStream;
use tonic::transport::channel::{Channel, Endpoint};
#[cfg(unix)]
use tonic::transport::Uri;
use tower::service_fn;
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{LocalFree, ERROR_PIPE_BUSY, HANDLE, INVALID_HANDLE_VALUE},
    Security::{
        Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT},
        CreateWellKnownSid, EqualSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    },
    System::{
        Pipes::{GetNamedPipeServerProcessId, GetNamedPipeServerSessionId},
        Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
            QueryServiceStatusEx, QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT,
            SC_STATUS_PROCESS_INFO, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
            SERVICE_STATUS_PROCESS,
        },
    },
};

#[cfg(windows)]
use super::pipe_server::{verify_pipe_server, PipeServerIdentity, PIPE_CLIENT_ACCESS};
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
/// Service name from `resources-windows/fragments/service.wxs`.
#[cfg(windows)]
const SERVICE_NAME: &str = "XGuardService";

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
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

/// Opens the service's pipe with exactly the rights its DACL grants to interactive users.
/// (Tokio's `ClientOptions` can only ask for `GENERIC_WRITE`, see [`PIPE_CLIENT_ACCESS`].)
#[cfg(windows)]
fn open_pipe() -> std::io::Result<NamedPipeClient> {
    let name = wide(PIPE_NAME);
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            PIPE_CLIENT_ACCESS,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            // The server may identify the app but not act as it.
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    unsafe { NamedPipeClient::from_raw_handle(handle as RawHandle) }
}

#[cfg(windows)]
struct ServiceHandle(SC_HANDLE);

#[cfg(windows)]
impl Drop for ServiceHandle {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

/// Reads a string that Windows placed inside `buf` (null-terminated UTF-16).
#[cfg(windows)]
fn wide_in_buffer(ptr: *const u16, buf: &[u64]) -> String {
    let start = buf.as_ptr() as usize;
    let end = start + std::mem::size_of_val(buf);
    let addr = ptr as usize;
    if addr < start || addr >= end {
        return String::new();
    }
    let units = unsafe { std::slice::from_raw_parts(ptr, (end - addr) / 2) };
    let len = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..len])
}

/// The running service's process id, account and command line, from the Service Control Manager.
/// Interactive users may query both by default; opening the SYSTEM process needs elevation.
#[cfg(windows)]
fn query_service() -> std::io::Result<(u32, String, String)> {
    let failed = |what: &str| {
        let err = std::io::Error::last_os_error();
        std::io::Error::new(err.kind(), format!("failed to {what}: {err}"))
    };
    let manager = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return Err(failed("open the service manager"));
    }
    let manager = ServiceHandle(manager);
    let name = wide(SERVICE_NAME);
    let service = unsafe {
        OpenServiceW(
            manager.0,
            name.as_ptr(),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        )
    };
    if service.is_null() {
        return Err(failed("open the XGuard service"));
    }
    let service = ServiceHandle(service);

    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0u32;
    if unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&raw mut status).cast(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(failed("query the XGuard service status"));
    }

    // 8 KiB is the documented maximum of QueryServiceConfigW. u64 storage keeps it aligned.
    let mut buf = vec![0u64; 1024];
    if unsafe {
        QueryServiceConfigW(
            service.0,
            buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(),
            8192,
            &mut needed,
        )
    } == 0
    {
        return Err(failed("query the XGuard service configuration"));
    }
    let config = unsafe { &*buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
    Ok((
        status.dwProcessId,
        wide_in_buffer(config.lpServiceStartName, &buf),
        wide_in_buffer(config.lpBinaryPathName, &buf),
    ))
}

/// Reads the pipe server's process id and session, and what the installed service is.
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
    let (service_pid, service_account, service_command) = query_service()?;
    Ok(PipeServerIdentity {
        pid,
        session_id,
        service_pid,
        service_account,
        service_command,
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

/// The pipe must be owned by SYSTEM or Administrators and served by the process that Windows runs
/// for the installed service, as LocalSystem in session 0.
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
                match open_pipe() {
                    Ok(client) => break client,
                    Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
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
