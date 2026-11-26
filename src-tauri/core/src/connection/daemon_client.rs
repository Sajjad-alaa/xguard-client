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
    Foundation::{LocalFree, ERROR_PIPE_BUSY, HANDLE},
    Security::{
        Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT},
        CreateWellKnownSid, EqualSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE,
    },
};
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

    let is_well_known = |kind: i32| -> bool {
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
        unsafe { EqualSid(owner_sid, sid.as_mut_ptr().cast()) != 0 }
    };

    if is_well_known(WinLocalSystemSid) || is_well_known(WinBuiltinAdministratorsSid) {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "named pipe is not owned by SYSTEM or Administrators",
        ))
    }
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
            verify_pipe_owner(client.as_raw_handle() as HANDLE).map_err(|err| {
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
