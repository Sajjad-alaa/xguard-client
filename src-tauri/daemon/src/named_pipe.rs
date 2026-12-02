use std::{
    os::windows::io::{AsRawHandle, RawHandle},
    pin::Pin,
    task::{Context, Poll},
};

use async_stream::stream;
use futures_core::stream::Stream;
use tokio::{
    io::{self, AsyncRead, AsyncWrite},
    net::windows::named_pipe::NamedPipeServer,
};
use tonic::transport::server::Connected;
use tracing::{debug, error, info, warn};
use windows_sys::Win32::{
    Foundation::{CloseHandle, LocalFree, HANDLE, INVALID_HANDLE_VALUE},
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SDDL_REVISION_1,
        },
        CreateWellKnownSid, EqualSid, GetTokenInformation, TokenElevation, TokenGroups, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalSystemSid, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        SECURITY_MAX_SID_SIZE, TOKEN_ELEVATION, TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER,
    },
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    },
    System::{
        Pipes::{
            CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
        },
        RemoteDesktop::{ProcessIdToSessionId, WTSGetActiveConsoleSessionId},
        Threading::{
            OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
            PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

// Named-pipe name used for IPC between xguard client and windows service.
pub(super) static PIPE_NAME: &str = r"\\.\pipe\xguard_daemon";

// The pipe's DACL: interactive users may read and write but never create an instance.
use crate::pipe_acl::SDDL;

/// Authenticated client metadata extracted from the Windows named pipe kernel object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WindowsPeerInfo {
    pub pid: u32,
    pub is_admin: bool,
    pub session_id: u32,
    /// The caller's user SID (`S-1-5-21-...`), recorded as the owner of what it creates.
    pub sid: String,
    /// The caller runs in the active console session.
    pub console: bool,
    /// The caller's executable (Win32 path).
    pub image_path: Option<String>,
}

/// Tonic-compatible wrapper around a Windows named pipe server handle.
pub(crate) struct TonicNamedPipeServer {
    inner: NamedPipeServer,
}

impl TonicNamedPipeServer {
    pub fn new(inner: NamedPipeServer) -> Self {
        Self { inner }
    }
}

impl Connected for TonicNamedPipeServer {
    type ConnectInfo = Option<WindowsPeerInfo>;

    fn connect_info(&self) -> Self::ConnectInfo {
        query_pipe_peer(self.inner.as_raw_handle() as HANDLE)
    }
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn well_known_sid(kind: i32) -> Option<Vec<u8>> {
    let mut sid = vec![0u8; SECURITY_MAX_SID_SIZE as usize];
    let mut len = u32::try_from(sid.len()).ok()?;
    let ok = unsafe {
        CreateWellKnownSid(
            kind,
            std::ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if ok == 0 {
        return None;
    }
    sid.truncate(len as usize);
    Some(sid)
}

fn token_is_elevated_admin(token: HANDLE) -> bool {
    const SE_GROUP_ENABLED: u32 = 0x0000_0004;

    if let Some(mut sys_sid) = well_known_sid(WinLocalSystemSid) {
        let mut needed = 0u32;
        unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
        if needed > 0 && needed <= 4096 {
            let mut buf = vec![0u8; needed as usize];
            if unsafe {
                GetTokenInformation(
                    token,
                    TokenUser,
                    buf.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                )
            } != 0
            {
                let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
                if unsafe { EqualSid(user.User.Sid, sys_sid.as_mut_ptr().cast()) != 0 } {
                    return true;
                }
            }
        }
    }

    let mut elevation = TOKEN_ELEVATION::default();
    let mut ret_len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elevation).cast(),
            u32::try_from(std::mem::size_of::<TOKEN_ELEVATION>()).unwrap_or(4),
            &mut ret_len,
        )
    };
    if ok == 0 || elevation.TokenIsElevated == 0 {
        return false;
    }

    let Some(mut admins_sid) = well_known_sid(WinBuiltinAdministratorsSid) else {
        return false;
    };
    let mut needed = 0u32;
    unsafe { GetTokenInformation(token, TokenGroups, std::ptr::null_mut(), 0, &mut needed) };
    if needed == 0 || needed > 65_536 {
        return false;
    }
    let mut buf = vec![0u8; needed as usize];
    if unsafe {
        GetTokenInformation(
            token,
            TokenGroups,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return false;
    }
    let groups = unsafe { &*buf.as_ptr().cast::<TOKEN_GROUPS>() };
    let slice =
        unsafe { std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize) };
    slice.iter().any(|group| {
        (group.Attributes & SE_GROUP_ENABLED) != 0
            && unsafe { EqualSid(group.Sid, admins_sid.as_mut_ptr().cast()) != 0 }
    })
}

/// The token user's SID as a string (`S-1-5-...`).
fn token_user_sid(token: HANDLE) -> Option<String> {
    let mut needed = 0u32;
    unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
    if needed == 0 || needed > 4096 {
        return None;
    }
    // u64 storage keeps TOKEN_USER (pointer-aligned) correctly aligned.
    let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return None;
    }
    let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
    let mut wide: *mut u16 = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut wide) } == 0 || wide.is_null() {
        return None;
    }
    let len = (0..256)
        .take_while(|&i| unsafe { *wide.add(i) } != 0)
        .count();
    let sid = String::from_utf16(unsafe { std::slice::from_raw_parts(wide, len) }).ok();
    unsafe {
        LocalFree(wide.cast());
    }
    sid.filter(|sid| sid.starts_with("S-1-"))
}

/// The process's executable (Win32 path).
fn process_image(process: HANDLE) -> Option<String> {
    let mut image = vec![0u16; 1024];
    let mut len = u32::try_from(image.len()).ok()?;
    if unsafe {
        QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, image.as_mut_ptr(), &mut len)
    } == 0
    {
        return None;
    }
    image.truncate(len as usize);
    String::from_utf16(&image).ok()
}

fn query_pipe_peer(pipe: HANDLE) -> Option<WindowsPeerInfo> {
    let mut pid = 0u32;
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 || pid == 0 {
        warn!("Failed to query named pipe client PID");
        return None;
    }
    let mut session_id = 0u32;
    if unsafe { ProcessIdToSessionId(pid, &mut session_id) } == 0 {
        warn!("Failed to query named pipe client session ID for pid {pid}");
        return None;
    }
    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if proc_handle.is_null() || proc_handle == INVALID_HANDLE_VALUE {
        warn!("Failed to open named pipe client process {pid}");
        return None;
    }
    let _proc_guard = HandleGuard(proc_handle);

    let mut token: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token) } == 0 {
        warn!("Failed to open token for named pipe client process {pid}");
        return None;
    }
    let _token_guard = HandleGuard(token);

    let is_admin = token_is_elevated_admin(token);
    if !is_admin && session_id == 0 {
        warn!("Rejected unprivileged session-0 named pipe client pid {pid}");
        return None;
    }
    let Some(sid) = token_user_sid(token) else {
        warn!("Failed to read the user SID of named pipe client pid {pid}");
        return None;
    };
    // 0xFFFFFFFF: no console session attached (for example during a session switch).
    let console_session = unsafe { WTSGetActiveConsoleSessionId() };
    Some(WindowsPeerInfo {
        pid,
        is_admin,
        session_id,
        sid,
        console: console_session != u32::MAX && console_session == session_id,
        image_path: process_image(proc_handle),
    })
}

impl AsyncRead for TonicNamedPipeServer {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TonicNamedPipeServer {
    /// Delegate async write to the underlying pipe.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    /// Delegate flush to the underlying pipe.
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    /// Delegate shutdown to the underlying pipe.
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Convert `&str` to a null-terminated UTF-16 buffer suitable for Win32 APIs.
fn str_to_wide_null_terminated(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Create a secure Windows named pipe handle with appropriate ACL.
/// Uses `FILE_FLAG_OVERLAPPED` for Tokio compatibility and sets
/// `nMaxInstances = PIPE_UNLIMITED_INSTANCES` (255).
fn create_secure_pipe(first_instance: bool) -> Result<HANDLE, std::io::Error> {
    debug!("Creating secure named pipe {PIPE_NAME}");

    // Deny network logons; SYSTEM and Administrators full access; interactive users read and
    // write without FILE_CREATE_PIPE_INSTANCE.
    let sddl_wide = str_to_wide_null_terminated(SDDL);

    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();

    let result = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            (&raw mut descriptor).cast::<PSECURITY_DESCRIPTOR>(),
            std::ptr::null_mut(),
        )
    };
    if result == 0 {
        error!("Error calling ConvertStringSecurityDescriptorToSecurityDescriptorW");
        return Err(std::io::Error::last_os_error());
    }

    // Build SECURITY_ATTRIBUTES pointing to the security descriptor
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.cast(),
        bInheritHandle: 0,
    };

    let name_wide = str_to_wide_null_terminated(PIPE_NAME);

    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }

    let handle = unsafe {
        CreateNamedPipeW(
            name_wide.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            &raw const attributes,
        )
    };
    unsafe {
        // Free memory allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        LocalFree(descriptor);
    }

    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        error!("CreateNamedPipeW returned invalid handle: {handle:?}");
        return Err(std::io::Error::last_os_error());
    }

    info!("Created secure named pipe {PIPE_NAME}");
    Ok(handle)
}

/// Wrap a raw pipe `HANDLE` into a Tokio `NamedPipeServer`.
fn create_tokio_secure_pipe(first_instance: bool) -> Result<NamedPipeServer, std::io::Error> {
    debug!("Creating tokio secure pipe");
    let raw = create_secure_pipe(first_instance)?;
    let pipe = unsafe { NamedPipeServer::from_raw_handle(raw as RawHandle)? };

    info!("Created tokio secure pipe");
    Ok(pipe)
}

/// Produce a `Stream` of connected pipe servers for `tonic::transport::Server::serve_with_incoming`.
///
/// Each loop:
/// 1. Creates a fresh listening instance.
/// 2. Awaits a client connection (`connect().await`).
/// 3. Yields the connected `TonicNamedPipeServer`.
pub(crate) fn get_named_pipe_server_stream() -> impl Stream<Item = io::Result<TonicNamedPipeServer>>
{
    debug!("Creating named pipe server stream");
    let stream = stream! {
        let mut server;
        let mut first_instance = true;
        loop {
            server = create_tokio_secure_pipe(first_instance)?;
            first_instance = false;
            server.connect().await?;
            yield Ok(TonicNamedPipeServer::new(server));
        }
    };
    info!("Created named pipe server stream");
    stream
}
