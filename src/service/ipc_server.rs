//! Local Windows Named Pipe IPC server (`PIPE_REJECT_REMOTE_CLIENTS` + SDDL ACL +
//! client token elevation verification) and Win32 `DnsQuery_W` TTL resolver.
use bbr3_edge_relay::control::{
    control_plane::{ClientAuthContext, ControlPlane},
    dns_tracker::{DnsRecordSet, DnsResolverPort},
    hardware_advisor::HardwareInventory,
};
#[cfg(test)]
use bbr3_ipc::error::IpcError;
use bbr3_ipc::protocol::{
    IPC_PROTOCOL_VERSION, IpcEnvelope, IpcRequest, IpcResponse, decode_frame, encode_frame,
};
use std::{
    collections::BTreeSet,
    ffi::c_void,
    io::{self, Read, Write},
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr::null_mut,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::Acquire},
    },
    thread,
    time::Duration,
};
use windows::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_BROKEN_PIPE, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
            WIN32_ERROR,
        },
        NetworkManagement::Dns::{
            DNS_FREE_TYPE, DNS_QUERY_STANDARD, DNS_RECORDA, DNS_TYPE, DNS_TYPE_A, DNS_TYPE_AAAA,
            DnsFree, DnsQuery_W,
        },
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ELEVATION,
            TOKEN_QUERY, TokenElevation,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_GENERIC_READ,
            FILE_GENERIC_WRITE, FILE_SHARE_NONE, FlushFileBuffers, OPEN_EXISTING,
            PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
        },
        System::{
            Pipes::{
                ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe,
                GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
            },
            Threading::{
                GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
            },
        },
    },
    core::PCWSTR,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    System::{
        ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX},
    },
};

/// LocalSystem (SY), Built-in Administrators (BA), and Local Interactive Users (IU) only.
/// Combined with `PIPE_REJECT_REMOTE_CLIENTS`, no network or anonymous client can connect.
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Win32 `DnsQuery_W` resolver that returns authentic DNS RR `dwTtl` values for A & AAAA records.
#[derive(Clone, Copy, Debug, Default)]
pub struct Win32DnsResolver;

impl DnsResolverPort for Win32DnsResolver {
    fn resolve_domain(&self, domain: &str) -> Result<DnsRecordSet, String> {
        let mut ips = BTreeSet::new();
        let mut min_ttl: Option<u32> = None;
        let mut last_err: Option<u32> = None;

        for qtype in [DNS_TYPE_A, DNS_TYPE_AAAA] {
            let name_w = wide(domain);
            let mut head: *mut DNS_RECORDA = null_mut();
            // SAFETY: `name_w` is NUL-terminated UTF-16; `head` receives an OS-allocated linked list
            // freed unconditionally with `DnsFree(..., DnsFreeRecordList)` when non-null.
            let status = unsafe {
                DnsQuery_W(
                    PCWSTR(name_w.as_ptr()),
                    qtype,
                    DNS_QUERY_STANDARD,
                    None,
                    &raw mut head,
                    None,
                )
            };
            if status != WIN32_ERROR(0) {
                last_err = Some(status.0);
                continue;
            }
            let mut cur = head;
            while !cur.is_null() {
                // SAFETY: `cur` is a valid node in the linked list returned by `DnsQuery_W`.
                let rec = unsafe { &*cur };
                let ttl = rec.dwTtl;
                let rec_type = DNS_TYPE(rec.wType);
                if rec_type == DNS_TYPE_A {
                    // SAFETY: `wType == DNS_TYPE_A` guarantees `Data.A` is active.
                    let raw = unsafe { rec.Data.A.IpAddress };
                    ips.insert(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())));
                    min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
                } else if rec_type == DNS_TYPE_AAAA {
                    // SAFETY: `wType == DNS_TYPE_AAAA` guarantees `Data.AAAA` is active.
                    let raw = unsafe { rec.Data.AAAA.Ip6Address.IP6Byte };
                    ips.insert(IpAddr::V6(Ipv6Addr::from(raw)));
                    min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
                }
                cur = rec.pNext;
            }
            if !head.is_null() {
                // SAFETY: `head` was allocated by `DnsQuery_W` and is freed exactly once.
                unsafe { DnsFree(Some(head.cast::<c_void>()), DNS_FREE_TYPE(1)) };
            }
        }

        if ips.is_empty() {
            return Err(match last_err {
                Some(code) => format!("DnsQuery_W failed with Win32 DNS status {code}"),
                None => "DNS returned no A/AAAA records".into(),
            });
        }

        Ok(DnsRecordSet {
            ips: ips.into_iter().collect(),
            min_ttl_secs: min_ttl.unwrap_or(60),
        })
    }
}

/// Query real host physical RAM in MiB via `GlobalMemoryStatusEx`.
#[must_use]
pub fn query_total_memory_mib() -> u64 {
    let mut status = MEMORYSTATUSEX {
        dwLength: u32::try_from(size_of::<MEMORYSTATUSEX>()).unwrap_or(0),
        ..Default::default()
    };
    // SAFETY: `status.dwLength` is initialized to `size_of::<MEMORYSTATUSEX>()`.
    let ok = unsafe { GlobalMemoryStatusEx(&raw mut status) };
    if ok == 0 {
        return 8_192;
    }
    status.ullTotalPhys / (1024 * 1024)
}

/// Query current process working set in bytes via `K32GetProcessMemoryInfo`.
#[must_use]
pub fn current_working_set_bytes() -> Option<u64> {
    let mut pmc = PROCESS_MEMORY_COUNTERS {
        cb: u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS>()).unwrap_or(0),
        ..Default::default()
    };
    // SAFETY: `GetCurrentProcess()` pseudo-handle is valid for the current process; `pmc.cb` is initialized.
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess().0 as _, &raw mut pmc, pmc.cb) };
    (ok != 0).then_some(pmc.WorkingSetSize as u64)
}

/// Discover real host hardware inventory for `HardwareAdvisor`.
#[must_use]
pub fn detect_hardware_inventory(xdp_available: bool) -> HardwareInventory {
    match bbr3_edge_relay::interceptor::discover() {
        Ok(topo) => {
            let max_nic_speed_bps = topo
                .nics
                .iter()
                .filter(|n| n.hardware && n.up)
                .map(|n| n.transmit_link_speed_bps)
                .max()
                .unwrap_or(1_000_000_000);
            HardwareInventory {
                physical_cores: topo.cores.len().max(1),
                logical_processors: topo.total_logical_cpus().max(1),
                numa_nodes: topo.numa_nodes.len().max(1),
                total_memory_mib: query_total_memory_mib(),
                max_nic_speed_bps,
                xdp_available,
            }
        }
        Err(_) => HardwareInventory {
            physical_cores: 4,
            logical_processors: 8,
            numa_nodes: 1,
            total_memory_mib: query_total_memory_mib(),
            max_nic_speed_bps: 1_000_000_000,
            xdp_available,
        },
    }
}

struct OwnedHandle(HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0.0 != 0 {
            // SAFETY: handle is owned exclusively by this wrapper and closed once.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

struct PipeStream(HANDLE);

impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut read = 0u32;
        // SAFETY: `self.0` is an open named pipe handle; `buf` is valid writable memory of `len` bytes.
        let ok = unsafe {
            ReadFile(
                self.0,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                len,
                Some(&raw mut read),
                None,
            )
        };
        if ok.as_bool() {
            Ok(read as usize)
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_BROKEN_PIPE.0.cast_signed()) {
                Ok(0)
            } else {
                Err(err)
            }
        }
    }
}

impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut written = 0u32;
        // SAFETY: `self.0` is an open named pipe handle; `buf` is valid readable memory.
        let ok = unsafe { WriteFile(self.0, Some(buf), Some(&raw mut written), None) };
        if ok.as_bool() {
            Ok(written as usize)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        // SAFETY: `self.0` is an open named pipe handle.
        let ok = unsafe { FlushFileBuffers(self.0) };
        if ok.as_bool() {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

struct OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR);
impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            let _ = unsafe { LocalFree(self.0.0) };
        }
    }
}

fn create_pipe_instance(pipe_name: &str, first_instance: bool) -> io::Result<OwnedHandle> {
    let sddl_w = wide(PIPE_SDDL);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl_w` is NUL-terminated UTF-16; `sd` receives an OS-allocated descriptor freed by RAII.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_w.as_ptr()),
            SDDL_REVISION_1,
            &raw mut sd,
            None,
        )
    };
    if !ok.as_bool() {
        return Err(io::Error::last_os_error());
    }
    let _sd_guard = OwnedSecurityDescriptor(sd);
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    let name_w = wide(pipe_name);
    let open_mode = if first_instance {
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        PIPE_ACCESS_DUPLEX
    };
    // SAFETY: `name_w` and `sa` are valid for the duration of `CreateNamedPipeW`.
    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(name_w.as_ptr()),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            65_536,
            65_536,
            1_000,
            Some(&raw const sa),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedHandle(handle))
}

fn inspect_client_auth(pipe: HANDLE, session_token: Option<String>) -> ClientAuthContext {
    let mut pid = 0u32;
    // SAFETY: `pipe` is a connected server-side named pipe handle.
    let pid_ok = unsafe { GetNamedPipeClientProcessId(pipe, &raw mut pid) }.as_bool();
    let is_elevated = if pid_ok && pid != 0 {
        is_pid_elevated(pid)
    } else {
        false
    };
    ClientAuthContext {
        pid,
        actor_name: format!("local-pid-{pid}"),
        is_elevated,
        session_token,
    }
}

fn is_pid_elevated(pid: u32) -> bool {
    // SAFETY: `OpenProcess` opens a read-only handle for token query; closed by `OwnedHandle`.
    let Ok(proc_handle) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) })
    else {
        return false;
    };
    let _proc_guard = OwnedHandle(proc_handle);
    let mut token = HANDLE::default();
    // SAFETY: `proc_handle` is valid; `token` is closed by `OwnedHandle`.
    if !unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &raw mut token) }.as_bool() {
        return false;
    }
    let _tok_guard = OwnedHandle(token);
    let mut elevation = TOKEN_ELEVATION::default();
    let mut ret_len = 0u32;
    // SAFETY: `elevation` buffer size matches `size_of::<TOKEN_ELEVATION>()`.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&raw mut elevation).cast::<c_void>()),
            u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or(0),
            &raw mut ret_len,
        )
    };
    ok.as_bool() && elevation.TokenIsElevated != 0
}

/// Start the local Named Pipe IPC listener thread on `pipe_name`.
///
/// # Errors
/// Returns an I/O error if the initial pipe instance or listener thread cannot be created.
pub fn spawn_named_pipe_server<R: DnsResolverPort + 'static>(
    pipe_name: String,
    control: Arc<Mutex<ControlPlane<R>>>,
    stop: Arc<AtomicBool>,
) -> io::Result<thread::JoinHandle<()>> {
    let first = create_pipe_instance(&pipe_name, true)?;
    thread::Builder::new()
        .name("bbr3-ipc-pipe".into())
        .spawn(move || {
            let mut next_pipe = Some(first);
            while !stop.load(Acquire) {
                let pipe = match next_pipe.take() {
                    Some(p) => p,
                    None => match create_pipe_instance(&pipe_name, false) {
                        Ok(p) => p,
                        Err(_) => {
                            thread::sleep(Duration::from_millis(100));
                            continue;
                        }
                    },
                };
                // SAFETY: `pipe.0` is an open server-side named pipe handle.
                let connected = unsafe { ConnectNamedPipe(pipe.0, None) };
                let ok = connected.as_bool()
                    || io::Error::last_os_error().raw_os_error()
                        == Some(ERROR_PIPE_CONNECTED.0.cast_signed());
                if !ok {
                    continue;
                }
                if stop.load(Acquire) {
                    // SAFETY: `pipe.0` is connected; disconnect before closing on shutdown.
                    let _ = unsafe { DisconnectNamedPipe(pipe.0) };
                    break;
                }
                let ctrl = Arc::clone(&control);
                let _ = thread::Builder::new()
                    .name("bbr3-ipc-conn".into())
                    .spawn(move || {
                        serve_pipe_client(&pipe, &ctrl);
                        // SAFETY: `pipe.0` is owned by this thread until drop.
                        let _ = unsafe { DisconnectNamedPipe(pipe.0) };
                    });
            }
        })
}

fn serve_pipe_client<R: DnsResolverPort>(
    pipe: &OwnedHandle,
    control: &Arc<Mutex<ControlPlane<R>>>,
) {
    let mut stream = PipeStream(pipe.0);
    while let Ok(envelope) = decode_frame::<IpcRequest>(&mut stream) {
        let auth = inspect_client_auth(pipe.0, envelope.session_token);
        let response = control.lock().map_or_else(
            |_| IpcResponse::Error {
                code: "INTERNAL_LOCK".into(),
                message: "control plane lock poisoned".into(),
                field: None,
            },
            |mut cp| cp.handle_request(&auth, envelope.payload),
        );
        let reply = IpcEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: envelope.request_id,
            session_token: None,
            payload: response,
        };
        let Ok(bytes) = encode_frame(&reply) else {
            break;
        };
        if stream.write_all(&bytes).is_err() || stream.flush().is_err() {
            break;
        }
    }
}

/// Synchronous Named Pipe client call (also used for shutdown wake and integration tests).
///
/// # Errors
/// Returns `IpcError` if the pipe cannot be opened or framing/I/O fails.
#[cfg(test)]
pub fn call_named_pipe(
    pipe_name: &str,
    envelope: &IpcEnvelope<IpcRequest>,
) -> Result<IpcEnvelope<IpcResponse>, IpcError> {
    let name_w = wide(pipe_name);
    // SAFETY: `name_w` is NUL-terminated UTF-16.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(name_w.as_ptr()),
            FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(|e| IpcError::Io(e.to_string()))?;
    let owned = OwnedHandle(handle);
    let mut stream = PipeStream(owned.0);
    let encoded = encode_frame(envelope)?;
    stream
        .write_all(&encoded)
        .map_err(|e| IpcError::Io(e.to_string()))?;
    stream.flush().map_err(|e| IpcError::Io(e.to_string()))?;
    decode_frame(&mut stream)
}

/// Wake a blocking `ConnectNamedPipe` call cleanly during service shutdown.
pub fn wake_pipe_listener(pipe_name: &str) {
    let name_w = wide(pipe_name);
    // SAFETY: `name_w` is NUL-terminated UTF-16; handle is closed immediately.
    if let Ok(h) = unsafe {
        CreateFileW(
            PCWSTR(name_w.as_ptr()),
            FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    } {
        let _ = OwnedHandle(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbr3_edge_relay::{control::config_store::ConfigStore, telemetry::server::Metrics};
    use std::fs;
    use std::sync::atomic::Ordering::Release;

    struct DummyDns;
    impl DnsResolverPort for DummyDns {
        fn resolve_domain(&self, _domain: &str) -> Result<DnsRecordSet, String> {
            Ok(DnsRecordSet {
                ips: vec!["203.0.113.10".parse().expect("ip")],
                min_ttl_secs: 60,
            })
        }
    }

    #[test]
    fn real_windows_named_pipe_roundtrips_handshake_and_overview_snapshot() {
        let dir = std::env::temp_dir().join(format!("bbr3-pipe-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        let cfg = dir.join("config.toml");
        fs::write(&cfg, "rtt_gate_ms = 55\n").expect("write cfg");

        let store = ConfigStore::open(&cfg, dir.join("profiles")).expect("store");
        let hw = detect_hardware_inventory(false);
        let cp = Arc::new(Mutex::new(ControlPlane::new(
            store,
            DummyDns,
            Arc::new(Metrics::default()),
            hw,
        )));
        let stop = Arc::new(AtomicBool::new(false));
        let pipe = format!(r"\\.\pipe\Bbr3EdgeRelay.Test.{}", std::process::id());
        let server = spawn_named_pipe_server(pipe.clone(), Arc::clone(&cp), Arc::clone(&stop))
            .expect("pipe");

        let req = IpcEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: 7,
            session_token: None,
            payload: IpcRequest::Handshake {
                client_version: "0.1.1".into(),
            },
        };
        let reply = call_named_pipe(&pipe, &req).expect("handshake reply");
        assert_eq!(reply.request_id, 7);
        assert!(matches!(
            reply.payload,
            IpcResponse::HandshakeOk {
                protocol_version: IPC_PROTOCOL_VERSION,
                ..
            }
        ));

        let ov_req = IpcEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: 8,
            session_token: None,
            payload: IpcRequest::GetOverviewSnapshot,
        };
        let ov_reply = call_named_pipe(&pipe, &ov_req).expect("overview reply");
        assert!(matches!(ov_reply.payload, IpcResponse::Overview(_)));

        stop.store(true, Release);
        wake_pipe_listener(&pipe);
        server.join().expect("server join");
        let _ = fs::remove_dir_all(&dir);
    }
}
