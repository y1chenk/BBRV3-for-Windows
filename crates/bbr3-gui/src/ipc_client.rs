use crate::state::NavPage;
use bbr3_ipc::{
    error::IpcError,
    protocol::{
        FlowQueryFilter, IPC_PIPE_NAME, IPC_PROTOCOL_VERSION, IpcEnvelope, IpcRequest, IpcResponse,
        SevereAlertEvent, decode_frame, encode_frame,
    },
};
use std::{
    ffi::c_void,
    fs,
    io::{self, Read, Write},
    sync::{
        Arc,
        atomic::{
            AtomicBool, AtomicU64,
            Ordering::{Acquire, Relaxed, Release},
        },
        mpsc::{self, Receiver, Sender},
    },
    thread,
    time::Duration,
};
use windows::{
    Win32::{
        Foundation::{CloseHandle, ERROR_BROKEN_PIPE, HANDLE, HWND},
        Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
            FILE_SHARE_NONE, FlushFileBuffers, OPEN_EXISTING, ReadFile, WriteFile,
        },
        System::Threading::{GetExitCodeProcess, WaitForSingleObject},
        UI::{
            Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
            WindowsAndMessaging::{PostMessageW, SW_HIDE, WM_APP},
        },
    },
    core::PCWSTR,
};

pub const WM_IPC_EVENT: u32 = WM_APP + 10;

pub enum GuiCommand {
    SendRequest {
        req: IpcRequest,
        session_token: Option<String>,
    },
    PollActivePage {
        page: NavPage,
        flows_page: u32,
        logs_page: u32,
        log_level: Option<String>,
        need_config: bool,
    },
    RequestElevation,
    /// Install (if missing), apply any staged update, and start/restart the Windows service via UAC helper.
    EnsureServiceRunning {
        force_restart: bool,
    },
    SetHibernated(bool),
    Shutdown,
}

pub enum GuiEvent {
    Connected { is_elevated: bool },
    Disconnected(String),
    Response(Box<IpcResponse>),
    ElevationToken(Result<String, String>),
    ServiceAutoStart(Result<Option<String>, String>),
    SevereAlert(SevereAlertEvent),
}

pub struct IpcWorker {
    tx: Sender<GuiCommand>,
    rx: Receiver<GuiEvent>,
    hibernated: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl IpcWorker {
    /// # Errors
    /// Returns an I/O error if the background IPC thread cannot be spawned.
    pub fn spawn(hwnd: HWND) -> io::Result<Self> {
        let (cmd_tx, cmd_rx) = mpsc::channel::<GuiCommand>();
        let (ev_tx, ev_rx) = mpsc::channel::<GuiEvent>();
        let hibernated = Arc::new(AtomicBool::new(false));
        let hib_flag = Arc::clone(&hibernated);
        let hwnd_raw = hwnd.0;

        let join = thread::Builder::new()
            .name("bbr3-gui-ipc".into())
            .spawn(move || {
                let notify = || {
                    // SAFETY: `PostMessageW` safely queues a user-defined message to the UI window.
                    let _ = unsafe { PostMessageW(HWND(hwnd_raw), WM_IPC_EVENT, None, None) };
                };
                let next_id = AtomicU64::new(1);
                let mut last_alert_seq = 0u64;

                while let Ok(cmd) = cmd_rx.recv() {
                    match cmd {
                        GuiCommand::Shutdown => break,
                        GuiCommand::SetHibernated(h) => {
                            hib_flag.store(h, Release);
                        }
                        GuiCommand::RequestElevation => {
                            let res = run_uac_elevation_helper();
                            let _ = ev_tx.send(GuiEvent::ElevationToken(res));
                            notify();
                        }
                        GuiCommand::EnsureServiceRunning { force_restart } => {
                            let res = ensure_service_running(&next_id, force_restart);
                            let _ = ev_tx.send(GuiEvent::ServiceAutoStart(res));
                            notify();
                        }
                        GuiCommand::SendRequest { req, session_token } => {
                            let id = next_id.fetch_add(1, Relaxed);
                            match pipe_call(id, session_token, req) {
                                Ok(resp) => {
                                    let _ = ev_tx.send(GuiEvent::Response(Box::new(resp)));
                                }
                                Err(err) => {
                                    let _ = ev_tx.send(GuiEvent::Disconnected(err.to_string()));
                                }
                            }
                            notify();
                        }
                        GuiCommand::PollActivePage {
                            page,
                            flows_page,
                            logs_page,
                            log_level,
                            need_config,
                        } => {
                            if hib_flag.load(Acquire) {
                                continue;
                            }
                            let id = next_id.fetch_add(1, Relaxed);
                            match pipe_call(
                                id,
                                None,
                                IpcRequest::Handshake {
                                    client_version: env!("CARGO_PKG_VERSION").into(),
                                },
                            ) {
                                Ok(IpcResponse::HandshakeOk {
                                    is_elevated_client, ..
                                }) => {
                                    let _ = ev_tx.send(GuiEvent::Connected {
                                        is_elevated: is_elevated_client,
                                    });
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    let _ = ev_tx.send(GuiEvent::Disconnected(err.to_string()));
                                    notify();
                                    continue;
                                }
                            }

                            let mut batch = vec![IpcRequest::GetOverviewSnapshot];
                            if need_config && page != NavPage::Settings {
                                batch.push(IpcRequest::GetConfigDocument);
                            }
                            match page {
                                NavPage::Overview => {
                                    batch.push(IpcRequest::GetTimeseries { nic_index: None });
                                }
                                NavPage::Rules => {}
                                NavPage::Interfaces => {
                                    batch.push(IpcRequest::GetNicInventory { probe_xdp: false });
                                }
                                NavPage::Monitor => {
                                    batch.push(IpcRequest::GetTimeseries { nic_index: None });
                                    batch.push(IpcRequest::QueryFlows {
                                        page: flows_page,
                                        page_size: 50,
                                        filter: FlowQueryFilter {
                                            sort_by: "tx_bps".into(),
                                            descending: true,
                                            ..FlowQueryFilter::default()
                                        },
                                    });
                                }
                                NavPage::Settings => {
                                    batch.push(IpcRequest::GetConfigDocument);
                                    batch.push(IpcRequest::GetHardwareRecommendations);
                                    batch.push(IpcRequest::ListProfiles);
                                }
                                NavPage::Logs => {
                                    batch.push(IpcRequest::QueryLogs {
                                        page: logs_page,
                                        page_size: 50,
                                        level_filter: log_level,
                                        keyword: String::new(),
                                    });
                                }
                            }
                            batch.push(IpcRequest::PollSevereAlerts {
                                since_seq: last_alert_seq,
                            });

                            for req in batch {
                                let rid = next_id.fetch_add(1, Relaxed);
                                match pipe_call(rid, None, req) {
                                    Ok(IpcResponse::SevereAlerts { latest_seq, alerts }) => {
                                        last_alert_seq = latest_seq;
                                        for alert in alerts {
                                            let _ = ev_tx.send(GuiEvent::SevereAlert(alert));
                                        }
                                    }
                                    Ok(resp) => {
                                        let _ = ev_tx.send(GuiEvent::Response(Box::new(resp)));
                                    }
                                    Err(err) => {
                                        let _ = ev_tx.send(GuiEvent::Disconnected(err.to_string()));
                                        break;
                                    }
                                }
                            }
                            notify();
                        }
                    }
                }
            })?;

        Ok(Self {
            tx: cmd_tx,
            rx: ev_rx,
            hibernated,
            join: Some(join),
        })
    }

    pub fn send(&self, cmd: GuiCommand) {
        let _ = self.tx.send(cmd);
    }

    pub fn set_hibernated(&self, hibernated: bool) {
        self.hibernated.store(hibernated, Release);
        let _ = self.tx.send(GuiCommand::SetHibernated(hibernated));
    }

    pub fn drain_events(&self, mut on_event: impl FnMut(GuiEvent)) {
        while let Ok(ev) = self.rx.try_recv() {
            on_event(ev);
        }
    }
}

impl Drop for IpcWorker {
    fn drop(&mut self) {
        let _ = self.tx.send(GuiCommand::Shutdown);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

struct OwnedHandle(HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0.0 != 0 {
            // SAFETY: handle opened by `CreateFileW` or `ShellExecuteExW` and owned exclusively.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

struct PipeClientStream(HANDLE);

impl Read for PipeClientStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut n = 0u32;
        // SAFETY: `self.0` is an open pipe handle and `buf` is valid writable memory.
        let ok = unsafe {
            ReadFile(
                self.0,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                len,
                Some(&raw mut n),
                None,
            )
        };
        if ok.as_bool() {
            Ok(n as usize)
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

impl Write for PipeClientStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut n = 0u32;
        // SAFETY: `self.0` is an open pipe handle and `buf` is valid readable memory.
        let ok = unsafe { WriteFile(self.0, Some(buf), Some(&raw mut n), None) };
        if ok.as_bool() {
            Ok(n as usize)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        // SAFETY: `self.0` is an open pipe handle.
        let ok = unsafe { FlushFileBuffers(self.0) };
        if ok.as_bool() {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

fn pipe_call(
    request_id: u64,
    session_token: Option<String>,
    payload: IpcRequest,
) -> Result<IpcResponse, IpcError> {
    let wide: Vec<u16> = IPC_PIPE_NAME.encode_utf16().chain([0]).collect();
    // SAFETY: `wide` is NUL-terminated UTF-16.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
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
    let mut stream = PipeClientStream(owned.0);
    let env = IpcEnvelope {
        protocol_version: IPC_PROTOCOL_VERSION,
        request_id,
        session_token,
        payload,
    };
    let raw = encode_frame(&env)?;
    stream
        .write_all(&raw)
        .map_err(|e| IpcError::Io(e.to_string()))?;
    stream.flush().map_err(|e| IpcError::Io(e.to_string()))?;
    let reply: IpcEnvelope<IpcResponse> = decode_frame(&mut stream)?;
    Ok(reply.payload)
}

/// Returns `true` when the service control pipe answers a handshake.
fn service_pipe_alive(next_id: &AtomicU64) -> bool {
    matches!(
        pipe_call(
            next_id.fetch_add(1, Relaxed),
            None,
            IpcRequest::Handshake {
                client_version: env!("CARGO_PKG_VERSION").into(),
            },
        ),
        Ok(IpcResponse::HandshakeOk { .. })
    )
}

/// Launch `bbr3-helper.exe` elevated (UAC) with `params`, wait for it, and return its exit code.
fn launch_elevated_helper(params: &str, timeout_ms: u32) -> Result<u32, String> {
    let exe = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name("bbr3-helper.exe");
    if !exe.is_file() {
        return Err(format!("bbr3-helper.exe not found at {}", exe.display()));
    }
    let verb_w: Vec<u16> = "runas".encode_utf16().chain([0]).collect();
    let file_w: Vec<u16> = exe.to_string_lossy().encode_utf16().chain([0]).collect();
    let params_w: Vec<u16> = params.encode_utf16().chain([0]).collect();
    let mut sei = SHELLEXECUTEINFOW {
        cbSize: u32::try_from(std::mem::size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0),
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb_w.as_ptr()),
        lpFile: PCWSTR(file_w.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        nShow: SW_HIDE.0.cast_signed(),
        ..Default::default()
    };
    // SAFETY: all wide strings outlive `ShellExecuteExW`; `hProcess` is owned and closed below.
    let ok = unsafe { ShellExecuteExW(&raw mut sei) };
    if !ok.as_bool() {
        return Err("UAC administrator approval was cancelled or denied".into());
    }
    if sei.hProcess.is_invalid() || sei.hProcess.0 == 0 {
        return Ok(0);
    }
    let proc_guard = OwnedHandle(sei.hProcess);
    // SAFETY: `proc_guard.0` is a valid process handle returned by `ShellExecuteExW`.
    let _ = unsafe { WaitForSingleObject(proc_guard.0, timeout_ms) };
    let mut code = 0u32;
    // SAFETY: querying the exit code of an owned process handle.
    let got = unsafe { GetExitCodeProcess(proc_guard.0, &raw mut code) };
    if got.as_bool() {
        Ok(code)
    } else {
        Err("could not query helper exit code".into())
    }
}

/// Returns `true` when a staged `bbr3-edge-relay.exe.new` update sits beside `bbr3-gui.exe`.
#[must_use]
pub fn has_staged_service_update() -> bool {
    std::env::current_exe()
        .ok()
        .is_some_and(|p| p.with_file_name("bbr3-edge-relay.exe.new").is_file())
}

/// Ensure the background service is installed and running, prompting UAC only when needed.
/// Returns any PID-scoped admin session token minted during the same UAC hop.
fn ensure_service_running(
    next_id: &AtomicU64,
    force_restart: bool,
) -> Result<Option<String>, String> {
    if !force_restart && !has_staged_service_update() && service_pipe_alive(next_id) {
        return Ok(None);
    }
    let config = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name("config.toml");
    let pid = std::process::id();
    let token_path = std::env::temp_dir().join(format!("bbr3-auth-{pid}.tok"));
    let _ = fs::remove_file(&token_path);
    let restart_flag = if force_restart { " --restart" } else { "" };
    let params = format!(
        "service-ensure-running --config \"{}\"{restart_flag} --authorize-pid {pid} --out-token-file \"{}\"",
        config.display(),
        token_path.display()
    );
    let code = launch_elevated_helper(&params, 60_000)?;
    if code != 0 {
        let _ = fs::remove_file(&token_path);
        return Err(format!(
            "bbr3-helper service-ensure-running failed (exit code {code})"
        ));
    }
    let minted_token = fs::read_to_string(&token_path)
        .ok()
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty());
    let _ = fs::remove_file(&token_path);
    for _ in 0..60 {
        if service_pipe_alive(next_id) {
            return Ok(minted_token);
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err("Service started but the control pipe did not respond within 15 s".into())
}

fn run_uac_elevation_helper() -> Result<String, String> {
    let exe = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name("bbr3-helper.exe");
    if !exe.is_file() {
        return Err(format!("bbr3-helper.exe not found at {}", exe.display()));
    }
    let pid = std::process::id();
    let token_path = std::env::temp_dir().join(format!("bbr3-auth-{pid}.tok"));
    let _ = fs::remove_file(&token_path);

    let verb_w: Vec<u16> = "runas".encode_utf16().chain([0]).collect();
    let file_w: Vec<u16> = exe.to_string_lossy().encode_utf16().chain([0]).collect();
    let params = format!(
        "authorize-gui --pid {pid} --out-token-file \"{}\"",
        token_path.display()
    );
    let params_w: Vec<u16> = params.encode_utf16().chain([0]).collect();

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: u32::try_from(std::mem::size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0),
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb_w.as_ptr()),
        lpFile: PCWSTR(file_w.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        nShow: SW_HIDE.0.cast_signed(),
        ..Default::default()
    };
    // SAFETY: all wide strings outlive `ShellExecuteExW`, and `hProcess` is waited and closed.
    let ok = unsafe { ShellExecuteExW(&raw mut sei) };
    if !ok.as_bool() {
        return Err("UAC administrator approval was cancelled or denied".into());
    }
    if !sei.hProcess.is_invalid() && sei.hProcess.0 != 0 {
        let proc_guard = OwnedHandle(sei.hProcess);
        // SAFETY: `proc_guard.0` is a valid process handle from `ShellExecuteExW`.
        let _ =
            unsafe { windows::Win32::System::Threading::WaitForSingleObject(proc_guard.0, 15_000) };
    }
    for _ in 0..10 {
        if let Ok(tok) = fs::read_to_string(&token_path) {
            let _ = fs::remove_file(&token_path);
            let trimmed = tok.trim().to_owned();
            if !trimmed.is_empty() {
                return Ok(trimmed);
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err("Helper exited without writing an authorization token".into())
}
