#![cfg_attr(not(test), windows_subsystem = "windows")]

mod dialogs;
mod i18n;
mod ipc_client;
mod renderer;
mod state;
mod theme;
mod tray;

use bbr3_ipc::{
    protocol::{IpcRequest, IpcResponse, ServiceLifecycleState},
    rules::RuleId,
};
use i18n::{Language, strings};
use ipc_client::{GuiCommand, GuiEvent, IpcWorker, WM_IPC_EVENT};
use renderer::D2DRenderer;
use state::{AppState, BackendChoice, HitAction, NavPage, mutate_single_toml_field, u64_to_f64};
use std::{cell::RefCell, fs, mem::size_of, num::NonZeroU32, process::ExitCode};
use tray::{MENU_TRAY_EXIT, MENU_TRAY_OPEN, TrayController, WM_TRAY_EVENT};
use windows::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, LPARAM, LRESULT, RECT,
            WPARAM,
        },
        Graphics::{
            Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute},
            Gdi::{BeginPaint, EndPaint, InvalidateRect, PAINTSTRUCT},
        },
        System::{
            LibraryLoader::GetModuleHandleW,
            ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
            Threading::{CreateMutexW, GetCurrentProcess},
        },
        UI::{
            HiDpi::{
                DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForWindow,
                SetProcessDpiAwarenessContext,
            },
            Input::KeyboardAndMouse::{
                GetKeyState, VK_DOWN, VK_MENU, VK_RETURN, VK_SHIFT, VK_SPACE, VK_TAB, VK_UP,
            },
            WindowsAndMessaging::{
                CREATESTRUCTW, CW_USEDEFAULT, CreateWindowExW, DefWindowProcW, DestroyWindow,
                DispatchMessageW, FindWindowW, GWLP_USERDATA, GetClientRect, GetMessageW,
                GetWindowLongPtrW, IDC_ARROW, IDI_APPLICATION, KillTimer, LoadCursorW, LoadIconW,
                MSG, PostMessageW, PostQuitMessage, RegisterClassExW, SW_HIDE, SW_RESTORE, SW_SHOW,
                SetForegroundWindow, SetTimer, SetWindowLongPtrW, ShowWindow, TranslateMessage,
                WM_APP, WM_CLOSE, WM_DESTROY, WM_DPICHANGED, WM_KEYDOWN, WM_LBUTTONDBLCLK,
                WM_LBUTTONUP, WM_MOUSEWHEEL, WM_NCCREATE, WM_NCDESTROY, WM_PAINT, WM_RBUTTONUP,
                WM_SETTINGCHANGE, WM_SIZE, WM_TIMER, WNDCLASSEXW, WS_OVERLAPPEDWINDOW,
            },
        },
    },
    core::{PCWSTR, w},
};

const POLL_TIMER_ID: usize = 1;
const POLL_INTERVAL_MS: u32 = 1_000;
/// Posted by a second GUI launch to ask the existing instance to restore its window.
const WM_SHOW_EXISTING: u32 = WM_APP + 20;
const MAIN_CLASS_NAME: PCWSTR = w!("Bbr3EdgeRelayDirect2DWindow");

/// Holds the per-session named mutex that enforces a single GUI instance.
struct SingleInstanceGuard(HANDLE);
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        // SAFETY: handle returned by `CreateMutexW` and owned exclusively.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Returns `Some(guard)` for the first instance; `None` if another GUI already runs
/// (in which case that window is asked to restore itself).
fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    // SAFETY: creating a named mutex in the current session namespace.
    let created =
        unsafe { CreateMutexW(None, true, w!("Local\\Bbr3EdgeRelay.Gui.SingleInstance")) };
    // SAFETY: reading thread-local last error immediately after `CreateMutexW`.
    let already = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    match created {
        Ok(handle) if !already => Some(SingleInstanceGuard(handle)),
        Ok(handle) => {
            drop(SingleInstanceGuard(handle));
            // SAFETY: locating the existing top-level window by our private class name.
            let existing = unsafe { FindWindowW(MAIN_CLASS_NAME, PCWSTR::null()) };
            if existing.0 != 0 {
                // SAFETY: posting a private message to the existing GUI window.
                let _ = unsafe { PostMessageW(existing, WM_SHOW_EXISTING, WPARAM(0), LPARAM(0)) };
                // SAFETY: the posting process may hand foreground rights to the target.
                let _ = unsafe { SetForegroundWindow(existing) };
            }
            None
        }
        // If the mutex cannot be created at all, do not block the user from opening the GUI.
        Err(_) => Some(SingleInstanceGuard(HANDLE(0))),
    }
}

struct GuiApp {
    hwnd: HWND,
    renderer: D2DRenderer,
    state: AppState,
    ipc: IpcWorker,
    tray: TrayController,
    exiting: bool,
}

impl GuiApp {
    fn apply_dwm_dark_titlebar(&self) {
        let pal = theme::Palette::resolve(self.state.theme_mode);
        let dark_val: i32 = i32::from(pal.is_dark);
        // SAFETY: `DWMWA_USE_IMMERSIVE_DARK_MODE` expects a 4-byte `BOOL` (`i32`).
        let _ = unsafe {
            DwmSetWindowAttribute(
                self.hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&raw const dark_val).cast(),
                u32::try_from(size_of::<i32>()).unwrap_or(4),
            )
        };
    }

    fn invalidate(&self) {
        // SAFETY: invalidating client rect on the UI thread triggers a single event-driven `WM_PAINT`.
        let _ = unsafe { InvalidateRect(self.hwnd, None, false) };
    }

    fn trigger_poll(&mut self) {
        if self.state.in_tray {
            return;
        }
        self.state.gui_working_set_mb = query_self_working_set_mb();
        self.ipc.send(GuiCommand::PollActivePage {
            page: self.state.page,
            flows_page: self.state.flows_page,
            logs_page: self.state.logs_page,
            log_level: self.state.log_level_filter.clone(),
            need_config: self.state.config_raw_toml.is_empty(),
        });
    }

    fn enter_tray_hibernation(&mut self) {
        // Spec 6.1: stop all polling timers, drop Direct2D render target & large buffers for <=10 MB / ~0% CPU.
        // SAFETY: killing timer owned by `self.hwnd`.
        let _ = unsafe { KillTimer(self.hwnd, POLL_TIMER_ID) };
        self.ipc.set_hibernated(true);
        self.renderer.drop_target_for_tray();
        self.state.trim_for_tray_hibernation();
        self.tray.show_icon();
        // SAFETY: hiding window on UI thread.
        let _ = unsafe { ShowWindow(self.hwnd, SW_HIDE) };
    }

    fn restore_from_tray(&mut self) {
        self.state.in_tray = false;
        self.tray.hide_icon();
        self.ipc.set_hibernated(false);
        // SAFETY: restoring window & re-arming 1 Hz foreground timer on UI thread.
        unsafe {
            let _ = ShowWindow(self.hwnd, SW_RESTORE);
            let _ = SetForegroundWindow(self.hwnd);
            let _ = SetTimer(self.hwnd, POLL_TIMER_ID, POLL_INTERVAL_MS, None);
        }
        self.trigger_poll();
        self.invalidate();
    }

    fn handle_ipc_events(&mut self) {
        let mut alerts = Vec::new();
        let mut poll_after = false;
        let mut open_flows_dialog = false;
        self.ipc.drain_events(|ev| match ev {
            GuiEvent::Connected { is_elevated } => {
                self.state.connected = true;
                self.state.is_elevated = is_elevated;
                self.state.last_error = None;
                if !self.state.service_autostart_attempted
                    && ipc_client::has_staged_service_update()
                {
                    self.state.service_autostart_attempted = true;
                    self.state.service_starting = true;
                    self.state.notice =
                        Some(strings(self.state.language).service_autostarting.to_owned());
                    self.ipc.send(GuiCommand::EnsureServiceRunning {
                        force_restart: true,
                    });
                }
            }
            GuiEvent::Disconnected(msg) => {
                self.state.connected = false;
                self.state.overview = None;
                self.state.last_error = Some(msg);
                if !self.state.service_autostart_attempted {
                    self.state.service_autostart_attempted = true;
                    self.state.service_starting = true;
                    self.state.notice =
                        Some(strings(self.state.language).service_autostarting.to_owned());
                    self.ipc.send(GuiCommand::EnsureServiceRunning {
                        force_restart: false,
                    });
                }
            }
            GuiEvent::ServiceAutoStart(res) => {
                self.state.service_starting = false;
                let s = strings(self.state.language);
                match res {
                    Ok(opt_tok) => {
                        if let Some(tok) = opt_tok {
                            self.state.session_token = Some(tok);
                        }
                        self.state.notice = Some(s.service_autostart_ok.to_owned());
                        self.state.last_error = None;
                    }
                    Err(err) => {
                        self.state.notice =
                            Some(format!("{}{err}", s.service_autostart_failed_prefix));
                        self.state.last_error = Some(err);
                    }
                }
                poll_after = true;
            }
            GuiEvent::ElevationToken(Ok(tok)) => {
                self.state.session_token = Some(tok.clone());
                self.state.notice = Some("Admin session authorized".into());
                if let Some(req) = self.state.pending_admin_request.take() {
                    self.ipc.send(GuiCommand::SendRequest {
                        req,
                        session_token: Some(tok),
                    });
                }
            }
            GuiEvent::ElevationToken(Err(err)) => {
                self.state.pending_admin_request = None;
                self.state.last_error = Some(err.clone());
                let s = strings(self.state.language);
                dialogs::show_error_box(self.hwnd, s.dlg_validation_err, &err);
            }
            GuiEvent::SevereAlert(alert) => {
                alerts.push(alert);
            }
            GuiEvent::Response(resp) => match *resp {
                IpcResponse::Overview(ov) => {
                    self.state.config_version = ov.config_version;
                    self.state.overview = Some(*ov);
                }
                IpcResponse::Timeseries { points, .. } => {
                    self.state.timeseries = points;
                }
                IpcResponse::NicInventory { adapters, .. } => {
                    self.state.adapters = adapters;
                }
                IpcResponse::FlowPage {
                    total_flows,
                    page,
                    rows,
                    ..
                } => {
                    self.state.flows_total = total_flows;
                    self.state.flows_page = page;
                    self.state.flows = rows;
                    if self.state.pending_open_flows_dialog {
                        self.state.pending_open_flows_dialog = false;
                        open_flows_dialog = true;
                    }
                }
                IpcResponse::ConfigDocument {
                    version,
                    raw_toml,
                    schemas,
                    ..
                } => {
                    self.state.config_version = version;
                    self.state.sync_config_document(raw_toml);
                    self.state.config_schemas = schemas;
                }
                IpcResponse::TransactionApplied { new_version, .. } => {
                    let s = strings(self.state.language);
                    self.state.config_version = new_version;
                    self.state.settings_dirty = false;
                    self.state.last_error = None;
                    self.state.notice = Some(s.settings_applied_msg.to_owned());
                    self.ipc.send(GuiCommand::SendRequest {
                        req: IpcRequest::GetConfigDocument,
                        session_token: None,
                    });
                    self.ipc.send(GuiCommand::SendRequest {
                        req: IpcRequest::GetOverviewSnapshot,
                        session_token: None,
                    });
                }
                IpcResponse::HardwareRecommendations { profiles, .. } => {
                    self.state.recommendations = profiles;
                }
                IpcResponse::ProfileList { names, .. } => {
                    self.state.profile_names = names;
                }
                IpcResponse::LogPage {
                    total_entries,
                    page,
                    entries,
                    ..
                } => {
                    self.state.logs_total = total_entries;
                    self.state.logs_page = page;
                    self.state.logs = entries;
                }
                IpcResponse::Diagnostics { json_bundle, .. } => {
                    let s = strings(self.state.language);
                    if let Some(path) =
                        dialogs::open_save_diagnostics_dialog(self.hwnd, self.state.language)
                    {
                        match fs::write(&path, json_bundle) {
                            Ok(()) => {
                                let msg = format!("{}{}", s.diag_saved_prefix, path.display());
                                self.state.notice = Some(msg.clone());
                                dialogs::show_info_box(self.hwnd, s.diag_saved_title, &msg);
                            }
                            Err(err) => {
                                let msg = format!("Failed to write {}: {err}", path.display());
                                self.state.last_error = Some(msg.clone());
                                dialogs::show_error_box(self.hwnd, s.diag_saved_title, &msg);
                            }
                        }
                    }
                }
                IpcResponse::Ack => {
                    self.state.last_error = None;
                    poll_after = true;
                }
                IpcResponse::Error { code, message, .. } => {
                    if code == "PERMISSION_DENIED" {
                        self.state.session_token = None;
                    }
                    self.state.last_error = Some(message.clone());
                    let s = strings(self.state.language);
                    dialogs::show_error_box(self.hwnd, s.dlg_validation_err, &message);
                }
                _ => {}
            },
        });
        for alert in alerts {
            self.tray
                .show_severe_error_notification(&alert.title, &alert.detail);
        }
        if poll_after {
            self.trigger_poll();
        }
        if open_flows_dialog {
            dialogs::open_active_flows_dialog(
                self.hwnd,
                self.state.language,
                self.state.flows_total,
                &self.state.flows,
            );
        }
        if !self.state.in_tray {
            self.invalidate();
        }
    }

    fn send_admin_request(&mut self, req: IpcRequest) {
        if self.state.is_elevated || self.state.session_token.is_some() {
            self.ipc.send(GuiCommand::SendRequest {
                req,
                session_token: self.state.session_token.clone(),
            });
        } else {
            self.state.pending_admin_request = Some(req);
            self.ipc.send(GuiCommand::RequestElevation);
        }
    }

    fn execute_action(&mut self, action: HitAction) {
        match action {
            HitAction::Navigate(page) => {
                self.state.page = page;
                self.state.scroll_offset = 0;
                self.trigger_poll();
            }
            HitAction::CycleTheme => {
                self.state.theme_mode = self.state.theme_mode.cycle();
                self.apply_dwm_dark_titlebar();
            }
            HitAction::CycleLanguage => {
                self.state.language = self.state.language.cycle();
            }
            HitAction::ElevateAdmin => {
                self.ipc.send(GuiCommand::RequestElevation);
            }
            HitAction::ToggleService => {
                let stuck_or_staged = ipc_client::has_staged_service_update()
                    || self.state.overview.as_ref().is_some_and(|o| {
                        matches!(
                            o.state,
                            ServiceLifecycleState::Starting
                                | ServiceLifecycleState::Draining
                                | ServiceLifecycleState::FaultRecovering
                        )
                    });
                if !self.state.connected || stuck_or_staged {
                    if !self.state.service_starting {
                        self.state.service_starting = true;
                        self.state.notice =
                            Some(strings(self.state.language).service_autostarting.to_owned());
                        self.ipc.send(GuiCommand::EnsureServiceRunning {
                            force_restart: stuck_or_staged,
                        });
                    }
                    self.invalidate();
                    return;
                }
                let is_running = self.state.overview.as_ref().is_some_and(|o| {
                    matches!(
                        o.state,
                        ServiceLifecycleState::Running
                            | ServiceLifecycleState::Starting
                            | ServiceLifecycleState::ReloadPendingRestart
                    )
                });
                self.send_admin_request(IpcRequest::SetServiceRunning {
                    running: !is_running,
                    confirm_interrupt: true,
                });
            }
            HitAction::SelectBackend(choice) => {
                let s = strings(self.state.language);
                let backend_str = match choice {
                    BackendChoice::Auto => "auto",
                    BackendChoice::Xdp => "generic_xdp",
                    BackendChoice::WinDivert => "windivert",
                };
                if self
                    .state
                    .overview
                    .as_ref()
                    .is_some_and(|o| o.requested_backend == backend_str)
                {
                    return;
                }
                let mutated = mutate_single_toml_field(
                    &self.state.config_raw_toml,
                    "backend.kind",
                    toml::Value::String(backend_str.to_owned()),
                )
                .and_then(|toml_str| {
                    if choice == BackendChoice::Auto {
                        mutate_single_toml_field(
                            &toml_str,
                            "backend.fallback_policy",
                            toml::Value::String("allow_windivert".to_owned()),
                        )
                    } else {
                        Ok(toml_str)
                    }
                });
                match mutated {
                    Ok(proposed_toml) => {
                        self.state.notice =
                            Some(format!("{}{backend_str}", s.backend_switched_prefix));
                        self.send_admin_request(IpcRequest::ApplyConfigTransaction {
                            expected_version: self.state.config_version,
                            proposed_toml,
                            restart_if_needed: true,
                        });
                    }
                    Err(err) => {
                        self.state.last_error = Some(err.clone());
                        dialogs::show_error_box(self.hwnd, s.dlg_validation_err, &err);
                    }
                }
            }
            HitAction::ToggleAutoAccelerateTcp => {
                let s = strings(self.state.language);
                let next_enabled = !self
                    .state
                    .overview
                    .as_ref()
                    .is_some_and(|o| o.auto_accelerate_tcp);
                match mutate_single_toml_field(
                    &self.state.config_raw_toml,
                    "auto_accelerate_tcp",
                    toml::Value::Boolean(next_enabled),
                ) {
                    Ok(proposed_toml) => {
                        self.send_admin_request(IpcRequest::ApplyConfigTransaction {
                            expected_version: self.state.config_version,
                            proposed_toml,
                            restart_if_needed: false,
                        });
                    }
                    Err(err) => {
                        self.state.last_error = Some(err.clone());
                        dialogs::show_error_box(self.hwnd, s.dlg_validation_err, &err);
                    }
                }
            }
            HitAction::OpenActiveFlowsDialog => {
                if !self.state.connected {
                    return;
                }
                self.state.pending_open_flows_dialog = true;
                self.ipc.send(GuiCommand::SendRequest {
                    req: IpcRequest::QueryFlows {
                        page: 0,
                        page_size: 200,
                        filter: bbr3_ipc::protocol::FlowQueryFilter {
                            sort_by: "tx_bps".into(),
                            descending: true,
                            ..bbr3_ipc::protocol::FlowQueryFilter::default()
                        },
                    },
                    session_token: None,
                });
            }
            HitAction::OpenAddRuleDialog => {
                let next_id_raw = self
                    .state
                    .overview
                    .as_ref()
                    .and_then(|o| o.rules.iter().map(|r| r.rule.id.0.get()).max())
                    .unwrap_or(0)
                    .saturating_add(1);
                if let Some(nz) = NonZeroU32::new(next_id_raw)
                    && let Some(rule) =
                        dialogs::open_add_rule_dialog(self.hwnd, self.state.language, RuleId(nz))
                {
                    self.send_admin_request(IpcRequest::UpsertRule {
                        expected_version: self.state.config_version,
                        rule,
                    });
                }
            }
            HitAction::MoveRuleUp(id) | HitAction::MoveRuleDown(id) => {
                if let Some(ov) = &self.state.overview {
                    let mut ids: Vec<RuleId> = ov.rules.iter().map(|r| r.rule.id).collect();
                    if let Some(pos) = ids.iter().position(|r| *r == id) {
                        let target_pos = if matches!(action, HitAction::MoveRuleUp(_)) {
                            pos.saturating_sub(1)
                        } else {
                            (pos + 1).min(ids.len().saturating_sub(1))
                        };
                        if target_pos != pos {
                            ids.swap(pos, target_pos);
                            self.send_admin_request(IpcRequest::ReorderRules {
                                expected_version: self.state.config_version,
                                ordered_ids: ids,
                            });
                        }
                    }
                }
            }
            HitAction::ToggleRuleEnabled(id) => {
                if let Some(existing) = self
                    .state
                    .overview
                    .as_ref()
                    .and_then(|ov| ov.rules.iter().find(|r| r.rule.id == id))
                {
                    let mut updated = existing.rule.clone();
                    updated.enabled = !updated.enabled;
                    self.send_admin_request(IpcRequest::UpsertRule {
                        expected_version: self.state.config_version,
                        rule: updated,
                    });
                }
            }
            HitAction::DeleteRule(id) => {
                self.send_admin_request(IpcRequest::DeleteRule {
                    expected_version: self.state.config_version,
                    id,
                });
            }
            HitAction::ToggleSettingsAdvanced => {
                self.state.settings_advanced = !self.state.settings_advanced;
                self.state.scroll_offset = 0;
            }
            HitAction::EditConfigField(schema_idx) => {
                let s = strings(self.state.language);
                if let Some(meta) = self.state.config_schemas.get(schema_idx).cloned()
                    && !self
                        .state
                        .toggle_or_cycle_field(&meta.path, &meta.kind, &meta.default_repr)
                {
                    let title = match self.state.language {
                        Language::ZhTw => &meta.title_zh_tw,
                        Language::ZhCn => &meta.title_zh_cn,
                        Language::EnUs => &meta.title_en,
                    };
                    let desc = match self.state.language {
                        Language::ZhTw => &meta.desc_zh_tw,
                        Language::ZhCn => &meta.desc_zh_cn,
                        Language::EnUs => &meta.desc_en,
                    };
                    let cur_val = self
                        .state
                        .get_field_display_value(&meta.path, &meta.default_repr);
                    if let Some(input) = dialogs::open_edit_field_dialog(
                        self.hwnd,
                        self.state.language,
                        title,
                        &meta.path,
                        desc,
                        &cur_val,
                    ) && let Err(err) = self
                        .state
                        .set_field_from_input(&meta.path, &meta.kind, &input)
                    {
                        self.state.last_error = Some(err.clone());
                        dialogs::show_error_box(self.hwnd, s.dlg_validation_err, &err);
                    }
                }
            }
            HitAction::ApplyPendingConfig => {
                if let Some(proposed_toml) = self.state.serialize_pending_toml() {
                    self.send_admin_request(IpcRequest::ApplyConfigTransaction {
                        expected_version: self.state.config_version,
                        proposed_toml,
                        restart_if_needed: true,
                    });
                }
            }
            HitAction::ApplyPerformanceProfile(profile) => {
                self.send_admin_request(IpcRequest::ApplyPerformanceProfile {
                    expected_version: self.state.config_version,
                    profile,
                });
            }
            HitAction::ResetDefaults => {
                self.send_admin_request(IpcRequest::ResetDefaultConfig {
                    expected_version: self.state.config_version,
                });
            }
            HitAction::ExportDiagnostics => {
                self.ipc.send(GuiCommand::SendRequest {
                    req: IpcRequest::ExportDiagnostics,
                    session_token: None,
                });
            }
            HitAction::PagePrev => {
                self.state.flows_page = self.state.flows_page.saturating_sub(1);
                self.trigger_poll();
            }
            HitAction::PageNext => {
                self.state.flows_page = self.state.flows_page.saturating_add(1);
                self.trigger_poll();
            }
            HitAction::CycleLogLevel => {
                self.state.log_level_filter = match self.state.log_level_filter.as_deref() {
                    None => Some("ERROR".into()),
                    Some("ERROR") => Some("WARN".into()),
                    Some("WARN") => Some("AUDIT".into()),
                    Some("AUDIT") => Some("INFO".into()),
                    _ => None,
                };
                self.trigger_poll();
            }
        }
        self.invalidate();
    }
}

fn query_self_working_set_mb() -> Option<f64> {
    let mut pmc = PROCESS_MEMORY_COUNTERS {
        cb: u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS>()).unwrap_or(0),
        ..Default::default()
    };
    // SAFETY: `GetCurrentProcess()` pseudo-handle is valid for the current process.
    let ok = unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &raw mut pmc, pmc.cb) };
    ok.as_bool()
        .then(|| u64_to_f64(pmc.WorkingSetSize as u64) / (1024.0 * 1024.0))
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        // SAFETY: `lparam` points to `CREATESTRUCTW` during `WM_NCCREATE`.
        let cs = unsafe { &*(lparam.0 as *const CREATESTRUCTW) };
        // SAFETY: storing pointer to heap-pinned `RefCell<Option<GuiApp>>`.
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize) };
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    if msg == WM_NCDESTROY {
        // SAFETY: clearing userdata pointer before destruction.
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) };
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    if msg == WM_DESTROY {
        // SAFETY: posts quit message to terminate the Win32 loop.
        unsafe { PostQuitMessage(0) };
        return LRESULT(0);
    }

    // SAFETY: pointer installed in `WM_NCCREATE` and cleared in `WM_NCDESTROY`.
    let cell_ptr =
        unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const RefCell<Option<GuiApp>>;
    if let Some(cell) = unsafe { cell_ptr.as_ref() }
        && let Ok(mut guard) = cell.try_borrow_mut()
        && let Some(app) = guard.as_mut()
    {
        match msg {
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                // SAFETY: balanced `BeginPaint` / `EndPaint` on `WM_PAINT`.
                unsafe {
                    let _ = BeginPaint(hwnd, &raw mut ps);
                }
                let mut rect = RECT::default();
                // SAFETY: querying client dimensions.
                let _ = unsafe { GetClientRect(hwnd, &raw mut rect) };
                let w = u32::try_from(rect.right - rect.left).unwrap_or(1);
                let h = u32::try_from(rect.bottom - rect.top).unwrap_or(1);
                app.renderer.render(hwnd, w, h, &mut app.state);
                // SAFETY: matching `EndPaint`.
                unsafe {
                    let _ = EndPaint(hwnd, &raw const ps);
                }
                return LRESULT(0);
            }
            WM_SIZE => {
                let w = u32::try_from(lparam.0 & 0xFFFF).unwrap_or(1);
                let h = u32::try_from((lparam.0 >> 16) & 0xFFFF).unwrap_or(1);
                app.renderer.resize(w, h);
                app.invalidate();
                return LRESULT(0);
            }
            WM_DPICHANGED => {
                app.invalidate();
                return LRESULT(0);
            }
            WM_SETTINGCHANGE => {
                app.apply_dwm_dark_titlebar();
                app.invalidate();
                return LRESULT(0);
            }
            WM_TIMER if wparam.0 == POLL_TIMER_ID => {
                app.trigger_poll();
                return LRESULT(0);
            }
            WM_IPC_EVENT => {
                app.handle_ipc_events();
                return LRESULT(0);
            }
            WM_SHOW_EXISTING => {
                app.restore_from_tray();
                return LRESULT(0);
            }
            WM_LBUTTONUP => {
                // SAFETY: `GetDpiForWindow` returns DPI for live `hwnd`.
                let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96) as f32;
                let px = ((lparam.0 & 0xFFFF) as i16 as f32) * (96.0 / dpi);
                let py = (((lparam.0 >> 16) & 0xFFFF) as i16 as f32) * (96.0 / dpi);
                if let Some((idx, action)) = app
                    .state
                    .hit_rects
                    .iter()
                    .enumerate()
                    .find(|(_, r)| r.contains(px, py))
                    .map(|(i, r)| (i, r.action))
                {
                    app.state.focused_hit_idx = idx;
                    app.execute_action(action);
                }
                return LRESULT(0);
            }
            WM_MOUSEWHEEL => {
                let delta = ((wparam.0 >> 16) as u16).cast_signed();
                if delta < 0 {
                    app.state.scroll_offset = app.state.scroll_offset.saturating_add(3);
                } else {
                    app.state.scroll_offset = app.state.scroll_offset.saturating_sub(3);
                }
                app.invalidate();
                return LRESULT(0);
            }
            WM_KEYDOWN => {
                let vk = u16::try_from(wparam.0).unwrap_or(0);
                // SAFETY: querying modifier key state on UI thread.
                let shift = unsafe { GetKeyState(i32::from(VK_SHIFT.0)) } < 0;
                // SAFETY: querying Alt key state on UI thread.
                let alt = unsafe { GetKeyState(i32::from(VK_MENU.0)) } < 0;
                if vk == VK_TAB.0 && !app.state.hit_rects.is_empty() {
                    let len = app.state.hit_rects.len();
                    app.state.focused_hit_idx = if shift {
                        (app.state.focused_hit_idx + len - 1) % len
                    } else {
                        (app.state.focused_hit_idx + 1) % len
                    };
                    app.invalidate();
                    return LRESULT(0);
                }
                if vk == VK_RETURN.0 || vk == VK_SPACE.0 {
                    if let Some(hit) = app.state.hit_rects.get(app.state.focused_hit_idx) {
                        let action = hit.action;
                        app.execute_action(action);
                    }
                    return LRESULT(0);
                }
                if vk == VK_DOWN.0 && !alt {
                    app.state.scroll_offset = app.state.scroll_offset.saturating_add(1);
                    app.invalidate();
                    return LRESULT(0);
                }
                if vk == VK_UP.0 && !alt {
                    app.state.scroll_offset = app.state.scroll_offset.saturating_sub(1);
                    app.invalidate();
                    return LRESULT(0);
                }
                if (u16::from(b'1')..=u16::from(b'6')).contains(&vk) {
                    let idx = usize::from(vk - u16::from(b'1'));
                    if let Some(&page) = NavPage::ALL.get(idx) {
                        app.execute_action(HitAction::Navigate(page));
                        return LRESULT(0);
                    }
                }
            }
            WM_CLOSE => {
                if app.exiting {
                    // SAFETY: destroys window on explicit tray exit.
                    let _ = unsafe { DestroyWindow(hwnd) };
                } else {
                    app.enter_tray_hibernation();
                }
                return LRESULT(0);
            }
            WM_TRAY_EVENT => {
                let ev = u32::try_from(lparam.0 & 0xFFFF).unwrap_or(0);
                if ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK {
                    app.restore_from_tray();
                } else if ev == WM_RBUTTONUP {
                    match app.tray.show_context_menu() {
                        Some(MENU_TRAY_OPEN) => app.restore_from_tray(),
                        Some(MENU_TRAY_EXIT) => {
                            app.exiting = true;
                            // SAFETY: destroys window cleanly.
                            let _ = unsafe { DestroyWindow(hwnd) };
                        }
                        _ => {}
                    }
                }
                return LRESULT(0);
            }
            _ => {}
        }
    }

    // SAFETY: default Win32 message dispatch.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

fn run_gui() -> Result<(), String> {
    let Some(_instance_guard) = acquire_single_instance() else {
        return Ok(());
    };
    // SAFETY: enabling Per-Monitor v2 DPI awareness before window creation.
    let _ = unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    // SAFETY: retrieving module instance handle.
    let instance = unsafe { GetModuleHandleW(None) }.map_err(|e| e.to_string())?;
    // SAFETY: loading default application icon and arrow cursor.
    let icon = unsafe { LoadIconW(None, IDI_APPLICATION) }.map_err(|e| e.to_string())?;
    let cursor = unsafe { LoadCursorW(None, IDC_ARROW) }.map_err(|e| e.to_string())?;
    let class_name = MAIN_CLASS_NAME;

    let wc = WNDCLASSEXW {
        cbSize: u32::try_from(size_of::<WNDCLASSEXW>()).unwrap_or(0),
        lpfnWndProc: Some(wnd_proc),
        hInstance: instance,
        hIcon: icon,
        hIconSm: icon,
        hCursor: cursor,
        lpszClassName: class_name,
        ..Default::default()
    };
    // SAFETY: registering static window class.
    if unsafe { RegisterClassExW(&raw const wc) } == 0 {
        return Err("RegisterClassExW failed".into());
    }

    let app_cell = Box::new(RefCell::new(None::<GuiApp>));
    // SAFETY: creating main overlapped window passing pointer to `app_cell`.
    let hwnd = unsafe {
        CreateWindowExW(
            Default::default(),
            class_name,
            w!("BBR3 Edge Relay v0.1.1"),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            1180,
            740,
            None,
            None,
            instance,
            Some((&raw const *app_cell).cast()),
        )
    };
    if hwnd.0 == 0 {
        return Err("CreateWindowExW failed".into());
    }

    let renderer = D2DRenderer::new()?;
    let ipc = IpcWorker::spawn(hwnd).map_err(|e| e.to_string())?;
    let tray = TrayController::new(hwnd, icon);
    let mut app = GuiApp {
        hwnd,
        renderer,
        state: AppState::default(),
        ipc,
        tray,
        exiting: false,
    };
    app.apply_dwm_dark_titlebar();
    app.trigger_poll();
    *app_cell.borrow_mut() = Some(app);

    // SAFETY: showing main window and starting 1 Hz foreground poll timer.
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetTimer(hwnd, POLL_TIMER_ID, POLL_INTERVAL_MS, None);
    }

    let mut msg = MSG::default();
    loop {
        // SAFETY: standard Win32 message loop.
        let ret = unsafe { GetMessageW(&raw mut msg, None, 0, 0) };
        if ret.0 <= 0 {
            break;
        }
        // SAFETY: dispatching translated message.
        unsafe {
            let _ = TranslateMessage(&raw const msg);
            let _ = DispatchMessageW(&raw const msg);
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run_gui() {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        i18n::{Language, strings},
        state::{AppState, format_bps, visible_row_range},
        theme::Palette,
    };

    #[test]
    fn virtualized_viewport_handles_100k_rows_without_overflow_or_excess_work() {
        let r0 = visible_row_range(0, 100_000, 520.0, 26.0);
        assert_eq!(r0, 0..20);
        let r_mid = visible_row_range(50_000, 100_000, 520.0, 26.0);
        assert_eq!(r_mid, 50_000..50_020);
        let r_end = visible_row_range(99_999, 100_000, 520.0, 26.0);
        assert_eq!(r_end, 99_980..100_000);
        assert_eq!(visible_row_range(0, 0, 520.0, 26.0), 0..0);
    }

    #[test]
    fn tray_hibernation_clears_cached_buffers_and_three_languages_have_nonempty_labels() {
        let mut st = AppState::default();
        st.flows.reserve(1000);
        st.trim_for_tray_hibernation();
        assert!(st.in_tray);
        assert!(st.flows.is_empty());

        for lang in [Language::ZhTw, Language::ZhCn, Language::EnUs] {
            let s = strings(lang);
            assert_ne!(s.nav_overview, "");
            assert_ne!(s.offline_banner, "");
            assert_ne!(s.shared_ip_hint, "");
        }
        assert!(Palette::dark().is_dark);
        assert!(!Palette::light().is_dark);
        assert_eq!(format_bps(1_420_000_000), "1.42 Gbps");
        assert_eq!(format_bps(888_000_000), "888 Mbps");
    }

    #[test]
    fn interactive_settings_table_mutates_nested_toml_fields_and_validates_ranges() {
        use crate::state::mutate_single_toml_field;
        use bbr3_ipc::schema::FieldValueKind;

        let base = "rtt_gate_ms = 50\nauto_accelerate_tcp = false\n[backend]\nkind = \"auto\"\n";
        let switched = mutate_single_toml_field(
            base,
            "backend.kind",
            toml::Value::String("windivert".into()),
        )
        .expect("mutate backend");
        assert!(switched.contains("kind = \"windivert\""));
        assert!(switched.contains("rtt_gate_ms = 50"));

        let mut st = AppState::default();
        st.sync_config_document(base.to_owned());
        assert_eq!(st.get_field_display_value("rtt_gate_ms", "50"), "50");
        assert!(st.toggle_or_cycle_field("auto_accelerate_tcp", &FieldValueKind::Bool, "false"));
        assert_eq!(
            st.get_field_display_value("auto_accelerate_tcp", "false"),
            "true"
        );
        assert!(st.settings_dirty);

        st.set_field_from_input(
            "rtt_gate_ms",
            &FieldValueKind::UInt { min: 0, max: 5000 },
            "35",
        )
        .expect("valid uint");
        assert_eq!(st.get_field_display_value("rtt_gate_ms", "50"), "35");
        assert!(
            st.set_field_from_input(
                "rtt_gate_ms",
                &FieldValueKind::UInt { min: 0, max: 5000 },
                "99999"
            )
            .is_err()
        );
        let serialized = st.serialize_pending_toml().expect("serialize");
        assert!(serialized.contains("rtt_gate_ms = 35"));
        assert!(serialized.contains("auto_accelerate_tcp = true"));
    }
}
