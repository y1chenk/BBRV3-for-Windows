use crate::i18n::{Language, strings};
use bbr3_ipc::{
    protocol::FlowRowSnapshot,
    rules::{AccelerationRule, PortSpec, RuleDirection, RuleGateOverride, RuleId, RuleTarget},
};
use std::{cell::RefCell, mem::size_of, path::PathBuf, sync::Once};
use windows::{
    Win32::{
        Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM},
        Graphics::Gdi::{COLOR_WINDOW, CreateFontW, DeleteObject, HBRUSH, HFONT},
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            Controls::Dialogs::{
                GetSaveFileNameW, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST,
                OPENFILENAMEW,
            },
            Input::KeyboardAndMouse::{EnableWindow, SetFocus},
            WindowsAndMessaging::{
                BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CB_ADDSTRING, CB_GETCURSEL, CB_SETCURSEL,
                CBS_DROPDOWNLIST, CREATESTRUCTW, CreateWindowExW, DefWindowProcW, DestroyWindow,
                DispatchMessageW, ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE, ES_READONLY,
                GWLP_USERDATA, GetMessageW, GetWindowLongPtrW, GetWindowRect, GetWindowTextLengthW,
                GetWindowTextW, HMENU, IDC_ARROW, IDOK, IsDialogMessageW, LoadCursorW,
                MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MSG, MessageBoxW, RegisterClassExW,
                SW_SHOW, SendMessageW, SetForegroundWindow, SetWindowLongPtrW, ShowWindow,
                TranslateMessage, WM_CLOSE, WM_COMMAND, WM_NCCREATE, WM_NCDESTROY, WM_SETFONT,
                WNDCLASSEXW, WS_BORDER, WS_CAPTION, WS_CHILD, WS_EX_DLGMODALFRAME, WS_HSCROLL,
                WS_POPUP, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
            },
        },
    },
    core::{PCWSTR, PWSTR, w},
};

const ID_BTN_OK: usize = 1001;
const ID_BTN_CANCEL: usize = 1002;
const ID_EDIT_TARGET: usize = 1101;
const ID_EDIT_PORTS: usize = 1102;
const ID_COMBO_DIR: usize = 1103;
const ID_COMBO_GATE: usize = 1104;
const ID_EDIT_RTT: usize = 1105;
const ID_EDIT_NOTE: usize = 1106;
const ID_EDIT_FIELD_VALUE: usize = 1201;

static REGISTER_DIALOG_CLASS: Once = Once::new();
const DIALOG_CLASS_NAME: PCWSTR = w!("Bbr3NativeModalDialog");

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_control_text(hwnd: HWND) -> String {
    // SAFETY: `hwnd` is a valid child edit control on the UI thread.
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return String::new();
    }
    let cap = usize::try_from(len).unwrap_or(0).saturating_add(1);
    let mut buf = vec![0u16; cap];
    // SAFETY: `buf` has room for `cap` UTF-16 code units including NUL terminator.
    let copied = unsafe { GetWindowTextW(hwnd, &mut buf) };
    let n = usize::try_from(copied).unwrap_or(0).min(buf.len());
    String::from_utf16_lossy(buf.get(..n).unwrap_or(&[]))
}

fn create_ui_font() -> HFONT {
    // SAFETY: creating standard Segoe UI 16px logical font; caller destroys with `DeleteObject`.
    unsafe { CreateFontW(-15, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, w!("Segoe UI")) }
}

fn set_font(hwnd: HWND, font: HFONT) {
    if font.0 != 0 {
        // SAFETY: sending `WM_SETFONT` to a live child control on the UI thread.
        let _ = unsafe { SendMessageW(hwnd, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1)) };
    }
}

pub fn show_info_box(owner: HWND, title: &str, message: &str) {
    let t = to_wide_null(title);
    let m = to_wide_null(message);
    // SAFETY: null-terminated UTF-16 buffers valid for duration of `MessageBoxW`.
    let _ = unsafe {
        MessageBoxW(
            owner,
            PCWSTR(m.as_ptr()),
            PCWSTR(t.as_ptr()),
            MB_OK | MB_ICONINFORMATION,
        )
    };
}

pub fn show_error_box(owner: HWND, title: &str, message: &str) {
    let t = to_wide_null(title);
    let m = to_wide_null(message);
    // SAFETY: null-terminated UTF-16 buffers valid for duration of `MessageBoxW`.
    let _ = unsafe {
        MessageBoxW(
            owner,
            PCWSTR(m.as_ptr()),
            PCWSTR(t.as_ptr()),
            MB_OK | MB_ICONERROR,
        )
    };
}

/// Open a native Windows Save File dialog so the user selects where to save the diagnostics JSON bundle.
#[must_use]
pub fn open_save_diagnostics_dialog(owner: HWND, lang: Language) -> Option<PathBuf> {
    let s = strings(lang);
    let mut file_buf = vec![0u16; 1024];
    let default_name = to_wide_null("bbr3-diagnostics.json");
    for (dst, &src) in file_buf.iter_mut().zip(default_name.iter()) {
        *dst = src;
    }

    let filter: Vec<u16> = "JSON (*.json)\0*.json\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = to_wide_null(s.dlg_save_diag_title);
    let def_ext = to_wide_null("json");

    let mut ofn = OPENFILENAMEW {
        lStructSize: u32::try_from(size_of::<OPENFILENAMEW>()).unwrap_or(0),
        hwndOwner: owner,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        nFilterIndex: 1,
        lpstrFile: PWSTR(file_buf.as_mut_ptr()),
        nMaxFile: u32::try_from(file_buf.len()).unwrap_or(1024),
        lpstrTitle: PCWSTR(title.as_ptr()),
        Flags: OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        lpstrDefExt: PCWSTR(def_ext.as_ptr()),
        ..Default::default()
    };

    // SAFETY: all pointers in `ofn` reference live stack/heap buffers for the duration of the modal dialog.
    let ok = unsafe { GetSaveFileNameW(&raw mut ofn) };
    if !ok.as_bool() {
        return None;
    }
    let nul_pos = file_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(file_buf.len());
    let path_str = String::from_utf16_lossy(file_buf.get(..nul_pos).unwrap_or(&[]));
    (!path_str.is_empty()).then(|| PathBuf::from(path_str))
}

struct ModalState {
    done: bool,
    accepted: bool,
}

unsafe extern "system" fn modal_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        // SAFETY: `lparam` points to `CREATESTRUCTW` during `WM_NCCREATE`.
        let cs = unsafe { &*(lparam.0 as *const CREATESTRUCTW) };
        // SAFETY: storing pointer to stack-pinned `RefCell<ModalState>` valid for the modal loop.
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize) };
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    if msg == WM_NCDESTROY {
        // SAFETY: clearing userdata before destruction.
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) };
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }

    // SAFETY: pointer installed in `WM_NCCREATE` and valid until modal window is destroyed.
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const RefCell<ModalState>;
    if let Some(cell) = unsafe { ptr.as_ref() } {
        match msg {
            WM_COMMAND => {
                let id = wparam.0 & 0xFFFF;
                if id == ID_BTN_OK || id == usize::try_from(IDOK.0).unwrap_or(1) {
                    if let Ok(mut st) = cell.try_borrow_mut() {
                        st.accepted = true;
                        st.done = true;
                    }
                    return LRESULT(0);
                }
                if id == ID_BTN_CANCEL || id == 2 {
                    if let Ok(mut st) = cell.try_borrow_mut() {
                        st.accepted = false;
                        st.done = true;
                    }
                    return LRESULT(0);
                }
            }
            WM_CLOSE => {
                if let Ok(mut st) = cell.try_borrow_mut() {
                    st.accepted = false;
                    st.done = true;
                }
                return LRESULT(0);
            }
            _ => {}
        }
    }
    // SAFETY: default Win32 dialog window procedure.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

fn ensure_dialog_class_registered() -> Result<(), String> {
    let mut err: Option<String> = None;
    REGISTER_DIALOG_CLASS.call_once(|| {
        // SAFETY: retrieving current module handle & arrow cursor.
        let instance = match unsafe { GetModuleHandleW(None) } {
            Ok(h) => h,
            Err(e) => {
                err = Some(e.to_string());
                return;
            }
        };
        let cursor = unsafe { LoadCursorW(None, IDC_ARROW) }.unwrap_or_default();
        let wc = WNDCLASSEXW {
            cbSize: u32::try_from(size_of::<WNDCLASSEXW>()).unwrap_or(0),
            lpfnWndProc: Some(modal_wnd_proc),
            hInstance: instance,
            hCursor: cursor,
            hbrBackground: HBRUSH((COLOR_WINDOW.0 + 1) as isize),
            lpszClassName: DIALOG_CLASS_NAME,
            ..Default::default()
        };
        // SAFETY: registering static dialog window class once.
        if unsafe { RegisterClassExW(&raw const wc) } == 0 {
            err = Some("RegisterClassExW for modal dialog failed".into());
        }
    });
    err.map_or(Ok(()), Err)
}

fn center_over_owner(owner: HWND, width: i32, height: i32) -> (i32, i32) {
    let mut rc = RECT::default();
    // SAFETY: querying owner window bounding rectangle.
    if unsafe { GetWindowRect(owner, &raw mut rc) }.as_bool() {
        let ox = rc.left + ((rc.right - rc.left) - width) / 2;
        let oy = rc.top + ((rc.bottom - rc.top) - height) / 2;
        (ox.max(40), oy.max(40))
    } else {
        (220, 180)
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "Thin wrapper over Win32 CreateWindowExW taking parent, class, text, style, geometry, ID, and font"
)]
fn create_child(
    parent: HWND,
    class: PCWSTR,
    text: &str,
    style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    id: usize,
    font: HFONT,
) -> HWND {
    let wide = to_wide_null(text);
    // SAFETY: creating standard Win32 child control owned by `parent`.
    let ctrl = unsafe {
        CreateWindowExW(
            Default::default(),
            class,
            PCWSTR(wide.as_ptr()),
            windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(style),
            x,
            y,
            w,
            h,
            parent,
            HMENU(id as isize),
            None,
            None,
        )
    };
    set_font(ctrl, font);
    ctrl
}

fn combo_add(combo: HWND, label: &str) {
    let wide = to_wide_null(label);
    // SAFETY: sending `CB_ADDSTRING` with null-terminated UTF-16 string to valid combobox.
    let _ = unsafe {
        SendMessageW(
            combo,
            CB_ADDSTRING,
            WPARAM(0),
            LPARAM(wide.as_ptr() as isize),
        )
    };
}

fn run_modal_until_event(dlg: HWND, state_cell: &RefCell<ModalState>) -> bool {
    let mut msg = MSG::default();
    loop {
        if state_cell.borrow().done {
            return state_cell.borrow().accepted;
        }
        // SAFETY: modal nested message loop with `IsDialogMessageW` for Tab/Enter/Esc support.
        let ret = unsafe { GetMessageW(&raw mut msg, None, 0, 0) };
        if ret.0 <= 0 {
            return false;
        }
        // SAFETY: letting dialog manager handle keyboard navigation inside `dlg`.
        if unsafe { IsDialogMessageW(dlg, &raw mut msg) }.as_bool() {
            continue;
        }
        // SAFETY: standard message translation and dispatch.
        unsafe {
            let _ = TranslateMessage(&raw const msg);
            let _ = DispatchMessageW(&raw const msg);
        }
    }
}

/// Open a native Win32 modal dialog allowing the user to define a custom acceleration rule
/// (IP / CIDR / Domain, Port / Range / `*`, Direction, RTT Gate override, and Note).
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "Native Win32 modal dialog constructs labeled controls, runs validation loop, and cleans up owner state"
)]
pub fn open_add_rule_dialog(
    owner: HWND,
    lang: Language,
    next_id: RuleId,
) -> Option<AccelerationRule> {
    ensure_dialog_class_registered().ok()?;
    let s = strings(lang);
    let state_cell = RefCell::new(ModalState {
        done: false,
        accepted: false,
    });
    let width = 460;
    let height = 345;
    let (x, y) = center_over_owner(owner, width, height);
    let title = to_wide_null(s.dlg_add_rule_title);

    // SAFETY: creating modal popup window owned by `owner`.
    let dlg = unsafe {
        CreateWindowExW(
            WS_EX_DLGMODALFRAME,
            DIALOG_CLASS_NAME,
            PCWSTR(title.as_ptr()),
            WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
            x,
            y,
            width,
            height,
            owner,
            None,
            None,
            Some((&raw const state_cell).cast()),
        )
    };
    if dlg.0 == 0 {
        return None;
    }

    let font = create_ui_font();
    let st_label = (WS_CHILD | WS_VISIBLE).0;
    let st_edit = (WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP).0
        | u32::try_from(ES_AUTOHSCROLL).unwrap_or(0);
    let st_combo =
        (WS_CHILD | WS_VISIBLE | WS_TABSTOP).0 | u32::try_from(CBS_DROPDOWNLIST).unwrap_or(0);
    let st_ok =
        (WS_CHILD | WS_VISIBLE | WS_TABSTOP).0 | u32::try_from(BS_DEFPUSHBUTTON).unwrap_or(1);
    let st_cancel =
        (WS_CHILD | WS_VISIBLE | WS_TABSTOP).0 | u32::try_from(BS_PUSHBUTTON).unwrap_or(0);

    let _ = create_child(
        dlg,
        w!("STATIC"),
        s.dlg_rule_target,
        st_label,
        18,
        18,
        410,
        20,
        0,
        font,
    );
    let ed_target = create_child(
        dlg,
        w!("EDIT"),
        "",
        st_edit,
        18,
        40,
        410,
        26,
        ID_EDIT_TARGET,
        font,
    );

    let _ = create_child(
        dlg,
        w!("STATIC"),
        s.dlg_rule_ports,
        st_label,
        18,
        76,
        200,
        20,
        0,
        font,
    );
    let ed_ports = create_child(
        dlg,
        w!("EDIT"),
        "*",
        st_edit,
        18,
        98,
        195,
        26,
        ID_EDIT_PORTS,
        font,
    );

    let _ = create_child(
        dlg,
        w!("STATIC"),
        s.dlg_rule_direction,
        st_label,
        230,
        76,
        198,
        20,
        0,
        font,
    );
    let cb_dir = create_child(
        dlg,
        w!("COMBOBOX"),
        "",
        st_combo,
        230,
        98,
        198,
        120,
        ID_COMBO_DIR,
        font,
    );
    combo_add(cb_dir, "Outbound");
    combo_add(cb_dir, "Inbound");
    combo_add(cb_dir, "Both");
    // SAFETY: selecting default item 0 in valid combobox.
    let _ = unsafe { SendMessageW(cb_dir, CB_SETCURSEL, WPARAM(0), LPARAM(0)) };

    let _ = create_child(
        dlg,
        w!("STATIC"),
        s.dlg_rule_gate,
        st_label,
        18,
        134,
        200,
        20,
        0,
        font,
    );
    let cb_gate = create_child(
        dlg,
        w!("COMBOBOX"),
        "",
        st_combo,
        18,
        156,
        195,
        120,
        ID_COMBO_GATE,
        font,
    );
    combo_add(cb_gate, "Inherit (Global RTT)");
    combo_add(cb_gate, "Direct (0 ms)");
    combo_add(cb_gate, "Custom RTT (ms)");
    // SAFETY: selecting default item 0 in valid combobox.
    let _ = unsafe { SendMessageW(cb_gate, CB_SETCURSEL, WPARAM(0), LPARAM(0)) };

    let _ = create_child(
        dlg,
        w!("STATIC"),
        s.dlg_rule_rtt_ms,
        st_label,
        230,
        134,
        198,
        20,
        0,
        font,
    );
    let ed_rtt = create_child(
        dlg,
        w!("EDIT"),
        "50",
        st_edit,
        230,
        156,
        198,
        26,
        ID_EDIT_RTT,
        font,
    );

    let _ = create_child(
        dlg,
        w!("STATIC"),
        s.dlg_rule_note,
        st_label,
        18,
        192,
        410,
        20,
        0,
        font,
    );
    let ed_note = create_child(
        dlg,
        w!("EDIT"),
        "",
        st_edit,
        18,
        214,
        410,
        26,
        ID_EDIT_NOTE,
        font,
    );

    let _ = create_child(
        dlg,
        w!("BUTTON"),
        s.dlg_btn_ok,
        st_ok,
        228,
        260,
        96,
        30,
        ID_BTN_OK,
        font,
    );
    let _ = create_child(
        dlg,
        w!("BUTTON"),
        s.dlg_btn_cancel,
        st_cancel,
        332,
        260,
        96,
        30,
        ID_BTN_CANCEL,
        font,
    );

    // SAFETY: disabling owner while modal dialog is active and focusing target input.
    unsafe {
        let _ = EnableWindow(owner, false);
        let _ = ShowWindow(dlg, SW_SHOW);
        let _ = SetFocus(ed_target);
    }

    let mut result = None;
    loop {
        let accepted = run_modal_until_event(dlg, &state_cell);
        if !accepted {
            break;
        }
        let target_raw = read_control_text(ed_target);
        let ports_raw = read_control_text(ed_ports);
        let note_raw = read_control_text(ed_note);
        let rtt_raw = read_control_text(ed_rtt);
        // SAFETY: querying combobox selections.
        let dir_idx = unsafe { SendMessageW(cb_dir, CB_GETCURSEL, WPARAM(0), LPARAM(0)) }.0;
        let gate_idx = unsafe { SendMessageW(cb_gate, CB_GETCURSEL, WPARAM(0), LPARAM(0)) }.0;

        let target = match RuleTarget::parse_auto(&target_raw) {
            Ok(t) => t,
            Err(e) => {
                show_error_box(dlg, s.dlg_validation_err, &format!("Target: {e}"));
                let mut st = state_cell.borrow_mut();
                st.done = false;
                st.accepted = false;
                continue;
            }
        };
        let ports = match PortSpec::parse_str(if ports_raw.trim().is_empty() {
            "*"
        } else {
            &ports_raw
        }) {
            Ok(p) => p,
            Err(e) => {
                show_error_box(dlg, s.dlg_validation_err, &format!("Port: {e}"));
                let mut st = state_cell.borrow_mut();
                st.done = false;
                st.accepted = false;
                continue;
            }
        };
        let direction = match dir_idx {
            1 => RuleDirection::Inbound,
            2 => RuleDirection::Both,
            _ => RuleDirection::Outbound,
        };
        let gate = match gate_idx {
            1 => RuleGateOverride::Direct,
            2 => match rtt_raw.trim().parse::<u32>() {
                Ok(ms) => RuleGateOverride::RttGated { rtt_ms: ms },
                Err(_) => {
                    show_error_box(
                        dlg,
                        s.dlg_validation_err,
                        "RTT (ms) must be a valid integer",
                    );
                    let mut st = state_cell.borrow_mut();
                    st.done = false;
                    st.accepted = false;
                    continue;
                }
            },
            _ => RuleGateOverride::Inherit,
        };

        result = Some(AccelerationRule {
            id: next_id,
            enabled: true,
            note: note_raw.trim().to_owned(),
            target,
            ports,
            direction,
            gate,
        });
        break;
    }

    // SAFETY: re-enabling owner window, destroying modal dialog, and freeing font.
    unsafe {
        let _ = EnableWindow(owner, true);
        let _ = DestroyWindow(dlg);
        let _ = SetForegroundWindow(owner);
        if font.0 != 0 {
            let _ = DeleteObject(font);
        }
    }
    result
}

/// Open a native Win32 modal dialog to edit a configuration parameter's value.
#[must_use]
pub fn open_edit_field_dialog(
    owner: HWND,
    lang: Language,
    title_label: &str,
    path: &str,
    desc: &str,
    current_value: &str,
) -> Option<String> {
    ensure_dialog_class_registered().ok()?;
    let s = strings(lang);
    let state_cell = RefCell::new(ModalState {
        done: false,
        accepted: false,
    });
    let width = 480;
    let height = 225;
    let (x, y) = center_over_owner(owner, width, height);
    let dlg_title = to_wide_null(&format!("{title_label} ({path})"));

    // SAFETY: creating modal popup window owned by `owner`.
    let dlg = unsafe {
        CreateWindowExW(
            WS_EX_DLGMODALFRAME,
            DIALOG_CLASS_NAME,
            PCWSTR(dlg_title.as_ptr()),
            WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
            x,
            y,
            width,
            height,
            owner,
            None,
            None,
            Some((&raw const state_cell).cast()),
        )
    };
    if dlg.0 == 0 {
        return None;
    }

    let font = create_ui_font();
    let st_label = (WS_CHILD | WS_VISIBLE).0;
    let st_edit = (WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP).0
        | u32::try_from(ES_AUTOHSCROLL).unwrap_or(0);
    let st_ok =
        (WS_CHILD | WS_VISIBLE | WS_TABSTOP).0 | u32::try_from(BS_DEFPUSHBUTTON).unwrap_or(1);
    let st_cancel =
        (WS_CHILD | WS_VISIBLE | WS_TABSTOP).0 | u32::try_from(BS_PUSHBUTTON).unwrap_or(0);

    let _ = create_child(dlg, w!("STATIC"), desc, st_label, 18, 16, 430, 44, 0, font);
    let _ = create_child(dlg, w!("STATIC"), path, st_label, 18, 66, 430, 20, 0, font);
    let ed_val = create_child(
        dlg,
        w!("EDIT"),
        current_value,
        st_edit,
        18,
        90,
        430,
        28,
        ID_EDIT_FIELD_VALUE,
        font,
    );
    let _ = create_child(
        dlg,
        w!("BUTTON"),
        s.dlg_btn_ok,
        st_ok,
        248,
        138,
        96,
        30,
        ID_BTN_OK,
        font,
    );
    let _ = create_child(
        dlg,
        w!("BUTTON"),
        s.dlg_btn_cancel,
        st_cancel,
        352,
        138,
        96,
        30,
        ID_BTN_CANCEL,
        font,
    );

    // SAFETY: disabling owner while modal dialog is active and focusing value input.
    unsafe {
        let _ = EnableWindow(owner, false);
        let _ = ShowWindow(dlg, SW_SHOW);
        let _ = SetFocus(ed_val);
    }

    let accepted = run_modal_until_event(dlg, &state_cell);
    let out = accepted.then(|| read_control_text(ed_val));

    // SAFETY: re-enabling owner window, destroying modal dialog, and freeing font.
    unsafe {
        let _ = EnableWindow(owner, true);
        let _ = DestroyWindow(dlg);
        let _ = SetForegroundWindow(owner);
        if font.0 != 0 {
            let _ = DeleteObject(font);
        }
    }
    out
}

fn create_mono_font() -> HFONT {
    // SAFETY: creating standard Consolas 14px logical font; caller destroys with `DeleteObject`.
    unsafe { CreateFontW(-14, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, w!("Consolas")) }
}

fn format_bps_compact(bps: u64) -> String {
    if bps >= 1_000_000_000 {
        format!("{:.2} Gbps", (bps as f64) / 1_000_000_000.0)
    } else if bps >= 1_000_000 {
        format!("{:.1} Mbps", (bps as f64) / 1_000_000.0)
    } else if bps >= 1_000 {
        format!("{:.1} Kbps", (bps as f64) / 1_000.0)
    } else {
        format!("{bps} bps")
    }
}

/// Open a native modal window displaying all currently active BBRv3 IP connections.
pub fn open_active_flows_dialog(
    owner: HWND,
    lang: Language,
    total_flows: u32,
    flows: &[FlowRowSnapshot],
) {
    if ensure_dialog_class_registered().is_err() {
        return;
    }
    let s = strings(lang);
    let state_cell = RefCell::new(ModalState {
        done: false,
        accepted: false,
    });

    let width = 880;
    let height = 500;
    let (x, y) = center_over_owner(owner, width, height);
    let title_str = format!("{} ({total_flows})", s.dlg_active_flows_title);
    let title = to_wide_null(&title_str);

    // SAFETY: creating native modal dialog owned by `owner`.
    let dlg = unsafe {
        CreateWindowExW(
            WS_EX_DLGMODALFRAME,
            DIALOG_CLASS_NAME,
            PCWSTR(title.as_ptr()),
            WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
            x,
            y,
            width,
            height,
            owner,
            None,
            None,
            Some((&raw const state_cell).cast()),
        )
    };
    if dlg.0 == 0 {
        return;
    }

    let ui_font = create_ui_font();
    let mono_font = create_mono_font();
    let st_list = (WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP | WS_VSCROLL | WS_HSCROLL).0
        | u32::try_from(ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_AUTOHSCROLL).unwrap_or(0);
    let st_close =
        (WS_CHILD | WS_VISIBLE | WS_TABSTOP).0 | u32::try_from(BS_DEFPUSHBUTTON).unwrap_or(1);

    let body_text = if flows.is_empty() {
        s.dlg_active_flows_empty.to_owned()
    } else {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(flows.len().saturating_mul(120).saturating_add(160));
        let _ = writeln!(
            out,
            "{:<4} {:<26} {:<24} {:<8} {:<7} {:<16} {:<10} {:<22} {:<6}\r",
            "#",
            "Remote IP:Port",
            "Local IP:Port",
            "Dir",
            "Rule",
            "BBRv3 State",
            "RTT",
            "TX / RX",
            "CWND"
        );
        let _ = writeln!(out, "{}\r", "-".repeat(122));
        for (idx, f) in flows.iter().enumerate() {
            let rule_lbl = match f.rule_id {
                Some(0x7FFF_FFFF) => "AUTO".to_owned(),
                Some(id) => format!("#{id}"),
                None => "-".to_owned(),
            };
            let bbr_lbl = match &f.probe_bw_phase {
                Some(phase) if !phase.is_empty() => format!("{}/{phase}", f.bbr_state),
                _ => f.bbr_state.clone(),
            };
            let rtt_lbl = f
                .rtprop_ms
                .map_or_else(|| "-".to_owned(), |ms| format!("{ms:.1} ms"));
            let rate_lbl = format!(
                "{} / {}",
                format_bps_compact(f.tx_bps),
                format_bps_compact(f.rx_bps)
            );
            let _ = writeln!(
                out,
                "{:<4} {:<26} {:<24} {:<8} {:<7} {:<16} {:<10} {:<22} {:<6}\r",
                idx + 1,
                f.remote_addr,
                f.local_addr,
                f.direction,
                rule_lbl,
                bbr_lbl,
                rtt_lbl,
                rate_lbl,
                f.cwnd_packets,
            );
        }
        out
    };

    let ed_list = create_child(
        dlg,
        w!("EDIT"),
        &body_text,
        st_list,
        14,
        14,
        width - 42,
        height - 104,
        0,
        mono_font,
    );
    let btn_close = create_child(
        dlg,
        w!("BUTTON"),
        s.dlg_btn_close,
        st_close,
        width - 128,
        height - 78,
        100,
        30,
        ID_BTN_CANCEL,
        ui_font,
    );

    // SAFETY: disabling owner while modal dialog is active and focusing close button.
    unsafe {
        let _ = EnableWindow(owner, false);
        let _ = ShowWindow(dlg, SW_SHOW);
        let _ = SetFocus(btn_close);
    }
    let _ = ed_list;
    let _ = run_modal_until_event(dlg, &state_cell);

    // SAFETY: re-enabling owner window, destroying modal dialog, and freeing fonts.
    unsafe {
        let _ = EnableWindow(owner, true);
        let _ = DestroyWindow(dlg);
        let _ = SetForegroundWindow(owner);
        if ui_font.0 != 0 {
            let _ = DeleteObject(ui_font);
        }
        if mono_font.0 != 0 {
            let _ = DeleteObject(mono_font);
        }
    }
}
