use std::mem::size_of;
use windows::{
    Win32::{
        Foundation::{HWND, POINT},
        UI::{
            Shell::{
                NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_ERROR, NIM_ADD, NIM_DELETE,
                NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW,
            },
            WindowsAndMessaging::{
                AppendMenuW, CreatePopupMenu, DestroyMenu, GetCursorPos, HICON, MF_STRING,
                PostMessageW, SetForegroundWindow, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON,
                TrackPopupMenu, WM_APP, WM_NULL,
            },
        },
    },
    core::w,
};

pub const WM_TRAY_EVENT: u32 = WM_APP + 2;
pub const MENU_TRAY_OPEN: u16 = 4001;
pub const MENU_TRAY_EXIT: u16 = 4002;

pub struct TrayController {
    hwnd: HWND,
    icon: HICON,
    visible: bool,
}

impl TrayController {
    #[must_use]
    pub const fn new(hwnd: HWND, icon: HICON) -> Self {
        Self {
            hwnd,
            icon,
            visible: false,
        }
    }

    fn base_data(&self) -> NOTIFYICONDATAW {
        let mut data = NOTIFYICONDATAW {
            cbSize: u32::try_from(size_of::<NOTIFYICONDATAW>()).unwrap_or(0),
            hWnd: self.hwnd,
            uID: 1,
            uFlags: NIF_ICON | NIF_TIP | NIF_MESSAGE,
            uCallbackMessage: WM_TRAY_EVENT,
            hIcon: self.icon,
            ..Default::default()
        };
        copy_wide("BBR3 Edge Relay", &mut data.szTip);
        data
    }

    pub fn show_icon(&mut self) {
        if self.visible {
            return;
        }
        let data = self.base_data();
        // SAFETY: `data.cbSize` is initialized and `hWnd` is valid.
        if unsafe { Shell_NotifyIconW(NIM_ADD, &raw const data) }.as_bool() {
            self.visible = true;
        }
    }

    pub fn hide_icon(&mut self) {
        if !self.visible {
            return;
        }
        let data = self.base_data();
        // SAFETY: `data.cbSize` is initialized and `hWnd` is valid.
        let _ = unsafe { Shell_NotifyIconW(NIM_DELETE, &raw const data) };
        self.visible = false;
    }

    pub fn show_severe_error_notification(&mut self, title: &str, detail: &str) {
        if !self.visible {
            self.show_icon();
        }
        let mut data = self.base_data();
        data.uFlags |= NIF_INFO;
        data.dwInfoFlags = NIIF_ERROR;
        copy_wide(title, &mut data.szInfoTitle);
        copy_wide(detail, &mut data.szInfo);
        // SAFETY: `data` buffers are NUL-terminated and bounded.
        let _ = unsafe { Shell_NotifyIconW(NIM_MODIFY, &raw const data) };
    }

    #[must_use]
    pub fn show_context_menu(&self) -> Option<u16> {
        // SAFETY: popup menu is destroyed unconditionally before returning.
        let Ok(menu) = (unsafe { CreatePopupMenu() }) else {
            return None;
        };
        let mut pos = POINT::default();
        let chosen = unsafe {
            let _ = AppendMenuW(
                menu,
                MF_STRING,
                usize::from(MENU_TRAY_OPEN),
                w!("Open BBR3 Edge Relay"),
            );
            let _ = AppendMenuW(menu, MF_STRING, usize::from(MENU_TRAY_EXIT), w!("Exit GUI"));
            let _ = GetCursorPos(&raw mut pos);
            let _ = SetForegroundWindow(self.hwnd);
            let cmd = TrackPopupMenu(
                menu,
                TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                pos.x,
                pos.y,
                0,
                self.hwnd,
                None,
            );
            let _ = DestroyMenu(menu);
            let _ = PostMessageW(self.hwnd, WM_NULL, None, None);
            cmd
        };
        u16::try_from(chosen.0).ok().filter(|&id| id != 0)
    }
}

impl Drop for TrayController {
    fn drop(&mut self) {
        self.hide_icon();
    }
}

fn copy_wide(text: &str, dst: &mut [u16]) {
    if dst.is_empty() {
        return;
    }
    let max_units = dst.len().saturating_sub(1);
    let mut i = 0usize;
    for unit in text.encode_utf16().take(max_units) {
        if let Some(slot) = dst.get_mut(i) {
            *slot = unit;
        }
        i += 1;
    }
    if let Some(nul) = dst.get_mut(i) {
        *nul = 0;
    }
}
