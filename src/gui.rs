//! Native Windows controls around the existing foreground runtime.
use bbr3_edge_relay::config::Config;
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    ffi::OsString,
    fs::{self, OpenOptions},
    io::{self, Write},
    mem::size_of,
    net::SocketAddr,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::PathBuf,
    ptr::{null, null_mut},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Release},
        mpsc::{self, Receiver, Sender},
    },
    thread,
    time::Duration,
};
use windows_sys::{
    Win32::{
        Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
        Graphics::Gdi::{COLOR_WINDOW, CreateFontW, DeleteObject, HBRUSH, HFONT},
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            Controls::Dialogs::{
                CommDlgExtendedError, GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST,
                OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
            },
            Controls::EM_SETREADONLY,
            Input::KeyboardAndMouse::{EnableWindow, SetFocus},
            Shell::{
                NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
                Shell_NotifyIconW,
            },
            WindowsAndMessaging::*,
        },
    },
    w,
};

const START: u16 = 100;
const STOP: u16 = 101;
const TRAY: u16 = 102;
const EXPORT: u16 = 103;
const OPEN: u16 = 104;
const CREATE: u16 = 105;
const REFRESH: u16 = 106;
const TRAY_OPEN: u16 = 107;
const TRAY_EXIT: u16 = 108;
const TRAY_EVENT: u32 = WM_APP + 1;
const UI_TIMER: usize = 1;
const METRIC_LABELS: [&str; 9] = [
    "Active flows",
    "WAN goodput",
    "Largest BtlBw",
    "Min RTprop",
    "Total pacing rate",
    "Highest flow loss",
    "Avg RX batch size",
    "Injection errors",
    "Peak timer delay",
];

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

fn set_text(hwnd: HWND, value: &str) {
    unsafe { SetWindowTextW(hwnd, wide(value).as_ptr()) };
}

fn text_path(hwnd: HWND) -> io::Result<PathBuf> {
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    let mut buf = vec![0; len as usize + 1];
    let copied = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), len + 1) };
    if copied == 0 {
        return Err(io::Error::other("Choose a configuration file."));
    }
    std::path::absolute(PathBuf::from(OsString::from_wide(&buf[..copied as usize])))
}

fn set_path(hwnd: HWND, path: PathBuf) {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    unsafe { SetWindowTextW(hwnd, wide.as_ptr()) };
}

fn choose_file(owner: HWND, export: bool) -> io::Result<Option<PathBuf>> {
    let mut file = vec![0; 32_768];
    let mut request = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: owner,
        lpstrFile: file.as_mut_ptr(),
        nMaxFile: file.len() as u32,
        Flags: OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST,
        ..Default::default()
    };
    let ok = unsafe {
        if export {
            let name = wide("bbr3-diagnostics.json");
            file[..name.len()].copy_from_slice(&name);
            request.lpstrFilter = w!("JSON report\0*.json\0");
            request.lpstrDefExt = w!("json");
            request.Flags |= OFN_OVERWRITEPROMPT;
            GetSaveFileNameW(&mut request)
        } else {
            request.lpstrFilter = w!("TOML configuration\0*.toml\0All files\0*.*\0");
            request.Flags |= OFN_FILEMUSTEXIST;
            GetOpenFileNameW(&mut request)
        }
    };
    if ok == 0 {
        let error = unsafe { CommDlgExtendedError() };
        return if error == 0 {
            Ok(None)
        } else {
            Err(io::Error::other(format!("File dialog error 0x{error:X}")))
        };
    }
    let end = file.iter().position(|&c| c == 0).unwrap_or(file.len());
    Ok(Some(PathBuf::from(OsString::from_wide(&file[..end]))))
}

enum Event {
    Ready(SocketAddr),
    Finished(io::Result<()>),
    Metrics {
        result: io::Result<Value>,
        once: bool,
        id: u64,
    },
}

struct Engine {
    stop: Arc<AtomicBool>,
    thread: thread::JoinHandle<()>,
}

struct Monitor {
    halt: Sender<()>,
    thread: thread::JoinHandle<()>,
    addr: SocketAddr,
    id: u64,
}

impl Monitor {
    fn start(addr: SocketAddr, output: Sender<Event>, once: bool, id: u64) -> io::Result<Self> {
        let (halt, rx) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("gui-telemetry".into())
            .spawn(move || {
                loop {
                    let result = crate::status::query(addr);
                    if output.send(Event::Metrics { result, once, id }).is_err() || once {
                        return;
                    }
                    match rx.recv_timeout(Duration::from_millis(500)) {
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        _ => return,
                    }
                }
            })?;
        Ok(Self {
            halt,
            thread,
            addr,
            id,
        })
    }
}

struct Font(HFONT);

impl Font {
    fn new(height: i32, weight: i32) -> Self {
        Self(unsafe {
            CreateFontW(
                height,
                0,
                0,
                0,
                weight,
                0,
                0,
                0,
                1,
                0,
                0,
                5,
                0,
                w!("Segoe UI"),
            )
        })
    }
}

impl Drop for Font {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { DeleteObject(self.0) };
        }
    }
}

struct Controls {
    path: HWND,
    start: HWND,
    stop: HWND,
    tray: HWND,
    open: HWND,
    create: HWND,
    refresh: HWND,
    export: HWND,
    status: HWND,
    metrics: [HWND; METRIC_LABELS.len()],
    _fonts: [Font; 3],
}

struct ControlBuilder {
    parent: HWND,
    instance: HINSTANCE,
}

impl ControlBuilder {
    fn add(
        &self,
        class: *const u16,
        text: &str,
        bounds: (i32, i32, i32, i32),
        id: u16,
        styles: (u32, u32),
        font: &Font,
    ) -> io::Result<HWND> {
        let (x, y, width, height) = bounds;
        let (style, extended) = styles;
        let control = unsafe {
            CreateWindowExW(
                extended,
                class,
                wide(text).as_ptr(),
                WS_CHILD | WS_VISIBLE | style,
                x,
                y,
                width,
                height,
                self.parent,
                usize::from(id) as HMENU,
                self.instance,
                null(),
            )
        };
        if control.is_null() {
            return Err(io::Error::last_os_error());
        }
        if !font.0.is_null() {
            unsafe { SendMessageW(control, WM_SETFONT, font.0 as WPARAM, 1) };
        }
        Ok(control)
    }

    fn label(&self, text: &str, bounds: (i32, i32, i32, i32), font: &Font) -> io::Result<HWND> {
        self.add(w!("STATIC"), text, bounds, 0, (0, 0), font)
    }

    fn button(
        &self,
        text: &str,
        bounds: (i32, i32, i32, i32),
        id: u16,
        font: &Font,
    ) -> io::Result<HWND> {
        self.add(w!("BUTTON"), text, bounds, id, (WS_TABSTOP, 0), font)
    }
}

impl Controls {
    fn create(hwnd: HWND, instance: HINSTANCE, path: PathBuf) -> io::Result<Self> {
        let body = Font::new(-16, 400);
        let strong = Font::new(-18, 600);
        let title = Font::new(-29, 600);
        let ui = ControlBuilder {
            parent: hwnd,
            instance,
        };
        ui.label("BBR3 Edge Relay", (24, 17, 680, 40), &title)?;
        ui.label(
            "Local host acceleration  •  WinDivert",
            (26, 60, 670, 25),
            &body,
        )?;
        ui.label("Configuration file", (26, 101, 670, 22), &strong)?;
        let path_control = ui.add(
            w!("EDIT"),
            "",
            (26, 128, 526, 28),
            0,
            (WS_TABSTOP | ES_AUTOHSCROLL as u32, WS_EX_CLIENTEDGE),
            &body,
        )?;
        set_path(path_control, path);
        let open = ui.button("&Browse…", (562, 128, 82, 28), OPEN, &body)?;
        let create = ui.button("&Create", (654, 128, 78, 28), CREATE, &body)?;
        let start = ui.button("&Start", (26, 176, 90, 33), START, &body)?;
        let stop = ui.button("S&top", (126, 176, 90, 33), STOP, &body)?;
        let refresh = ui.button("Read &status", (226, 176, 126, 33), REFRESH, &body)?;
        let export = ui.button("&Export JSON…", (362, 176, 128, 33), EXPORT, &body)?;
        let tray = ui.button("Minimize to tra&y", (574, 176, 158, 33), TRAY, &body)?;
        let status = ui.label(
            "Ready. Choose a configuration to start.",
            (26, 221, 706, 58),
            &body,
        )?;
        ui.label("Runtime metrics", (26, 284, 670, 26), &strong)?;
        let mut metrics = [null_mut(); METRIC_LABELS.len()];
        for (index, label) in METRIC_LABELS.iter().enumerate() {
            let x = 26 + (index % 3) as i32 * 235;
            let y = 320 + (index / 3) as i32 * 58;
            ui.label(label, (x, y, 226, 22), &body)?;
            metrics[index] = ui.label("—", (x, y + 21, 226, 26), &strong)?;
        }
        Ok(Self {
            path: path_control,
            start,
            stop,
            tray,
            open,
            create,
            refresh,
            export,
            status,
            metrics,
            _fonts: [body, strong, title],
        })
    }
}

struct Window {
    hwnd: HWND,
    controls: Option<Controls>,
    engine: Option<Engine>,
    monitor: Option<Monitor>,
    monitor_id: u64,
    events: Receiver<Event>,
    sender: Sender<Event>,
    snapshot: Option<(SocketAddr, Value)>,
    values: Option<[String; METRIC_LABELS.len()]>,
    stopping: bool,
    exiting: bool,
    hidden: bool,
    icon: HICON,
    taskbar_created: u32,
}

impl Window {
    fn controls(&self) -> &Controls {
        self.controls.as_ref().expect("window is initialized")
    }

    fn status(&self, text: &str) {
        set_text(self.controls().status, text);
    }

    fn update_buttons(&self) {
        let ui = self.controls();
        let running = self.engine.is_some();
        let busy = running || self.monitor.is_some();
        unsafe {
            EnableWindow(ui.start, (!busy).into());
            EnableWindow(ui.stop, (running && !self.stopping).into());
            EnableWindow(ui.open, (!busy).into());
            EnableWindow(ui.create, (!busy).into());
            EnableWindow(ui.refresh, (!busy).into());
            EnableWindow(ui.export, self.snapshot.is_some().into());
            EnableWindow(ui.tray, (!self.exiting).into());
            SendMessageW(ui.path, EM_SETREADONLY, usize::from(busy), 0);
        }
    }

    fn clear_snapshot(&mut self) {
        self.snapshot = None;
        self.values = None;
        for control in self.controls().metrics {
            set_text(control, "—");
        }
    }

    fn start(&mut self) -> io::Result<()> {
        if self.engine.is_some() || self.monitor.is_some() {
            return Ok(());
        }
        let path = text_path(self.controls().path)?;
        self.arm_timer()?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let output = self.sender.clone();
        let thread = thread::Builder::new()
            .name("gui-relay-control".into())
            .spawn(move || {
                let result = Config::load(&path).and_then(|config| {
                    let ready = output.clone();
                    let addr = config.telemetry.listen;
                    crate::runtime::run(path, flag, move || {
                        let _ = ready.send(Event::Ready(addr));
                        Ok(())
                    })
                });
                let _ = output.send(Event::Finished(result));
            })?;
        self.engine = Some(Engine { stop, thread });
        self.clear_snapshot();
        self.status("Starting relay…");
        self.update_buttons();
        Ok(())
    }

    fn stop(&mut self) {
        if let Some(engine) = &self.engine {
            engine.stop.store(true, Release);
            self.stopping = true;
            self.stop_monitor();
            self.status("Stopping relay and draining captured traffic…");
            self.update_buttons();
        }
    }

    fn stop_monitor(&mut self) {
        if let Some(monitor) = self.monitor.take() {
            let _ = monitor.halt.send(());
            // A socket query may still be in progress. The UI stays responsive.
            drop(monitor.thread);
        }
    }

    fn arm_timer(&self) -> io::Result<()> {
        if unsafe { SetTimer(self.hwnd, UI_TIMER, 250, None) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn start_monitor(&mut self, addr: SocketAddr, once: bool) -> io::Result<()> {
        self.monitor_id = self.monitor_id.wrapping_add(1);
        self.monitor = Some(Monitor::start(
            addr,
            self.sender.clone(),
            once,
            self.monitor_id,
        )?);
        Ok(())
    }

    fn refresh(&mut self) -> io::Result<()> {
        if self.engine.is_some() || self.monitor.is_some() {
            return Ok(());
        }
        let addr = match text_path(self.controls().path) {
            Ok(path) if path.exists() => Config::load(&path)?.telemetry.listen,
            _ => Config::default().telemetry.listen,
        };
        self.arm_timer()?;
        self.start_monitor(addr, true)?;
        self.status("Reading local relay metrics…");
        self.update_buttons();
        Ok(())
    }

    fn export(&self) -> io::Result<()> {
        let Some((addr, snapshot)) = &self.snapshot else {
            return Ok(());
        };
        if let Some(path) = choose_file(self.hwnd, true)? {
            let report = json!({
                "version": env!("CARGO_PKG_VERSION"),
                "mode": "local_host",
                "backend": "WinDivert",
                "telemetry_endpoint": addr,
                "metrics": snapshot,
            });
            fs::write(
                path,
                serde_json::to_vec_pretty(&report).map_err(io::Error::other)?,
            )?;
            self.status("Diagnostics JSON saved.");
        }
        Ok(())
    }

    fn command(&mut self, id: u16) -> io::Result<()> {
        if self.exiting {
            return Ok(());
        }
        match id {
            START => self.start()?,
            STOP => self.stop(),
            REFRESH => self.refresh()?,
            EXPORT => self.export()?,
            OPEN => {
                if let Some(path) = choose_file(self.hwnd, false)? {
                    set_path(self.controls().path, path);
                }
            }
            CREATE => {
                let config = text_path(self.controls().path)?;
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(config)?;
                file.write_all(include_bytes!("../config.example.toml"))?;
                self.status("Configuration created. Edit target_ips to select remote peers.");
            }
            TRAY => self.hide()?,
            TRAY_OPEN => self.restore(),
            TRAY_EXIT => self.exit(),
            _ => {}
        }
        Ok(())
    }

    fn poll(&mut self) {
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::Ready(addr) if !self.stopping => {
                    self.status("Relay running. Waiting for telemetry…");
                    if let Err(e) = self.start_monitor(addr, false) {
                        self.status(&format!("Relay running. Metrics monitor error: {e}"));
                    }
                }
                Event::Ready(_) => {}
                Event::Finished(result) => {
                    self.stop_monitor();
                    if let Some(engine) = self.engine.take() {
                        let _ = engine.thread.join();
                    }
                    self.stopping = false;
                    if self.exiting {
                        unsafe { DestroyWindow(self.hwnd) };
                        break;
                    }
                    let message = match result {
                        Ok(()) => "Relay stopped.".to_owned(),
                        Err(e) => format!("Relay exited: {e}"),
                    };
                    self.status(&message);
                    self.update_buttons();
                }
                Event::Metrics { result, once, id } => {
                    let Some(monitor) = self.monitor.as_ref().filter(|monitor| monitor.id == id)
                    else {
                        continue;
                    };
                    let addr = monitor.addr;
                    if once {
                        self.stop_monitor();
                    }
                    match result {
                        Ok(snapshot) => {
                            self.display_metrics(&snapshot);
                            let targets = snapshot["targets"]
                                .as_object()
                                .map_or(0, |targets| targets.len());
                            self.status(if once {
                                "Metrics read from the local relay."
                            } else if targets == 0 {
                                "Relay running with an empty target allowlist."
                            } else {
                                "Relay running."
                            });
                            self.snapshot = Some((addr, snapshot));
                        }
                        Err(e) => self.status(&format!("Relay metrics unavailable: {e}")),
                    }
                    self.update_buttons();
                }
            }
        }
        if self.engine.is_none() && self.monitor.is_none() && !self.exiting {
            unsafe { KillTimer(self.hwnd, UI_TIMER) };
        }
    }

    fn display_metrics(&mut self, snapshot: &Value) {
        let values = summarize(snapshot);
        for (index, value) in values.iter().enumerate() {
            if self.values.as_ref().is_none_or(|old| old[index] != *value) {
                set_text(self.controls().metrics[index], value);
            }
        }
        self.values = Some(values);
    }

    fn notify_data(&self) -> NOTIFYICONDATAW {
        let mut data = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: 1,
            uFlags: NIF_ICON | NIF_TIP | NIF_MESSAGE,
            hIcon: self.icon,
            uCallbackMessage: TRAY_EVENT,
            ..Default::default()
        };
        let title = wide("BBR3 Edge Relay");
        data.szTip[..title.len()].copy_from_slice(&title);
        data
    }

    fn hide(&mut self) -> io::Result<()> {
        if unsafe { Shell_NotifyIconW(NIM_ADD, &self.notify_data()) } == 0 {
            return Err(io::Error::other(
                "Could not add the notification area icon.",
            ));
        }
        self.hidden = true;
        unsafe { ShowWindow(self.hwnd, SW_HIDE) };
        Ok(())
    }

    fn restore(&mut self) {
        self.remove_icon();
        unsafe {
            ShowWindow(self.hwnd, SW_RESTORE);
            SetForegroundWindow(self.hwnd);
        }
    }

    fn remove_icon(&mut self) {
        if self.hidden {
            unsafe { Shell_NotifyIconW(NIM_DELETE, &self.notify_data()) };
            self.hidden = false;
        }
    }

    fn tray_menu(&mut self) {
        let menu = unsafe { CreatePopupMenu() };
        if menu.is_null() {
            self.restore();
            return;
        }
        let mut pos = POINT::default();
        let id = unsafe {
            AppendMenuW(
                menu,
                MF_STRING,
                usize::from(TRAY_OPEN),
                w!("Open BBR3 Edge Relay"),
            );
            AppendMenuW(menu, MF_STRING, usize::from(TRAY_EXIT), w!("Stop and exit"));
            GetCursorPos(&mut pos);
            SetForegroundWindow(self.hwnd);
            let id = TrackPopupMenu(
                menu,
                TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                pos.x,
                pos.y,
                0,
                self.hwnd,
                null(),
            );
            DestroyMenu(menu);
            PostMessageW(self.hwnd, WM_NULL, 0, 0);
            id
        };
        if let Err(e) = self.command(id as u16) {
            self.status(&e.to_string());
        }
    }

    fn exit(&mut self) {
        self.exiting = true;
        if self.engine.is_some() {
            self.restore();
            self.stop();
        } else {
            self.stop_monitor();
            self.remove_icon();
            unsafe { DestroyWindow(self.hwnd) };
        }
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        self.remove_icon();
        self.stop_monitor();
        if let Some(engine) = self.engine.take() {
            engine.stop.store(true, Release);
            let _ = engine.thread.join();
        }
    }
}

fn summarize(snapshot: &Value) -> [String; METRIC_LABELS.len()] {
    fn rate(value: u64) -> String {
        if value >= 1_000_000_000 {
            format!("{:.2} Gbps", value as f64 / 1_000_000_000.0)
        } else {
            format!("{:.2} Mbps", value as f64 / 1_000_000.0)
        }
    }
    let flows = snapshot["flows"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let counters = snapshot["workers"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let fields = |key: &'static str| flows.iter().filter_map(move |flow| flow[key].as_u64());
    let sums = |key: &'static str| fields(key).fold(0, u64::saturating_add);
    let total = |key: &str| {
        counters
            .iter()
            .filter_map(|worker| worker[key].as_u64())
            .fold(0, u64::saturating_add)
    };
    let batches = total("rx_batches");
    [
        flows.len().to_string(),
        rate(sums("throughput_bps")),
        fields("btl_bw_bps").max().map_or_else(|| "—".into(), rate),
        fields("rtprop_us")
            .min()
            .map_or_else(|| "—".into(), |us| format!("{:.2} ms", us as f64 / 1000.0)),
        rate(sums("pacing_rate_bps")),
        flows
            .iter()
            .filter_map(|flow| flow["loss_rate"].as_f64())
            .reduce(f64::max)
            .map_or_else(|| "—".into(), |loss| format!("{:.2}%", loss * 100.0)),
        if batches == 0 {
            "—".into()
        } else {
            format!("{:.1} packets", total("rx_packets") as f64 / batches as f64)
        },
        snapshot["injection_errors"]
            .as_u64()
            .map_or_else(|| "—".into(), |count| count.to_string()),
        counters
            .iter()
            .filter_map(|worker| worker["deadline_late_max_us"].as_u64())
            .max()
            .map_or_else(|| "—".into(), |delay| format!("{delay} µs")),
    ]
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_NCCREATE => {
            // The Box outlives the HWND and is only accessed on the owning UI thread.
            let create = unsafe { &*(lparam as *const CREATESTRUCTW) };
            unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, create.lpCreateParams as isize) };
        }
        WM_NCDESTROY => {
            unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) };
        }
        WM_DESTROY => {
            unsafe { PostQuitMessage(0) };
            return 0;
        }
        _ => {}
    }
    let data = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const RefCell<Window>;
    if let Some(data) = unsafe { data.as_ref() }
        && let Ok(mut state) = data.try_borrow_mut()
        && state.controls.is_some()
    {
        match message {
            WM_COMMAND if (wparam >> 16) == 0 => {
                if let Err(e) = state.command(wparam as u16) {
                    state.status(&e.to_string());
                }
                return 0;
            }
            WM_TIMER if wparam == UI_TIMER => {
                state.poll();
                return 0;
            }
            WM_CLOSE => {
                state.exit();
                return 0;
            }
            TRAY_EVENT => {
                match lparam as u32 {
                    WM_LBUTTONDBLCLK | WM_LBUTTONUP => state.restore(),
                    WM_RBUTTONUP => state.tray_menu(),
                    _ => {}
                }
                return 0;
            }
            message if message == state.taskbar_created && state.hidden => {
                unsafe { Shell_NotifyIconW(NIM_ADD, &state.notify_data()) };
                return 0;
            }
            _ => {}
        }
    }
    unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
}

pub fn run(config: PathBuf) -> io::Result<()> {
    let config = if config == PathBuf::from("config.toml") && !config.is_file() {
        std::env::current_exe()?.with_file_name(config)
    } else {
        std::path::absolute(config)?
    };
    let instance = unsafe { GetModuleHandleW(null()) };
    let icon = unsafe { LoadIconW(null_mut(), IDI_APPLICATION) };
    let class_name = w!("Bbr3EdgeRelayDesktop");
    let class = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(window_proc),
        hInstance: instance,
        hIcon: icon,
        hIconSm: icon,
        hCursor: unsafe { LoadCursorW(null_mut(), IDC_ARROW) },
        hbrBackground: (COLOR_WINDOW + 1) as HBRUSH,
        lpszClassName: class_name,
        ..Default::default()
    };
    if unsafe { RegisterClassExW(&class) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let (sender, events) = mpsc::channel();
    let state = Box::new(RefCell::new(Window {
        hwnd: null_mut(),
        controls: None,
        engine: None,
        monitor: None,
        monitor_id: 0,
        sender,
        events,
        snapshot: None,
        values: None,
        stopping: false,
        exiting: false,
        hidden: false,
        icon,
        taskbar_created: unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) },
    }));
    let style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: 758,
        bottom: 503,
    };
    unsafe { AdjustWindowRectEx(&mut rect, style, 0, 0) };
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name,
            w!("BBR3 Edge Relay"),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            rect.right - rect.left,
            rect.bottom - rect.top,
            null_mut(),
            null_mut(),
            instance,
            (&*state as *const RefCell<Window>).cast(),
        )
    };
    if hwnd.is_null() {
        return Err(io::Error::last_os_error());
    }
    let ui = match Controls::create(hwnd, instance, config) {
        Ok(ui) => ui,
        Err(e) => {
            unsafe { DestroyWindow(hwnd) };
            return Err(e);
        }
    };
    {
        let mut state = state.borrow_mut();
        state.hwnd = hwnd;
        let path = ui.path;
        state.controls = Some(ui);
        state.update_buttons();
        unsafe { SetFocus(path) };
    }
    unsafe { ShowWindow(hwnd, SW_SHOWNORMAL) };
    let mut msg = MSG::default();
    loop {
        match unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) } {
            0 => return Ok(()),
            -1 => {
                let error = io::Error::last_os_error();
                unsafe { DestroyWindow(hwnd) };
                return Err(error);
            }
            _ => unsafe {
                if IsDialogMessageW(hwnd, &msg) == 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_use_the_existing_snapshot_and_aggregate_the_displayed_units() {
        let source = json!({
            "flows": [
                {"throughput_bps": 750_000_000, "btl_bw_bps": 800_000_000,
                    "rtprop_us": 58_000, "pacing_rate_bps": 850_000_000, "loss_rate": 0.001},
                {"throughput_bps": 500_000_000, "btl_bw_bps": null,
                    "rtprop_us": 64_000, "pacing_rate_bps": 600_000_000, "loss_rate": 0.02}
            ],
            "workers": [
                {"rx_packets": 8, "rx_batches": 4, "deadline_late_max_us": 30},
                {"rx_packets": 20, "rx_batches": 3, "deadline_late_max_us": 260}
            ],
            "injection_errors": 3
        });
        assert_eq!(
            summarize(&source),
            [
                "2",
                "1.25 Gbps",
                "800.00 Mbps",
                "58.00 ms",
                "1.45 Gbps",
                "2.00%",
                "4.0 packets",
                "3",
                "260 µs"
            ]
        );
    }
}
