use crate::{
    i18n::{Language, strings},
    state::{
        AppState, BackendChoice, HitAction, HitRect, NavPage, format_bps, u64_to_f64,
        visible_row_range,
    },
    theme::{Palette, Rgba, ThemeMode},
};
use bbr3_ipc::{
    protocol::ServiceLifecycleState,
    rules::DnsRuleStatus,
    schema::{ApplyEffect, FieldValueKind, PerformanceProfileKind},
};
use windows::{
    Win32::{
        Foundation::HWND,
        Graphics::{
            Direct2D::{
                Common::{D2D_POINT_2F, D2D_RECT_F, D2D_SIZE_U},
                D2D1_DRAW_TEXT_OPTIONS_CLIP, D2D1_FACTORY_TYPE_SINGLE_THREADED,
                D2D1_HWND_RENDER_TARGET_PROPERTIES, D2D1_PRESENT_OPTIONS_NONE,
                D2D1_RENDER_TARGET_PROPERTIES, D2D1_RENDER_TARGET_TYPE_SOFTWARE, D2D1_ROUNDED_RECT,
                D2D1CreateFactory, ID2D1Factory, ID2D1HwndRenderTarget, ID2D1SolidColorBrush,
            },
            DirectWrite::{
                DWRITE_FACTORY_TYPE_SHARED, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL,
                DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_WEIGHT_SEMI_BOLD,
                DWRITE_PARAGRAPH_ALIGNMENT_CENTER, DWRITE_TEXT_ALIGNMENT_LEADING,
                DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_WORD_WRAPPING_NO_WRAP, DWriteCreateFactory,
                IDWriteFactory, IDWriteTextFormat,
            },
        },
    },
    core::{PCWSTR, w},
};

const SIDEBAR_W: f32 = 186.0;
const STATUSBAR_H: f32 = 30.0;

pub struct D2DRenderer {
    d2d_factory: ID2D1Factory,
    dwrite: IDWriteFactory,
    target: Option<ID2D1HwndRenderTarget>,
    fmt_title: IDWriteTextFormat,
    fmt_heading: IDWriteTextFormat,
    fmt_kpi: IDWriteTextFormat,
    fmt_body: IDWriteTextFormat,
    fmt_small: IDWriteTextFormat,
    fmt_mono: IDWriteTextFormat,
}

impl D2DRenderer {
    /// # Errors
    /// Returns a Win32 error string if Direct2D or DirectWrite factory creation fails.
    pub fn new() -> Result<Self, String> {
        // SAFETY: Direct2D single-threaded factory is confined to the Win32 UI thread.
        let d2d_factory: ID2D1Factory =
            unsafe { D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None) }
                .map_err(|e| format!("D2D1CreateFactory failed: {e}"))?;
        // SAFETY: `DWriteCreateFactory` returns an `IDWriteFactory` COM interface.
        let dwrite: IDWriteFactory = unsafe { DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED) }
            .map_err(|e| format!("DWriteCreateFactory failed: {e}"))?;

        let make_fmt = |family: PCWSTR, weight, size: f32| -> Result<IDWriteTextFormat, String> {
            // SAFETY: static UTF-16 font family & locale strings.
            let fmt = unsafe {
                dwrite.CreateTextFormat(
                    family,
                    None,
                    weight,
                    DWRITE_FONT_STYLE_NORMAL,
                    DWRITE_FONT_STRETCH_NORMAL,
                    size,
                    w!("en-us"),
                )
            }
            .map_err(|e| format!("CreateTextFormat failed: {e}"))?;
            // SAFETY: setting layout properties on a freshly created `IDWriteTextFormat`.
            unsafe {
                let _ = fmt.SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
                let _ = fmt.SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
            }
            Ok(fmt)
        };

        Ok(Self {
            fmt_title: make_fmt(w!("Segoe UI"), DWRITE_FONT_WEIGHT_BOLD, 22.0)?,
            fmt_heading: make_fmt(w!("Segoe UI"), DWRITE_FONT_WEIGHT_SEMI_BOLD, 14.5)?,
            fmt_kpi: make_fmt(w!("Segoe UI"), DWRITE_FONT_WEIGHT_BOLD, 26.0)?,
            fmt_body: make_fmt(w!("Segoe UI"), DWRITE_FONT_WEIGHT_NORMAL, 13.0)?,
            fmt_small: make_fmt(w!("Segoe UI"), DWRITE_FONT_WEIGHT_NORMAL, 11.5)?,
            fmt_mono: make_fmt(w!("Consolas"), DWRITE_FONT_WEIGHT_NORMAL, 12.5)?,
            d2d_factory,
            dwrite,
            target: None,
        })
    }

    /// Release the `ID2D1HwndRenderTarget` while hibernated in the system tray to minimize RAM (Spec 6.1).
    pub fn drop_target_for_tray(&mut self) {
        self.target = None;
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        if let Some(rt) = &self.target {
            let size = D2D_SIZE_U {
                width: width.max(1),
                height: height.max(1),
            };
            // SAFETY: `rt` is a valid `ID2D1HwndRenderTarget` on the UI thread.
            let _ = unsafe { rt.Resize(&raw const size) };
        }
    }

    fn ensure_target(
        &mut self,
        hwnd: HWND,
        width: u32,
        height: u32,
    ) -> Option<ID2D1HwndRenderTarget> {
        if let Some(rt) = &self.target {
            return Some(rt.clone());
        }
        // Software D2D avoids mapping ~40 MB of GPU UMD DLLs for a 1 Hz static dashboard,
        // keeping foreground working set well below the <=30 MB target (Spec 6.2).
        let props = D2D1_RENDER_TARGET_PROPERTIES {
            r#type: D2D1_RENDER_TARGET_TYPE_SOFTWARE,
            ..Default::default()
        };
        let hwnd_props = D2D1_HWND_RENDER_TARGET_PROPERTIES {
            hwnd,
            pixelSize: D2D_SIZE_U {
                width: width.max(1),
                height: height.max(1),
            },
            presentOptions: D2D1_PRESENT_OPTIONS_NONE,
        };
        // SAFETY: `hwnd` is a live window owned by the UI thread.
        let rt = unsafe {
            self.d2d_factory
                .CreateHwndRenderTarget(&raw const props, &raw const hwnd_props)
        }
        .ok()?;
        self.target = Some(rt.clone());
        Some(rt)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Top-level Direct2D frame composition dispatches sidebar, active page, and bottom status bar in one BeginDraw/EndDraw pass"
    )]
    pub fn render(&mut self, hwnd: HWND, width_px: u32, height_px: u32, state: &mut AppState) {
        let Some(rt) = self.ensure_target(hwnd, width_px, height_px) else {
            return;
        };
        let mut dpi_x = 96.0f32;
        let mut dpi_y = 96.0f32;
        // SAFETY: querying DIP scaling from valid render target.
        unsafe { rt.GetDpi(&raw mut dpi_x, &raw mut dpi_y) };
        let w = (width_px as f32) * (96.0 / dpi_x.max(1.0));
        let h = (height_px as f32) * (96.0 / dpi_y.max(1.0));

        let pal = Palette::resolve(state.theme_mode);
        let s = strings(state.language);
        state.hit_rects.clear();

        // SAFETY: balanced `BeginDraw` / `EndDraw` on the UI thread.
        unsafe { rt.BeginDraw() };
        let bg_d2d = pal.bg.to_d2d();
        // SAFETY: clearing background inside `BeginDraw`.
        unsafe { rt.Clear(Some(&raw const bg_d2d)) };

        // 1. Left Sidebar + Bottom Status Bar
        let content_h = (h - STATUSBAR_H).max(120.0);
        self.fill_rect(&rt, 0.0, 0.0, SIDEBAR_W, content_h, pal.sidebar);
        self.draw_line(&rt, SIDEBAR_W, 0.0, SIDEBAR_W, content_h, pal.border, 1.0);

        let nav_labels = [
            (NavPage::Overview, s.nav_overview),
            (NavPage::Rules, s.nav_rules),
            (NavPage::Interfaces, s.nav_interfaces),
            (NavPage::Monitor, s.nav_monitor),
            (NavPage::Settings, s.nav_settings),
            (NavPage::Logs, s.nav_logs),
        ];
        for (idx, (page, label)) in nav_labels.iter().enumerate() {
            let y = 16.0 + (idx as f32) * 42.0;
            let active = state.page == *page;
            if active {
                self.fill_rounded(&rt, 8.0, y, SIDEBAR_W - 16.0, 36.0, 6.0, pal.accent_tint);
                self.fill_rect(&rt, 4.0, y + 4.0, 3.5, 28.0, pal.accent);
            }
            self.draw_text(
                &rt,
                label,
                &self.fmt_body,
                22.0,
                y,
                SIDEBAR_W - 30.0,
                36.0,
                if active { pal.accent } else { pal.text_primary },
                false,
            );
            state.hit_rects.push(HitRect {
                x: 8.0,
                y,
                w: SIDEBAR_W - 16.0,
                h: 36.0,
                action: HitAction::Navigate(*page),
            });
        }

        // Sidebar bottom controls: Theme, Language, Local-only badge
        let theme_label = match state.theme_mode {
            ThemeMode::System => format!("{}{}", s.theme_prefix, s.theme_system),
            ThemeMode::Dark => format!("{}{}", s.theme_prefix, s.theme_dark),
            ThemeMode::Light => format!("{}{}", s.theme_prefix, s.theme_light),
        };
        let theme_y = content_h - 96.0;
        self.draw_button(
            &rt,
            12.0,
            theme_y,
            SIDEBAR_W - 24.0,
            28.0,
            &theme_label,
            pal.surface,
            pal.border,
            pal.text_primary,
        );
        state.hit_rects.push(HitRect {
            x: 12.0,
            y: theme_y,
            w: SIDEBAR_W - 24.0,
            h: 28.0,
            action: HitAction::CycleTheme,
        });

        let lang_y = content_h - 62.0;
        self.draw_button(
            &rt,
            12.0,
            lang_y,
            SIDEBAR_W - 24.0,
            28.0,
            state.language.code_label(),
            pal.surface,
            pal.border,
            pal.text_primary,
        );
        state.hit_rects.push(HitRect {
            x: 12.0,
            y: lang_y,
            w: SIDEBAR_W - 24.0,
            h: 28.0,
            action: HitAction::CycleLanguage,
        });

        self.draw_text(
            &rt,
            &format!("● {}", s.local_only),
            &self.fmt_small,
            16.0,
            content_h - 28.0,
            SIDEBAR_W - 24.0,
            22.0,
            pal.success,
            false,
        );

        // 2. Main Content Area
        let cx = SIDEBAR_W + 20.0;
        let cw = (w - SIDEBAR_W - 40.0).max(320.0);
        match state.page {
            NavPage::Overview => {
                self.draw_overview(&rt, cx, 16.0, cw, content_h - 28.0, pal, state)
            }
            NavPage::Rules => self.draw_rules(&rt, cx, 16.0, cw, content_h - 28.0, pal, state),
            NavPage::Interfaces => {
                self.draw_interfaces(&rt, cx, 16.0, cw, content_h - 28.0, pal, state)
            }
            NavPage::Monitor => self.draw_monitor(&rt, cx, 16.0, cw, content_h - 28.0, pal, state),
            NavPage::Settings => {
                self.draw_settings(&rt, cx, 16.0, cw, content_h - 28.0, pal, state)
            }
            NavPage::Logs => self.draw_logs(&rt, cx, 16.0, cw, content_h - 28.0, pal, state),
        }

        // Keyboard Focus Ring (Spec 4.1 accessibility)
        if let Some(rect) = state.hit_rects.get(state.focused_hit_idx) {
            self.stroke_rounded(
                &rt,
                rect.x - 1.5,
                rect.y - 1.5,
                rect.w + 3.0,
                rect.h + 3.0,
                6.0,
                pal.focus_ring,
                1.5,
            );
        }

        // 3. Bottom Status Bar
        self.fill_rect(&rt, 0.0, content_h, w, STATUSBAR_H, pal.sidebar);
        self.draw_line(&rt, 0.0, content_h, w, content_h, pal.border, 1.0);
        let conn_text = if state.connected {
            format!("● {}", s.status_local_conn)
        } else {
            format!("✖ {}", s.status_disconnected)
        };
        let gui_mem = state
            .gui_working_set_mb
            .map_or_else(|| "GUI —".into(), |mb| format!("GUI {mb:.1} MB"));
        let svc_mem = state
            .overview
            .as_ref()
            .and_then(|o| o.service_working_set_bytes)
            .map_or_else(
                || "SVC —".into(),
                |b| format!("SVC {:.1} MB", u64_to_f64(b) / (1024.0 * 1024.0)),
            );
        let cfg_label = state.overview.as_ref().map_or_else(
            || s.status_unavailable.to_owned(),
            |o| o.config_version_label.clone(),
        );
        let cfg_status = if state.connected {
            format!("● {} ({cfg_label})", s.status_cfg_applied)
        } else {
            cfg_label
        };
        let status_line = format!(
            "{conn_text}   |   {gui_mem}   |   {svc_mem}   |   {}   |   {cfg_status}",
            if state.connected {
                s.status_service_ready
            } else {
                s.service_offline
            }
        );
        self.draw_text(
            &rt,
            &status_line,
            &self.fmt_small,
            14.0,
            content_h,
            w - 28.0,
            STATUSBAR_H,
            if state.connected {
                pal.text_secondary
            } else {
                pal.warn
            },
            false,
        );

        // SAFETY: closes `BeginDraw`; recreate render target if device lost.
        if unsafe { rt.EndDraw(None, None) }.is_err() {
            self.target = None;
        }
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "Overview page renders the 1:1 mockup layout (header, 4 KPIs, TX/RX chart, service info, rules summary)"
    )]
    fn draw_overview(
        &self,
        rt: &ID2D1HwndRenderTarget,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        pal: Palette,
        state: &mut AppState,
    ) {
        let s = strings(state.language);
        // Header row
        self.draw_text(
            rt,
            s.nav_overview,
            &self.fmt_title,
            x,
            y,
            120.0,
            34.0,
            pal.text_primary,
            false,
        );

        let (pill_txt, pill_fg, pill_bg) = match state.overview.as_ref().map(|o| o.state) {
            Some(ServiceLifecycleState::Running) if state.connected => {
                (s.service_running, pal.success, pal.success_bg)
            }
            Some(ServiceLifecycleState::Starting) if state.connected => {
                (s.service_starting, pal.accent, pal.accent_tint)
            }
            Some(ServiceLifecycleState::Draining) if state.connected => {
                (s.service_draining, pal.text_secondary, pal.surface)
            }
            Some(ServiceLifecycleState::ReloadPendingRestart) if state.connected => {
                (s.service_pending_restart, pal.warn, pal.warn_bg)
            }
            Some(ServiceLifecycleState::FaultRecovering) if state.connected => {
                (s.service_recovering, pal.warn, pal.warn_bg)
            }
            Some(ServiceLifecycleState::Stopped) if state.connected => {
                (s.service_stopped, pal.text_secondary, pal.surface)
            }
            _ => (s.service_offline, pal.error, pal.error_bg),
        };
        self.draw_pill(
            rt,
            x + 92.0,
            y + 5.0,
            124.0,
            24.0,
            pill_txt,
            pill_fg,
            pill_bg,
        );

        // Right-aligned backend pills & Start/Stop button
        let btn_w = 112.0;
        let stop_x = x + w - btn_w;
        let is_running = state.overview.as_ref().is_some_and(|o| {
            matches!(
                o.state,
                ServiceLifecycleState::Running
                    | ServiceLifecycleState::Starting
                    | ServiceLifecycleState::ReloadPendingRestart
            )
        });
        self.draw_button(
            rt,
            stop_x,
            y + 2.0,
            btn_w,
            30.0,
            if is_running {
                s.btn_stop_service
            } else {
                s.btn_start_service
            },
            pal.accent_tint,
            pal.accent,
            pal.text_primary,
        );
        state.hit_rects.push(HitRect {
            x: stop_x,
            y: y + 2.0,
            w: btn_w,
            h: 30.0,
            action: HitAction::ToggleService,
        });

        let req_backend = state
            .overview
            .as_ref()
            .map_or("auto", |o| o.requested_backend.as_str());
        self.draw_text(
            rt,
            s.backend_engine,
            &self.fmt_small,
            stop_x - 360.0,
            y + 5.0,
            78.0,
            24.0,
            pal.text_secondary,
            true,
        );
        let is_auto = req_backend == "auto";
        let is_xdp = matches!(req_backend, "native_xdp" | "generic_xdp" | "hybrid");
        let is_wd = req_backend == "windivert";
        let xdp_ok = state.overview.as_ref().is_some_and(|o| o.xdp_available);
        let wd_ok = state
            .overview
            .as_ref()
            .is_some_and(|o| o.windivert_available);

        // Clickable backend switcher buttons: Auto | XDP | WinDivert
        self.draw_button(
            rt,
            stop_x - 278.0,
            y + 4.0,
            54.0,
            26.0,
            "Auto",
            if is_auto {
                pal.accent_tint
            } else {
                pal.surface
            },
            if is_auto { pal.accent } else { pal.border },
            if is_auto {
                pal.accent
            } else {
                pal.text_primary
            },
        );
        state.hit_rects.push(HitRect {
            x: stop_x - 278.0,
            y: y + 4.0,
            w: 54.0,
            h: 26.0,
            action: HitAction::SelectBackend(BackendChoice::Auto),
        });

        self.draw_button(
            rt,
            stop_x - 218.0,
            y + 4.0,
            56.0,
            26.0,
            "XDP",
            if is_xdp { pal.accent_tint } else { pal.surface },
            if is_xdp {
                pal.accent
            } else if xdp_ok {
                pal.border
            } else {
                pal.surface_alt
            },
            if is_xdp || xdp_ok {
                pal.accent
            } else {
                pal.text_secondary
            },
        );
        state.hit_rects.push(HitRect {
            x: stop_x - 218.0,
            y: y + 4.0,
            w: 56.0,
            h: 26.0,
            action: HitAction::SelectBackend(BackendChoice::Xdp),
        });

        self.draw_button(
            rt,
            stop_x - 156.0,
            y + 4.0,
            84.0,
            26.0,
            "WinDivert",
            if is_wd { pal.accent_tint } else { pal.surface },
            if is_wd {
                pal.accent
            } else if wd_ok {
                pal.border
            } else {
                pal.surface_alt
            },
            if is_wd {
                pal.accent
            } else if wd_ok {
                pal.success
            } else {
                pal.text_secondary
            },
        );
        state.hit_rects.push(HitRect {
            x: stop_x - 156.0,
            y: y + 4.0,
            w: 84.0,
            h: 26.0,
            action: HitAction::SelectBackend(BackendChoice::WinDivert),
        });

        let mut cursor_y = y + 44.0;
        if !state.connected {
            self.fill_rounded(rt, x, cursor_y, w, 34.0, 6.0, pal.warn_bg);
            self.stroke_rounded(rt, x, cursor_y, w, 34.0, 6.0, pal.warn, 1.0);
            self.draw_text(
                rt,
                state.notice.as_deref().unwrap_or(s.offline_banner),
                &self.fmt_small,
                x + 12.0,
                cursor_y,
                w - 24.0,
                34.0,
                pal.text_primary,
                false,
            );
            cursor_y += 42.0;
        } else if let Some(ov) = state.overview.as_ref()
            && (ov.state == ServiceLifecycleState::FaultRecovering
                || (!ov.backend_failure_reasons.is_empty()
                    && ov.state != ServiceLifecycleState::Running))
        {
            let banner = ov
                .backend_failure_reasons
                .first()
                .map(String::as_str)
                .or(state.last_error.as_deref())
                .unwrap_or(s.service_recovering);
            self.fill_rounded(rt, x, cursor_y, w, 34.0, 6.0, pal.warn_bg);
            self.stroke_rounded(rt, x, cursor_y, w, 34.0, 6.0, pal.warn, 1.0);
            self.draw_text(
                rt,
                banner,
                &self.fmt_small,
                x + 12.0,
                cursor_y,
                w - 24.0,
                34.0,
                pal.text_primary,
                false,
            );
            cursor_y += 42.0;
        }

        // Row 1: 4 KPI Cards with cyan left accent bar
        let gap = 12.0;
        let card_w = (w - gap * 3.0) / 4.0;
        let card_h = 74.0;
        let (kpi_tp, kpi_rtt, kpi_flows, kpi_cpu) =
            if let Some(ov) = state.overview.as_ref().filter(|_| state.connected) {
                (
                    format_bps(ov.total_tx_bps.saturating_add(ov.total_rx_bps)),
                    ov.representative_rtt_ms
                        .map_or_else(|| "—".into(), |ms| format!("{ms:.1} ms")),
                    ov.active_flows.to_string(),
                    ov.service_cpu_pct
                        .map_or_else(|| "—".into(), |c| format!("{c:.1}%")),
                )
            } else {
                (
                    s.status_unavailable.into(),
                    "—".into(),
                    "—".into(),
                    "—".into(),
                )
            };

        let kpis = [
            (s.kpi_throughput, kpi_tp),
            (s.kpi_rtt, kpi_rtt),
            (s.kpi_active_flows, kpi_flows),
            (s.kpi_cpu, kpi_cpu),
        ];
        for (i, (label, val)) in kpis.iter().enumerate() {
            let kx = x + (i as f32) * (card_w + gap);
            self.fill_rounded(rt, kx, cursor_y, card_w, card_h, 6.0, pal.surface);
            self.stroke_rounded(rt, kx, cursor_y, card_w, card_h, 6.0, pal.border, 1.0);
            self.fill_rect(rt, kx, cursor_y + 4.0, 3.0, card_h - 8.0, pal.accent);
            self.draw_text(
                rt,
                label,
                &self.fmt_small,
                kx + 14.0,
                cursor_y + 8.0,
                card_w - 20.0,
                20.0,
                pal.text_secondary,
                false,
            );
            self.draw_text(
                rt,
                val,
                &self.fmt_kpi,
                kx + 14.0,
                cursor_y + 30.0,
                card_w - 20.0,
                36.0,
                pal.text_primary,
                false,
            );
            if i == 2 {
                self.draw_text(
                    rt,
                    s.kpi_click_hint,
                    &self.fmt_small,
                    kx + card_w - 72.0,
                    cursor_y + 8.0,
                    60.0,
                    20.0,
                    pal.accent,
                    true,
                );
                state.hit_rects.push(HitRect {
                    x: kx,
                    y: cursor_y,
                    w: card_w,
                    h: card_h,
                    action: HitAction::OpenActiveFlowsDialog,
                });
            }
        }
        cursor_y += card_h + 14.0;

        // Row 2: Dual-line TX/RX Chart (left 66%) + Service Info panel (right 34%)
        let chart_h = ((h - (cursor_y - y) - 180.0).clamp(160.0, 240.0)).max(150.0);
        let chart_w = (w - gap) * 0.66;
        let info_w = w - gap - chart_w;
        self.fill_rounded(rt, x, cursor_y, chart_w, chart_h, 6.0, pal.surface);
        self.stroke_rounded(rt, x, cursor_y, chart_w, chart_h, 6.0, pal.border, 1.0);
        self.draw_text(
            rt,
            s.chart_title,
            &self.fmt_heading,
            x + 14.0,
            cursor_y + 8.0,
            chart_w * 0.6,
            24.0,
            pal.text_primary,
            false,
        );
        self.draw_text(
            rt,
            s.chart_subtitle,
            &self.fmt_small,
            x + chart_w - 170.0,
            cursor_y + 8.0,
            156.0,
            24.0,
            pal.text_secondary,
            true,
        );
        self.draw_timeseries_chart(
            rt,
            x + 14.0,
            cursor_y + 38.0,
            chart_w - 28.0,
            chart_h - 68.0,
            pal,
            state,
        );

        // Right card: Service Info
        let ix = x + chart_w + gap;
        self.fill_rounded(rt, ix, cursor_y, info_w, chart_h, 6.0, pal.surface);
        self.stroke_rounded(rt, ix, cursor_y, info_w, chart_h, 6.0, pal.border, 1.0);
        self.draw_text(
            rt,
            s.service_info,
            &self.fmt_heading,
            ix + 14.0,
            cursor_y + 8.0,
            info_w - 28.0,
            24.0,
            pal.text_primary,
            false,
        );
        let info_rows: [(&str, String); 5] =
            if let Some(ov) = state.overview.as_ref().filter(|_| state.connected) {
                let prof = match state.language {
                    Language::ZhTw => ov.active_profile.label_zh_tw(),
                    Language::ZhCn => ov.active_profile.label_zh_cn(),
                    Language::EnUs => ov.active_profile.label_en(),
                };
                let nics_str = if ov.active_nic_names.is_empty() {
                    "0".into()
                } else {
                    format!(
                        "{} ({})",
                        ov.active_nic_names.len(),
                        ov.active_nic_names.join("、")
                    )
                };
                let algo_str = if ov.active_backend.is_empty() {
                    "BBRv3".into()
                } else {
                    format!("BBRv3 ({})", ov.active_backend)
                };
                [
                    (s.info_algo, algo_str),
                    (s.info_profile, prof.into()),
                    (s.info_nics, nics_str),
                    (s.info_cfg_ver, ov.config_version_label.clone()),
                    (s.info_driver, ov.driver_status_label.clone()),
                ]
            } else {
                [
                    (s.info_algo, "BBRv3".into()),
                    (s.info_profile, "—".into()),
                    (s.info_nics, "—".into()),
                    (s.info_cfg_ver, "—".into()),
                    (s.info_driver, s.status_unavailable.into()),
                ]
            };
        for (idx, (k, v)) in info_rows.iter().enumerate() {
            let ry = cursor_y + 40.0 + (idx as f32) * 28.0;
            self.draw_line(rt, ix + 12.0, ry, ix + info_w - 12.0, ry, pal.border, 0.5);
            self.draw_text(
                rt,
                k,
                &self.fmt_small,
                ix + 14.0,
                ry + 2.0,
                108.0,
                24.0,
                pal.text_secondary,
                false,
            );
            self.draw_text(
                rt,
                v,
                &self.fmt_small,
                ix + 120.0,
                ry + 2.0,
                info_w - 134.0,
                24.0,
                pal.text_primary,
                false,
            );
        }
        cursor_y += chart_h + 14.0;

        // Row 3: Rules Summary Card
        let rem_h = (y + h - cursor_y).max(110.0);
        self.fill_rounded(rt, x, cursor_y, w, rem_h, 6.0, pal.surface);
        self.stroke_rounded(rt, x, cursor_y, w, rem_h, 6.0, pal.border, 1.0);
        let rule_count = state
            .overview
            .as_ref()
            .map_or(0, |o| o.rules.len() + usize::from(o.auto_accelerate_tcp));
        let title = format!("{} ({rule_count})", s.nav_rules);
        self.draw_text(
            rt,
            &title,
            &self.fmt_heading,
            x + 14.0,
            cursor_y + 8.0,
            260.0,
            26.0,
            pal.text_primary,
            false,
        );

        let auto_on = state
            .overview
            .as_ref()
            .is_some_and(|o| o.auto_accelerate_tcp);
        let auto_btn_w = 188.0;
        let add_btn_w = 132.0;
        self.draw_button(
            rt,
            x + w - add_btn_w - auto_btn_w - 22.0,
            cursor_y + 7.0,
            auto_btn_w,
            26.0,
            if auto_on {
                s.auto_tcp_on
            } else {
                s.auto_tcp_off
            },
            if auto_on {
                pal.success_bg
            } else {
                pal.surface_alt
            },
            if auto_on { pal.success } else { pal.border },
            if auto_on {
                pal.success
            } else {
                pal.text_primary
            },
        );
        state.hit_rects.push(HitRect {
            x: x + w - add_btn_w - auto_btn_w - 22.0,
            y: cursor_y + 7.0,
            w: auto_btn_w,
            h: 26.0,
            action: HitAction::ToggleAutoAccelerateTcp,
        });

        self.draw_button(
            rt,
            x + w - add_btn_w - 12.0,
            cursor_y + 7.0,
            add_btn_w,
            26.0,
            s.btn_add_rule,
            pal.accent,
            pal.accent,
            Rgba::hex(0x0B1117),
        );
        state.hit_rects.push(HitRect {
            x: x + w - add_btn_w - 12.0,
            y: cursor_y + 7.0,
            w: add_btn_w,
            h: 26.0,
            action: HitAction::OpenAddRuleDialog,
        });

        let hdr_y = cursor_y + 40.0;
        self.fill_rect(rt, x + 1.0, hdr_y, w - 2.0, 24.0, pal.surface_alt);
        self.draw_text(
            rt,
            s.col_priority,
            &self.fmt_small,
            x + 14.0,
            hdr_y,
            70.0,
            24.0,
            pal.text_secondary,
            false,
        );
        self.draw_text(
            rt,
            s.col_target,
            &self.fmt_small,
            x + 90.0,
            hdr_y,
            200.0,
            24.0,
            pal.text_secondary,
            false,
        );
        self.draw_text(
            rt,
            s.col_port,
            &self.fmt_small,
            x + 300.0,
            hdr_y,
            150.0,
            24.0,
            pal.text_secondary,
            false,
        );
        self.draw_text(
            rt,
            s.col_status,
            &self.fmt_small,
            x + 460.0,
            hdr_y,
            90.0,
            24.0,
            pal.text_secondary,
            false,
        );
        self.draw_text(
            rt,
            s.col_throughput,
            &self.fmt_small,
            x + 560.0,
            hdr_y,
            w - 574.0,
            24.0,
            pal.text_secondary,
            false,
        );

        if let Some(ov) = state.overview.as_ref().filter(|_| state.connected) {
            let max_rows = (((rem_h - 70.0) / 28.0).floor() as usize).max(1);
            let explicit_cap = if ov.auto_accelerate_tcp {
                max_rows.saturating_sub(1)
            } else {
                max_rows
            };
            let mut rendered_rows = 0usize;
            for (idx, r) in ov.rules.iter().take(explicit_cap).enumerate() {
                let ry = hdr_y + 26.0 + (idx as f32) * 28.0;
                rendered_rows = idx + 1;
                self.draw_line(rt, x + 12.0, ry, x + w - 12.0, ry, pal.border, 0.5);
                self.draw_text(
                    rt,
                    &r.priority.to_string(),
                    &self.fmt_mono,
                    x + 14.0,
                    ry,
                    70.0,
                    26.0,
                    pal.text_primary,
                    false,
                );
                self.draw_text(
                    rt,
                    &r.rule.target.display_target(),
                    &self.fmt_mono,
                    x + 90.0,
                    ry,
                    200.0,
                    26.0,
                    pal.text_primary,
                    false,
                );
                self.draw_text(
                    rt,
                    &r.rule.ports.display_tcp(),
                    &self.fmt_mono,
                    x + 300.0,
                    ry,
                    150.0,
                    26.0,
                    pal.text_primary,
                    false,
                );
                let (st_lbl, st_fg, st_bg) = match (&r.dns_status, r.rule.enabled) {
                    (DnsRuleStatus::PausedFailure { .. }, true) => {
                        (s.status_dns_paused, pal.warn, pal.warn_bg)
                    }
                    (_, true) => (s.status_enabled, pal.success, pal.success_bg),
                    (_, false) => (s.status_disabled, pal.text_secondary, pal.surface_alt),
                };
                self.draw_pill(rt, x + 460.0, ry + 3.0, 74.0, 20.0, st_lbl, st_fg, st_bg);
                let tp_str = format!(
                    "{} (TX {} / RX {})",
                    format_bps(r.tx_bps.saturating_add(r.rx_bps)),
                    format_bps(r.tx_bps),
                    format_bps(r.rx_bps)
                );
                self.draw_text(
                    rt,
                    &tp_str,
                    &self.fmt_mono,
                    x + 560.0,
                    ry,
                    w - 574.0,
                    26.0,
                    pal.text_primary,
                    false,
                );
            }
            if ov.auto_accelerate_tcp {
                let ry = hdr_y + 26.0 + (rendered_rows as f32) * 28.0;
                self.draw_line(rt, x + 12.0, ry, x + w - 12.0, ry, pal.border, 0.5);
                self.draw_text(
                    rt,
                    "AUTO",
                    &self.fmt_mono,
                    x + 14.0,
                    ry,
                    70.0,
                    26.0,
                    pal.accent,
                    false,
                );
                self.draw_text(
                    rt,
                    s.auto_tcp_target_label,
                    &self.fmt_small,
                    x + 90.0,
                    ry,
                    200.0,
                    26.0,
                    pal.text_primary,
                    false,
                );
                self.draw_text(
                    rt,
                    "* / TCP",
                    &self.fmt_mono,
                    x + 300.0,
                    ry,
                    150.0,
                    26.0,
                    pal.text_primary,
                    false,
                );
                self.draw_pill(
                    rt,
                    x + 460.0,
                    ry + 3.0,
                    74.0,
                    20.0,
                    s.status_enabled,
                    pal.success,
                    pal.success_bg,
                );
                let explicit_tx: u64 = ov
                    .rules
                    .iter()
                    .fold(0u64, |acc, r| acc.saturating_add(r.tx_bps));
                let explicit_rx: u64 = ov
                    .rules
                    .iter()
                    .fold(0u64, |acc, r| acc.saturating_add(r.rx_bps));
                let auto_tx = ov.total_tx_bps.saturating_sub(explicit_tx);
                let auto_rx = ov.total_rx_bps.saturating_sub(explicit_rx);
                let tp_str = format!(
                    "{} (TX {} / RX {})",
                    format_bps(auto_tx.saturating_add(auto_rx)),
                    format_bps(auto_tx),
                    format_bps(auto_rx)
                );
                self.draw_text(
                    rt,
                    &tp_str,
                    &self.fmt_mono,
                    x + 560.0,
                    ry,
                    w - 574.0,
                    26.0,
                    pal.text_primary,
                    false,
                );
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Direct2D chart renderer passes target, layout rect, palette, and state"
    )]
    fn draw_timeseries_chart(
        &self,
        rt: &ID2D1HwndRenderTarget,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        pal: Palette,
        state: &AppState,
    ) {
        for i in 0..=4 {
            let gy = y + (i as f32) * (h / 4.0);
            self.draw_line(rt, x, gy, x + w, gy, pal.border, 0.5);
        }
        let pts = &state.timeseries;
        if pts.len() >= 2 && state.connected {
            let max_bps = pts
                .iter()
                .map(|p| p.tx_bps.max(p.rx_bps))
                .max()
                .unwrap_or(1_000_000)
                .max(1_000_000);
            let max_f = u64_to_f64(max_bps) as f32;
            let step = w / ((pts.len() - 1) as f32);
            for idx in 1..pts.len() {
                if let (Some(prev), Some(curr)) = (pts.get(idx - 1), pts.get(idx)) {
                    let x0 = x + ((idx - 1) as f32) * step;
                    let x1 = x + (idx as f32) * step;
                    let tx0 =
                        y + h - ((u64_to_f64(prev.tx_bps) as f32 / max_f).clamp(0.0, 1.0) * h);
                    let tx1 =
                        y + h - ((u64_to_f64(curr.tx_bps) as f32 / max_f).clamp(0.0, 1.0) * h);
                    let rx0 =
                        y + h - ((u64_to_f64(prev.rx_bps) as f32 / max_f).clamp(0.0, 1.0) * h);
                    let rx1 =
                        y + h - ((u64_to_f64(curr.rx_bps) as f32 / max_f).clamp(0.0, 1.0) * h);
                    self.draw_line(rt, x0, tx0, x1, tx1, pal.accent, 2.0);
                    self.draw_line(rt, x0, rx0, x1, rx1, pal.rx_line, 2.0);
                }
            }
            let latest_tx = pts.last().map_or(0, |p| p.tx_bps);
            let latest_rx = pts.last().map_or(0, |p| p.rx_bps);
            let legend = format!(
                "— TX {}    — RX {}",
                format_bps(latest_tx),
                format_bps(latest_rx)
            );
            self.draw_text(
                rt,
                &legend,
                &self.fmt_small,
                x,
                y + h + 4.0,
                w,
                22.0,
                pal.text_secondary,
                false,
            );
        } else {
            self.draw_text(
                rt,
                "—",
                &self.fmt_small,
                x,
                y + h / 2.0 - 10.0,
                w,
                20.0,
                pal.text_secondary,
                false,
            );
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Direct2D page draw passes target, layout rect, palette, and state"
    )]
    fn draw_rules(
        &self,
        rt: &ID2D1HwndRenderTarget,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        pal: Palette,
        state: &mut AppState,
    ) {
        let s = strings(state.language);
        self.draw_text(
            rt,
            s.nav_rules,
            &self.fmt_title,
            x,
            y,
            220.0,
            34.0,
            pal.text_primary,
            false,
        );
        let auto_on = state
            .overview
            .as_ref()
            .is_some_and(|o| o.auto_accelerate_tcp);
        self.draw_button(
            rt,
            x + w - 344.0,
            y + 2.0,
            194.0,
            28.0,
            if auto_on {
                s.auto_tcp_on
            } else {
                s.auto_tcp_off
            },
            if auto_on { pal.success_bg } else { pal.surface },
            if auto_on { pal.success } else { pal.border },
            if auto_on {
                pal.success
            } else {
                pal.text_primary
            },
        );
        state.hit_rects.push(HitRect {
            x: x + w - 344.0,
            y: y + 2.0,
            w: 194.0,
            h: 28.0,
            action: HitAction::ToggleAutoAccelerateTcp,
        });

        self.draw_button(
            rt,
            x + w - 140.0,
            y + 2.0,
            140.0,
            28.0,
            s.btn_add_rule,
            pal.accent,
            pal.accent,
            Rgba::hex(0x0B1117),
        );
        state.hit_rects.push(HitRect {
            x: x + w - 140.0,
            y: y + 2.0,
            w: 140.0,
            h: 28.0,
            action: HitAction::OpenAddRuleDialog,
        });
        if !state.is_elevated && state.session_token.is_none() {
            self.draw_button(
                rt,
                x + w - 470.0,
                y + 2.0,
                116.0,
                28.0,
                s.btn_elevate,
                pal.surface,
                pal.warn,
                pal.warn,
            );
            state.hit_rects.push(HitRect {
                x: x + w - 470.0,
                y: y + 2.0,
                w: 116.0,
                h: 28.0,
                action: HitAction::ElevateAdmin,
            });
        }
        self.draw_text(
            rt,
            s.shared_ip_hint,
            &self.fmt_small,
            x,
            y + 38.0,
            w,
            20.0,
            pal.text_secondary,
            false,
        );

        let card_y = y + 64.0;
        let card_h = (h - 64.0).max(120.0);
        self.fill_rounded(rt, x, card_y, w, card_h, 6.0, pal.surface);
        self.stroke_rounded(rt, x, card_y, w, card_h, 6.0, pal.border, 1.0);

        if let Some(ov) = state.overview.as_ref().filter(|_| state.connected) {
            let row_h = 38.0;
            if ov.rules.is_empty() && ov.auto_accelerate_tcp {
                let ry = card_y + 8.0;
                self.draw_line(
                    rt,
                    x + 10.0,
                    ry + row_h - 1.0,
                    x + w - 10.0,
                    ry + row_h - 1.0,
                    pal.border,
                    0.5,
                );
                let line = format!(
                    "[AUTO]  {}  |  * / TCP  |  {} (TX {} / RX {})",
                    s.auto_tcp_target_label,
                    format_bps(ov.total_tx_bps.saturating_add(ov.total_rx_bps)),
                    format_bps(ov.total_tx_bps),
                    format_bps(ov.total_rx_bps),
                );
                self.draw_text(
                    rt,
                    &line,
                    &self.fmt_mono,
                    x + 14.0,
                    ry + 6.0,
                    w - 110.0,
                    26.0,
                    pal.text_primary,
                    false,
                );
                self.draw_pill(
                    rt,
                    x + w - 92.0,
                    ry + 8.0,
                    74.0,
                    22.0,
                    s.status_enabled,
                    pal.success,
                    pal.success_bg,
                );
            }
            let range =
                visible_row_range(state.scroll_offset, ov.rules.len(), card_h - 16.0, row_h);
            for (slot, idx) in range.enumerate() {
                if let Some(r) = ov.rules.get(idx) {
                    let ry = card_y + 8.0 + (slot as f32) * row_h;
                    self.draw_line(
                        rt,
                        x + 10.0,
                        ry + row_h - 1.0,
                        x + w - 10.0,
                        ry + row_h - 1.0,
                        pal.border,
                        0.5,
                    );
                    let dns_extra = match &r.dns_status {
                        DnsRuleStatus::Resolved {
                            effective_ips,
                            ttl_remaining_s,
                            shared_ip_notice,
                        } => {
                            format!(
                                "DNS: {} IPs (TTL {}s){}",
                                effective_ips.len(),
                                ttl_remaining_s,
                                if *shared_ip_notice {
                                    " [Shared IP]"
                                } else {
                                    ""
                                }
                            )
                        }
                        DnsRuleStatus::PausedFailure { reason, .. } => format!("Paused: {reason}"),
                        _ => String::new(),
                    };
                    let line = format!(
                        "#{}  {}  |  {}  |  {}",
                        r.priority,
                        r.rule.target.display_target(),
                        r.rule.ports.display_tcp(),
                        dns_extra
                    );
                    self.draw_text(
                        rt,
                        &line,
                        &self.fmt_mono,
                        x + 14.0,
                        ry,
                        w - 240.0,
                        row_h,
                        pal.text_primary,
                        false,
                    );

                    // Priority reorder, toggle, delete buttons
                    let bx = x + w - 220.0;
                    self.draw_button(
                        rt,
                        bx,
                        ry + 6.0,
                        32.0,
                        24.0,
                        "↑",
                        pal.surface_alt,
                        pal.border,
                        pal.text_primary,
                    );
                    state.hit_rects.push(HitRect {
                        x: bx,
                        y: ry + 6.0,
                        w: 32.0,
                        h: 24.0,
                        action: HitAction::MoveRuleUp(r.rule.id),
                    });
                    self.draw_button(
                        rt,
                        bx + 38.0,
                        ry + 6.0,
                        32.0,
                        24.0,
                        "↓",
                        pal.surface_alt,
                        pal.border,
                        pal.text_primary,
                    );
                    state.hit_rects.push(HitRect {
                        x: bx + 38.0,
                        y: ry + 6.0,
                        w: 32.0,
                        h: 24.0,
                        action: HitAction::MoveRuleDown(r.rule.id),
                    });
                    self.draw_button(
                        rt,
                        bx + 76.0,
                        ry + 6.0,
                        64.0,
                        24.0,
                        if r.rule.enabled {
                            s.status_enabled
                        } else {
                            s.status_disabled
                        },
                        if r.rule.enabled {
                            pal.success_bg
                        } else {
                            pal.surface_alt
                        },
                        pal.border,
                        pal.text_primary,
                    );
                    state.hit_rects.push(HitRect {
                        x: bx + 76.0,
                        y: ry + 6.0,
                        w: 64.0,
                        h: 24.0,
                        action: HitAction::ToggleRuleEnabled(r.rule.id),
                    });
                    self.draw_button(
                        rt,
                        bx + 146.0,
                        ry + 6.0,
                        58.0,
                        24.0,
                        "DEL",
                        pal.error_bg,
                        pal.error,
                        pal.error,
                    );
                    state.hit_rects.push(HitRect {
                        x: bx + 146.0,
                        y: ry + 6.0,
                        w: 58.0,
                        h: 24.0,
                        action: HitAction::DeleteRule(r.rule.id),
                    });
                }
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Direct2D page draw passes target, layout rect, palette, and state"
    )]
    fn draw_interfaces(
        &self,
        rt: &ID2D1HwndRenderTarget,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        pal: Palette,
        state: &AppState,
    ) {
        let s = strings(state.language);
        self.draw_text(
            rt,
            s.nav_interfaces,
            &self.fmt_title,
            x,
            y,
            240.0,
            34.0,
            pal.text_primary,
            false,
        );
        let card_y = y + 44.0;
        let card_h = (h - 44.0).max(120.0);
        self.fill_rounded(rt, x, card_y, w, card_h, 6.0, pal.surface);
        self.stroke_rounded(rt, x, card_y, w, card_h, 6.0, pal.border, 1.0);

        let row_h = 44.0;
        let range = visible_row_range(
            state.scroll_offset,
            state.adapters.len(),
            card_h - 16.0,
            row_h,
        );
        for (slot, idx) in range.enumerate() {
            if let Some(nic) = state.adapters.get(idx) {
                let ry = card_y + 8.0 + (slot as f32) * row_h;
                self.draw_line(
                    rt,
                    x + 10.0,
                    ry + row_h - 1.0,
                    x + w - 10.0,
                    ry + row_h - 1.0,
                    pal.border,
                    0.5,
                );
                let line1 = format!(
                    "[#{}] {} — {} | MTU {} | RSS Q={} | NUMA {:?}",
                    nic.if_index, nic.name, nic.description, nic.mtu, nic.rss_queues, nic.numa_node
                );
                let line2 = format!(
                    "Link: {} ({}) | XDP: {} | TX {} / RX {}",
                    if nic.up { "UP" } else { "DOWN" },
                    format_bps(nic.link_speed_bps),
                    nic.xdp_detail,
                    format_bps(nic.tx_bps),
                    format_bps(nic.rx_bps),
                );
                self.draw_text(
                    rt,
                    &line1,
                    &self.fmt_body,
                    x + 14.0,
                    ry + 2.0,
                    w - 28.0,
                    20.0,
                    pal.text_primary,
                    false,
                );
                self.draw_text(
                    rt,
                    &line2,
                    &self.fmt_mono,
                    x + 14.0,
                    ry + 22.0,
                    w - 28.0,
                    18.0,
                    pal.text_secondary,
                    false,
                );
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Direct2D page draw passes target, layout rect, palette, and state"
    )]
    fn draw_monitor(
        &self,
        rt: &ID2D1HwndRenderTarget,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        pal: Palette,
        state: &mut AppState,
    ) {
        let s = strings(state.language);
        let hdr = format!(
            "{} — {} flows (Page {})",
            s.nav_monitor,
            state.flows_total,
            state.flows_page + 1
        );
        self.draw_text(
            rt,
            &hdr,
            &self.fmt_title,
            x,
            y,
            w - 170.0,
            34.0,
            pal.text_primary,
            false,
        );
        self.draw_button(
            rt,
            x + w - 146.0,
            y + 4.0,
            68.0,
            26.0,
            "< Prev",
            pal.surface,
            pal.border,
            pal.text_primary,
        );
        state.hit_rects.push(HitRect {
            x: x + w - 146.0,
            y: y + 4.0,
            w: 68.0,
            h: 26.0,
            action: HitAction::PagePrev,
        });
        self.draw_button(
            rt,
            x + w - 70.0,
            y + 4.0,
            68.0,
            26.0,
            "Next >",
            pal.surface,
            pal.border,
            pal.text_primary,
        );
        state.hit_rects.push(HitRect {
            x: x + w - 70.0,
            y: y + 4.0,
            w: 68.0,
            h: 26.0,
            action: HitAction::PageNext,
        });

        let card_y = y + 44.0;
        let card_h = (h - 44.0).max(120.0);
        self.fill_rounded(rt, x, card_y, w, card_h, 6.0, pal.surface);
        self.stroke_rounded(rt, x, card_y, w, card_h, 6.0, pal.border, 1.0);

        let row_h = 26.0;
        let range = visible_row_range(state.scroll_offset, state.flows.len(), card_h - 16.0, row_h);
        for (slot, idx) in range.enumerate() {
            if let Some(f) = state.flows.get(idx) {
                let ry = card_y + 8.0 + (slot as f32) * row_h;
                let line = format!(
                    "{} -> {} | {} | TX {} / RX {} | RTT {} | cwnd {} | loss {:.2}% | ECN: N/A",
                    f.local_addr,
                    f.remote_addr,
                    f.bbr_state,
                    format_bps(f.tx_bps),
                    format_bps(f.rx_bps),
                    f.rtprop_ms
                        .map_or_else(|| "—".into(), |m| format!("{m:.1}ms")),
                    f.cwnd_packets,
                    f.loss_pct,
                );
                self.draw_text(
                    rt,
                    &line,
                    &self.fmt_mono,
                    x + 12.0,
                    ry,
                    w - 24.0,
                    row_h,
                    pal.text_primary,
                    false,
                );
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Direct2D page draw passes target, layout rect, palette, and state"
    )]
    fn draw_settings(
        &self,
        rt: &ID2D1HwndRenderTarget,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        pal: Palette,
        state: &mut AppState,
    ) {
        let s = strings(state.language);
        self.draw_text(
            rt,
            s.nav_settings,
            &self.fmt_title,
            x,
            y,
            220.0,
            34.0,
            pal.text_primary,
            false,
        );
        let mode_lbl = if state.settings_advanced {
            s.mode_advanced
        } else {
            s.mode_basic
        };
        self.draw_button(
            rt,
            x + w - 386.0,
            y + 3.0,
            116.0,
            28.0,
            s.btn_apply,
            if state.settings_dirty {
                pal.accent
            } else {
                pal.surface
            },
            if state.settings_dirty {
                pal.accent
            } else {
                pal.border
            },
            if state.settings_dirty {
                Rgba::hex(0x0B1117)
            } else {
                pal.text_secondary
            },
        );
        state.hit_rects.push(HitRect {
            x: x + w - 386.0,
            y: y + 3.0,
            w: 116.0,
            h: 28.0,
            action: HitAction::ApplyPendingConfig,
        });

        self.draw_button(
            rt,
            x + w - 260.0,
            y + 3.0,
            120.0,
            28.0,
            mode_lbl,
            pal.accent_tint,
            pal.accent,
            pal.text_primary,
        );
        state.hit_rects.push(HitRect {
            x: x + w - 260.0,
            y: y + 3.0,
            w: 120.0,
            h: 28.0,
            action: HitAction::ToggleSettingsAdvanced,
        });

        self.draw_button(
            rt,
            x + w - 130.0,
            y + 3.0,
            130.0,
            28.0,
            s.btn_reset_default,
            pal.surface,
            pal.border,
            pal.text_primary,
        );
        state.hit_rects.push(HitRect {
            x: x + w - 130.0,
            y: y + 3.0,
            w: 130.0,
            h: 28.0,
            action: HitAction::ResetDefaults,
        });

        // 5 Performance Profile quick buttons
        let prof_y = y + 44.0;
        let profiles = [
            PerformanceProfileKind::PowerSaver,
            PerformanceProfileKind::Balanced,
            PerformanceProfileKind::HighPerformance,
            PerformanceProfileKind::Extreme,
            PerformanceProfileKind::Custom,
        ];
        let pw = (w - 40.0) / 5.0;
        for (i, kind) in profiles.iter().enumerate() {
            let px = x + (i as f32) * (pw + 10.0);
            let lbl = match state.language {
                Language::ZhTw => kind.label_zh_tw(),
                Language::ZhCn => kind.label_zh_cn(),
                Language::EnUs => kind.label_en(),
            };
            let is_active = state
                .overview
                .as_ref()
                .is_some_and(|o| o.active_profile == *kind);
            self.draw_button(
                rt,
                px,
                prof_y,
                pw,
                30.0,
                lbl,
                if is_active {
                    pal.accent_tint
                } else {
                    pal.surface
                },
                if is_active { pal.accent } else { pal.border },
                pal.text_primary,
            );
            state.hit_rects.push(HitRect {
                x: px,
                y: prof_y,
                w: pw,
                h: 30.0,
                action: HitAction::ApplyPerformanceProfile(*kind),
            });
        }

        // Dynamic schema-driven interactive field catalog
        let mut list_y = prof_y + 42.0;
        let mut list_h = (h - 86.0).max(120.0);
        if state.settings_dirty {
            self.fill_rounded(rt, x, list_y, w, 26.0, 5.0, pal.accent_tint);
            self.stroke_rounded(rt, x, list_y, w, 26.0, 5.0, pal.accent, 1.0);
            self.draw_text(
                rt,
                s.settings_dirty_hint,
                &self.fmt_small,
                x + 12.0,
                list_y,
                w - 24.0,
                26.0,
                pal.accent,
                false,
            );
            list_y += 32.0;
            list_h = (list_h - 32.0).max(100.0);
        }
        self.fill_rounded(rt, x, list_y, w, list_h, 6.0, pal.surface);
        self.stroke_rounded(rt, x, list_y, w, list_h, 6.0, pal.border, 1.0);

        let visible_indices: Vec<usize> = state
            .config_schemas
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                state.settings_advanced || f.category == bbr3_ipc::schema::FieldCategory::Basic
            })
            .map(|(i, _)| i)
            .collect();
        let row_h = 36.0;
        let range = visible_row_range(
            state.scroll_offset,
            visible_indices.len(),
            list_h - 14.0,
            row_h,
        );
        for (slot, vis_idx) in range.enumerate() {
            if let Some(&schema_idx) = visible_indices.get(vis_idx)
                && let Some(meta) = state.config_schemas.get(schema_idx)
            {
                let ry = list_y + 8.0 + (slot as f32) * row_h;
                self.draw_line(
                    rt,
                    x + 10.0,
                    ry + row_h - 1.0,
                    x + w - 10.0,
                    ry + row_h - 1.0,
                    pal.border,
                    0.5,
                );
                let title = match state.language {
                    Language::ZhTw => &meta.title_zh_tw,
                    Language::ZhCn => &meta.title_zh_cn,
                    Language::EnUs => &meta.title_en,
                };
                let badge = match meta.effect {
                    ApplyEffect::HotReload => "[Hot]",
                    ApplyEffect::RestartRequired => "[Restart]",
                    ApplyEffect::HardwareUnsupported => "[HW N/A]",
                    ApplyEffect::ReadOnly => "[RO]",
                };
                let cur_val = state.get_field_display_value(&meta.path, &meta.default_repr);
                let left_txt = format!("{title} ({})  {badge}", meta.path);
                self.draw_text(
                    rt,
                    &left_txt,
                    &self.fmt_small,
                    x + 14.0,
                    ry,
                    (w - 280.0).max(160.0),
                    row_h,
                    pal.text_primary,
                    false,
                );

                // Current value pill + interactive Edit / Toggle button
                let val_x = x + w - 252.0;
                self.draw_text(
                    rt,
                    &cur_val,
                    &self.fmt_mono,
                    val_x,
                    ry,
                    168.0,
                    row_h,
                    pal.accent,
                    true,
                );
                if meta.effect != ApplyEffect::ReadOnly {
                    let act_lbl = match meta.kind {
                        FieldValueKind::Bool | FieldValueKind::Enum { .. } => s.btn_toggle_field,
                        _ => s.btn_edit_field,
                    };
                    let btn_x = x + w - 76.0;
                    self.draw_button(
                        rt,
                        btn_x,
                        ry + 5.0,
                        62.0,
                        24.0,
                        act_lbl,
                        pal.surface_alt,
                        pal.border,
                        pal.text_primary,
                    );
                    state.hit_rects.push(HitRect {
                        x: x + 10.0,
                        y: ry + 2.0,
                        w: w - 20.0,
                        h: row_h - 4.0,
                        action: HitAction::EditConfigField(schema_idx),
                    });
                }
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Direct2D page draw passes target, layout rect, palette, and state"
    )]
    fn draw_logs(
        &self,
        rt: &ID2D1HwndRenderTarget,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        pal: Palette,
        state: &mut AppState,
    ) {
        let s = strings(state.language);
        self.draw_text(
            rt,
            s.nav_logs,
            &self.fmt_title,
            x,
            y,
            220.0,
            34.0,
            pal.text_primary,
            false,
        );
        let filter_lbl = state.log_level_filter.as_deref().unwrap_or("ALL");
        self.draw_button(
            rt,
            x + w - 260.0,
            y + 3.0,
            110.0,
            28.0,
            filter_lbl,
            pal.surface,
            pal.border,
            pal.text_primary,
        );
        state.hit_rects.push(HitRect {
            x: x + w - 260.0,
            y: y + 3.0,
            w: 110.0,
            h: 28.0,
            action: HitAction::CycleLogLevel,
        });

        self.draw_button(
            rt,
            x + w - 140.0,
            y + 3.0,
            140.0,
            28.0,
            s.btn_export_diag,
            pal.accent_tint,
            pal.accent,
            pal.text_primary,
        );
        state.hit_rects.push(HitRect {
            x: x + w - 140.0,
            y: y + 3.0,
            w: 140.0,
            h: 28.0,
            action: HitAction::ExportDiagnostics,
        });

        let card_y = y + 44.0;
        let card_h = (h - 44.0).max(120.0);
        self.fill_rounded(rt, x, card_y, w, card_h, 6.0, pal.surface);
        self.stroke_rounded(rt, x, card_y, w, card_h, 6.0, pal.border, 1.0);

        let row_h = 26.0;
        let range = visible_row_range(state.scroll_offset, state.logs.len(), card_h - 14.0, row_h);
        for (slot, idx) in range.enumerate() {
            if let Some(entry) = state.logs.get(idx) {
                let ry = card_y + 8.0 + (slot as f32) * row_h;
                let line = format!(
                    "[{}] {} ({}) — {}",
                    entry.level, entry.code, entry.source, entry.message
                );
                let col = match entry.level.as_str() {
                    "ERROR" => pal.error,
                    "WARN" => pal.warn,
                    "AUDIT" => pal.accent,
                    _ => pal.text_primary,
                };
                self.draw_text(
                    rt,
                    &line,
                    &self.fmt_mono,
                    x + 12.0,
                    ry,
                    w - 24.0,
                    row_h,
                    col,
                    false,
                );
            }
        }
    }

    fn brush(&self, rt: &ID2D1HwndRenderTarget, color: Rgba) -> Option<ID2D1SolidColorBrush> {
        let _ = &self.dwrite;
        let d2d_color = color.to_d2d();
        // SAFETY: `rt` is active inside `BeginDraw`.
        unsafe { rt.CreateSolidColorBrush(&raw const d2d_color, None) }.ok()
    }

    fn fill_rect(&self, rt: &ID2D1HwndRenderTarget, x: f32, y: f32, w: f32, h: f32, color: Rgba) {
        if let Some(b) = self.brush(rt, color) {
            let rect = D2D_RECT_F {
                left: x,
                top: y,
                right: x + w,
                bottom: y + h,
            };
            // SAFETY: active render target & valid brush.
            unsafe { rt.FillRectangle(&raw const rect, &b) };
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Direct2D rounded rectangle fill primitive"
    )]
    fn fill_rounded(
        &self,
        rt: &ID2D1HwndRenderTarget,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        color: Rgba,
    ) {
        if let Some(b) = self.brush(rt, color) {
            let rr = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: x,
                    top: y,
                    right: x + w,
                    bottom: y + h,
                },
                radiusX: radius,
                radiusY: radius,
            };
            // SAFETY: active render target & valid brush.
            unsafe { rt.FillRoundedRectangle(&raw const rr, &b) };
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Direct2D rounded rectangle stroke primitive"
    )]
    fn stroke_rounded(
        &self,
        rt: &ID2D1HwndRenderTarget,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        color: Rgba,
        stroke: f32,
    ) {
        if let Some(b) = self.brush(rt, color) {
            let rr = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: x,
                    top: y,
                    right: x + w,
                    bottom: y + h,
                },
                radiusX: radius,
                radiusY: radius,
            };
            // SAFETY: active render target & valid brush.
            unsafe { rt.DrawRoundedRectangle(&raw const rr, &b, stroke, None) };
        }
    }

    #[expect(clippy::too_many_arguments, reason = "Direct2D line stroke primitive")]
    fn draw_line(
        &self,
        rt: &ID2D1HwndRenderTarget,
        x0: f32,
        y0: f32,
        x1: f32,
        y1: f32,
        color: Rgba,
        width: f32,
    ) {
        if let Some(b) = self.brush(rt, color) {
            // SAFETY: active render target & valid brush.
            unsafe {
                rt.DrawLine(
                    D2D_POINT_2F { x: x0, y: y0 },
                    D2D_POINT_2F { x: x1, y: y1 },
                    &b,
                    width,
                    None,
                );
            }
        }
    }

    #[expect(clippy::too_many_arguments, reason = "Direct2D pill helper")]
    fn draw_pill(
        &self,
        rt: &ID2D1HwndRenderTarget,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        text: &str,
        fg: Rgba,
        bg: Rgba,
    ) {
        self.fill_rounded(rt, x, y, w, h, h / 2.0, bg);
        self.stroke_rounded(rt, x, y, w, h, h / 2.0, fg, 1.0);
        self.draw_text(
            rt,
            text,
            &self.fmt_small,
            x + 8.0,
            y,
            w - 16.0,
            h,
            fg,
            false,
        );
    }

    #[expect(clippy::too_many_arguments, reason = "Direct2D button helper")]
    fn draw_button(
        &self,
        rt: &ID2D1HwndRenderTarget,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        text: &str,
        bg: Rgba,
        border: Rgba,
        fg: Rgba,
    ) {
        self.fill_rounded(rt, x, y, w, h, 5.0, bg);
        self.stroke_rounded(rt, x, y, w, h, 5.0, border, 1.0);
        self.draw_text(
            rt,
            text,
            &self.fmt_small,
            x + 8.0,
            y,
            w - 16.0,
            h,
            fg,
            false,
        );
    }

    #[expect(clippy::too_many_arguments, reason = "DirectWrite text draw helper")]
    fn draw_text(
        &self,
        rt: &ID2D1HwndRenderTarget,
        text: &str,
        fmt: &IDWriteTextFormat,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        color: Rgba,
        align_right: bool,
    ) {
        if let Some(b) = self.brush(rt, color) {
            let wide: Vec<u16> = text.encode_utf16().collect();
            let rect = D2D_RECT_F {
                left: x,
                top: y,
                right: x + w.max(1.0),
                bottom: y + h.max(1.0),
            };
            // SAFETY: alignment and `DrawText` called inside active `BeginDraw` on UI thread.
            unsafe {
                let _ = fmt.SetTextAlignment(if align_right {
                    DWRITE_TEXT_ALIGNMENT_TRAILING
                } else {
                    DWRITE_TEXT_ALIGNMENT_LEADING
                });
                rt.DrawText(
                    &wide,
                    fmt,
                    &raw const rect,
                    &b,
                    D2D1_DRAW_TEXT_OPTIONS_CLIP,
                    windows::Win32::Graphics::DirectWrite::DWRITE_MEASURING_MODE_NATURAL,
                );
            }
        }
    }
}
