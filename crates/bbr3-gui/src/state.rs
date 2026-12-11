use crate::{i18n::Language, theme::ThemeMode};
use bbr3_ipc::{
    protocol::{
        FlowRowSnapshot, IpcRequest, LogEntrySnapshot, NicAdapterSummary, OverviewSnapshot,
        ProfileRecommendation, TimeseriesPoint,
    },
    rules::RuleId,
    schema::{ConfigFieldMeta, ConfigVersion, FieldValueKind, PerformanceProfileKind},
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum NavPage {
    #[default]
    Overview,
    Rules,
    Interfaces,
    Monitor,
    Settings,
    Logs,
}

impl NavPage {
    pub const ALL: [Self; 6] = [
        Self::Overview,
        Self::Rules,
        Self::Interfaces,
        Self::Monitor,
        Self::Settings,
        Self::Logs,
    ];
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendChoice {
    Auto,
    Xdp,
    WinDivert,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HitAction {
    Navigate(NavPage),
    CycleTheme,
    CycleLanguage,
    ToggleService,
    ElevateAdmin,
    SelectBackend(BackendChoice),
    ToggleAutoAccelerateTcp,
    OpenActiveFlowsDialog,
    OpenAddRuleDialog,
    MoveRuleUp(RuleId),
    MoveRuleDown(RuleId),
    ToggleRuleEnabled(RuleId),
    DeleteRule(RuleId),
    ToggleSettingsAdvanced,
    EditConfigField(usize),
    ApplyPendingConfig,
    ApplyPerformanceProfile(PerformanceProfileKind),
    ResetDefaults,
    ExportDiagnostics,
    PagePrev,
    PageNext,
    CycleLogLevel,
}

#[derive(Clone, Copy, Debug)]
pub struct HitRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub action: HitAction,
}

impl HitRect {
    #[must_use]
    pub fn contains(self, px: f32, py: f32) -> bool {
        px >= self.x && px <= self.x + self.w && py >= self.y && py <= self.y + self.h
    }
}

pub struct AppState {
    pub page: NavPage,
    pub theme_mode: ThemeMode,
    pub language: Language,
    pub connected: bool,
    pub is_elevated: bool,
    pub session_token: Option<String>,
    pub last_error: Option<String>,
    pub notice: Option<String>,
    pub gui_working_set_mb: Option<f64>,
    pub overview: Option<OverviewSnapshot>,
    pub timeseries: Vec<TimeseriesPoint>,
    pub adapters: Vec<NicAdapterSummary>,
    pub flows_total: u32,
    pub flows_page: u32,
    pub flows: Vec<FlowRowSnapshot>,
    pub config_version: ConfigVersion,
    pub config_raw_toml: String,
    pub pending_config_table: Option<toml::Table>,
    pub settings_dirty: bool,
    pub config_schemas: Vec<ConfigFieldMeta>,
    pub settings_advanced: bool,
    pub recommendations: Vec<ProfileRecommendation>,
    pub profile_names: Vec<String>,
    pub logs_total: u32,
    pub logs_page: u32,
    pub log_level_filter: Option<String>,
    pub logs: Vec<LogEntrySnapshot>,
    pub scroll_offset: usize,
    pub focused_hit_idx: usize,
    pub hit_rects: Vec<HitRect>,
    pub in_tray: bool,
    pub service_autostart_attempted: bool,
    pub service_starting: bool,
    pub pending_admin_request: Option<IpcRequest>,
    pub pending_open_flows_dialog: bool,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            page: NavPage::Overview,
            theme_mode: ThemeMode::System,
            language: Language::detect_os(),
            connected: false,
            is_elevated: false,
            session_token: None,
            last_error: None,
            notice: None,
            gui_working_set_mb: None,
            overview: None,
            timeseries: Vec::new(),
            adapters: Vec::new(),
            flows_total: 0,
            flows_page: 0,
            flows: Vec::new(),
            config_version: ConfigVersion(0),
            config_raw_toml: String::new(),
            pending_config_table: None,
            settings_dirty: false,
            config_schemas: Vec::new(),
            settings_advanced: false,
            recommendations: Vec::new(),
            profile_names: Vec::new(),
            logs_total: 0,
            logs_page: 0,
            log_level_filter: None,
            logs: Vec::new(),
            scroll_offset: 0,
            focused_hit_idx: 0,
            hit_rects: Vec::with_capacity(64),
            in_tray: false,
            service_autostart_attempted: false,
            service_starting: false,
            pending_admin_request: None,
            pending_open_flows_dialog: false,
        }
    }
}

impl AppState {
    /// Release non-essential cached UI tables when minimizing to system tray (Spec 6.1).
    pub fn trim_for_tray_hibernation(&mut self) {
        self.in_tray = true;
        self.flows.clear();
        self.flows.shrink_to_fit();
        self.logs.clear();
        self.logs.shrink_to_fit();
        self.timeseries.clear();
        self.timeseries.shrink_to_fit();
        self.hit_rects.clear();
        self.hit_rects.shrink_to_fit();
    }

    pub fn sync_config_document(&mut self, raw_toml: String) {
        self.config_raw_toml = raw_toml;
        if !self.settings_dirty {
            self.pending_config_table = toml::from_str::<toml::Table>(&self.config_raw_toml).ok();
        }
    }

    #[must_use]
    pub fn get_field_display_value(&self, path: &str, default_repr: &str) -> String {
        let Some(table) = self.pending_config_table.as_ref() else {
            return default_repr.to_owned();
        };
        let Some(val) = lookup_toml_path(table, path) else {
            return default_repr.to_owned();
        };
        format_toml_value(val)
    }

    pub fn toggle_or_cycle_field(
        &mut self,
        path: &str,
        kind: &FieldValueKind,
        default_repr: &str,
    ) -> bool {
        let table = self.pending_config_table.get_or_insert_with(|| {
            toml::from_str::<toml::Table>(&self.config_raw_toml).unwrap_or_default()
        });
        match kind {
            FieldValueKind::Bool => {
                let current = lookup_toml_path(table, path)
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(default_repr == "true");
                set_toml_path(table, path, toml::Value::Boolean(!current));
                self.settings_dirty = true;
                true
            }
            FieldValueKind::Enum { options } if !options.is_empty() => {
                let current = lookup_toml_path(table, path)
                    .and_then(toml::Value::as_str)
                    .unwrap_or(default_repr);
                let cur_idx = options.iter().position(|opt| opt == current).unwrap_or(0);
                let next_idx = (cur_idx + 1) % options.len();
                if let Some(next_val) = options.get(next_idx) {
                    set_toml_path(table, path, toml::Value::String(next_val.clone()));
                    self.settings_dirty = true;
                }
                true
            }
            _ => false,
        }
    }

    /// Parse and apply a user-entered string value for a configuration field.
    ///
    /// # Errors
    /// Returns a human-readable validation error if the input does not match `kind` or range.
    pub fn set_field_from_input(
        &mut self,
        path: &str,
        kind: &FieldValueKind,
        raw_input: &str,
    ) -> Result<(), String> {
        let trimmed = raw_input.trim();
        let table = self.pending_config_table.get_or_insert_with(|| {
            toml::from_str::<toml::Table>(&self.config_raw_toml).unwrap_or_default()
        });
        match kind {
            FieldValueKind::Bool => {
                let b = match trimmed.to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" | "on" => true,
                    "false" | "0" | "no" | "off" => false,
                    _ => return Err("Expected true or false".into()),
                };
                set_toml_path(table, path, toml::Value::Boolean(b));
            }
            FieldValueKind::UInt { min, max } => {
                let n = trimmed
                    .parse::<u64>()
                    .map_err(|_| format!("Expected integer in {min}..={max}"))?;
                if n < *min || n > *max {
                    return Err(format!("Value {n} out of range {min}..={max}"));
                }
                let signed =
                    i64::try_from(n).map_err(|_| "Integer too large for TOML".to_owned())?;
                set_toml_path(table, path, toml::Value::Integer(signed));
            }
            FieldValueKind::OptionalUInt { min, max } => {
                if trimmed.is_empty()
                    || trimmed.eq_ignore_ascii_case("none")
                    || trimmed.eq_ignore_ascii_case("auto")
                {
                    remove_toml_path(table, path);
                } else {
                    let n = trimmed
                        .parse::<u64>()
                        .map_err(|_| format!("Expected empty or integer in {min}..={max}"))?;
                    if n < *min || n > *max {
                        return Err(format!("Value {n} out of range {min}..={max}"));
                    }
                    let signed =
                        i64::try_from(n).map_err(|_| "Integer too large for TOML".to_owned())?;
                    set_toml_path(table, path, toml::Value::Integer(signed));
                }
            }
            FieldValueKind::Enum { options } => {
                if !options.iter().any(|o| o == trimmed) {
                    return Err(format!("Expected one of: {}", options.join(", ")));
                }
                set_toml_path(table, path, toml::Value::String(trimmed.to_owned()));
            }
            FieldValueKind::StringList => {
                let inner = trimmed
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(trimmed);
                let items: Vec<toml::Value> = inner
                    .split(',')
                    .map(|part| part.trim().trim_matches('"').trim_matches('\''))
                    .filter(|part| !part.is_empty())
                    .map(|part| {
                        part.parse::<i64>().map_or_else(
                            |_| toml::Value::String(part.to_owned()),
                            toml::Value::Integer,
                        )
                    })
                    .collect();
                // Keep IP/string lists as strings when path looks like IPs/NICs/names
                let force_string = path.contains("ips")
                    || path.contains("adapters")
                    || path.contains("names")
                    || path.contains("mac");
                let final_items = if force_string {
                    inner
                        .split(',')
                        .map(|part| part.trim().trim_matches('"').trim_matches('\''))
                        .filter(|part| !part.is_empty())
                        .map(|part| toml::Value::String(part.to_owned()))
                        .collect()
                } else {
                    items
                };
                set_toml_path(table, path, toml::Value::Array(final_items));
            }
            FieldValueKind::OptionalString => {
                if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
                    remove_toml_path(table, path);
                } else {
                    set_toml_path(table, path, toml::Value::String(trimmed.to_owned()));
                }
            }
            FieldValueKind::Text => {
                set_toml_path(table, path, toml::Value::String(trimmed.to_owned()));
            }
        }
        self.settings_dirty = true;
        Ok(())
    }

    #[must_use]
    pub fn serialize_pending_toml(&self) -> Option<String> {
        let table = self.pending_config_table.as_ref()?;
        toml::to_string_pretty(table).ok()
    }
}

/// Mutate a single dotted TOML field (e.g. `backend.kind` or `auto_accelerate_tcp`) while
/// preserving all other keys and sections.
///
/// # Errors
/// Returns an error if the base TOML cannot be parsed or serialized.
pub fn mutate_single_toml_field(
    raw_toml: &str,
    path: &str,
    value: toml::Value,
) -> Result<String, String> {
    let mut table = if raw_toml.trim().is_empty() {
        toml::Table::new()
    } else {
        toml::from_str::<toml::Table>(raw_toml).map_err(|e| e.to_string())?
    };
    set_toml_path(&mut table, path, value);
    toml::to_string_pretty(&table).map_err(|e| e.to_string())
}

fn lookup_toml_path<'a>(table: &'a toml::Table, path: &str) -> Option<&'a toml::Value> {
    let mut parts = path.split('.');
    let first = parts.next()?;
    let mut current = table.get(first)?;
    for part in parts {
        current = current.as_table()?.get(part)?;
    }
    Some(current)
}

fn set_toml_path(table: &mut toml::Table, path: &str, value: toml::Value) {
    let parts: Vec<&str> = path.split('.').collect();
    let Some((&last, parents)) = parts.split_last() else {
        return;
    };
    let mut cur = table;
    for &seg in parents {
        let entry = cur
            .entry(seg.to_owned())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        if !entry.is_table() {
            *entry = toml::Value::Table(toml::Table::new());
        }
        let Some(next) = entry.as_table_mut() else {
            return;
        };
        cur = next;
    }
    cur.insert(last.to_owned(), value);
}

fn remove_toml_path(table: &mut toml::Table, path: &str) {
    let parts: Vec<&str> = path.split('.').collect();
    let Some((&last, parents)) = parts.split_last() else {
        return;
    };
    let mut cur = table;
    for &seg in parents {
        let Some(next) = cur.get_mut(seg).and_then(toml::Value::as_table_mut) else {
            return;
        };
        cur = next;
    }
    cur.remove(last);
}

fn format_toml_value(val: &toml::Value) -> String {
    match val {
        toml::Value::String(s) => s.clone(),
        toml::Value::Integer(i) => i.to_string(),
        toml::Value::Float(f) => f.to_string(),
        toml::Value::Boolean(b) => b.to_string(),
        toml::Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(format_toml_value).collect();
            format!("[{}]", items.join(", "))
        }
        other => other.to_string(),
    }
}

/// Compute exact visible row range `[start..end)` for O(visible) virtualized table rendering.
#[must_use]
pub fn visible_row_range(
    scroll_offset: usize,
    total_rows: usize,
    viewport_height: f32,
    row_height: f32,
) -> std::ops::Range<usize> {
    if total_rows == 0 || row_height <= 0.0 || viewport_height <= 0.0 {
        return 0..0;
    }
    let visible = ((viewport_height / row_height).ceil() as usize).max(1);
    let max_start = total_rows.saturating_sub(visible);
    let start = scroll_offset.min(max_start);
    let end = start.saturating_add(visible).min(total_rows);
    start..end
}

#[must_use]
pub fn format_bps(bps: u64) -> String {
    let val = u64_to_f64(bps);
    if bps >= 1_000_000_000 {
        format!("{:.2} Gbps", val / 1_000_000_000.0)
    } else if bps >= 1_000_000 {
        format!("{:.0} Mbps", val / 1_000_000.0)
    } else if bps >= 1_000 {
        format!("{:.1} Kbps", val / 1_000.0)
    } else {
        format!("{bps} bps")
    }
}

#[must_use]
pub fn u64_to_f64(value: u64) -> f64 {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = value.to_le_bytes();
    f64::from(u32::from_le_bytes([b4, b5, b6, b7])).mul_add(
        4_294_967_296.0,
        f64::from(u32::from_le_bytes([b0, b1, b2, b3])),
    )
}
