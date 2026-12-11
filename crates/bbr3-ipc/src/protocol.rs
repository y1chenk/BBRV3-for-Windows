use crate::error::IpcError;
use crate::rules::{AccelerationRule, RuleId, RuleRuntimeSummary};
use crate::schema::{ApplyEffect, ConfigFieldMeta, ConfigVersion, PerformanceProfileKind};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::Read;

pub const IPC_PIPE_NAME: &str = r"\\.\pipe\Bbr3EdgeRelay.Control.v1";
pub const IPC_MAGIC: u32 = 0x3352_4242;
pub const IPC_PROTOCOL_VERSION: u32 = 1;
pub const IPC_MAX_FRAME_BYTES: u32 = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceLifecycleState {
    Starting,
    Running,
    ReloadPendingRestart,
    Draining,
    #[default]
    Stopped,
    FaultRecovering,
    Failed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpcEnvelope<T> {
    pub protocol_version: u32,
    pub request_id: u64,
    pub session_token: Option<String>,
    pub payload: T,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlowQueryFilter {
    pub search: String,
    pub direction: Option<String>,
    pub bbr_state: Option<String>,
    pub sort_by: String,
    pub descending: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", content = "args", rename_all = "snake_case")]
pub enum IpcRequest {
    Handshake {
        client_version: String,
    },
    GetOverviewSnapshot,
    GetTimeseries {
        nic_index: Option<u32>,
    },
    GetNicInventory {
        probe_xdp: bool,
    },
    QueryFlows {
        page: u32,
        page_size: u32,
        filter: FlowQueryFilter,
    },
    GetConfigDocument,
    PreviewConfigDiff {
        proposed_toml: String,
    },
    GetHardwareRecommendations,
    ListProfiles,
    QueryLogs {
        page: u32,
        page_size: u32,
        level_filter: Option<String>,
        keyword: String,
    },
    ExportDiagnostics,
    PollSevereAlerts {
        since_seq: u64,
    },
    CheckForUpdates,
    SetServiceRunning {
        running: bool,
        confirm_interrupt: bool,
    },
    ApplyConfigTransaction {
        expected_version: ConfigVersion,
        proposed_toml: String,
        restart_if_needed: bool,
    },
    ConfirmPendingRestart,
    UpsertRule {
        expected_version: ConfigVersion,
        rule: AccelerationRule,
    },
    DeleteRule {
        expected_version: ConfigVersion,
        id: RuleId,
    },
    ReorderRules {
        expected_version: ConfigVersion,
        ordered_ids: Vec<RuleId>,
    },
    ApplyPerformanceProfile {
        expected_version: ConfigVersion,
        profile: PerformanceProfileKind,
    },
    SwitchNamedProfile {
        name: String,
    },
    SaveNamedProfile {
        name: String,
        toml_content: String,
    },
    DeleteNamedProfile {
        name: String,
    },
    ResetDefaultConfig {
        expected_version: ConfigVersion,
    },
    IssueAdminSessionToken {
        client_pid: u32,
    },
}

impl IpcRequest {
    #[must_use]
    pub const fn requires_admin(&self) -> bool {
        !matches!(
            self,
            Self::Handshake { .. }
                | Self::GetOverviewSnapshot
                | Self::GetTimeseries { .. }
                | Self::GetNicInventory { .. }
                | Self::QueryFlows { .. }
                | Self::GetConfigDocument
                | Self::PreviewConfigDiff { .. }
                | Self::GetHardwareRecommendations
                | Self::ListProfiles
                | Self::QueryLogs { .. }
                | Self::ExportDiagnostics
                | Self::PollSevereAlerts { .. }
                | Self::CheckForUpdates
        )
    }

    #[must_use]
    pub const fn operation_name(&self) -> &'static str {
        match self {
            Self::Handshake { .. } => "handshake",
            Self::GetOverviewSnapshot => "get_overview_snapshot",
            Self::GetTimeseries { .. } => "get_timeseries",
            Self::GetNicInventory { .. } => "get_nic_inventory",
            Self::QueryFlows { .. } => "query_flows",
            Self::GetConfigDocument => "get_config_document",
            Self::PreviewConfigDiff { .. } => "preview_config_diff",
            Self::GetHardwareRecommendations => "get_hardware_recommendations",
            Self::ListProfiles => "list_profiles",
            Self::QueryLogs { .. } => "query_logs",
            Self::ExportDiagnostics => "export_diagnostics",
            Self::PollSevereAlerts { .. } => "poll_severe_alerts",
            Self::CheckForUpdates => "check_for_updates",
            Self::SetServiceRunning { .. } => "set_service_running",
            Self::ApplyConfigTransaction { .. } => "apply_config_transaction",
            Self::ConfirmPendingRestart => "confirm_pending_restart",
            Self::UpsertRule { .. } => "upsert_rule",
            Self::DeleteRule { .. } => "delete_rule",
            Self::ReorderRules { .. } => "reorder_rules",
            Self::ApplyPerformanceProfile { .. } => "apply_performance_profile",
            Self::SwitchNamedProfile { .. } => "switch_named_profile",
            Self::SaveNamedProfile { .. } => "save_named_profile",
            Self::DeleteNamedProfile { .. } => "delete_named_profile",
            Self::ResetDefaultConfig { .. } => "reset_default_config",
            Self::IssueAdminSessionToken { .. } => "issue_admin_session_token",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimeseriesPoint {
    pub timestamp_unix_ms: u64,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub min_rtt_us: Option<u64>,
    pub active_flows: u32,
    pub service_cpu_pct: Option<f32>,
    pub service_working_set_bytes: Option<u64>,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "Overview snapshot reports distinct driver availability, health, and auto-acceleration flags"
)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OverviewSnapshot {
    pub sampled_at_unix_ms: u64,
    pub state: ServiceLifecycleState,
    pub requested_backend: String,
    pub active_backend: String,
    pub relay_mode: String,
    pub xdp_available: bool,
    pub windivert_available: bool,
    pub driver_status_label: String,
    pub driver_healthy: bool,
    pub backend_failure_reasons: Vec<String>,
    pub total_tx_bps: u64,
    pub total_rx_bps: u64,
    pub representative_rtt_ms: Option<f64>,
    pub active_flows: u32,
    pub service_cpu_pct: Option<f32>,
    pub service_working_set_bytes: Option<u64>,
    pub active_profile: PerformanceProfileKind,
    pub active_profile_name: String,
    pub active_nic_names: Vec<String>,
    pub config_version: ConfigVersion,
    pub config_version_label: String,
    pub pending_restart_fields: Vec<String>,
    #[serde(default)]
    pub auto_accelerate_tcp: bool,
    pub rules: Vec<RuleRuntimeSummary>,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "Adapter summary carries distinct OS link, physical hardware, XDP capability, and relay attachment booleans"
)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NicAdapterSummary {
    pub if_index: u32,
    pub name: String,
    pub description: String,
    pub mac: Option<String>,
    pub unicast_ips: Vec<String>,
    pub mtu: u32,
    pub link_speed_bps: u64,
    pub up: bool,
    pub hardware: bool,
    pub numa_node: Option<u32>,
    pub rss_queues: u32,
    pub native_xdp_supported: bool,
    pub generic_xdp_supported: bool,
    pub xdp_detail: String,
    pub active_in_relay: bool,
    pub tx_bps: u64,
    pub rx_bps: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlowRowSnapshot {
    pub local_addr: String,
    pub remote_addr: String,
    pub direction: String,
    pub rule_id: Option<u32>,
    pub bbr_state: String,
    pub probe_bw_phase: Option<String>,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub btl_bw_bps: Option<u64>,
    pub rtprop_ms: Option<f64>,
    pub pacing_rate_bps: u64,
    pub loss_pct: f64,
    pub cwnd_packets: u64,
    pub inflight_hi_packets: Option<u64>,
    pub retransmits: u64,
    pub ecn_supported: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConfigFieldDiff {
    pub path: String,
    pub old_value: String,
    pub new_value: String,
    pub effect: ApplyEffect,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogEntrySnapshot {
    pub seq: u64,
    pub timestamp_unix_ms: u64,
    pub level: String,
    pub code: String,
    pub source: String,
    pub message: String,
    pub actor: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SevereAlertEvent {
    pub seq: u64,
    pub timestamp_unix_ms: u64,
    pub code: String,
    pub title: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProfileRecommendation {
    pub profile: PerformanceProfileKind,
    pub recommended: bool,
    pub rationale: String,
    pub workers: usize,
    pub max_flows: usize,
    pub buffer_limit_mib: u32,
    pub per_flow_limit_mib: u32,
    pub poll_mode: String,
    pub spin_window_us: u32,
    pub umem_frames_per_queue: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
pub enum IpcResponse {
    HandshakeOk {
        server_version: String,
        protocol_version: u32,
        is_elevated_client: bool,
    },
    Overview(Box<OverviewSnapshot>),
    Timeseries {
        nic_index: Option<u32>,
        points: Vec<TimeseriesPoint>,
    },
    NicInventory {
        sampled_at_unix_ms: u64,
        adapters: Vec<NicAdapterSummary>,
    },
    FlowPage {
        sampled_at_unix_ms: u64,
        total_flows: u32,
        page: u32,
        page_size: u32,
        rows: Vec<FlowRowSnapshot>,
    },
    ConfigDocument {
        version: ConfigVersion,
        active_profile_name: String,
        raw_toml: String,
        pending_restart_fields: Vec<String>,
        schemas: Vec<ConfigFieldMeta>,
    },
    ConfigDiff {
        valid: bool,
        validation_error: Option<String>,
        diffs: Vec<ConfigFieldDiff>,
    },
    TransactionApplied {
        new_version: ConfigVersion,
        hot_reloaded: Vec<String>,
        pending_restart: Vec<String>,
        restarted: bool,
    },
    HardwareRecommendations {
        physical_cores: usize,
        logical_processors: usize,
        numa_nodes: usize,
        total_memory_mib: u64,
        profiles: Vec<ProfileRecommendation>,
    },
    ProfileList {
        active_name: String,
        names: Vec<String>,
    },
    LogPage {
        total_entries: u32,
        page: u32,
        page_size: u32,
        entries: Vec<LogEntrySnapshot>,
    },
    Diagnostics {
        generated_at_unix_ms: u64,
        json_bundle: String,
    },
    SevereAlerts {
        latest_seq: u64,
        alerts: Vec<SevereAlertEvent>,
    },
    UpdateStatus {
        configured: bool,
        current_version: String,
        available_version: Option<String>,
        changelog: Option<String>,
        download_url: Option<String>,
        sha256: Option<String>,
    },
    AdminSessionIssued {
        token: String,
        expires_in_s: u32,
    },
    Ack,
    Error {
        code: String,
        message: String,
        field: Option<String>,
    },
}

/// # Errors
/// Returns `IpcError` if serialization fails or exceeds `IPC_MAX_FRAME_BYTES`.
pub fn encode_frame<T: Serialize>(envelope: &IpcEnvelope<T>) -> Result<Vec<u8>, IpcError> {
    let payload =
        serde_json::to_vec(envelope).map_err(|e| IpcError::Serialization(e.to_string()))?;
    let len = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge {
        bytes: u32::MAX,
        max: IPC_MAX_FRAME_BYTES,
    })?;
    if len > IPC_MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            bytes: len,
            max: IPC_MAX_FRAME_BYTES,
        });
    }
    let mut out = Vec::with_capacity(12 + payload.len());
    out.extend_from_slice(&IPC_MAGIC.to_le_bytes());
    out.extend_from_slice(&envelope.protocol_version.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// # Errors
/// Returns `IpcError` on I/O failure, bad magic, version mismatch, oversized frame, or malformed JSON.
pub fn decode_frame<T: DeserializeOwned>(
    reader: &mut impl Read,
) -> Result<IpcEnvelope<T>, IpcError> {
    let mut header = [0u8; 12];
    reader
        .read_exact(&mut header)
        .map_err(|e| IpcError::Io(e.to_string()))?;
    let [m0, m1, m2, m3, v0, v1, v2, v3, l0, l1, l2, l3] = header;
    let magic = u32::from_le_bytes([m0, m1, m2, m3]);
    if magic != IPC_MAGIC {
        return Err(IpcError::InvalidMagic { found: magic });
    }
    let version = u32::from_le_bytes([v0, v1, v2, v3]);
    if version != IPC_PROTOCOL_VERSION {
        return Err(IpcError::ProtocolVersionMismatch {
            client: version,
            server: IPC_PROTOCOL_VERSION,
        });
    }
    let len = u32::from_le_bytes([l0, l1, l2, l3]);
    if len > IPC_MAX_FRAME_BYTES {
        return Err(IpcError::FrameTooLarge {
            bytes: len,
            max: IPC_MAX_FRAME_BYTES,
        });
    }
    let len_usize = usize::try_from(len).map_err(|_| IpcError::FrameTooLarge {
        bytes: len,
        max: IPC_MAX_FRAME_BYTES,
    })?;
    let mut payload = vec![0u8; len_usize];
    reader
        .read_exact(&mut payload)
        .map_err(|e| IpcError::Io(e.to_string()))?;
    serde_json::from_slice(&payload).map_err(|e| IpcError::Serialization(e.to_string()))
}
