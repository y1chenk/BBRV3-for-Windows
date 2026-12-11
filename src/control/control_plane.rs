use crate::config::Config;
use crate::control::{
    config_store::ConfigStore,
    dns_tracker::{DnsResolverPort, DnsTracker},
    hardware_advisor::{HardwareInventory, apply_recommendation_to_config, recommend_profiles},
    log_sink::LogSink,
    rule_compiler::CompiledRuleSet,
    telemetry_hub::TelemetryHub,
};
use crate::telemetry::server::Metrics;
use bbr3_ipc::{
    protocol::{
        IPC_PROTOCOL_VERSION, IpcRequest, IpcResponse, NicAdapterSummary, OverviewSnapshot,
        ServiceLifecycleState,
    },
    schema::PerformanceProfileKind,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SESSION_TOKEN_TTL_SECS: u64 = 900;

#[derive(Clone, Debug)]
pub struct ClientAuthContext {
    pub pid: u32,
    pub actor_name: String,
    pub is_elevated: bool,
    pub session_token: Option<String>,
}

#[derive(Clone, Debug)]
struct AdminSession {
    client_pid: u32,
    expires_at: Instant,
}

pub struct ControlPlane<R: DnsResolverPort> {
    pub store: ConfigStore,
    pub dns: DnsTracker<R>,
    pub telemetry: TelemetryHub,
    pub logs: LogSink,
    pub metrics: Arc<Metrics>,
    pub state: ServiceLifecycleState,
    pub hardware: HardwareInventory,
    pub nic_inventory: Vec<NicAdapterSummary>,
    pub xdp_available: bool,
    pub windivert_available: bool,
    pub driver_status_label: String,
    pub driver_healthy: bool,
    sessions: BTreeMap<String, AdminSession>,
    rules_epoch: u64,
    service_desired_running: bool,
    restart_requested: bool,
}

impl<R: DnsResolverPort> ControlPlane<R> {
    #[must_use]
    pub fn new(
        store: ConfigStore,
        resolver: R,
        metrics: Arc<Metrics>,
        hardware: HardwareInventory,
    ) -> Self {
        let mut dns = DnsTracker::new(resolver);
        let now = Instant::now();
        let now_ms = unix_now_ms();
        let _ = dns.refresh_due(&store.snapshot().config.rules, now, now_ms, true);
        let dns_snap = dns.snapshot(&store.snapshot().config.rules, now);
        let compiled = Arc::new(CompiledRuleSet::compile(
            &store.snapshot().config,
            &dns_snap,
            1,
        ));
        metrics.publish_compiled_rules(compiled);

        let mut logs = LogSink::new();
        logs.record(
            now_ms,
            "INFO",
            "SERVICE_INIT",
            "control_plane",
            "Control plane initialized",
            None,
        );

        Self {
            store,
            dns,
            telemetry: TelemetryHub::new(),
            logs,
            metrics,
            state: ServiceLifecycleState::Stopped,
            hardware,
            nic_inventory: Vec::new(),
            xdp_available: hardware.xdp_available,
            windivert_available: false,
            driver_status_label: "待偵測".into(),
            driver_healthy: hardware.xdp_available,
            sessions: BTreeMap::new(),
            rules_epoch: 1,
            service_desired_running: false,
            restart_requested: false,
        }
    }

    #[must_use]
    pub const fn service_desired_running(&self) -> bool {
        self.service_desired_running
    }

    pub const fn set_running_state(&mut self, running: bool) {
        self.service_desired_running = running;
        self.state = if running {
            ServiceLifecycleState::Running
        } else {
            ServiceLifecycleState::Stopped
        };
    }

    pub fn take_restart_requested(&mut self) -> bool {
        let was = self.restart_requested;
        self.restart_requested = false;
        was
    }

    pub fn tick_1hz(
        &mut self,
        cpu_pct: Option<f32>,
        working_set_bytes: Option<u64>,
        now: Instant,
        now_unix_ms: u64,
    ) {
        self.sessions.retain(|_, s| s.expires_at > now);
        if self
            .dns
            .refresh_due(&self.store.snapshot().config.rules, now, now_unix_ms, false)
        {
            self.republish_rules(now);
        }
        let _ =
            self.telemetry
                .record_sample(&self.metrics, cpu_pct, working_set_bytes, now_unix_ms);
    }

    fn republish_rules(&mut self, now: Instant) {
        self.rules_epoch = self.rules_epoch.saturating_add(1);
        let dns_snap = self.dns.snapshot(&self.store.snapshot().config.rules, now);
        let compiled = Arc::new(CompiledRuleSet::compile(
            &self.store.snapshot().config,
            &dns_snap,
            self.rules_epoch,
        ));
        self.metrics.publish_compiled_rules(compiled);
    }

    fn is_authorized_admin(&self, ctx: &ClientAuthContext, now: Instant) -> bool {
        if ctx.is_elevated {
            return true;
        }
        if let Some(tok) = &ctx.session_token
            && let Some(session) = self.sessions.get(tok)
            && session.client_pid == ctx.pid
            && session.expires_at > now
        {
            return true;
        }
        false
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Centralized IPC command dispatcher enforcing uniform server-side authorization and audit logging"
    )]
    pub fn handle_request(&mut self, ctx: &ClientAuthContext, req: IpcRequest) -> IpcResponse {
        let now = Instant::now();
        let now_ms = unix_now_ms();
        let op = req.operation_name();

        if req.requires_admin() && !self.is_authorized_admin(ctx, now) {
            self.logs.record(
                now_ms,
                "WARN",
                "PERMISSION_DENIED",
                "ipc_server",
                format!(
                    "Rejected unauthorized admin request '{op}' from pid={}",
                    ctx.pid
                ),
                Some(ctx.actor_name.clone()),
            );
            return IpcResponse::Error {
                code: "PERMISSION_DENIED".into(),
                message: format!(
                    "operation '{op}' requires administrator elevation or an authorized helper session"
                ),
                field: None,
            };
        }

        match req {
            IpcRequest::Handshake { .. } => IpcResponse::HandshakeOk {
                server_version: env!("CARGO_PKG_VERSION").into(),
                protocol_version: IPC_PROTOCOL_VERSION,
                is_elevated_client: self.is_authorized_admin(ctx, now),
            },
            IpcRequest::GetOverviewSnapshot => {
                IpcResponse::Overview(Box::new(self.build_overview(now, now_ms)))
            }
            IpcRequest::GetTimeseries { nic_index } => {
                let points = nic_index.map_or_else(
                    || self.telemetry.global_series(),
                    |idx| self.telemetry.nic_series(idx),
                );
                IpcResponse::Timeseries { nic_index, points }
            }
            IpcRequest::GetNicInventory { .. } => {
                let adapters = self
                    .nic_inventory
                    .iter()
                    .cloned()
                    .map(|mut a| {
                        let (tx, rx) = self.telemetry.nic_rate(a.if_index);
                        a.tx_bps = tx;
                        a.rx_bps = rx;
                        a
                    })
                    .collect();
                IpcResponse::NicInventory {
                    sampled_at_unix_ms: now_ms,
                    adapters,
                }
            }
            IpcRequest::QueryFlows {
                page,
                page_size,
                filter,
            } => {
                let (total_flows, rows) =
                    TelemetryHub::query_flows(&self.metrics, page, page_size, &filter);
                IpcResponse::FlowPage {
                    sampled_at_unix_ms: now_ms,
                    total_flows,
                    page,
                    page_size,
                    rows,
                }
            }
            IpcRequest::GetConfigDocument => {
                let snap = self.store.snapshot();
                IpcResponse::ConfigDocument {
                    version: snap.version,
                    active_profile_name: snap.active_profile_name.clone(),
                    raw_toml: snap.raw_toml.clone(),
                    pending_restart_fields: self.store.pending_restart_fields().to_vec(),
                    schemas: self.store.schemas().to_vec(),
                }
            }
            IpcRequest::PreviewConfigDiff { proposed_toml } => {
                match self.store.preview_diff(&proposed_toml) {
                    Ok(diffs) => IpcResponse::ConfigDiff {
                        valid: true,
                        validation_error: None,
                        diffs,
                    },
                    Err(err) => IpcResponse::ConfigDiff {
                        valid: false,
                        validation_error: Some(err.to_string()),
                        diffs: Vec::new(),
                    },
                }
            }
            IpcRequest::GetHardwareRecommendations => IpcResponse::HardwareRecommendations {
                physical_cores: self.hardware.physical_cores,
                logical_processors: self.hardware.logical_processors,
                numa_nodes: self.hardware.numa_nodes,
                total_memory_mib: self.hardware.total_memory_mib,
                profiles: recommend_profiles(self.hardware),
            },
            IpcRequest::ListProfiles => match self.store.list_profiles() {
                Ok(names) => IpcResponse::ProfileList {
                    active_name: self.store.snapshot().active_profile_name.clone(),
                    names,
                },
                Err(e) => error_response("PROFILE_LIST_FAILED", e.to_string(), None),
            },
            IpcRequest::QueryLogs {
                page,
                page_size,
                level_filter,
                keyword,
            } => {
                let (total_entries, entries) =
                    self.logs
                        .query(page, page_size, level_filter.as_deref(), &keyword);
                IpcResponse::LogPage {
                    total_entries,
                    page,
                    page_size,
                    entries,
                }
            }
            IpcRequest::ExportDiagnostics => {
                let (_, recent_logs) = self.logs.query(0, 200, None, "");
                let bundle = json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "generated_at_unix_ms": now_ms,
                    "state": self.state,
                    "overview": self.build_overview(now, now_ms),
                    "metrics": self.metrics.json(),
                    "recent_logs": recent_logs,
                });
                IpcResponse::Diagnostics {
                    generated_at_unix_ms: now_ms,
                    json_bundle: serde_json::to_string_pretty(&bundle).unwrap_or_default(),
                }
            }
            IpcRequest::PollSevereAlerts { since_seq } => {
                let (latest_seq, alerts) = self.logs.poll_alerts(since_seq);
                IpcResponse::SevereAlerts { latest_seq, alerts }
            }
            IpcRequest::CheckForUpdates => {
                let url = self.store.snapshot().config.update_manifest_url.clone();
                IpcResponse::UpdateStatus {
                    configured: url.as_deref().is_some_and(|u| !u.trim().is_empty()),
                    current_version: env!("CARGO_PKG_VERSION").into(),
                    available_version: None,
                    changelog: None,
                    download_url: None,
                    sha256: None,
                }
            }
            IpcRequest::SetServiceRunning { running, .. } => {
                self.set_running_state(running);
                self.logs.record_audit(
                    now_ms,
                    &ctx.actor_name,
                    if running {
                        "service_start"
                    } else {
                        "service_stop"
                    },
                    self.store.snapshot().version.0,
                    self.store.snapshot().version.0,
                    "accepted",
                );
                IpcResponse::Ack
            }
            IpcRequest::ApplyConfigTransaction {
                expected_version,
                proposed_toml,
                restart_if_needed,
            } => {
                let old_ver = self.store.snapshot().version.0;
                let res = self.store.apply_toml_with_hook(
                    expected_version,
                    &proposed_toml,
                    |_cfg, _diffs| Ok(()),
                );
                self.finish_config_mutation(ctx, op, old_ver, res, restart_if_needed, now, now_ms)
            }
            IpcRequest::ConfirmPendingRestart => {
                self.restart_requested = true;
                self.store.clear_pending_restart();
                if self.service_desired_running {
                    self.state = ServiceLifecycleState::Starting;
                }
                self.logs.record_audit(
                    now_ms,
                    &ctx.actor_name,
                    "confirm_pending_restart",
                    self.store.snapshot().version.0,
                    self.store.snapshot().version.0,
                    "restarting",
                );
                IpcResponse::Ack
            }
            IpcRequest::UpsertRule {
                expected_version,
                rule,
            } => {
                let old_ver = self.store.snapshot().version.0;
                let res = self
                    .store
                    .upsert_rule_with_hook(expected_version, rule, |_cfg, _d| Ok(()));
                self.finish_config_mutation(ctx, op, old_ver, res, false, now, now_ms)
            }
            IpcRequest::DeleteRule {
                expected_version,
                id,
            } => {
                let old_ver = self.store.snapshot().version.0;
                let res = self
                    .store
                    .delete_rule_with_hook(expected_version, id, |_cfg, _d| Ok(()));
                self.finish_config_mutation(ctx, op, old_ver, res, false, now, now_ms)
            }
            IpcRequest::ReorderRules {
                expected_version,
                ordered_ids,
            } => {
                let old_ver = self.store.snapshot().version.0;
                let res = self.store.reorder_rules_with_hook(
                    expected_version,
                    &ordered_ids,
                    |_cfg, _d| Ok(()),
                );
                self.finish_config_mutation(ctx, op, old_ver, res, false, now, now_ms)
            }
            IpcRequest::ApplyPerformanceProfile {
                expected_version,
                profile,
            } => {
                let old_ver = self.store.snapshot().version.0;
                let recs = recommend_profiles(self.hardware);
                let mut next_cfg: Config = self.store.snapshot().config.clone();
                if profile == PerformanceProfileKind::Custom {
                    next_cfg.active_profile = PerformanceProfileKind::Custom;
                } else if let Some(rec) = recs.iter().find(|r| r.profile == profile) {
                    apply_recommendation_to_config(&mut next_cfg, rec);
                }
                let Ok(proposed) = toml::to_string_pretty(&next_cfg) else {
                    return error_response(
                        "SERIALIZE_FAILED",
                        "failed to serialize profile".into(),
                        None,
                    );
                };
                let res =
                    self.store
                        .apply_toml_with_hook(expected_version, &proposed, |_cfg, _d| Ok(()));
                self.finish_config_mutation(ctx, op, old_ver, res, false, now, now_ms)
            }
            IpcRequest::SwitchNamedProfile { name } => {
                let old_ver = self.store.snapshot().version.0;
                let res = self
                    .store
                    .switch_named_profile_with_hook(&name, |_cfg, _d| Ok(()));
                self.finish_config_mutation(ctx, op, old_ver, res, false, now, now_ms)
            }
            IpcRequest::SaveNamedProfile { name, toml_content } => {
                match self.store.save_named_profile(&name, &toml_content) {
                    Ok(()) => {
                        self.logs.record_audit(
                            now_ms,
                            &ctx.actor_name,
                            "save_named_profile",
                            self.store.snapshot().version.0,
                            self.store.snapshot().version.0,
                            &format!("saved:{name}"),
                        );
                        IpcResponse::Ack
                    }
                    Err(e) => {
                        error_response("PROFILE_SAVE_FAILED", e.to_string(), Some("profile".into()))
                    }
                }
            }
            IpcRequest::DeleteNamedProfile { name } => {
                match self.store.delete_named_profile(&name) {
                    Ok(()) => {
                        self.logs.record_audit(
                            now_ms,
                            &ctx.actor_name,
                            "delete_named_profile",
                            self.store.snapshot().version.0,
                            self.store.snapshot().version.0,
                            &format!("deleted:{name}"),
                        );
                        IpcResponse::Ack
                    }
                    Err(e) => error_response(
                        "PROFILE_DELETE_FAILED",
                        e.to_string(),
                        Some("profile".into()),
                    ),
                }
            }
            IpcRequest::ResetDefaultConfig { expected_version } => {
                let old_ver = self.store.snapshot().version.0;
                let res = self
                    .store
                    .reset_default_with_hook(expected_version, |_cfg, _d| Ok(()));
                self.finish_config_mutation(ctx, op, old_ver, res, false, now, now_ms)
            }
            IpcRequest::IssueAdminSessionToken { client_pid } => {
                // Only an already-elevated caller (e.g. bbr3-helper.exe) may mint a session token.
                if !ctx.is_elevated {
                    return error_response(
                        "PERMISSION_DENIED",
                        "only an elevated administrator process may issue session tokens".into(),
                        None,
                    );
                }
                let mut raw = [0u8; 24];
                if getrandom::fill(&mut raw).is_err() {
                    return error_response("ENTROPY_FAILED", "OS RNG unavailable".into(), None);
                }
                let token = hex_encode(&raw);
                self.sessions.insert(
                    token.clone(),
                    AdminSession {
                        client_pid,
                        expires_at: now + Duration::from_secs(SESSION_TOKEN_TTL_SECS),
                    },
                );
                self.logs.record_audit(
                    now_ms,
                    &ctx.actor_name,
                    "issue_admin_session",
                    self.store.snapshot().version.0,
                    self.store.snapshot().version.0,
                    &format!("granted_pid={client_pid}"),
                );
                IpcResponse::AdminSessionIssued {
                    token,
                    expires_in_s: u32::try_from(SESSION_TOKEN_TTL_SECS).unwrap_or(900),
                }
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Centralizes post-transaction DNS refresh, rule republication, restart scheduling, and audit logging"
    )]
    fn finish_config_mutation(
        &mut self,
        ctx: &ClientAuthContext,
        op: &str,
        old_ver: u64,
        res: Result<crate::control::config_store::TransactionOutcome, bbr3_ipc::error::IpcError>,
        restart_if_needed: bool,
        now: Instant,
        now_ms: u64,
    ) -> IpcResponse {
        match res {
            Ok(outcome) => {
                let _ = self
                    .dns
                    .refresh_due(&outcome.snapshot.config.rules, now, now_ms, true);
                self.republish_rules(now);
                let mut restarted = false;
                if !outcome.pending_restart.is_empty() {
                    if restart_if_needed {
                        self.restart_requested = true;
                        self.store.clear_pending_restart();
                        restarted = true;
                    } else if self.state == ServiceLifecycleState::Running {
                        self.state = ServiceLifecycleState::ReloadPendingRestart;
                    }
                }
                self.logs.record_audit(
                    now_ms,
                    &ctx.actor_name,
                    op,
                    old_ver,
                    outcome.snapshot.version.0,
                    if outcome.pending_restart.is_empty() {
                        "hot_applied"
                    } else if restarted {
                        "restarting"
                    } else {
                        "pending_restart"
                    },
                );
                IpcResponse::TransactionApplied {
                    new_version: outcome.snapshot.version,
                    hot_reloaded: outcome.hot_reloaded,
                    pending_restart: outcome.pending_restart,
                    restarted,
                }
            }
            Err(err) => {
                self.logs.record_audit(
                    now_ms,
                    &ctx.actor_name,
                    op,
                    old_ver,
                    old_ver,
                    &format!("failed:{err}"),
                );
                let code = match err {
                    bbr3_ipc::error::IpcError::ConfigVersionConflict { .. } => "VERSION_CONFLICT",
                    bbr3_ipc::error::IpcError::ValidationFailed { .. } => "VALIDATION_FAILED",
                    _ => "TRANSACTION_FAILED",
                };
                error_response(code, err.to_string(), None)
            }
        }
    }

    fn build_overview(&self, now: Instant, now_ms: u64) -> OverviewSnapshot {
        let snap = self.store.snapshot();
        let desc = self.metrics.runtime.read().map_or_default(|g| g.clone());
        let dns_snap = self.dns.snapshot(&snap.config.rules, now);
        let rules = TelemetryHub::summarize_rules(&snap.config, &dns_snap, &self.metrics);

        let latest = self.telemetry.global_series().into_iter().last();
        let (total_tx_bps, total_rx_bps, representative_rtt_ms, active_flows, cpu, ws) = latest
            .map_or((0, 0, None, 0, None, None), |pt| {
                (
                    pt.tx_bps,
                    pt.rx_bps,
                    pt.min_rtt_us.map(|us| {
                        let lo = u32::try_from(us & 0xFFFF_FFFF).unwrap_or(0);
                        let hi = u32::try_from(us >> 32).unwrap_or(0);
                        f64::from(hi).mul_add(4_294_967_296.0, f64::from(lo)) / 1000.0
                    }),
                    pt.active_flows,
                    pt.service_cpu_pct,
                    pt.service_working_set_bytes,
                )
            });

        let active_nic_names = self
            .nic_inventory
            .iter()
            .filter(|n| n.up && n.hardware)
            .map(|n| n.name.clone())
            .collect();

        OverviewSnapshot {
            sampled_at_unix_ms: now_ms,
            state: self.state,
            requested_backend: snap.config.backend.kind.to_string(),
            active_backend: desc.active_backend,
            relay_mode: desc.relay_mode,
            xdp_available: self.xdp_available,
            windivert_available: self.windivert_available,
            driver_status_label: self.driver_status_label.clone(),
            driver_healthy: self.driver_healthy,
            backend_failure_reasons: desc.backend_failure_reasons,
            total_tx_bps,
            total_rx_bps,
            representative_rtt_ms,
            active_flows,
            service_cpu_pct: cpu,
            service_working_set_bytes: ws,
            active_profile: snap.config.active_profile,
            active_profile_name: snap.active_profile_name.clone(),
            active_nic_names,
            config_version: snap.version,
            config_version_label: format!(
                "v{} (schema v{})",
                env!("CARGO_PKG_VERSION"),
                snap.config.schema_version
            ),
            pending_restart_fields: self.store.pending_restart_fields().to_vec(),
            auto_accelerate_tcp: snap.config.auto_accelerate_tcp,
            rules,
        }
    }
}

fn error_response(code: &str, message: String, field: Option<String>) -> IpcResponse {
    IpcResponse::Error {
        code: code.to_owned(),
        message,
        field,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[must_use]
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
