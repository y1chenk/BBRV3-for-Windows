use bbr3_edge_relay::{
    control::{
        config_store::ConfigStore,
        control_plane::{ClientAuthContext, ControlPlane},
        dns_tracker::{DnsRecordSet, DnsResolverPort},
        hardware_advisor::{HardwareInventory, recommend_profiles},
        log_sink::{LogSink, SEVERE_ALERT_THROTTLE_MS},
        telemetry_hub::{MAX_HISTORY_POINTS, TelemetryHub, paginate_flow_rows},
    },
    telemetry::server::Metrics,
};
use bbr3_ipc::{
    protocol::{FlowQueryFilter, FlowRowSnapshot, IpcRequest, IpcResponse},
    rules::{AccelerationRule, PortSpec, RuleDirection, RuleGateOverride, RuleId, RuleTarget},
    schema::ConfigVersion,
};
use std::fs;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Instant;

struct StubDns;
impl DnsResolverPort for StubDns {
    fn resolve_domain(&self, _domain: &str) -> Result<DnsRecordSet, String> {
        Ok(DnsRecordSet {
            ips: vec!["203.0.113.10".parse().expect("ip")],
            min_ttl_secs: 60,
        })
    }
}

#[test]
fn telemetry_ring_buffer_is_bounded_at_600_points_and_paginates_100k_flows_cleanly() {
    let mut hub = TelemetryHub::new();
    let metrics = Metrics::default();
    for i in 0..750u64 {
        hub.record_sample(
            &metrics,
            Some(1.2),
            Some(22_000_000),
            1_700_000_000_000 + i * 1000,
        );
    }
    let series = hub.global_series();
    assert_eq!(series.len(), MAX_HISTORY_POINTS);
    assert_eq!(series[0].timestamp_unix_ms, 1_700_000_150_000);

    // 100,000-flow virtualized pagination & sort stress check (Spec 6.2)
    let synthetic: Vec<FlowRowSnapshot> = (0..100_000u32)
        .map(|i| FlowRowSnapshot {
            local_addr: format!(
                "10.0.{}.{}:{}",
                (i >> 8) & 0xFF,
                i & 0xFF,
                20000 + (i % 40000)
            ),
            remote_addr: format!("198.51.100.{}:443", i % 250 + 1),
            direction: "outbound".into(),
            rule_id: Some((i % 3) + 1),
            bbr_state: if i % 5 == 0 { "Startup" } else { "ProbeBW" }.into(),
            probe_bw_phase: Some("CRUISE".into()),
            tx_bps: u64::from(i) * 1_000,
            rx_bps: u64::from(i) * 500,
            btl_bw_bps: Some(1_000_000_000),
            rtprop_ms: Some(42.5),
            pacing_rate_bps: u64::from(i) * 1_100,
            loss_pct: 0.01,
            cwnd_packets: 128,
            inflight_hi_packets: Some(256),
            retransmits: 0,
            ecn_supported: false,
        })
        .collect();

    let started = Instant::now();
    let (total, page) = paginate_flow_rows(
        synthetic,
        0,
        50,
        &FlowQueryFilter {
            search: "198.51.100.10:".into(),
            direction: Some("outbound".into()),
            bbr_state: Some("ProbeBW".into()),
            sort_by: "tx_bps".into(),
            descending: true,
        },
    );
    assert!(started.elapsed().as_millis() < 2000);
    assert!(total > 0);
    assert_eq!(page.len(), 50);
    assert!(page[0].tx_bps >= page[49].tx_bps);
}

#[test]
fn log_sink_throttles_severe_alerts_and_redacts_tokens() {
    let mut sink = LogSink::new();
    let t0 = 1_700_000_000_000u64;
    assert!(sink.emit_severe_alert(
        t0,
        "XDP_FAULT",
        "XDP Error",
        "driver detached token=secret123"
    ));
    // Duplicate alert inside 300s throttle window is suppressed
    assert!(!sink.emit_severe_alert(t0 + 60_000, "XDP_FAULT", "XDP Error", "retry failed"));
    // Different code passes immediately
    assert!(sink.emit_severe_alert(t0 + 61_000, "WFP_FAULT", "WFP Error", "handle lost"));
    // Same code after throttle window passes again
    assert!(sink.emit_severe_alert(
        t0 + SEVERE_ALERT_THROTTLE_MS + 1,
        "XDP_FAULT",
        "XDP Error",
        "fault persisted"
    ));

    let (latest, alerts) = sink.poll_alerts(0);
    assert_eq!(latest, 3);
    assert_eq!(alerts.len(), 3);
    assert!(alerts[0].detail.contains("token=[REDACTED]"));
    assert!(!alerts[0].detail.contains("secret123"));
}

#[test]
fn control_plane_enforces_server_side_rbac_session_tokens_and_profile_safety() {
    let dir = std::env::temp_dir().join(format!("bbr3-cp-rbac-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("dir");
    let cfg_path = dir.join("config.toml");
    fs::write(&cfg_path, "rtt_gate_ms = 50\n").expect("write");

    let store = ConfigStore::open(&cfg_path, dir.join("profiles")).expect("store");
    let hw = HardwareInventory {
        physical_cores: 14,
        logical_processors: 20,
        numa_nodes: 1,
        total_memory_mib: 32_768,
        max_nic_speed_bps: 1_000_000_000,
        xdp_available: true,
    };
    let mut cp = ControlPlane::new(store, StubDns, Arc::new(Metrics::default()), hw);

    let standard_user = ClientAuthContext {
        pid: 4242,
        actor_name: "DESKTOP\\alice".into(),
        is_elevated: false,
        session_token: None,
    };
    let elevated_helper = ClientAuthContext {
        pid: 9001,
        actor_name: "BUILTIN\\Administrators".into(),
        is_elevated: true,
        session_token: None,
    };

    // 1. Standard user can read overview
    assert!(matches!(
        cp.handle_request(&standard_user, IpcRequest::GetOverviewSnapshot),
        IpcResponse::Overview(_)
    ));

    // 2. Standard user is denied write/control mutations on server side
    let rule = AccelerationRule {
        id: RuleId(NonZeroU32::new(1).expect("nz")),
        enabled: true,
        note: "test".into(),
        target: RuleTarget::parse_auto("example.com").expect("domain"),
        ports: PortSpec::parse_str("443").expect("443"),
        direction: RuleDirection::Outbound,
        gate: RuleGateOverride::Inherit,
    };
    let denied = cp.handle_request(
        &standard_user,
        IpcRequest::UpsertRule {
            expected_version: ConfigVersion(1),
            rule: rule.clone(),
        },
    );
    assert!(matches!(denied, IpcResponse::Error { ref code, .. } if code == "PERMISSION_DENIED"));

    // 3. Elevated helper mints PID-scoped session token for standard_user (pid 4242)
    let token = match cp.handle_request(
        &elevated_helper,
        IpcRequest::IssueAdminSessionToken { client_pid: 4242 },
    ) {
        IpcResponse::AdminSessionIssued { token, .. } => token,
        other => panic!("expected session token, got {other:?}"),
    };

    // Wrong PID cannot reuse another process's token
    let stolen_ctx = ClientAuthContext {
        pid: 9999,
        actor_name: "DESKTOP\\other".into(),
        is_elevated: false,
        session_token: Some(token.clone()),
    };
    assert!(matches!(
        cp.handle_request(
            &stolen_ctx,
            IpcRequest::SetServiceRunning {
                running: true,
                confirm_interrupt: false,
            }
        ),
        IpcResponse::Error { ref code, .. } if code == "PERMISSION_DENIED"
    ));

    // Correct PID succeeds with helper-issued token
    let authorized_user = ClientAuthContext {
        session_token: Some(token),
        ..standard_user
    };
    assert!(matches!(
        cp.handle_request(
            &authorized_user,
            IpcRequest::UpsertRule {
                expected_version: ConfigVersion(1),
                rule,
            }
        ),
        IpcResponse::TransactionApplied { .. }
    ));

    // 4. Hardware recommendations obey host RAM/core bounds
    let recs = recommend_profiles(hw);
    assert_eq!(recs.len(), 4);
    for rec in &recs {
        assert!(rec.workers >= 1 && rec.workers <= hw.logical_processors);
        assert!(u64::from(rec.buffer_limit_mib) <= hw.total_memory_mib / 4);
    }

    // 5. Deleting active profile is forbidden
    assert!(matches!(
        cp.handle_request(
            &authorized_user,
            IpcRequest::DeleteNamedProfile {
                name: "default".into()
            }
        ),
        IpcResponse::Error { .. }
    ));

    // 6. Stop and restart service transitions cleanly between Running and Stopped
    cp.set_running_state(true);
    match cp.handle_request(&authorized_user, IpcRequest::GetOverviewSnapshot) {
        IpcResponse::Overview(ov) => {
            assert_eq!(ov.state, bbr3_ipc::protocol::ServiceLifecycleState::Running)
        }
        other => panic!("expected overview, got {other:?}"),
    }
    assert!(matches!(
        cp.handle_request(
            &authorized_user,
            IpcRequest::SetServiceRunning {
                running: false,
                confirm_interrupt: true,
            }
        ),
        IpcResponse::Ack
    ));
    match cp.handle_request(&authorized_user, IpcRequest::GetOverviewSnapshot) {
        IpcResponse::Overview(ov) => {
            assert_eq!(ov.state, bbr3_ipc::protocol::ServiceLifecycleState::Stopped)
        }
        other => panic!("expected overview, got {other:?}"),
    }
    assert!(matches!(
        cp.handle_request(
            &authorized_user,
            IpcRequest::SetServiceRunning {
                running: true,
                confirm_interrupt: true,
            }
        ),
        IpcResponse::Ack
    ));
    match cp.handle_request(&authorized_user, IpcRequest::GetOverviewSnapshot) {
        IpcResponse::Overview(ov) => {
            assert_eq!(ov.state, bbr3_ipc::protocol::ServiceLifecycleState::Running)
        }
        other => panic!("expected overview, got {other:?}"),
    }

    let _ = fs::remove_dir_all(&dir);
}
