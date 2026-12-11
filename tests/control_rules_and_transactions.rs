use bbr3_edge_relay::{
    config::Config,
    control::{
        config_store::ConfigStore,
        dns_tracker::{DnsRecordSet, DnsResolverPort, DnsTracker},
        rule_compiler::CompiledRuleSet,
    },
};
use bbr3_ipc::{
    error::IpcError,
    rules::{
        AccelerationRule, DnsRuleStatus, PortSpec, RuleDirection, RuleGateOverride, RuleId,
        RuleTarget,
    },
    schema::{ApplyEffect, ConfigVersion},
};
use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::time::{Duration, Instant};

fn rule_id(n: u32) -> RuleId {
    RuleId(NonZeroU32::new(n).expect("nonzero rule id"))
}

#[test]
fn unknown_toml_fields_survive_gui_transactions_and_version_conflict_is_rejected() {
    let dir = std::env::temp_dir().join(format!("bbr3-cfg-txn-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    let cfg_path = dir.join("config.toml");
    let profiles_dir = dir.join("profiles");

    let initial_toml = r#"
custom_site_code = "TPE-EDGE-01"
rtt_gate_ms = 50
max_flows = 1024

[vendor_custom]
rack_unit = 12
owner = "netops"
"#;
    fs::write(&cfg_path, initial_toml).expect("write initial toml");

    let mut store = ConfigStore::open(&cfg_path, &profiles_dir).expect("open config store");
    assert_eq!(store.snapshot().version, ConfigVersion(1));
    assert_eq!(store.snapshot().config.rtt_gate_ms, 50);

    let rule = AccelerationRule {
        id: rule_id(1),
        enabled: true,
        note: "HTTPS CDN".into(),
        target: RuleTarget::parse_auto("198.51.100.0/24").expect("cidr"),
        ports: PortSpec::parse_str("443").expect("port"),
        direction: RuleDirection::Outbound,
        gate: RuleGateOverride::Inherit,
    };
    let outcome = store
        .upsert_rule_with_hook(ConfigVersion(1), rule, |_cfg, _diffs| Ok(()))
        .expect("upsert rule");
    assert_eq!(outcome.snapshot.version, ConfigVersion(2));

    let stale_err = store
        .apply_toml_with_hook(
            ConfigVersion(1),
            "rtt_gate_ms = 80\n",
            |_cfg, _diffs| Ok(()),
        )
        .expect_err("stale version must fail");
    assert!(matches!(stale_err, IpcError::ConfigVersionConflict { .. }));

    let mut updated_doc: toml::Table = store
        .snapshot()
        .raw_toml
        .parse()
        .expect("parse current toml");
    updated_doc.insert("rtt_gate_ms".into(), toml::Value::Integer(85));
    updated_doc.insert("max_flows".into(), toml::Value::Integer(2048));
    let proposed = toml::to_string_pretty(&updated_doc).expect("serialize proposed");

    let preview = store.preview_diff(&proposed).expect("preview diff");
    assert!(
        preview
            .iter()
            .any(|d| d.path == "rtt_gate_ms" && d.effect == ApplyEffect::HotReload)
    );
    assert!(
        preview
            .iter()
            .any(|d| d.path == "max_flows" && d.effect == ApplyEffect::RestartRequired)
    );

    let outcome2 = store
        .apply_toml_with_hook(ConfigVersion(2), &proposed, |_cfg, _diffs| Ok(()))
        .expect("apply toml");
    assert_eq!(outcome2.snapshot.version, ConfigVersion(3));
    assert!(outcome2.hot_reloaded.iter().any(|p| p == "rtt_gate_ms"));
    assert!(outcome2.pending_restart.iter().any(|p| p == "max_flows"));

    let on_disk = fs::read_to_string(&cfg_path).expect("read persisted toml");
    assert!(on_disk.contains("TPE-EDGE-01"));
    assert!(on_disk.contains("vendor_custom"));
    assert!(on_disk.contains("rack_unit = 12"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn failed_apply_hook_or_invalid_cross_field_config_rolls_back_to_previous_valid_snapshot() {
    let dir = std::env::temp_dir().join(format!("bbr3-cfg-rollback-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    let cfg_path = dir.join("config.toml");
    fs::write(&cfg_path, "rtt_gate_ms = 40\nprobe_timeout_ms = 1000\n").expect("write");

    let mut store = ConfigStore::open(&cfg_path, dir.join("profiles")).expect("open");

    // 1. Invalid cross-field constraint (rtt_gate_ms >= probe_timeout_ms)
    let bad = "rtt_gate_ms = 1500\nprobe_timeout_ms = 1000\n";
    assert!(
        store
            .apply_toml_with_hook(ConfigVersion(1), bad, |_c, _d| Ok(()))
            .is_err()
    );
    assert_eq!(store.snapshot().version, ConfigVersion(1));
    assert_eq!(store.snapshot().config.rtt_gate_ms, 40);

    // 2. Runtime hot-reload hook failure triggers automatic rollback
    let valid_but_hook_fails = "rtt_gate_ms = 75\nprobe_timeout_ms = 1000\n";
    let hook_err = store
        .apply_toml_with_hook(ConfigVersion(1), valid_but_hook_fails, |_c, _d| {
            Err("simulated WFP filter attach failure".into())
        })
        .expect_err("hook failure must abort transaction");
    assert!(hook_err.to_string().contains("simulated WFP"));
    assert_eq!(store.snapshot().version, ConfigVersion(1));
    assert_eq!(store.snapshot().config.rtt_gate_ms, 40);
    assert_eq!(
        Config::load(&cfg_path).expect("reload disk").rtt_gate_ms,
        40
    );

    let _ = fs::remove_dir_all(&dir);
}

struct MockDns {
    responses: Mutex<BTreeMap<String, Result<DnsRecordSet, String>>>,
}

impl DnsResolverPort for MockDns {
    fn resolve_domain(&self, domain: &str) -> Result<DnsRecordSet, String> {
        self.responses
            .lock()
            .expect("mock dns lock")
            .get(domain)
            .cloned()
            .unwrap_or_else(|| Err("NXDOMAIN".into()))
    }
}

#[test]
fn ordered_rules_first_match_wins_across_overlapping_domain_ip_cidr_and_port_ranges() {
    let mut responses = BTreeMap::new();
    responses.insert(
        "api.example.com".into(),
        Ok(DnsRecordSet {
            ips: vec!["203.0.113.10".parse().expect("ip")],
            min_ttl_secs: 60,
        }),
    );
    let mut tracker = DnsTracker::new(MockDns {
        responses: Mutex::new(responses),
    });

    let r1 = AccelerationRule {
        id: rule_id(1),
        enabled: true,
        note: "VIP Domain Direct".into(),
        target: RuleTarget::parse_auto("api.example.com").expect("domain"),
        ports: PortSpec::parse_str("443").expect("443"),
        direction: RuleDirection::Outbound,
        gate: RuleGateOverride::Direct,
    };
    let r2 = AccelerationRule {
        id: rule_id(2),
        enabled: true,
        note: "Subnet HTTPS Gated".into(),
        target: RuleTarget::parse_auto("203.0.113.0/24").expect("cidr"),
        ports: PortSpec::parse_str("443").expect("443"),
        direction: RuleDirection::Outbound,
        gate: RuleGateOverride::RttGated { rtt_ms: 90 },
    };
    let r3 = AccelerationRule {
        id: rule_id(3),
        enabled: true,
        note: "Subnet App Range".into(),
        target: RuleTarget::parse_auto("203.0.113.0/24").expect("cidr"),
        ports: PortSpec::parse_str("8000-8100").expect("range"),
        direction: RuleDirection::Outbound,
        gate: RuleGateOverride::Inherit,
    };

    let now = Instant::now();
    let mut cfg = Config {
        rtt_gate_ms: 50,
        rules: vec![r1.clone(), r2.clone(), r3.clone()],
        ..Config::default()
    };
    assert!(tracker.refresh_due(&cfg.rules, now, 1_700_000_000_000, true));
    let dns_snap = tracker.snapshot(&cfg.rules, now);

    let compiled = CompiledRuleSet::compile(&cfg, &dns_snap, 1);

    // 1. Overlapping IP + CIDR on 443 -> Rule 1 wins (first in priority order)
    let m1 = compiled
        .match_outbound("203.0.113.10:443".parse::<SocketAddr>().expect("addr"))
        .expect("must match rule 1");
    assert_eq!(m1.id, rule_id(1));
    assert!(m1.direct_takeover);

    // 2. Other host in /24 on 443 -> Rule 2 wins
    let m2 = compiled
        .match_outbound("203.0.113.99:443".parse::<SocketAddr>().expect("addr"))
        .expect("must match rule 2");
    assert_eq!(m2.id, rule_id(2));
    assert!(!m2.direct_takeover);
    assert_eq!(m2.effective_rtt_gate_ms, 90);

    // 3. Same IP 203.0.113.10 on port 8050 -> skips Rule 1 & 2, matches Rule 3
    let m3 = compiled
        .match_outbound("203.0.113.10:8050".parse::<SocketAddr>().expect("addr"))
        .expect("must match rule 3");
    assert_eq!(m3.id, rule_id(3));
    assert_eq!(m3.effective_rtt_gate_ms, 50);

    // 4. Unmatched port 22 -> None (stays on native Windows TCP stack)
    assert!(
        compiled
            .match_outbound("203.0.113.10:22".parse::<SocketAddr>().expect("addr"))
            .is_none()
    );

    // 5. Overlapping 203.0.113.10 + 203.0.113.0/24 collapses into 1 disjoint WFP interval
    let intervals = compiled.disjoint_outbound_intervals();
    assert_eq!(intervals.len(), 1);
    assert_eq!(intervals[0].start.to_string(), "203.0.113.0");
    assert_eq!(intervals[0].end.to_string(), "203.0.113.255");

    // 6. Drag-reorder [r2, r1, r3] -> Rule 2 now wins for 203.0.113.10:443
    cfg.rules = vec![r2, r1, r3];
    let reordered = CompiledRuleSet::compile(&cfg, &dns_snap, 2);
    let m_reordered = reordered
        .match_outbound("203.0.113.10:443".parse::<SocketAddr>().expect("addr"))
        .expect("must match rule 2 after reorder");
    assert_eq!(m_reordered.id, rule_id(2));
}

#[test]
fn dns_failure_pauses_only_affected_domain_rule_surfaces_shared_ip_and_recovers_on_ttl_refresh() {
    let shared_ip: IpAddr = "203.0.113.50".parse().expect("ip");
    let mut initial = BTreeMap::new();
    initial.insert(
        "cdn-a.example.com".into(),
        Ok(DnsRecordSet {
            ips: vec![shared_ip],
            min_ttl_secs: 20,
        }),
    );
    initial.insert(
        "cdn-b.example.com".into(),
        Ok(DnsRecordSet {
            ips: vec![shared_ip],
            min_ttl_secs: 20,
        }),
    );
    let resolver = MockDns {
        responses: Mutex::new(initial),
    };
    let mut tracker = DnsTracker::new(resolver);

    let rules = vec![
        AccelerationRule {
            id: rule_id(10),
            enabled: true,
            note: "CDN A".into(),
            target: RuleTarget::parse_auto("cdn-a.example.com").expect("a"),
            ports: PortSpec::parse_str("443").expect("443"),
            direction: RuleDirection::Outbound,
            gate: RuleGateOverride::Direct,
        },
        AccelerationRule {
            id: rule_id(20),
            enabled: true,
            note: "CDN B".into(),
            target: RuleTarget::parse_auto("cdn-b.example.com").expect("b"),
            ports: PortSpec::parse_str("8443").expect("8443"),
            direction: RuleDirection::Outbound,
            gate: RuleGateOverride::Direct,
        },
    ];

    let t0 = Instant::now();
    tracker.refresh_due(&rules, t0, 1_700_000_000_000, true);
    let snap0 = tracker.snapshot(&rules, t0);
    assert!(matches!(
        snap0.by_rule.get(&rule_id(10)),
        Some(DnsRuleStatus::Resolved {
            shared_ip_notice: true,
            ..
        })
    ));

    // Simulate TTL expiry + DNS failure on cdn-a while cdn-b stays healthy
    tracker_mut_map_update(&mut tracker, "cdn-a.example.com", Err("SERVFAIL".into()));
    let t1 = t0 + Duration::from_secs(25);
    assert!(tracker.refresh_due(&rules, t1, 1_700_000_025_000, false));
    let snap1 = tracker.snapshot(&rules, t1);
    assert!(matches!(
        snap1.by_rule.get(&rule_id(10)),
        Some(DnsRuleStatus::PausedFailure { .. })
    ));

    let cfg = Config {
        rules: rules.clone(),
        ..Config::default()
    };
    let compiled1 = CompiledRuleSet::compile(&cfg, &snap1, 1);
    // cdn-a (port 443) is paused, while cdn-b (port 8443) continues working!
    assert!(
        compiled1
            .match_outbound("203.0.113.50:443".parse().expect("443"))
            .is_none()
    );
    assert_eq!(
        compiled1
            .match_outbound("203.0.113.50:8443".parse().expect("8443"))
            .expect("8443 active")
            .id,
        rule_id(20)
    );

    // Recover cdn-a on next retry
    tracker_mut_map_update(
        &mut tracker,
        "cdn-a.example.com",
        Ok(DnsRecordSet {
            ips: vec![shared_ip],
            min_ttl_secs: 30,
        }),
    );
    let t2 = t1 + Duration::from_secs(20);
    assert!(tracker.refresh_due(&rules, t2, 1_700_000_045_000, false));
    let snap2 = tracker.snapshot(&rules, t2);
    let compiled2 = CompiledRuleSet::compile(&cfg, &snap2, 2);
    assert_eq!(
        compiled2
            .match_outbound("203.0.113.50:443".parse().expect("443"))
            .expect("443 recovered")
            .id,
        rule_id(10)
    );
}

fn tracker_mut_map_update(
    tracker: &mut DnsTracker<MockDns>,
    domain: &str,
    result: Result<DnsRecordSet, String>,
) {
    tracker
        .resolver_mut()
        .responses
        .lock()
        .expect("lock")
        .insert(domain.into(), result);
}

#[test]
fn flow_stats_publish_bidirectional_rx_and_tx_goodput_with_rule_attribution() {
    use bbr3_edge_relay::telemetry::server::{FlowStats, Metrics};
    use std::sync::{Arc, atomic::Ordering::Relaxed};

    let metrics = Metrics::default();
    let stats = Arc::new(FlowStats::default());
    stats.rule_id.store(7, Relaxed);
    stats.update_rx(125_000, 500_000, 8_000_000);
    metrics.record_rule_match(7);
    metrics.flows.insert(
        (
            "192.0.2.10:50000".parse().expect("local"),
            "198.51.100.10:443".parse().expect("remote"),
        ),
        stats,
    );

    let json = metrics.json();
    let flow = &json["flows"][0];
    assert_eq!(flow["rule_id"].as_u64(), Some(7));
    assert_eq!(flow["rx_payload_bytes"].as_u64(), Some(125_000));
    assert_eq!(flow["rx_throughput_bps"].as_u64(), Some(8_000_000));
}

#[test]
fn full_auto_tcp_bbrv3_admits_public_wan_skips_lan_and_respects_explicit_priority() {
    use bbr3_edge_relay::control::{dns_tracker::DnsSnapshot, rule_compiler::AUTO_TCP_RULE_ID};
    use bbr3_edge_relay::interceptor::windivert_io::driver::Driver;

    let mut cfg = Config {
        auto_accelerate_tcp: true,
        rtt_gate_ms: 45,
        ..Config::default()
    };
    cfg.rules.push(AccelerationRule {
        id: rule_id(1),
        enabled: true,
        note: "Direct override".into(),
        target: RuleTarget::parse_auto("1.1.1.1").expect("ip"),
        ports: PortSpec::parse_str("443").expect("port"),
        direction: RuleDirection::Outbound,
        gate: RuleGateOverride::Direct,
    });

    let compiled = CompiledRuleSet::compile(&cfg, &DnsSnapshot::default(), 1);
    assert!(compiled.auto_accelerate_tcp());
    assert!(!compiled.is_empty());

    // Explicit rule still takes top priority over auto mode.
    let explicit = compiled
        .match_outbound("1.1.1.1:443".parse().expect("dst"))
        .expect("explicit match");
    assert_eq!(explicit.id, rule_id(1));
    assert!(explicit.direct_takeover);

    // Any other public WAN TCP flow is admitted automatically with global RTT gate.
    let auto_hit = compiled
        .match_outbound("8.8.8.8:443".parse().expect("wan"))
        .expect("auto wan match");
    assert_eq!(auto_hit.id.0.get(), AUTO_TCP_RULE_ID);
    assert!(!auto_hit.direct_takeover);
    assert_eq!(auto_hit.effective_rtt_gate_ms, 45);

    // Private RFC1918 & loopback traffic is skipped by Full-Auto mode.
    assert!(
        compiled
            .match_outbound("192.168.1.50:8080".parse().expect("lan"))
            .is_none()
    );
    assert!(
        compiled
            .match_outbound("10.0.0.5:22".parse().expect("lan10"))
            .is_none()
    );
    assert!(
        compiled
            .match_outbound("127.0.0.1:9090".parse().expect("loopback"))
            .is_none()
    );

    // Every disjoint interval emitted in auto mode compiles as a valid WinDivert filter.
    let intervals = compiled.disjoint_outbound_intervals();
    assert_eq!(intervals.len(), 2);
    for iv in intervals {
        let filter = Driver::interval_shard_filter(*iv, 0, 2).expect("filter");
        assert!(filter.contains("tcp"));
    }
}
