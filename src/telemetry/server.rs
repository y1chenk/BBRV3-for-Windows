use crate::control::rule_compiler::CompiledRuleSet;
use crate::engine::bbrv3::BbrV3Engine;
#[cfg(windows)]
use crate::interceptor::xdp_io::{CopyBoundaryCounters, QueueSnapshot};
use dashmap::DashMap;
use serde_json::{Value, json};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, RwLock,
        atomic::{
            AtomicBool, AtomicU32, AtomicU64,
            Ordering::{Acquire, Relaxed, Release},
        },
    },
    thread,
    time::{Duration, Instant},
};
use tiny_http::{Header, Method, Response, Server, StatusCode};

pub type FlowKey = (SocketAddr, SocketAddr);

/// Isolation scope for a transparent bridge pair and its VLAN.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
pub struct FlowDomain {
    pub bridge_pair: u32,
    pub vlan: Option<u16>,
}
pub type ScopedFlowKey = (FlowDomain, FlowKey);

pub struct RowFields {
    pub rule_id: u32,
    pub bbr_state: &'static str,
    pub phase: Option<&'static str>,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub btl_bw_bps: Option<u64>,
    pub rtprop_us: Option<u64>,
    pub pacing_rate_bps: u64,
    pub loss_pct: f64,
    pub cwnd_packets: u64,
    pub inflight_hi_packets: Option<u64>,
}

#[repr(align(64))]
#[derive(Default)]
pub struct FlowStats {
    state: AtomicU64,
    phase: AtomicU64,
    bw: AtomicU64,
    rtt: AtomicU64,
    rate: AtomicU64,
    cwnd: AtomicU64,
    hi: AtomicU64,
    loss: AtomicU64,
    goodput: AtomicU64,
    last_sample: AtomicU64,
    delivered: AtomicU64,
    pub rx_goodput: AtomicU64,
    pub rx_last_sample: AtomicU64,
    pub rx_delivered: AtomicU64,
    pub retransmits: AtomicU64,
    pub rule_id: AtomicU32,
    pub effective_rtt_gate_ms: AtomicU32,
    pub direct_takeover: AtomicBool,
    pub gate_rtt_us: AtomicU64,
    pub inbound: AtomicBool,
}

fn counter_f64(value: u64) -> f64 {
    let [lo0, lo1, lo2, lo3, hi0, hi1, hi2, hi3] = value.to_le_bytes();
    f64::from(u32::from_le_bytes([hi0, hi1, hi2, hi3])).mul_add(
        4_294_967_296.0,
        f64::from(u32::from_le_bytes([lo0, lo1, lo2, lo3])),
    )
}

impl FlowStats {
    pub fn update(
        &self,
        cc: &BbrV3Engine,
        loss: u32,
        delivered: u64,
        throughput: Option<(u64, u64)>,
    ) {
        let model = cc.model();
        self.bw.store(cc.max_bandwidth_bps(), Relaxed);
        self.rtt
            .store(u64::from(model.min_rtt_us.unwrap_or(0)), Relaxed);
        self.rate
            .store(cc.pacing_bytes_per_second().saturating_mul(8), Relaxed);
        self.cwnd.store(u64::from(cc.window_packets()), Relaxed);
        self.hi
            .store(model.inflight_hi.map_or(u64::MAX, u64::from), Relaxed);
        self.loss.store(u64::from(loss), Relaxed);
        self.delivered.store(delivered, Relaxed);
        if let Some((at, bps)) = throughput {
            self.goodput.store(bps, Relaxed);
            self.last_sample.store(at, Release);
        }
        self.phase.store(
            match model.phase {
                Some("UP") => 1,
                Some("DOWN") => 2,
                Some("CRUISE") => 3,
                Some("REFILL") => 4,
                _ => 0,
            },
            Relaxed,
        );
        self.state.store(
            match model.state {
                "Startup" => 1,
                "Drain" => 2,
                "ProbeBW" => 3,
                "ProbeRTT" => 4,
                _ => 0,
            },
            Release,
        );
    }

    pub fn update_rx(&self, rx_bytes_total: u64, sample_at_us: u64, rx_bps: u64) {
        self.rx_delivered.store(rx_bytes_total, Relaxed);
        self.rx_goodput.store(rx_bps, Relaxed);
        self.rx_last_sample.store(sample_at_us, Release);
    }

    #[must_use]
    pub fn read_compact(&self, now_us: u64) -> (u64, u64, Option<u64>, u32) {
        let measured = self.last_sample.load(Acquire);
        let tx_bps = if measured != 0 && now_us.saturating_sub(measured) <= 1_000_000 {
            self.goodput.load(Relaxed)
        } else {
            0
        };
        let rx_measured = self.rx_last_sample.load(Acquire);
        let rx_bps = if rx_measured != 0 && now_us.saturating_sub(rx_measured) <= 1_000_000 {
            self.rx_goodput.load(Relaxed)
        } else {
            0
        };
        let rtt = self.rtt.load(Relaxed);
        (
            tx_bps,
            rx_bps,
            (rtt > 0).then_some(rtt),
            self.rule_id.load(Relaxed),
        )
    }

    #[must_use]
    pub fn read_row_fields(&self, now_us: u64) -> RowFields {
        let (tx_bps, rx_bps, rtprop_us, rule_id) = self.read_compact(now_us);
        let state = usize::try_from(self.state.load(Acquire)).unwrap_or_default();
        let hi = self.hi.load(Relaxed);
        let bw = self.bw.load(Relaxed);
        let bbr_state = ["Handshake", "Startup", "Drain", "ProbeBW", "ProbeRTT"]
            .get(state.min(4))
            .copied()
            .unwrap_or("Handshake");
        let phase_idx = usize::try_from(self.phase.load(Relaxed).min(4)).unwrap_or_default();
        let phase = [
            None,
            Some("UP"),
            Some("DOWN"),
            Some("CRUISE"),
            Some("REFILL"),
        ]
        .get(phase_idx)
        .copied()
        .flatten();
        RowFields {
            rule_id,
            bbr_state,
            phase,
            tx_bps,
            rx_bps,
            btl_bw_bps: (bw > 0).then_some(bw),
            rtprop_us,
            pacing_rate_bps: self.rate.load(Relaxed),
            loss_pct: counter_f64(self.loss.load(Relaxed)) / 10_000.0,
            cwnd_packets: self.cwnd.load(Relaxed),
            inflight_hi_packets: (hi != u64::MAX && state != 0).then_some(hi),
        }
    }

    fn snapshot(&self, key: FlowKey, now_us: u64) -> Value {
        let state = usize::try_from(self.state.load(Acquire)).unwrap_or_default();
        let hi = self.hi.load(Relaxed);
        let rtt = self.rtt.load(Relaxed);
        let bw = self.bw.load(Relaxed);
        let measured = self.last_sample.load(Acquire);
        let rx_measured = self.rx_last_sample.load(Acquire);
        let rid = self.rule_id.load(Relaxed);
        let mode = ["Handshake", "Startup", "Drain", "ProbeBW", "ProbeRTT"][state.min(4)];
        let phase = [
            None,
            Some("UP"),
            Some("DOWN"),
            Some("CRUISE"),
            Some("REFILL"),
        ][self.phase.load(Relaxed).min(4) as usize];
        json!({
            "local": key.0,
            "remote": key.1,
            "direction": if self.inbound.load(Relaxed) { "inbound" } else { "outbound" },
            "bbr_state": mode,
            "probe_bw_phase": phase,
            "btl_bw_bps": (bw > 0).then_some(bw),
            "rtprop_us": (rtt > 0).then_some(rtt),
            "pacing_rate_bps": self.rate.load(Relaxed),
            "loss_rate": counter_f64(self.loss.load(Relaxed)) / 1_000_000.0,
            "ecn_alpha": Value::Null,
            "throughput_bps": if measured != 0 && now_us.saturating_sub(measured) <= 1_000_000 {
                self.goodput.load(Relaxed)
            } else {
                0
            },
            "rx_throughput_bps": if rx_measured != 0 && now_us.saturating_sub(rx_measured) <= 1_000_000 {
                self.rx_goodput.load(Relaxed)
            } else {
                0
            },
            "acked_payload_bytes": self.delivered.load(Relaxed),
            "rx_payload_bytes": self.rx_delivered.load(Relaxed),
            "retransmits": self.retransmits.load(Relaxed),
            "rule_id": (rid != 0).then_some(rid),
            "cwnd_packets": self.cwnd.load(Relaxed),
            "inflight_hi_packets": (hi != u64::MAX && state != 0).then_some(hi),
            "handshake_rtt_us": self.gate_rtt_us.load(Relaxed),
        })
    }
}

#[derive(Clone, Debug)]
pub struct RuntimeDescriptor {
    pub active_backend: String,
    pub relay_mode: String,
    pub gateway_topology: Option<String>,
    pub redirect_mechanism: String,
    pub hooks: String,
    pub operational: bool,
    pub hardware_validation_status: String,
    pub toeplitz_steering_verified: bool,
    pub large_pages_active: bool,
    pub backend_failure_reasons: Vec<String>,
}

impl Default for RuntimeDescriptor {
    fn default() -> Self {
        Self {
            active_backend: "WinDivertFallback".into(),
            relay_mode: "local_host".into(),
            gateway_topology: None,
            redirect_mechanism: "wfp_only".into(),
            hooks: "WFP_NETWORK_LAYER".into(),
            operational: true,
            hardware_validation_status:
                "Hardware Validation Pending (WinDivert compatibility mode)".into(),
            toeplitz_steering_verified: false,
            large_pages_active: false,
            backend_failure_reasons: Vec::new(),
        }
    }
}

pub struct Metrics {
    pub epoch: Instant,
    pub runtime: RwLock<RuntimeDescriptor>,
    pub active_rules: RwLock<Arc<CompiledRuleSet>>,
    pub rules_epoch: AtomicU64,
    pub rule_matches: DashMap<u32, AtomicU64>,
    pub flows: DashMap<FlowKey, Arc<FlowStats>>,
    pub gateway_flows: DashMap<ScopedFlowKey, Arc<FlowStats>>,
    pub targets: DashMap<(IpAddr, usize), &'static str>,
    pub workers: Vec<WorkerCounters>,
    pub accelerated: AtomicU64,
    pub inbound_accelerated: AtomicU64,
    pub bypassed: AtomicU64,
    pub probe_timeouts: AtomicU64,
    pub injection_errors: AtomicU64,
    pub gateway_l2_forwarded: AtomicU64,
    pub gateway_l3_forwarded: AtomicU64,
    #[cfg(windows)]
    pub copy_boundaries: CopyBoundaryCounters,
}

#[repr(align(64))]
#[derive(Default)]
pub struct WorkerCounters {
    pub nic_index: AtomicU32,
    pub queue_id: AtomicU32,
    pub numa_node: AtomicU32,
    pub cpu_group: AtomicU32,
    pub cpu_number: AtomicU32,
    pub numa_local: AtomicBool,
    pub rx_packets: AtomicU64,
    pub tx_packets: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_batches: AtomicU64,
    pub rx_drops: AtomicU64,
    pub tx_drops: AtomicU64,
    pub ring_saturations: AtomicU64,
    pub worker_cycles: AtomicU64,
    pub queue_high_water: AtomicU64,
    pub io_reserved_bytes: AtomicU64,
    pub tcp_leased_bytes: AtomicU64,
    pub deadline_late_max_us: AtomicU64,
    pub tx_completion_last_us: AtomicU64,
    pub tx_completion_max_us: AtomicU64,
    pub umem_total_frames: AtomicU32,
    pub umem_pinned_rx_frames: AtomicU32,
    pub umem_in_flight_tx_frames: AtomicU32,
    pub umem_free_tx_frames: AtomicU32,
    pub rx_ring_used: AtomicU32,
    pub rx_ring_capacity: AtomicU32,
    pub tx_ring_used: AtomicU32,
    pub tx_ring_capacity: AtomicU32,
    pub fill_ring_used: AtomicU32,
    pub fill_ring_capacity: AtomicU32,
    pub completion_ring_used: AtomicU32,
    pub completion_ring_capacity: AtomicU32,
    pub cross_numa_packets: AtomicU64,
    pub cross_numa_bytes: AtomicU64,
    pub rss_affinity_drift_events: AtomicU64,
    late_histogram: [AtomicU64; 32],
}

impl WorkerCounters {
    pub fn observe_deadline(&self, late: Duration) {
        let us = u32::try_from(late.as_micros()).unwrap_or(u32::MAX);
        self.deadline_late_max_us.fetch_max(u64::from(us), Relaxed);
        let bin = if us == 0 {
            0
        } else {
            (32 - us.leading_zeros()).min(31)
        };
        self.late_histogram[bin as usize].fetch_add(1, Relaxed);
    }

    #[cfg(windows)]
    pub fn publish_xdp_snapshot(&self, snap: &QueueSnapshot) {
        self.nic_index.store(snap.interface_index, Relaxed);
        self.queue_id.store(snap.queue_id, Relaxed);
        self.numa_node.store(snap.numa_node, Relaxed);
        self.rx_ring_used.store(snap.rx_ring_used, Relaxed);
        self.rx_ring_capacity.store(snap.rx_ring_capacity, Relaxed);
        self.tx_ring_used.store(snap.tx_ring_used, Relaxed);
        self.tx_ring_capacity.store(snap.tx_ring_capacity, Relaxed);
        self.fill_ring_used.store(snap.fill_ring_used, Relaxed);
        self.fill_ring_capacity
            .store(snap.fill_ring_capacity, Relaxed);
        self.completion_ring_used
            .store(snap.completion_ring_used, Relaxed);
        self.completion_ring_capacity
            .store(snap.completion_ring_capacity, Relaxed);
        self.umem_total_frames
            .store(snap.umem_total_frames, Relaxed);
        self.umem_pinned_rx_frames
            .store(snap.umem_pinned_rx_frames, Relaxed);
        self.umem_in_flight_tx_frames
            .store(snap.umem_in_flight_tx_frames, Relaxed);
        self.umem_free_tx_frames
            .store(snap.umem_free_tx_frames, Relaxed);
        self.tx_completion_last_us
            .store(snap.tx_completion_latency_last_us, Relaxed);
        self.tx_completion_max_us
            .store(snap.tx_completion_latency_max_us, Relaxed);
        self.rss_affinity_drift_events
            .store(snap.affinity_drift_events, Relaxed);
    }

    fn lateness(&self) -> Value {
        let counts = self.late_histogram.each_ref().map(|n| n.load(Relaxed));
        let total: u64 = counts.iter().sum();
        let upper = |permille: u64| -> Option<u64> {
            if total == 0 {
                return None;
            }
            let rank = (u128::from(total) * u128::from(permille)).div_ceil(1000);
            let mut sum = 0u128;
            for (i, count) in counts.iter().enumerate() {
                sum += u128::from(*count);
                if sum >= rank {
                    return Some(if i == 31 {
                        u64::from(u32::MAX)
                    } else {
                        (1_u64 << i) - 1
                    });
                }
            }
            None
        };
        json!({
            "samples": total,
            "p50": upper(500),
            "p95": upper(950),
            "p99": upper(990),
            "p999": upper(999),
        })
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            runtime: RwLock::new(RuntimeDescriptor::default()),
            active_rules: RwLock::new(Arc::new(CompiledRuleSet::default())),
            rules_epoch: AtomicU64::new(0),
            rule_matches: DashMap::default(),
            flows: DashMap::default(),
            gateway_flows: DashMap::default(),
            targets: DashMap::default(),
            workers: vec![WorkerCounters::default()],
            accelerated: 0.into(),
            inbound_accelerated: 0.into(),
            bypassed: 0.into(),
            probe_timeouts: 0.into(),
            injection_errors: 0.into(),
            gateway_l2_forwarded: 0.into(),
            gateway_l3_forwarded: 0.into(),
            #[cfg(windows)]
            copy_boundaries: CopyBoundaryCounters::default(),
        }
    }
}

impl Metrics {
    pub fn set_runtime_descriptor(&self, desc: RuntimeDescriptor) {
        if let Ok(mut guard) = self.runtime.write() {
            *guard = desc;
        }
    }

    pub fn publish_compiled_rules(&self, rules: Arc<CompiledRuleSet>) {
        let epoch = rules.epoch();
        if let Ok(mut guard) = self.active_rules.write() {
            *guard = rules;
            self.rules_epoch.store(epoch, Release);
        }
    }

    #[must_use]
    pub fn current_rules(&self) -> Arc<CompiledRuleSet> {
        self.active_rules
            .read()
            .map_or_else(|_| Arc::new(CompiledRuleSet::default()), |g| Arc::clone(&g))
    }

    pub fn record_rule_match(&self, rule_id: u32) {
        if rule_id != 0 {
            self.rule_matches
                .entry(rule_id)
                .or_default()
                .fetch_add(1, Relaxed);
        }
    }

    fn targets_snapshot(&self) -> std::collections::BTreeMap<IpAddr, &'static str> {
        let mut groups = std::collections::BTreeMap::<_, Vec<_>>::new();
        for entry in &self.targets {
            groups
                .entry(entry.key().0)
                .or_default()
                .push(*entry.value());
        }
        groups
            .into_iter()
            .map(|(ip, states)| {
                let state = if states.contains(&"open_failed") {
                    "open_failed"
                } else if states.iter().all(|v| *v == "draining") {
                    "draining"
                } else if states.len() == self.workers.len()
                    && states.iter().all(|v| *v == "active")
                {
                    "active"
                } else {
                    "partial"
                };
                (ip, state)
            })
            .collect()
    }

    fn worker_snapshot(id: usize, w: &WorkerCounters, elapsed_s: f64) -> (Value, [u64; 6]) {
        let rx_pkts = w.rx_packets.load(Relaxed);
        let tx_pkts = w.tx_packets.load(Relaxed);
        let rx_bytes = w.rx_bytes.load(Relaxed);
        let tx_bytes = w.tx_bytes.load(Relaxed);
        let cycles = w.worker_cycles.load(Relaxed);
        let pkts = rx_pkts.saturating_add(tx_pkts);
        let bytes = rx_bytes.saturating_add(tx_bytes);
        let gbps = (counter_f64(bytes) * 8.0) / (elapsed_s * 1e9);
        let cn_p = w.cross_numa_packets.load(Relaxed);
        let cn_b = w.cross_numa_bytes.load(Relaxed);
        let entry = json!({
            "id": id,
            "nic_index": w.nic_index.load(Relaxed),
            "queue_id": w.queue_id.load(Relaxed),
            "numa_node": w.numa_node.load(Relaxed),
            "cpu_group": w.cpu_group.load(Relaxed),
            "cpu_number": w.cpu_number.load(Relaxed),
            "numa_local": w.numa_local.load(Relaxed),
            "rx_packets": rx_pkts,
            "tx_packets": tx_pkts,
            "rx_bytes": rx_bytes,
            "tx_bytes": tx_bytes,
            "rx_batches": w.rx_batches.load(Relaxed),
            "rx_drops": w.rx_drops.load(Relaxed),
            "tx_drops": w.tx_drops.load(Relaxed),
            "ring_saturations": w.ring_saturations.load(Relaxed),
            "cycles_per_packet": (pkts > 0 && cycles > 0).then(|| counter_f64(cycles) / counter_f64(pkts)),
            "cycles_per_gbps": (gbps > 1e-6 && cycles > 0).then(|| (counter_f64(cycles) / elapsed_s) / gbps),
            "queue_high_water_batches": w.queue_high_water.load(Relaxed),
            "io_reserved_bytes": w.io_reserved_bytes.load(Relaxed),
            "tcp_leased_bytes": w.tcp_leased_bytes.load(Relaxed),
            "deadline_late_max_us": w.deadline_late_max_us.load(Relaxed),
            "timer_lateness_bucket_upper_us": w.lateness(),
            "tx_completion_latency_last_us": w.tx_completion_last_us.load(Relaxed),
            "tx_completion_latency_max_us": w.tx_completion_max_us.load(Relaxed),
            "rings": {
                "rx_used": w.rx_ring_used.load(Relaxed),
                "rx_capacity": w.rx_ring_capacity.load(Relaxed),
                "tx_used": w.tx_ring_used.load(Relaxed),
                "tx_capacity": w.tx_ring_capacity.load(Relaxed),
                "fill_used": w.fill_ring_used.load(Relaxed),
                "fill_capacity": w.fill_ring_capacity.load(Relaxed),
                "completion_used": w.completion_ring_used.load(Relaxed),
                "completion_capacity": w.completion_ring_capacity.load(Relaxed),
            },
            "umem": {
                "total_frames": w.umem_total_frames.load(Relaxed),
                "pinned_rx_frames": w.umem_pinned_rx_frames.load(Relaxed),
                "in_flight_tx_frames": w.umem_in_flight_tx_frames.load(Relaxed),
                "free_tx_frames": w.umem_free_tx_frames.load(Relaxed),
            },
            "cross_numa_packets": cn_p,
            "cross_numa_bytes": cn_b,
            "rss_affinity_drift_events": w.rss_affinity_drift_events.load(Relaxed),
        });
        (entry, [rx_pkts, tx_pkts, bytes, cycles, cn_p, cn_b])
    }

    pub fn json(&self) -> Value {
        let now = u64::try_from(self.epoch.elapsed().as_micros()).unwrap_or(u64::MAX);
        let elapsed_s = self.epoch.elapsed().as_secs_f64().max(1e-6);
        let desc = self.runtime.read().map_or_default(|g| g.clone());
        let targets = self.targets_snapshot();

        let mut totals = [0u64; 6];
        let workers = self
            .workers
            .iter()
            .enumerate()
            .map(|(id, w)| {
                let (entry, contrib) = Self::worker_snapshot(id, w, elapsed_s);
                for (acc, v) in totals.iter_mut().zip(contrib) {
                    *acc = acc.saturating_add(v);
                }
                entry
            })
            .collect::<Vec<_>>();
        let [
            total_rx_pkts,
            aggregate_transmitted_packets,
            total_bytes,
            total_cycles,
            total_cross_numa_pkts,
            total_cross_numa_bytes,
        ] = totals;

        let flows: Vec<_> = self
            .flows
            .iter()
            .map(|f| f.value().snapshot(*f.key(), now))
            .chain(self.gateway_flows.iter().map(|f| {
                let (domain, key) = *f.key();
                let mut snapshot = f.value().snapshot(key, now);
                if let Some(object) = snapshot.as_object_mut() {
                    object.insert("bridge_pair".into(), json!(domain.bridge_pair));
                    object.insert("vlan".into(), json!(domain.vlan));
                }
                snapshot
            }))
            .collect();

        let agg_gbps = (counter_f64(total_bytes) * 8.0) / (elapsed_s * 1e9);
        let agg_pkts = total_rx_pkts.saturating_add(aggregate_transmitted_packets);

        #[cfg(windows)]
        let copy_boundaries = json!({
            "rx_driver_to_umem": self.copy_boundaries.rx_driver_to_umem.load(Relaxed),
            "rx_umem_zero_copy_pinned": self.copy_boundaries.rx_umem_zero_copy_pinned.load(Relaxed),
            "rx_spillback_to_numa_slab": self.copy_boundaries.rx_spillback_to_numa_slab.load(Relaxed),
            "rx_cross_numa_copy": self.copy_boundaries.rx_cross_numa_copy.load(Relaxed),
            "tx_direct_umem_emit": self.copy_boundaries.tx_direct_umem_emit.load(Relaxed),
            "tx_generic_kernel_bounce": self.copy_boundaries.tx_generic_kernel_bounce.load(Relaxed),
            "host_wfp_capture_copy": self.copy_boundaries.host_wfp_capture_copy.load(Relaxed),
            "host_wfp_inject_copy": self.copy_boundaries.host_wfp_inject_copy.load(Relaxed),
            "rx_umem_pinned_bytes": self.copy_boundaries.rx_umem_pinned_bytes.load(Relaxed),
            "rx_spillback_bytes": self.copy_boundaries.rx_spillback_bytes.load(Relaxed),
            "rx_cross_numa_bytes": self.copy_boundaries.rx_cross_numa_bytes.load(Relaxed),
            "rx_heap_spill_packets": self.copy_boundaries.rx_heap_spill_packets.load(Relaxed),
            "rx_heap_spill_bytes": self.copy_boundaries.rx_heap_spill_bytes.load(Relaxed),
            "tx_assembled_bytes": self.copy_boundaries.tx_assembled_bytes.load(Relaxed),
            "tx_payload_copy_bytes": self.copy_boundaries.tx_payload_copy_bytes.load(Relaxed),
            "tx_raw_copy_bytes": self.copy_boundaries.tx_raw_copy_bytes.load(Relaxed),
            "host_wfp_capture_bytes": self.copy_boundaries.host_wfp_capture_bytes.load(Relaxed),
            "host_wfp_inject_bytes": self.copy_boundaries.host_wfp_inject_bytes.load(Relaxed),
            "rx_dispatch_copy_bytes": self.copy_boundaries.rx_dispatch_copy_bytes.load(Relaxed),
            "tx_dispatch_copy_bytes": self.copy_boundaries.tx_dispatch_copy_bytes.load(Relaxed),
        });
        #[cfg(not(windows))]
        let copy_boundaries = json!({});

        json!({
            "controller_revision": "674859761ded9f32690c7bdaf22ef585531452ed",
            "active_backend": desc.active_backend,
            "relay_mode": desc.relay_mode,
            "gateway_topology": desc.gateway_topology,
            "redirect_mechanism": desc.redirect_mechanism,
            "hooks": desc.hooks,
            "operational": desc.operational,
            "hardware_validation_status": desc.hardware_validation_status,
            "toeplitz_steering_verified": desc.toeplitz_steering_verified,
            "large_pages_active": desc.large_pages_active,
            "backend_failure_reasons": desc.backend_failure_reasons,
            "targets": targets,
            "flows": flows,
            "workers": workers,
            "aggregate": {
                "uptime_s": elapsed_s,
                "rx_pps": counter_f64(total_rx_pkts) / elapsed_s,
                "tx_pps": counter_f64(aggregate_transmitted_packets) / elapsed_s,
                "throughput_gbps": agg_gbps,
                "cycles_per_packet": (agg_pkts > 0 && total_cycles > 0).then(|| counter_f64(total_cycles) / counter_f64(agg_pkts)),
                "cycles_per_gbps": (agg_gbps > 1e-6 && total_cycles > 0).then(|| (counter_f64(total_cycles) / elapsed_s) / agg_gbps),
                "cross_numa_packets": total_cross_numa_pkts,
                "cross_numa_bytes": total_cross_numa_bytes,
            },
            "copy_boundaries": copy_boundaries,
            "accelerated_total": self.accelerated.load(Relaxed),
            "inbound_accelerated_total": self.inbound_accelerated.load(Relaxed),
            "bypassed_total": self.bypassed.load(Relaxed),
            "probe_timeouts": self.probe_timeouts.load(Relaxed),
            "injection_errors": self.injection_errors.load(Relaxed),
            "gateway_l2_forwarded": self.gateway_l2_forwarded.load(Relaxed),
            "gateway_l3_forwarded": self.gateway_l3_forwarded.load(Relaxed),
        })
    }
}

///
/// # Errors
/// The HTTP server cannot bind or its serving thread cannot start.
pub fn serve(
    addr: SocketAddr,
    metrics: Arc<Metrics>,
    stop: Arc<AtomicBool>,
) -> io::Result<thread::JoinHandle<()>> {
    let server = Server::http(addr).map_err(|e| io::Error::other(e.to_string()))?;
    let json_header = Header::from_bytes("Content-Type", "application/json")
        .map_err(|()| io::Error::other("invalid JSON response header"))?;
    thread::Builder::new()
        .name("relay-metrics".into())
        .spawn(move || {
            while !stop.load(Acquire) {
                let Ok(Some(req)) = server.recv_timeout(Duration::from_millis(200)) else {
                    continue;
                };
                let response = if req.method() == &Method::Get && req.url() == "/metrics" {
                    Response::from_string(metrics.json().to_string())
                        .with_header(json_header.clone())
                } else {
                    Response::from_string("").with_status_code(StatusCode(404))
                };
                let _ = req.respond(response);
            }
        })
}
