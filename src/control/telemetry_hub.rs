use crate::config::Config;
use crate::control::dns_tracker::DnsSnapshot;
use crate::telemetry::server::Metrics;
use bbr3_ipc::{
    protocol::{FlowQueryFilter, FlowRowSnapshot, TimeseriesPoint},
    rules::{DnsRuleStatus, RuleRuntimeSummary},
};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::Ordering::{Acquire, Relaxed};

/// 10 minutes at 1 Hz = 600 samples per series (Spec 6.1).
pub const MAX_HISTORY_POINTS: usize = 600;

#[derive(Clone, Debug, Default)]
struct NicByteCursor {
    last_rx_bytes: u64,
    last_tx_bytes: u64,
    last_sample_ms: u64,
}

pub struct TelemetryHub {
    global_history: VecDeque<TimeseriesPoint>,
    nic_history: BTreeMap<u32, VecDeque<TimeseriesPoint>>,
    nic_cursors: BTreeMap<u32, NicByteCursor>,
    last_nic_rates: BTreeMap<u32, (u64, u64)>,
}

impl Default for TelemetryHub {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryHub {
    #[must_use]
    pub fn new() -> Self {
        Self {
            global_history: VecDeque::with_capacity(MAX_HISTORY_POINTS),
            nic_history: BTreeMap::new(),
            nic_cursors: BTreeMap::new(),
            last_nic_rates: BTreeMap::new(),
        }
    }

    /// Sample live atomic counters from `Metrics` once per second into fixed-capacity ring buffers.
    pub fn record_sample(
        &mut self,
        metrics: &Metrics,
        service_cpu_pct: Option<f32>,
        service_working_set_bytes: Option<u64>,
        now_unix_ms: u64,
    ) -> TimeseriesPoint {
        let now_us = u64::try_from(metrics.epoch.elapsed().as_micros()).unwrap_or(u64::MAX);
        let mut total_tx_bps = 0u64;
        let mut total_rx_bps = 0u64;
        let mut min_rtt_us: Option<u64> = None;
        let mut active_flows = 0u32;

        for entry in &metrics.flows {
            active_flows = active_flows.saturating_add(1);
            let f = entry.value();
            let snap = f.snapshot_raw(now_us);
            total_tx_bps = total_tx_bps.saturating_add(snap.tx_bps);
            total_rx_bps = total_rx_bps.saturating_add(snap.rx_bps);
            if let Some(rtt) = snap.rtprop_us {
                min_rtt_us = Some(min_rtt_us.map_or(rtt, |cur| cur.min(rtt)));
            }
        }
        for entry in &metrics.gateway_flows {
            active_flows = active_flows.saturating_add(1);
            let f = entry.value();
            let snap = f.snapshot_raw(now_us);
            total_tx_bps = total_tx_bps.saturating_add(snap.tx_bps);
            total_rx_bps = total_rx_bps.saturating_add(snap.rx_bps);
            if let Some(rtt) = snap.rtprop_us {
                min_rtt_us = Some(min_rtt_us.map_or(rtt, |cur| cur.min(rtt)));
            }
        }

        let point = TimeseriesPoint {
            timestamp_unix_ms: now_unix_ms,
            tx_bps: total_tx_bps,
            rx_bps: total_rx_bps,
            min_rtt_us,
            active_flows,
            service_cpu_pct,
            service_working_set_bytes,
        };
        push_bounded(&mut self.global_history, point.clone(), MAX_HISTORY_POINTS);

        // Aggregate per-NIC cumulative bytes across workers into 1 Hz bps series.
        let mut nic_totals: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
        for w in &metrics.workers {
            let nic = w.nic_index.load(Relaxed);
            if nic == 0 {
                continue;
            }
            let acc = nic_totals.entry(nic).or_insert((0, 0));
            acc.0 = acc.0.saturating_add(w.rx_bytes.load(Relaxed));
            acc.1 = acc.1.saturating_add(w.tx_bytes.load(Relaxed));
        }

        for (nic_index, (rx_total, tx_total)) in nic_totals {
            let cursor = self.nic_cursors.entry(nic_index).or_default();
            let (rx_bps, tx_bps) =
                if cursor.last_sample_ms > 0 && now_unix_ms > cursor.last_sample_ms {
                    let dt_ms = now_unix_ms.saturating_sub(cursor.last_sample_ms).max(1);
                    let drx = rx_total.saturating_sub(cursor.last_rx_bytes);
                    let dtx = tx_total.saturating_sub(cursor.last_tx_bytes);
                    (
                        drx.saturating_mul(8_000) / dt_ms,
                        dtx.saturating_mul(8_000) / dt_ms,
                    )
                } else {
                    (0, 0)
                };
            cursor.last_rx_bytes = rx_total;
            cursor.last_tx_bytes = tx_total;
            cursor.last_sample_ms = now_unix_ms;
            self.last_nic_rates.insert(nic_index, (tx_bps, rx_bps));

            let series = self
                .nic_history
                .entry(nic_index)
                .or_insert_with(|| VecDeque::with_capacity(MAX_HISTORY_POINTS));
            push_bounded(
                series,
                TimeseriesPoint {
                    timestamp_unix_ms: now_unix_ms,
                    tx_bps,
                    rx_bps,
                    min_rtt_us,
                    active_flows,
                    service_cpu_pct: None,
                    service_working_set_bytes: None,
                },
                MAX_HISTORY_POINTS,
            );
        }

        point
    }

    #[must_use]
    pub fn global_series(&self) -> Vec<TimeseriesPoint> {
        self.global_history.iter().cloned().collect()
    }

    #[must_use]
    pub fn nic_series(&self, nic_index: u32) -> Vec<TimeseriesPoint> {
        self.nic_history
            .get(&nic_index)
            .map_or_else(Vec::new, |q| q.iter().cloned().collect())
    }

    #[must_use]
    pub fn nic_rate(&self, nic_index: u32) -> (u64, u64) {
        self.last_nic_rates
            .get(&nic_index)
            .copied()
            .unwrap_or((0, 0))
    }

    #[must_use]
    pub fn summarize_rules(
        config: &Config,
        dns: &DnsSnapshot,
        metrics: &Metrics,
    ) -> Vec<RuleRuntimeSummary> {
        let now_us = u64::try_from(metrics.epoch.elapsed().as_micros()).unwrap_or(u64::MAX);
        let mut per_rule: BTreeMap<u32, (u32, u64, u64)> = BTreeMap::new();
        for entry in &metrics.flows {
            let snap = entry.value().snapshot_raw(now_us);
            if snap.rule_id != 0 {
                let acc = per_rule.entry(snap.rule_id).or_insert((0, 0, 0));
                acc.0 = acc.0.saturating_add(1);
                acc.1 = acc.1.saturating_add(snap.tx_bps);
                acc.2 = acc.2.saturating_add(snap.rx_bps);
            }
        }

        config
            .rules
            .iter()
            .enumerate()
            .map(|(idx, rule)| {
                let id_raw = rule.id.0.get();
                let (active_flows, tx_bps, rx_bps) =
                    per_rule.get(&id_raw).copied().unwrap_or((0, 0, 0));
                let total_matched_flows = metrics
                    .rule_matches
                    .get(&id_raw)
                    .map_or(0, |c| c.load(Relaxed));
                let dns_status = dns
                    .by_rule
                    .get(&rule.id)
                    .cloned()
                    .unwrap_or(DnsRuleStatus::NotApplicable);
                RuleRuntimeSummary {
                    priority: u32::try_from(idx + 1).unwrap_or(u32::MAX),
                    rule: rule.clone(),
                    dns_status,
                    active_flows,
                    total_matched_flows,
                    tx_bps,
                    rx_bps,
                }
            })
            .collect()
    }

    /// On-demand filtered, sorted, paginated connection query (Spec 6.1).
    #[must_use]
    pub fn query_flows(
        metrics: &Metrics,
        page: u32,
        page_size: u32,
        filter: &FlowQueryFilter,
    ) -> (u32, Vec<FlowRowSnapshot>) {
        let now_us = u64::try_from(metrics.epoch.elapsed().as_micros()).unwrap_or(u64::MAX);
        let mut rows = Vec::with_capacity(metrics.flows.len() + metrics.gateway_flows.len());
        for entry in &metrics.flows {
            rows.push(entry.value().to_flow_row(*entry.key(), now_us));
        }
        for entry in &metrics.gateway_flows {
            let (_, key) = *entry.key();
            rows.push(entry.value().to_flow_row(key, now_us));
        }
        paginate_flow_rows(rows, page, page_size, filter)
    }
}

/// Pure pagination/filter/sort helper also used for 1k / 10k / 100k stress benchmarks.
#[must_use]
pub fn paginate_flow_rows(
    mut rows: Vec<FlowRowSnapshot>,
    page: u32,
    page_size: u32,
    filter: &FlowQueryFilter,
) -> (u32, Vec<FlowRowSnapshot>) {
    let search_lower = filter.search.trim().to_ascii_lowercase();
    if !search_lower.is_empty() || filter.direction.is_some() || filter.bbr_state.is_some() {
        rows.retain(|row| {
            if let Some(dir) = &filter.direction
                && !row.direction.eq_ignore_ascii_case(dir)
            {
                return false;
            }
            if let Some(state) = &filter.bbr_state
                && !row.bbr_state.eq_ignore_ascii_case(state)
            {
                return false;
            }
            search_lower.is_empty()
                || row.remote_addr.to_ascii_lowercase().contains(&search_lower)
                || row.local_addr.to_ascii_lowercase().contains(&search_lower)
                || row.bbr_state.to_ascii_lowercase().contains(&search_lower)
        });
    }

    match filter.sort_by.as_str() {
        "rx_bps" => rows.sort_unstable_by_key(|r| r.rx_bps),
        "rtprop_ms" => rows.sort_unstable_by(|a, b| {
            a.rtprop_ms
                .unwrap_or(f64::MAX)
                .total_cmp(&b.rtprop_ms.unwrap_or(f64::MAX))
        }),
        "loss_pct" => rows.sort_unstable_by(|a, b| a.loss_pct.total_cmp(&b.loss_pct)),
        "remote_addr" => rows.sort_unstable_by(|a, b| a.remote_addr.cmp(&b.remote_addr)),
        _ => rows.sort_unstable_by_key(|r| r.tx_bps),
    }
    if filter.descending {
        rows.reverse();
    }

    let total = u32::try_from(rows.len()).unwrap_or(u32::MAX);
    let safe_size = page_size.clamp(1, 500) as usize;
    let start = (page as usize).saturating_mul(safe_size);
    if start >= rows.len() {
        return (total, Vec::new());
    }
    let end = start.saturating_add(safe_size).min(rows.len());
    (total, rows.drain(start..end).collect())
}

fn push_bounded<T>(queue: &mut VecDeque<T>, item: T, cap: usize) {
    if queue.len() >= cap {
        let _ = queue.pop_front();
    }
    queue.push_back(item);
}

#[derive(Clone, Copy, Debug)]
pub struct RawFlowObservation {
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub rtprop_us: Option<u64>,
    pub rule_id: u32,
}

impl crate::telemetry::server::FlowStats {
    #[must_use]
    pub fn snapshot_raw(&self, now_us: u64) -> RawFlowObservation {
        let (tx_bps, rx_bps, rtprop_us, rule_id) = self.read_compact(now_us);
        RawFlowObservation {
            tx_bps,
            rx_bps,
            rtprop_us,
            rule_id,
        }
    }

    #[must_use]
    pub fn to_flow_row(
        &self,
        key: crate::telemetry::server::FlowKey,
        now_us: u64,
    ) -> FlowRowSnapshot {
        let fields = self.read_row_fields(now_us);
        FlowRowSnapshot {
            local_addr: key.0.to_string(),
            remote_addr: key.1.to_string(),
            direction: if self.inbound.load(Acquire) {
                "inbound".into()
            } else {
                "outbound".into()
            },
            rule_id: (fields.rule_id != 0).then_some(fields.rule_id),
            bbr_state: fields.bbr_state.into(),
            probe_bw_phase: fields.phase.map(str::to_owned),
            tx_bps: fields.tx_bps,
            rx_bps: fields.rx_bps,
            btl_bw_bps: fields.btl_bw_bps,
            rtprop_ms: fields.rtprop_us.map(|us| {
                let lo = u32::try_from(us & 0xFFFF_FFFF).unwrap_or(0);
                let hi = u32::try_from(us >> 32).unwrap_or(0);
                f64::from(hi).mul_add(4_294_967_296.0, f64::from(lo)) / 1000.0
            }),
            pacing_rate_bps: fields.pacing_rate_bps,
            loss_pct: fields.loss_pct,
            cwnd_packets: fields.cwnd_packets,
            inflight_hi_packets: fields.inflight_hi_packets,
            retransmits: self.retransmits.load(Relaxed),
            // Upstream BBRv3 disables independent ECN negotiation (Spec P0/P4 honesty contract)
            ecn_supported: false,
        }
    }
}
