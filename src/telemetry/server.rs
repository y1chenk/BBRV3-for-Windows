use crate::engine::bbrv3::BbrV3Engine;
use dashmap::DashMap;
use serde_json::{Value, json};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{
            AtomicBool, AtomicU64,
            Ordering::{Acquire, Relaxed, Release},
        },
    },
    thread,
    time::{Duration, Instant},
};
use tiny_http::{Header, Method, Response, Server, StatusCode};

pub type FlowKey = (SocketAddr, SocketAddr);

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
    pub gate_rtt_us: AtomicU64,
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
    fn snapshot(&self, key: FlowKey, now_us: u64) -> Value {
        let state = self.state.load(Acquire) as usize;
        let hi = self.hi.load(Relaxed);
        let rtt = self.rtt.load(Relaxed);
        let bw = self.bw.load(Relaxed);
        let measured = self.last_sample.load(Acquire);
        let mode = ["Handshake", "Startup", "Drain", "ProbeBW", "ProbeRTT"][state];
        let phase = [
            None,
            Some("UP"),
            Some("DOWN"),
            Some("CRUISE"),
            Some("REFILL"),
        ][self.phase.load(Relaxed) as usize];
        json!({"local":key.0,"remote":key.1,"bbr_state":mode,
            "probe_bw_phase":phase,
            "btl_bw_bps":(bw>0).then_some(bw),"rtprop_us":(rtt>0).then_some(rtt),"pacing_rate_bps":self.rate.load(Relaxed),
            "loss_rate":self.loss.load(Relaxed) as f64/1_000_000.0,"ecn_alpha":Value::Null,
            "throughput_bps":if measured!=0 && now_us.saturating_sub(measured)<=1_000_000{self.goodput.load(Relaxed)}else{0},
            "acked_payload_bytes":self.delivered.load(Relaxed),"cwnd_packets":self.cwnd.load(Relaxed),
            "inflight_hi_packets":(hi!=u64::MAX && state!=0).then_some(hi),"handshake_rtt_us":self.gate_rtt_us.load(Relaxed)})
    }
}

pub struct Metrics {
    pub epoch: Instant,
    pub flows: DashMap<FlowKey, Arc<FlowStats>>,
    pub targets: DashMap<(IpAddr, usize), &'static str>,
    pub workers: Vec<WorkerCounters>,
    pub accelerated: AtomicU64,
    pub bypassed: AtomicU64,
    pub probe_timeouts: AtomicU64,
    pub injection_errors: AtomicU64,
}
#[repr(align(64))]
#[derive(Default)]
pub struct WorkerCounters {
    pub rx_packets: AtomicU64,
    pub rx_batches: AtomicU64,
    pub queue_high_water: AtomicU64,
    pub io_reserved_bytes: AtomicU64,
    pub tcp_leased_bytes: AtomicU64,
    pub deadline_late_max_us: AtomicU64,
    late_histogram: [AtomicU64; 32],
}
impl WorkerCounters {
    pub fn observe_deadline(&self, late: Duration) {
        let us = late.as_micros().min(u128::from(u32::MAX)) as u32;
        self.deadline_late_max_us.fetch_max(u64::from(us), Relaxed);
        let bin = if us == 0 {
            0
        } else {
            (32 - us.leading_zeros()).min(31)
        };
        self.late_histogram[bin as usize].fetch_add(1, Relaxed);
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
        json!({"samples": total, "p50": upper(500), "p95": upper(950),
            "p99": upper(990), "p999": upper(999)})
    }
}
impl Default for Metrics {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            flows: Default::default(),
            targets: Default::default(),
            workers: vec![WorkerCounters::default()],
            accelerated: 0.into(),
            bypassed: 0.into(),
            probe_timeouts: 0.into(),
            injection_errors: 0.into(),
        }
    }
}
impl Metrics {
    pub fn json(&self) -> Value {
        let now = self.epoch.elapsed().as_micros() as u64;
        let mut groups = std::collections::BTreeMap::<_, Vec<_>>::new();
        for entry in &self.targets {
            groups
                .entry(entry.key().0)
                .or_default()
                .push(*entry.value());
        }
        let targets = groups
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
            .collect::<std::collections::BTreeMap<_, _>>();
        let workers = self.workers.iter().enumerate().map(|(id, w)| json!({
            "id": id, "rx_packets": w.rx_packets.load(Relaxed), "rx_batches": w.rx_batches.load(Relaxed),
            "queue_high_water_batches": w.queue_high_water.load(Relaxed), "io_reserved_bytes": w.io_reserved_bytes.load(Relaxed),
            "tcp_leased_bytes": w.tcp_leased_bytes.load(Relaxed),
            "deadline_late_max_us": w.deadline_late_max_us.load(Relaxed),
            "timer_lateness_bucket_upper_us": w.lateness()
        })).collect::<Vec<_>>();
        let flows: Vec<_> = self
            .flows
            .iter()
            .map(|f| f.value().snapshot(*f.key(), now))
            .collect();
        json!({"controller_revision":"674859761ded9f32690c7bdaf22ef585531452ed","targets":targets,"flows":flows,
            "workers": workers, "accelerated_total":self.accelerated.load(Relaxed),"bypassed_total":self.bypassed.load(Relaxed),
            "probe_timeouts":self.probe_timeouts.load(Relaxed),"injection_errors":self.injection_errors.load(Relaxed)})
    }
}
pub fn serve(
    addr: SocketAddr,
    metrics: Arc<Metrics>,
    stop: Arc<AtomicBool>,
) -> io::Result<thread::JoinHandle<()>> {
    let server = Server::http(addr).map_err(|e| io::Error::other(e.to_string()))?;
    thread::Builder::new()
        .name("relay-metrics".into())
        .spawn(move || {
            while !stop.load(Acquire) {
                let Ok(Some(req)) = server.recv_timeout(Duration::from_millis(200)) else {
                    continue;
                };
                let response = if req.method() == &Method::Get && req.url() == "/metrics" {
                    Response::from_string(metrics.json().to_string()).with_header(
                        Header::from_bytes("Content-Type", "application/json").unwrap(),
                    )
                } else {
                    Response::from_string("").with_status_code(StatusCode(404))
                };
                let _ = req.respond(response);
            }
        })
}
