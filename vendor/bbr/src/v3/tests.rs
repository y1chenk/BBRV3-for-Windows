// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2025-2026 Zk2u

extern crate std;

use core::num::{NonZeroU32, NonZeroU64};
use std::{
    format, fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    string::String,
    vec,
    vec::Vec,
};

use super::*;

// This order is also the oracle's output protocol. Counter boundaries compare
// their low 32 bits because Linux TCP stores cumulative delivery in u32.
const FIELDS: &[&str] = &[
    "cwnd",
    "pacing_rate",
    "mode",
    "cycle_idx",
    "pacing_gain",
    "cwnd_gain",
    "min_rtt_us",
    "full_bw",
    "full_bw_cnt",
    "full_bw_reached",
    "full_bw_now",
    "bw_hi[0]",
    "bw_hi[1]",
    "bw_lo",
    "inflight_hi",
    "inflight_lo",
    "bw_latest",
    "inflight_latest",
    "next_rtt_delivered",
    "loss_round_delivered",
    "ack_phase",
    "undo_state",
    "prior_cwnd",
    "undo_bw_lo",
    "undo_inflight_lo",
    "undo_inflight_hi",
    "try_fast_path",
    "round_start",
    "probe_rtt_done_stamp",
    "probe_rtt_round_done",
    "drain_rounds",
    "probe_rtt_min_us",
    "probe_rtt_min_stamp",
    "min_rtt_stamp",
    "loss_in_round",
    "loss_round_start",
    "loss_events_in_round",
    "loss_yet_in_recovery",
    "bw_probe_samples",
    "rounds_since_probe",
    "probe_wait_us",
    "bw_probe_up_cnt",
    "bw_probe_up_acks",
    "bw_probe_up_rounds",
    "prev_probe_too_high",
    "stopped_risky_probe",
    "extra_acked[0]",
    "extra_acked[1]",
    "ack_epoch_acked",
    "ack_epoch_mstamp",
    "extra_acked_win_idx",
    "extra_acked_win_rtts",
    "idle_restart",
    "has_seen_rtt",
    "prev_ca_state",
    "app_limited_until",
    "fast_ack_mode",
    "ssthresh",
    "undo_result",
];

#[derive(Clone)]
struct TestTransport<const HZ: u32> {
    now: u64,
    delivered: u64,
    flight: u32,
    cwnd: u32,
    mss: u32,
    pacing: u64,
    max_pacing: u64,
    limited: bool,
    srtt: Option<u32>,
    min_rtt: Option<u32>,
    ca: CongestionState,
    app_until: u64,
    clamp: u32,
    prior: u32,
    quantum_min: u32,
    departure: u64,
    fast_ack: bool,
    ssthresh: u32,
    random_state: Option<u32>,
}

impl<const HZ: u32> Default for TestTransport<HZ> {
    fn default() -> Self {
        Self {
            now: 1_000_000,
            delivered: 0,
            flight: 0,
            cwnd: 10,
            mss: 1500,
            pacing: 0,
            max_pacing: u64::MAX,
            limited: true,
            srtt: Some(10_000),
            min_rtt: Some(10_000),
            ca: CongestionState::Open,
            app_until: 0,
            clamp: u32::MAX,
            prior: 0,
            quantum_min: 1,
            departure: 0,
            fast_ack: false,
            ssthresh: 0,
            random_state: None,
        }
    }
}

impl<const HZ: u32> Transport for TestTransport<HZ> {
    const TIMER_HZ: u32 = HZ;
    fn now_us(&self) -> u64 {
        self.now
    }
    fn now_ticks(&self) -> u32 {
        (self.now * HZ as u64 / 1_000_000) as u32
    }
    fn delivered(&self) -> u64 {
        self.delivered
    }
    fn packets_in_flight(&self) -> u32 {
        self.flight
    }
    fn cwnd(&self) -> u32 {
        self.cwnd
    }
    fn set_cwnd(&mut self, v: u32) {
        self.cwnd = v;
    }
    fn mss(&self) -> u32 {
        self.mss
    }
    fn pacing_rate(&self) -> u64 {
        self.pacing
    }
    fn set_pacing_rate(&mut self, v: u64) {
        self.pacing = v;
    }
    fn max_pacing_rate(&self) -> u64 {
        self.max_pacing
    }
    fn is_cwnd_limited(&self) -> bool {
        self.limited
    }
    fn random_below(&mut self, bound: u32) -> u32 {
        assert!(bound > 0);
        if let Some(state) = &mut self.random_state {
            *state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *state % bound
        } else {
            0
        }
    }
    fn srtt_us(&self) -> Option<u32> {
        self.srtt
    }
    fn min_rtt_us(&self) -> Option<u32> {
        self.min_rtt
    }
    fn congestion_state(&self) -> CongestionState {
        self.ca
    }
    fn is_app_limited(&self) -> bool {
        self.app_until != 0
    }
    fn mark_app_limited_until(&mut self, boundary: u64) {
        self.app_until = boundary;
    }
    fn cwnd_clamp(&self) -> u32 {
        self.clamp
    }
    fn prior_cwnd(&self) -> u32 {
        self.prior
    }
    fn send_quantum(&self, min_rtt: Option<u32>) -> u32 {
        let shift = min_rtt.unwrap_or(u32::MAX) >> 9;
        let allowance = if shift < 32 { 65536_u32 >> shift } else { 0 };
        let bytes = ((self.pacing >> 10) + allowance as u64) as u32;
        self.quantum_min.max(bytes.min(65536) / self.mss)
    }
    fn next_departure_us(&self) -> u64 {
        self.departure.max(self.now)
    }
    fn set_fast_ack_mode(&mut self, enabled: bool) {
        self.fast_ack = enabled;
    }
    fn set_ssthresh(&mut self, v: u32) {
        self.ssthresh = v;
    }
}

fn snapshot<const HZ: u32>(b: &Bbr, t: &TestTransport<HZ>, undo: u32) -> Vec<u64> {
    vec![
        t.cwnd as u64,
        t.pacing,
        b.mode as u64,
        b.cycle_idx as u64,
        b.pacing_gain as u64,
        b.cwnd_gain as u64,
        b.min_rtt_us as u64,
        b.full_bw as u64,
        b.full_bw_cnt as u64,
        b.full_bw_reached as u64,
        b.full_bw_now as u64,
        b.bw_hi[0] as u64,
        b.bw_hi[1] as u64,
        b.bw_lo as u64,
        b.inflight_hi as u64,
        b.inflight_lo as u64,
        b.bw_latest as u64,
        b.inflight_latest as u64,
        b.next_rtt_delivered as u32 as u64,
        b.loss_round_delivered as u32 as u64,
        b.ack_phase as u64,
        b.undo_state as u64,
        b.prior_cwnd as u64,
        b.undo_bw_lo as u64,
        b.undo_inflight_lo as u64,
        b.undo_inflight_hi as u64,
        b.try_fast_path as u64,
        b.round_start as u64,
        b.probe_rtt_done_stamp as u64,
        b.probe_rtt_round_done as u64,
        b.drain_rounds as u64,
        b.probe_rtt_min_us as u64,
        b.probe_rtt_min_stamp as u64,
        b.min_rtt_stamp as u64,
        b.loss_in_round as u64,
        b.loss_round_start as u64,
        b.loss_events_in_round as u64,
        b.loss_yet_in_recovery as u64,
        b.bw_probe_samples as u64,
        b.rounds_since_probe as u64,
        b.probe_wait_us as u64,
        b.bw_probe_up_cnt as u64,
        b.bw_probe_up_acks as u64,
        b.bw_probe_up_rounds as u64,
        b.prev_probe_too_high as u64,
        b.stopped_risky_probe as u64,
        b.extra_acked[0] as u64,
        b.extra_acked[1] as u64,
        b.ack_epoch_acked as u64,
        b.ack_epoch_mstamp,
        b.extra_acked_win_idx as u64,
        b.extra_acked_win_rtts as u64,
        b.idle_restart as u64,
        b.has_seen_rtt as u64,
        b.prev_ca_state as u64,
        t.app_until as u32 as u64,
        t.fast_ack as u64,
        t.ssthresh as u64,
        undo as u64,
    ]
}

// Every input line has 35 unsigned decimal fields. Controller outputs persist
// inside the executable; cwnd_override=0 means use the preceding output.
struct Trace<const HZ: u32 = 1_000_000> {
    name: &'static str,
    b: Bbr,
    t: TestTransport<HZ>,
    input: String,
    expected: Vec<Vec<u64>>,
}

impl<const HZ: u32> Trace<HZ> {
    fn new(name: &'static str, t: TestTransport<HZ>) -> Self {
        let mut trace = Self {
            name,
            b: Bbr::new(),
            t,
            input: String::new(),
            expected: Vec::new(),
        };
        trace.event(0, RateSample::default(), None, trace.t.cwnd, false);
        trace
    }

    fn event(
        &mut self,
        op: u64,
        rs: RateSample,
        loss: Option<LossSample>,
        cwnd_override: u32,
        tlp_app: bool,
    ) {
        let delivery = rs.delivery;
        let v = [
            op,
            self.t.now,
            self.t.delivered,
            self.t.flight as u64,
            cwnd_override as u64,
            self.t.mss as u64,
            self.t.max_pacing,
            self.t.limited as u64,
            self.t.srtt.unwrap_or(u32::MAX) as u64,
            self.t.min_rtt.unwrap_or(u32::MAX) as u64,
            self.t.ca as u64,
            self.t.app_until as u32 as u64,
            self.t.clamp as u64,
            self.t.prior as u64,
            self.t.quantum_min as u64,
            self.t.next_departure_us(),
            self.t.now_ticks() as u64,
            HZ as u64,
            delivery.map_or(u64::MAX, |d| d.delivered as u64),
            delivery.map_or(0, |d| d.interval_us.get()),
            delivery.map_or(0, |d| d.prior_delivered),
            rs.rtt_us.unwrap_or(u32::MAX) as u64,
            rs.newly_acked as u64,
            rs.newly_lost as u64,
            rs.prior_in_flight as u64,
            rs.tx_in_flight as u64,
            rs.lost as u64,
            rs.is_app_limited as u64,
            rs.is_ack_delayed as u64,
            rs.is_acking_tlp_retransmission as u64,
            loss.map_or(0, |l| l.packet_count.get()) as u64,
            loss.map_or(0, |l| l.tx_in_flight) as u64,
            loss.map_or(0, |l| l.lost) as u64,
            loss.is_some_and(|l| l.is_app_limited) as u64,
            tlp_app as u64,
        ];
        for (i, value) in v.iter().enumerate() {
            if i != 0 {
                self.input.push(' ');
            }
            self.input.push_str(&format!("{value}"));
        }
        self.input.push('\n');
        if cwnd_override != 0 {
            self.t.cwnd = cwnd_override;
        }
        let mut undo = 0;
        match op {
            0 => self.b.init(&mut self.t),
            1 => self.b.update(&mut self.t, &rs),
            2 => self.b.on_packet_lost(&mut self.t, loss),
            3 => {
                let ca = self.t.ca;
                self.b.set_state(&mut self.t, ca);
            }
            4 => undo = self.b.undo_cwnd(&mut self.t),
            5 => self.b.cwnd_event(&mut self.t, CwndEvent::TxStart),
            6 => self.b.cwnd_event(
                &mut self.t,
                CwndEvent::TlpRecovery {
                    is_app_limited: tlp_app,
                },
            ),
            7 => self.b.try_fast_path = false,
            _ => panic!("unknown trace operation"),
        }
        self.expected.push(snapshot(&self.b, &self.t, undo));
    }

    fn sample(&self, packets: u32, interval: u64, rtt: u32, flight: u32) -> RateSample {
        RateSample {
            delivery: Some(DeliveryRate {
                delivered: packets,
                interval_us: NonZeroU64::new(interval).unwrap(),
                prior_delivered: self.t.delivered,
            }),
            rtt_us: Some(rtt),
            newly_acked: packets,
            prior_in_flight: flight + packets,
            tx_in_flight: flight + packets,
            is_app_limited: self.t.is_app_limited(),
            ..RateSample::default()
        }
    }

    fn ack_sample(&mut self, sample: RateSample, elapsed: u64, flight: u32) {
        self.t.now += elapsed;
        self.t.delivered += sample.newly_acked as u64;
        self.t.flight = flight;
        if self.t.app_until != 0 && self.t.delivered > self.t.app_until {
            self.t.app_until = 0;
        }
        self.event(1, sample, None, 0, false);
    }

    fn ack(&mut self, packets: u32, elapsed: u64, rtt: u32, flight: u32) {
        let sample = self.sample(packets, elapsed, rtt, flight);
        self.ack_sample(sample, elapsed, flight);
    }

    fn state(&mut self, ca: CongestionState) {
        self.t.ca = ca;
        self.event(3, RateSample::default(), None, 0, false);
    }

    fn loss(&mut self, tx_in_flight: u32, lost: u32, count: u32, app: bool) {
        self.event(
            2,
            RateSample::default(),
            Some(LossSample {
                tx_in_flight,
                lost,
                packet_count: NonZeroU32::new(count).unwrap(),
                is_app_limited: app,
            }),
            0,
            false,
        );
    }

    fn undo(&mut self) {
        self.event(4, RateSample::default(), None, 0, false);
    }
    fn value(&self, field: &str) -> u64 {
        self.expected.last().unwrap()[FIELDS.iter().position(|&name| name == field).unwrap()]
    }

    fn establish(&mut self, packets: u32, rtt: u32) {
        for _ in 0..8 {
            self.ack(packets, rtt as u64, rtt, packets);
        }
        assert_eq!(self.value("mode"), 2, "{} must leave startup", self.name);
    }

    fn reach_up(&mut self, packets: u32, rtt: u32) {
        for _ in 0..100 {
            if self.value("mode") == 2 && self.value("cycle_idx") == 0 {
                return;
            }
            self.ack(packets, rtt as u64, rtt, packets);
        }
        panic!("{} did not enter a bandwidth probe", self.name);
    }

    fn compare(&self, oracle: &Oracle) {
        let mut child = Command::new(&oracle.binary)
            .env(
                "BBR_ORACLE_RANDOM",
                if self.t.random_state.is_some() {
                    "1"
                } else {
                    "0"
                },
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("starting compiled C BBRv3 oracle");
        let mut stdin = child.stdin.take().unwrap();
        let input = self.input.clone();
        let writer = std::thread::spawn(move || {
            stdin
                .write_all(input.as_bytes())
                .expect("writing oracle trace")
        });
        let output = child
            .wait_with_output()
            .expect("waiting for C BBRv3 oracle");
        writer.join().unwrap();
        assert!(
            output.status.success(),
            "{}: oracle failed: {}",
            self.name,
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).expect("oracle output is UTF-8");
        let rows: Vec<_> = text.lines().collect();
        assert_eq!(
            rows.len(),
            self.expected.len(),
            "{}: snapshot count",
            self.name
        );
        for (event, (line, expected)) in rows.iter().zip(&self.expected).enumerate() {
            let actual: Vec<u64> = line
                .split_whitespace()
                .map(|v| v.parse().expect("numeric snapshot"))
                .collect();
            assert_eq!(actual.len(), FIELDS.len(), "oracle snapshot width");
            for (field, (&rust, &c)) in FIELDS.iter().zip(expected.iter().zip(&actual)) {
                assert_eq!(
                    rust,
                    c,
                    "{} event {event}, field {field}; input: {}",
                    self.name,
                    self.input.lines().nth(event).unwrap()
                );
            }
        }
    }
}

struct Oracle {
    directory: PathBuf,
    binary: PathBuf,
}
impl Oracle {
    fn compile() -> Self {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/reference");
        let scratch = std::env::var_os("BBR_ORACLE_TEMP")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let directory = scratch.join(format!("bbr-oracle-{}", std::process::id()));
        fs::create_dir(&directory).expect("creating temporary oracle directory");
        let binary = directory.join(format!("oracle{}", std::env::consts::EXE_SUFFIX));
        let oracle = Self { directory, binary };
        let source = include_str!("../../tests/reference/tcp_bbr3.c");
        // Only kernel include directives, inet_diag reporting and registration
        // are excluded. The control functions on both sides remain verbatim.
        let diagnostics = source
            .find("static enum tcp_bbr_phase bbr3_get_phase")
            .unwrap();
        let state = source.find("static void bbr3_set_state").unwrap();
        let registration = source.find("static struct tcp_congestion_ops").unwrap();
        let control = format!("{}{}", &source[..diagnostics], &source[state..registration]);
        let algorithm: String = control
            .lines()
            .filter(|line| !line.starts_with("#include "))
            .map(|line| format!("{line}\n"))
            .collect();
        // The Linux x86-64 ABI uses a 64-bit unsigned long for two pacing-rate
        // declarations. Windows x64 uses LLP64. Match the oracle's Linux ABI.
        #[cfg(all(windows, target_pointer_width = "64"))]
        let algorithm = algorithm.replace("unsigned long ", "unsigned long long ");
        fs::write(oracle.directory.join("algorithm.inc"), algorithm).unwrap();
        let cc = std::env::var_os("CC").unwrap_or_else(|| "cc".into());
        let output = Command::new(cc)
            .arg("-std=gnu11")
            .arg("-O2")
            .arg("-I")
            .arg(&root)
            .arg("-I")
            .arg(&oracle.directory)
            .arg(root.join("oracle.c"))
            .arg("-o")
            .arg(&oracle.binary)
            .output()
            .expect("BBRv3 conformance requires a GNU C11-compatible C compiler (CC or cc)");
        assert!(
            output.status.success(),
            "compiling upstream BBRv3 oracle:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        oracle
    }
}
impl Drop for Oracle {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn pinned_upstream_differential_traces() {
    let oracle = Oracle::compile();
    startup_and_probe_cycles(&oracle);
    startup_loss_and_undo(&oracle);
    probe_loss_and_recovery(&oracle);
    probe_rtt_and_idle::<1_000_000>(&oracle);
    probe_rtt_and_idle::<1000>(&oracle);
    counters_and_first_rtt(&oracle);
    low_bdp_ack_aggregation_and_hooks(&oracle);
    fast_and_slow_paths(&oracle);
    randomized_probe_schedule(&oracle);
    long_idle_probe_clock(&oracle);
    finite_bound_regrowth(&oracle);
}

fn startup_and_probe_cycles(oracle: &Oracle) {
    let mut trace = Trace::<1_000_000>::new(
        "startup, bounded drain, repeated probes and capacity changes",
        TestTransport::default(),
    );
    trace.ack(20, 10_000, 10_000, 1000);
    trace.ack(20, 10_000, 10_000, 1000);
    trace.ack(20, 10_000, 10_000, 1000);
    assert_eq!(trace.value("mode"), 0);
    trace.ack(20, 10_000, 10_000, 1000);
    assert_eq!(trace.value("mode"), 1);
    assert_eq!(trace.value("pacing_gain"), 128);
    for _ in 0..3 {
        trace.ack(20, 10_000, 10_000, 1000);
    }
    assert_eq!(
        trace.value("mode"),
        2,
        "drain must end even when flight remains excessive"
    );
    trace.ack(20, 10_000, 10_000, 10);
    let mut plateaus = 0;
    let mut previous = trace.value("cycle_idx");
    for _ in 0..240 {
        trace.ack(20, 10_000, 10_000, 10);
        let phase = trace.value("cycle_idx");
        if previous == 0 && phase == 1 {
            plateaus += 1;
        }
        previous = phase;
    }
    assert!(
        plateaus >= 2,
        "repeated plateau-terminated probes must execute"
    );
    let original_bw = trace.value("bw_hi[0]").max(trace.value("bw_hi[1]"));
    for _ in 0..100 {
        trace.ack(40, 10_000, 10_000, 20);
    }
    assert!(trace.value("bw_hi[0]").max(trace.value("bw_hi[1]")) > original_bw);
    for _ in 0..240 {
        trace.ack(5, 10_000, 10_000, 5);
    }
    assert!(trace.value("bw_hi[0]").max(trace.value("bw_hi[1]")) < original_bw);
    trace.compare(oracle);

    let mut by_flight =
        Trace::<1_000_000>::new("drain ends by measured flight", TestTransport::default());
    for _ in 0..4 {
        by_flight.ack(20, 10_000, 10_000, 1000);
    }
    by_flight.ack(20, 10_000, 10_000, 0);
    assert_eq!(by_flight.value("mode"), 2);
    assert!(by_flight.value("drain_rounds") < 4);
    by_flight.compare(oracle);

    let mut queued = Trace::<1_000_000>::new(
        "queued departure drains the network before host flight",
        TestTransport::default(),
    );
    for _ in 0..4 {
        queued.ack(20, 10_000, 10_000, 1000);
    }
    assert_eq!(queued.value("mode"), 1);
    queued.t.departure = queued.t.now + 1_000_000;
    queued.ack(20, 10_000, 10_000, 1000);
    assert_eq!(
        queued.value("mode"),
        2,
        "EDT projection, not current host flight, ends drain"
    );
    assert_eq!(queued.value("drain_rounds"), 2);
    queued.compare(oracle);
}

fn startup_loss_and_undo(oracle: &Oracle) {
    for (app, during_probe_rtt) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut trace = Trace::<1_000_000>::new(
            "loss-based startup exit and spurious undo",
            TestTransport::default(),
        );
        trace.loss(100, 3, 1, app);
        let saved_cwnd = trace.value("prior_cwnd");
        trace.state(CongestionState::Recovery);
        let prior = trace.t.delivered;
        for _ in 0..6 {
            let mut rs = trace.sample(10, 10_000, 10_000, 1000);
            rs.delivery.as_mut().unwrap().prior_delivered = prior;
            rs.newly_lost = 1;
            rs.lost = 10;
            rs.is_app_limited = app;
            trace.ack_sample(rs, 1000, 1000);
        }
        assert_eq!(
            trace.value("mode"),
            0,
            "loss exit waits for a full loss round"
        );
        let mut rs = trace.sample(10, 10_000, 10_000, 1000);
        rs.newly_lost = 1;
        rs.lost = 100;
        rs.is_app_limited = app;
        trace.ack_sample(rs, 1000, 1000);
        assert_eq!(
            trace.value("mode"),
            1,
            "app-limited loss still exits startup"
        );
        assert_eq!(trace.value("undo_state"), 1);
        if during_probe_rtt {
            trace.t.now = 6_001_001;
            let mut rs = trace.sample(1, 10_000, 20_000, 0);
            rs.is_app_limited = true;
            rs.is_ack_delayed = true;
            trace.ack_sample(rs, 0, 0);
            assert_eq!(trace.value("mode"), 3);
        }
        trace.undo();
        assert_eq!(trace.value("mode"), if during_probe_rtt { 3 } else { 0 });
        assert_eq!(trace.value("full_bw_reached"), 0);
        if during_probe_rtt {
            trace.ack(1, 200_001, 9000, 0);
            assert_eq!(
                trace.value("mode"),
                0,
                "spurious startup loss restores startup after ProbeRTT"
            );
        }
        assert!(trace.value("cwnd") >= saved_cwnd);
        trace.state(CongestionState::Open);
        trace.event(2, RateSample::default(), None, 0, false);
        assert_eq!(
            trace.value("loss_round_delivered"),
            trace.t.delivered as u32 as u64
        );
        trace.compare(oracle);
    }
}

fn probe_loss_and_recovery(oracle: &Oracle) {
    let mut trace = Trace::<1_000_000>::new(
        "probe loss, first-loss snapshot, recovery and timeout",
        TestTransport::default(),
    );
    trace.establish(20, 10_000);
    trace.reach_up(20, 10_000);
    let good_hi = trace.value("inflight_hi");
    trace.loss(100, 10, 4, false);
    assert_eq!(trace.value("cycle_idx"), 1);
    assert_eq!(trace.value("undo_inflight_hi"), good_hi);
    let first_snapshot = trace.value("undo_inflight_hi");
    trace.loss(90, 12, 2, false);
    assert_eq!(trace.value("undo_inflight_hi"), first_snapshot);
    trace.state(CongestionState::Recovery);
    trace.ack(10, 10_000, 10_000, 10);
    trace.undo();
    assert_eq!(
        trace.value("cycle_idx"),
        3,
        "undo resumes safe refill rather than jumping directly up"
    );
    assert_eq!(trace.value("inflight_hi"), good_hi);
    trace.state(CongestionState::Open);
    trace.reach_up(20, 10_000);
    let before_tlp = trace.value("inflight_latest");
    let mut retransmit_ack = trace.sample(1, 10_000, 10_000, 10);
    retransmit_ack.is_acking_tlp_retransmission = true;
    trace.ack_sample(retransmit_ack, 10_000, 10);
    assert_eq!(
        trace.value("inflight_latest"),
        before_tlp,
        "TLP retransmission ACK preserves the delivered-flight filter"
    );
    trace.event(6, RateSample::default(), None, 0, false);
    assert_eq!(
        trace.value("cycle_idx"),
        1,
        "TLP loss ends a small-flight probe"
    );
    trace.state(CongestionState::Loss);
    trace.ack(1, 10_000, 10_000, 0);
    trace.state(CongestionState::Open);
    trace.ack(20, 10_000, 10_000, 10);
    trace.compare(oracle);

    let mut deferred = Trace::<1_000_000>::new(
        "spurious probe loss undone during ProbeRTT",
        TestTransport::default(),
    );
    deferred.establish(20, 10_000);
    deferred.reach_up(20, 10_000);
    deferred.loss(100, 10, 4, false);
    deferred.t.now = 6_001_001;
    let mut rs = deferred.sample(1, 10_000, 20_000, 0);
    rs.is_app_limited = true;
    rs.is_ack_delayed = true;
    deferred.ack_sample(rs, 0, 0);
    assert_eq!(deferred.value("mode"), 3);
    deferred.undo();
    assert_eq!(
        deferred.value("mode"),
        3,
        "undo does not interrupt a min-RTT probe"
    );
    deferred.ack(1, 200_001, 9000, 0);
    assert_eq!(deferred.value("mode"), 2);
    deferred.compare(oracle);
}

fn probe_rtt_and_idle<const HZ: u32>(oracle: &Oracle) {
    let mut trace = Trace::<HZ>::new(
        "ProbeRTT timer, round, sample marking, idle and undo",
        TestTransport::default(),
    );
    trace.establish(20, 10_000);
    trace.t.now = 6_001_001;
    let mut sample = trace.sample(20, 10_000, 20_000, 40);
    sample.is_ack_delayed = true;
    trace.ack_sample(sample, 0, 40);
    assert_eq!(trace.value("mode"), 3);
    assert_eq!(
        trace.value("probe_rtt_done_stamp"),
        0,
        "timer waits for low flight"
    );
    assert_eq!(
        trace.value("app_limited_until"),
        (trace.t.delivered + 40) as u32 as u64
    );
    let mut sample = trace.sample(1, 10_000, 9000, 0);
    sample.is_app_limited = true;
    trace.ack_sample(sample, 1000, 0);
    let done = trace.value("probe_rtt_done_stamp");
    assert_ne!(done, 0);
    // A loss snapshot and undo during ProbeRTT must not prematurely exit it.
    trace.loss(20, 2, 1, false);
    trace.state(CongestionState::Recovery);
    trace.undo();
    assert_eq!(trace.value("mode"), 3);
    let mut sample = trace.sample(1, 10_000, 9000, 0);
    sample.is_app_limited = true;
    let deadline_us = done * 1_000_000 / HZ as u64;
    trace.ack_sample(sample, deadline_us - trace.t.now, 0);
    assert_eq!(trace.value("mode"), 3, "strict deadline boundary");
    trace.ack(1, 2001, 9000, 0);
    assert_eq!(trace.value("mode"), 2);
    trace.state(CongestionState::Open);
    trace.t.app_until = trace.t.delivered + 20;
    trace.t.now += 6_000_000;
    trace.event(5, RateSample::default(), None, 0, false);
    let mut sample = trace.sample(1, 10_000, 12_000, 0);
    sample.is_app_limited = true;
    trace.ack_sample(sample, 0, 0);
    assert_ne!(
        trace.value("mode"),
        3,
        "idle restart avoids unnecessary ProbeRTT"
    );
    trace.compare(oracle);

    let mut round = Trace::<HZ>::new(
        "ProbeRTT requires both timer and a delivered round",
        TestTransport::default(),
    );
    round.t.now += 5_000_000 + 1_000_000_u64.div_ceil(HZ as u64);
    let mut sample = round.sample(1, 10_000, 20_000, 0);
    sample.is_ack_delayed = true;
    round.ack_sample(sample, 0, 0);
    assert_eq!(round.value("mode"), 3);
    round.ack_sample(RateSample::default(), 201_000, 0);
    assert_eq!(
        round.value("mode"),
        3,
        "elapsed time without a delivered round is insufficient"
    );
    assert_eq!(round.value("probe_rtt_round_done"), 0);
    round.ack(1, 1000, 9000, 0);
    assert_eq!(
        round.value("mode"),
        0,
        "unfinished startup resumes after the timed round"
    );
    round.compare(oracle);
}

fn counters_and_first_rtt(oracle: &Oracle) {
    let transport = TestTransport::<1_000_000> {
        now: u32::MAX as u64 - 50_000,
        delivered: u32::MAX as u64 - 30,
        srtt: None,
        min_rtt: None,
        ..Default::default()
    };
    let mut trace = Trace::new("counter/timer wrap and first RTT", transport);
    let initial_pacing = trace.t.pacing;
    trace.ack_sample(
        RateSample {
            newly_acked: 1,
            ..RateSample::default()
        },
        1,
        0,
    );
    trace.t.srtt = Some(20_000);
    trace.ack(20, 20_000, 20_000, 10);
    assert!(
        trace.t.pacing < initial_pacing,
        "first RTT replaces nominal RTT pacing"
    );
    for _ in 0..80 {
        trace.ack(20, 20_000, 20_000, 10);
    }
    assert!(trace.t.delivered > u32::MAX as u64);
    assert!(trace.t.now > u32::MAX as u64);
    assert_eq!(
        trace.value("next_rtt_delivered"),
        trace.t.delivered as u32 as u64
    );
    trace.compare(oracle);

    let transport = TestTransport::<1_000_000> {
        delivered: u32::MAX as u64 - 1,
        ..Default::default()
    };
    let mut boundary = Trace::new(
        "ProbeRTT app-limited marker at zero low32 boundary",
        transport,
    );
    boundary.t.now += 5_000_001;
    let mut rs = boundary.sample(1, 10_000, 20_000, 1);
    rs.is_ack_delayed = true;
    boundary.ack_sample(rs, 0, 1);
    assert_eq!(boundary.value("mode"), 3);
    assert_eq!(
        boundary.value("app_limited_until"),
        1,
        "zero wrapped marker must remain app-limited"
    );
    boundary.ack(1, 200_001, 9000, 0);
    boundary.compare(oracle);

    let transport = TestTransport::<1_000_000> {
        srtt: Some(100),
        min_rtt: Some(100),
        ..Default::default()
    };
    let mut trace = Trace::new("high-rate arithmetic and pacing cap", transport);
    for _ in 0..6 {
        trace.ack(100_000, 1000, 100, 10_000);
    }
    assert!(trace.t.pacing > u32::MAX as u64);
    trace.t.max_pacing = 8_000_000_000;
    trace.ack(100_000, 1000, 100, 10_000);
    assert!(trace.t.pacing <= trace.t.max_pacing);
    trace.compare(oracle);
}

fn low_bdp_ack_aggregation_and_hooks(oracle: &Oracle) {
    for rtt in [0, 1, 100, 512, 2000, 10_000] {
        let transport = TestTransport::<1_000_000> {
            srtt: Some(rtt),
            min_rtt: Some(rtt),
            quantum_min: 4,
            ..Default::default()
        };
        let mut trace = Trace::new(
            "low BDP, fast RTT, offload, departure and ACK aggregation",
            transport,
        );
        trace.establish(1, rtt.max(1));
        for _ in 0..80 {
            trace.ack(1, 1000, rtt, 1);
        }
        for _ in 0..4 {
            let mut rs = trace.sample(10, 10_000, rtt, 5);
            rs.newly_acked = 10;
            rs.is_ack_delayed = true;
            trace.ack_sample(rs, 1, 5);
        }
        assert!(
            trace
                .value("extra_acked[0]")
                .max(trace.value("extra_acked[1]"))
                >= 10
        );
        trace.t.departure = trace.t.now + 20_000;
        trace.ack(1, 1000, rtt, 100);
        trace.t.clamp = 7;
        trace.ack(1, 1000, rtt, 1);
        assert!(trace.t.cwnd <= 7);
        trace.compare(oracle);
    }
}

fn fast_and_slow_paths(oracle: &Oracle) {
    let mut fast = Trace::<1_000_000>::new("app-limited fast path", TestTransport::default());
    let mut slow = Trace::<1_000_000>::new(
        "forced slow path with identical samples",
        TestTransport::default(),
    );
    fast.establish(20, 10_000);
    slow.establish(20, 10_000);
    assert_eq!(
        fast.value("try_fast_path"),
        1,
        "steady-state target enables the optimized path"
    );
    for i in 0..40 {
        let rtt = if i == 20 { 9000 } else { 10_000 };
        let mut rs = fast.sample(1, 10_000, rtt, 10);
        rs.is_app_limited = true;
        fast.ack_sample(rs, 1000, 10);
        slow.event(7, RateSample::default(), None, 0, false);
        slow.ack_sample(rs, 1000, 10);
    }
    // Aggregation compensation can differ between paths; each follows its own upstream decisions.
    fast.compare(oracle);
    slow.compare(oracle);
}

fn randomized_probe_schedule(oracle: &Oracle) {
    let transport = TestTransport::<1_000_000> {
        random_state: Some(0),
        ..Default::default()
    };
    let mut trace = Trace::new(
        "nonzero randomized probe timing and capacity changes",
        transport,
    );
    for step in 0..600 {
        let packets = match step {
            0..200 => 20,
            200..400 => 40,
            _ => 5,
        };
        trace.ack(packets, 10_000, 10_000, packets);
    }
    trace.compare(oracle);
}

fn long_idle_probe_clock(oracle: &Oracle) {
    let mut trace = Trace::<1000>::new(
        "long idle at a wrapped phase-clock boundary",
        TestTransport::default(),
    );
    trace.establish(20, 10_000);
    trace.ack(20, 10_000, 10_000, 0);
    assert_eq!(
        trace.value("cycle_idx"),
        2,
        "the idle flow starts in cruise"
    );
    trace.t.now = trace.b.cycle_mstamp + u64::from(trace.b.probe_wait_us) + (1_u64 << 32);
    trace.t.app_until = trace.t.delivered + 1;
    trace.event(5, RateSample::default(), None, 0, false);
    trace.event(
        1,
        RateSample {
            is_app_limited: true,
            ..RateSample::default()
        },
        None,
        0,
        false,
    );
    trace.compare(oracle);
}

fn finite_bound_regrowth(oracle: &Oracle) {
    let mut trace = Trace::<1_000_000>::new(
        "finite flight bound regrows only with send-side window pressure",
        TestTransport::default(),
    );
    trace.establish(20, 10_000);
    trace.reach_up(20, 10_000);
    trace.loss(100, 10, 4, false);
    assert_ne!(trace.value("inflight_hi"), u32::MAX as u64);
    trace.state(CongestionState::Recovery);
    trace.ack(20, 10_000, 10_000, 20);
    trace.state(CongestionState::Open);
    trace.t.limited = false;
    trace.reach_up(50, 10_000);
    // A safe re-probe first validates the previous loss bound, then permits growth.
    trace.ack(50, 10_000, 10_000, 50);
    trace.reach_up(50, 10_000);
    assert_eq!(trace.value("prev_probe_too_high"), 0);
    let bound = trace.value("inflight_hi");
    for _ in 0..2 {
        trace.ack(50, 10_000, 10_000, 50);
        assert_eq!(trace.value("inflight_hi"), bound);
    }
    trace.t.limited = true;
    for _ in 0..2 {
        trace.ack(50, 10_000, 10_000, 50);
    }
    assert!(
        trace.value("inflight_hi") > bound,
        "probing must recover a finite bound"
    );
    trace.compare(oracle);
}
