//! Run an always-backlogged datagram sender through an in-memory path.
//!
//! Start with `basic` for a short ACK-trace replay and the controller's adapter contract.
//! This example also implements packet accounting, pacing, ACK sampling, loss timers, and recovery.
//!
//! Run a ten-second simulation with 1% receiver loss, 20 ms one-way delay, and a 100 Mbps link:
//! `cargo run -p bbr --release --example mem_transport -- 1 20 100 --duration-secs 10`
//!
//! Arguments are `<loss-%> <latency-ms> <rate-Mbps> [--duration-secs <seconds>]`.
//! Without a duration, the simulation runs until interrupted. A rate of zero disables serialization
//! delay.
//!
//! The path preserves packet order. It drops packets at the receiver and when its pending queue
//! fills. The queue holds at most 5,000 packets, including packets awaiting propagation.
//! ACKs use a direct channel with no simulated reverse path. Lost datagrams are not retransmitted.
//! Threads and wall-clock scheduling affect the results. This is not a real-network throughput
//! benchmark.
//!
//! `main` connects three threads: the sender, the router, and the receiver.
//! `MemTransport` supplies the controller adapter and implements sender accounting.
//! `AckBatch` implements receiver ACK timing. `router_task` implements the forward path.

use std::{
    collections::{BTreeMap, VecDeque},
    num::{NonZeroU32, NonZeroU64},
    thread,
    time::{Duration, Instant},
};

use bbr::v3::{Bbr, CongestionState, CwndEvent, DeliveryRate, LossSample, RateSample, Transport};
use kanal::{ReceiveErrorTimeout, Receiver, Sender, unbounded};
use rand::{prelude::*, rng};

// Controller windows and delivery counters use packets. MSS is the packet size in bytes.
const MSS: u32 = 1500;
// Send an ACK after 32 packets or two milliseconds, whichever occurs first.
const ACK_EVERY: u32 = 32;
const ACK_DELAY: Duration = Duration::from_millis(2);
const RTT_WINDOW_US: u64 = 10_000_000;

#[derive(Debug)]
struct Packet {
    seq: u64,
}

/// The ordered link makes gaps below the highest received sequence definitive losses.
struct AckPacket {
    ack_seq: u64,
    missing: Vec<u64>,
    is_delayed: bool,
}

/// Send-time state retained until a packet is acknowledged or declared lost.
/// Delivery sampling compares these counters and timestamps with the ACK-time state.
#[derive(Clone, Copy)]
struct SentPacket {
    sent_us: u64,
    first_sent_us: u64,
    delivered_us: u64,
    delivered: u64,
    tx_in_flight: u32,
    cumulative_lost: u32,
    is_app_limited: bool,
}

impl SentPacket {
    fn delivery_rate(self, now_us: u64, delivered: u64) -> Option<DeliveryRate> {
        let send_elapsed = self.sent_us.checked_sub(self.first_sent_us)?;
        let ack_elapsed = now_us.checked_sub(self.delivered_us)?;
        Some(DeliveryRate {
            delivered: u32::try_from(delivered.checked_sub(self.delivered)?).ok()?,
            interval_us: NonZeroU64::new(send_elapsed.max(ack_elapsed))?,
            prior_delivered: self.delivered,
        })
    }
}

/// An always-backlogged, packet-counted datagram sender. Lost datagrams are retired,
/// not retransmitted; this demonstrates congestion control, not reliable delivery.
struct MemTransport {
    start: Instant,
    now_us: u64,
    tx_data: Sender<Packet>,
    rx_ack: Receiver<AckPacket>,
    seq: u64,
    delivered: u64,
    delivered_us: u64,
    first_sent_us: u64,
    in_flight: u32,
    cwnd: u32,
    // Why the preceding send pass stopped. ACKs retain this evidence even after freeing the
    // window.
    cwnd_limited: bool,
    pacing_rate: u64,
    sent: BTreeMap<u64, SentPacket>,
    // None precedes the first RTT observation. Some(0) is a valid rounded RTT.
    srtt_us: Option<u32>,
    // A monotonic deque: RTTs increase from front to back. The front is the window minimum.
    rtt_minima: VecDeque<(u64, u32)>,
    last_token_update_us: u64,
    tokens_available: f64,
    congestion_state: CongestionState,
    prior_cwnd: u32,
    cumulative_lost: u32,
    recovery_end_seq: u64,
    app_limited_until: Option<u64>,
    minimum_loss_timeout_us: u64,
}

impl MemTransport {
    fn new(
        tx_data: Sender<Packet>,
        rx_ack: Receiver<AckPacket>,
        minimum_loss_timeout_us: u64,
    ) -> Self {
        Self {
            start: Instant::now(),
            now_us: 0,
            tx_data,
            rx_ack,
            seq: 0,
            delivered: 0,
            delivered_us: 0,
            first_sent_us: 0,
            in_flight: 0,
            cwnd: 10,
            cwnd_limited: false,
            pacing_rate: 0,
            sent: BTreeMap::new(),
            srtt_us: None,
            rtt_minima: VecDeque::new(),
            last_token_update_us: 0,
            tokens_available: f64::from(MSS),
            congestion_state: CongestionState::Open,
            prior_cwnd: 0,
            cumulative_lost: 0,
            recovery_end_seq: 0,
            app_limited_until: None,
            minimum_loss_timeout_us,
        }
    }

    /// Accrue byte credit at the current pacing rate, with a ten-packet burst limit.
    fn update_tokens(&mut self, now: u64) {
        let elapsed = now.saturating_sub(self.last_token_update_us);
        self.tokens_available = (self.tokens_available
            + self.pacing_rate as f64 * elapsed as f64 / 1_000_000.0)
            .min(f64::from(MSS) * 10.0);
        self.last_token_update_us = now;
    }

    /// Send only when both the congestion window and the pacing credit permit one packet.
    fn maybe_send(&mut self, bbr: &mut Bbr) -> bool {
        if self.in_flight >= self.cwnd {
            self.cwnd_limited = true;
            return false;
        }
        self.cwnd_limited = false;
        let now = self.start.elapsed().as_micros() as u64;
        self.now_us = now;
        self.update_tokens(now);
        if self.tokens_available < f64::from(MSS) {
            return false;
        }
        if self.in_flight == 0 {
            bbr.cwnd_event(self, CwndEvent::TxStart);
            self.first_sent_us = now;
            self.delivered_us = now;
        }
        if self.tx_data.send(Packet { seq: self.seq }).is_err() {
            return false;
        }
        self.in_flight += 1;
        self.sent.insert(
            self.seq,
            SentPacket {
                sent_us: now,
                first_sent_us: self.first_sent_us,
                delivered_us: self.delivered_us,
                delivered: self.delivered,
                tx_in_flight: self.in_flight,
                cumulative_lost: self.cumulative_lost,
                is_app_limited: self.is_app_limited(),
            },
        );
        self.seq += 1;
        self.tokens_available -= f64::from(MSS);
        true
    }

    fn process_acks(&mut self, bbr: &mut Bbr) -> bool {
        let mut any = false;
        while let Ok(Some(ack)) = self.rx_ack.try_recv() {
            any = true;
            self.handle_ack(bbr, ack);
        }
        any
    }

    /// Notify BBR before publishing a new recovery state to later ACK updates.
    fn change_state(&mut self, bbr: &mut Bbr, state: CongestionState) {
        if self.congestion_state != state {
            bbr.set_state(self, state);
            self.congestion_state = state;
        }
    }

    fn note_loss(&mut self, bbr: &mut Bbr, packet: SentPacket) {
        if self.congestion_state == CongestionState::Open && self.prior_cwnd == 0 {
            self.prior_cwnd = self.cwnd;
            self.recovery_end_seq = self.seq;
        }
        self.cumulative_lost = self.cumulative_lost.wrapping_add(1);
        let sample = LossSample {
            tx_in_flight: packet.tx_in_flight,
            lost: self.cumulative_lost.wrapping_sub(packet.cumulative_lost),
            packet_count: NonZeroU32::new(1).unwrap(),
            is_app_limited: packet.is_app_limited,
        };
        bbr.on_packet_lost(self, Some(sample));
    }

    fn begin_recovery(&mut self, bbr: &mut Bbr, state: CongestionState) {
        // A timeout escalates Recovery to Loss; an ACK must not downgrade Loss.
        if self.congestion_state != CongestionState::Loss || state == CongestionState::Loss {
            self.change_state(bbr, state);
        }
    }

    fn finish_recovery(&mut self, bbr: &mut Bbr) {
        if self.congestion_state != CongestionState::Open
            && self
                .sent
                .first_key_value()
                .is_none_or(|(&seq, _)| seq >= self.recovery_end_seq)
        {
            self.change_state(bbr, CongestionState::Open);
            self.prior_cwnd = 0;
        }
    }

    /// Smooth RTT with a 7/8 weight on the old value and retain a ten-second raw minimum.
    fn observe_rtt(&mut self, now: u64, rtt: u32) {
        self.srtt_us = Some(self.srtt_us.map_or(rtt, |srtt| {
            ((u64::from(srtt) * 7 + u64::from(rtt)) / 8) as u32
        }));
        while self.rtt_minima.back().is_some_and(|&(_, old)| old >= rtt) {
            self.rtt_minima.pop_back();
        }
        self.rtt_minima.push_back((now, rtt));
        while self
            .rtt_minima
            .front()
            .is_some_and(|&(at, _)| now - at > RTT_WINDOW_US)
        {
            self.rtt_minima.pop_front();
        }
    }

    /// Retire acknowledged and missing packets before passing their measurements to BBR.
    fn handle_ack(&mut self, bbr: &mut Bbr, ack: AckPacket) {
        let now = self.start.elapsed().as_micros() as u64;
        self.now_us = now;
        let prior_in_flight = self.in_flight;
        let mut newly_acked = 0;
        let mut newly_lost = 0;
        let mut sample: Option<SentPacket> = None;
        while self
            .sent
            .first_key_value()
            .is_some_and(|(&seq, _)| seq <= ack.ack_seq)
        {
            let (seq, packet) = self.sent.pop_first().unwrap();
            self.in_flight -= 1;
            if ack.missing.binary_search(&seq).is_ok() {
                self.note_loss(bbr, packet);
                newly_lost += 1;
            } else {
                newly_acked += 1;
                // Prefer the newest delivery snapshot, then the latest transmission.
                if sample.is_none_or(|old| {
                    (packet.delivered, packet.sent_us) >= (old.delivered, old.sent_us)
                }) {
                    sample = Some(packet);
                }
            }
        }
        if newly_acked == 0 && newly_lost == 0 {
            return; // An ACK for datagrams already retired by the timeout.
        }
        if newly_lost != 0 {
            self.begin_recovery(bbr, CongestionState::Recovery);
        }
        self.delivered += u64::from(newly_acked);
        if self
            .app_limited_until
            .is_some_and(|end| self.delivered > end)
        {
            self.app_limited_until = None;
        }
        let mut rate_sample = RateSample {
            newly_acked,
            newly_lost,
            prior_in_flight,
            is_ack_delayed: ack.is_delayed,
            ..RateSample::default()
        };
        if let Some(packet) = sample {
            let rtt = now.saturating_sub(packet.sent_us).min(u64::from(u32::MAX)) as u32;
            self.observe_rtt(now, rtt);
            rate_sample.delivery = packet
                .delivery_rate(now, self.delivered)
                .filter(|rate| rate.interval_us.get() >= u64::from(self.min_rtt_us().unwrap_or(0)));
            rate_sample.rtt_us = Some(rtt);
            rate_sample.tx_in_flight = packet.tx_in_flight;
            rate_sample.lost = self.cumulative_lost.wrapping_sub(packet.cumulative_lost);
            rate_sample.is_app_limited = packet.is_app_limited;
            self.first_sent_us = packet.sent_us;
            self.delivered_us = now;
        }
        bbr.update(self, &rate_sample);
        // Retiring losses resolves the recovery flight without retransmissions.
        self.finish_recovery(bbr);
    }

    /// A timer is also necessary when every datagram in the flight is dropped:
    /// there is then no later packet from which the receiver can report a gap.
    fn expire_losses(&mut self, bbr: &mut Bbr) -> bool {
        let now = self.start.elapsed().as_micros() as u64;
        self.now_us = now;
        let timeout = self.srtt_us.map_or(self.minimum_loss_timeout_us, |srtt| {
            (u64::from(srtt) * 4 + ACK_DELAY.as_micros() as u64).max(self.minimum_loss_timeout_us)
        });
        let prior_in_flight = self.in_flight;
        let mut newly_lost = 0;
        while self
            .sent
            .first_key_value()
            .is_some_and(|(_, packet)| now.saturating_sub(packet.sent_us) >= timeout)
        {
            let (_, packet) = self.sent.pop_first().unwrap();
            self.in_flight -= 1;
            self.note_loss(bbr, packet);
            newly_lost += 1;
        }
        if newly_lost == 0 {
            return false;
        }
        self.begin_recovery(bbr, CongestionState::Loss);
        bbr.update(
            self,
            &RateSample {
                newly_lost,
                prior_in_flight,
                ..RateSample::default()
            },
        );
        self.finish_recovery(bbr);
        true
    }
}

// Controller adapter. Timestamp getters use the cached time of the current sender event.
impl Transport for MemTransport {
    fn now_us(&self) -> u64 {
        self.now_us
    }
    fn delivered(&self) -> u64 {
        self.delivered
    }
    fn packets_in_flight(&self) -> u32 {
        self.in_flight
    }
    fn cwnd(&self) -> u32 {
        self.cwnd
    }
    fn set_cwnd(&mut self, cwnd: u32) {
        self.cwnd = cwnd;
    }
    fn mss(&self) -> u32 {
        MSS
    }
    fn pacing_rate(&self) -> u64 {
        self.pacing_rate
    }
    fn set_pacing_rate(&mut self, pacing_rate: u64) {
        // Accrue credit at the old rate; retain it rather than granting a packet
        // every time an ACK causes the controller to update its pacing rate.
        self.update_tokens(self.now_us());
        self.pacing_rate = pacing_rate;
    }
    fn max_pacing_rate(&self) -> u64 {
        u64::MAX
    }
    fn is_cwnd_limited(&self) -> bool {
        self.cwnd_limited
    }
    fn random_below(&mut self, max: u32) -> u32 {
        if max == 0 {
            0
        } else {
            rng().random_range(0..max)
        }
    }
    fn srtt_us(&self) -> Option<u32> {
        self.srtt_us
    }
    fn min_rtt_us(&self) -> Option<u32> {
        let now = self.now_us();
        self.rtt_minima
            .iter()
            .find(|&&(at, _)| now - at <= RTT_WINDOW_US)
            .map(|&(_, rtt)| rtt)
    }
    fn congestion_state(&self) -> CongestionState {
        self.congestion_state
    }
    fn prior_cwnd(&self) -> u32 {
        self.prior_cwnd
    }
    fn is_app_limited(&self) -> bool {
        self.app_limited_until.is_some()
    }
    fn mark_app_limited_until(&mut self, delivered: u64) {
        self.app_limited_until = Some(delivered);
    }
}

/// The deadline begins with the first packet of a batch, not the previous ACK.
/// In particular, a ten-packet initial window cannot wait for ACK_EVERY packets.
#[derive(Default)]
struct AckBatch {
    highest_seq: Option<u64>,
    missing: Vec<u64>,
    count: u32,
    deadline: Option<Instant>,
}

impl AckBatch {
    fn receive(&mut self, seq: u64, now: Instant) {
        let next = self.highest_seq.map_or(0, |last| last + 1);
        self.missing.extend(next..seq);
        self.highest_seq = Some(seq);
        self.count += 1;
        self.deadline.get_or_insert(now + ACK_DELAY);
    }

    fn ready(&self, now: Instant) -> bool {
        self.count >= ACK_EVERY || self.deadline.is_some_and(|deadline| now >= deadline)
    }

    fn take(&mut self) -> AckPacket {
        let ack = AckPacket {
            ack_seq: self.highest_seq.unwrap(),
            missing: std::mem::take(&mut self.missing),
            // Every ACK is delayed by either batching or the receiver's timer.
            is_delayed: true,
        };
        self.count = 0;
        self.deadline = None;
        ack
    }
}

// Receiver and forward path. Channel messages carry sequence numbers, not packet payloads.
fn pin_to_core(index: usize) {
    if let Some(core) = core_affinity::get_core_ids().and_then(|ids| ids.get(index).copied()) {
        core_affinity::set_for_current(core);
    }
}

fn receiver_task(loss_pct: f64, rx: Receiver<Packet>, tx: Sender<AckPacket>, end: Option<Instant>) {
    pin_to_core(2);
    let mut batch = AckBatch::default();
    let mut rng = rng();
    loop {
        let now = Instant::now();
        if end.is_some_and(|end| now >= end) {
            break;
        }
        if batch.ready(now) && tx.send(batch.take()).is_err() {
            break;
        }
        let deadline = match (batch.deadline, end) {
            (Some(ack), Some(end)) => Some(ack.min(end)),
            (ack, end) => ack.or(end),
        };
        let packet = if let Some(deadline) = deadline {
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(packet) => packet,
                Err(ReceiveErrorTimeout::Timeout) => continue,
                Err(_) => break,
            }
        } else {
            match rx.recv() {
                Ok(packet) => packet,
                Err(_) => break,
            }
        };
        if !rng.random_bool(loss_pct / 100.0) {
            batch.receive(packet.seq, Instant::now());
        }
    }
}

fn packet_service_ns(rate_mbps: f64) -> u64 {
    if rate_mbps == 0.0 {
        0
    } else {
        (f64::from(MSS) * 8.0 * 1000.0 / rate_mbps).ceil().max(1.0) as u64
    }
}

/// Fixed one-way propagation, serialized packet service, and a finite drop-tail
/// queue. ACKs travel over the direct channel with no reverse-link simulation.
fn router_task(
    latency_us: u64,
    rate_mbps: f64,
    rx: Receiver<Packet>,
    tx: Sender<Packet>,
    end: Option<Instant>,
) {
    pin_to_core(1);
    let start = Instant::now();
    let mut pending: VecDeque<(Packet, u64)> = VecDeque::new();
    let interval_ns = packet_service_ns(rate_mbps);
    let mut next_send_ns = 0;
    let mut received_closed = false;
    let mut delivered = 0u64;
    let mut last_report = Instant::now();
    loop {
        if end.is_some_and(|end| Instant::now() >= end) {
            break;
        }
        let now = start.elapsed().as_nanos() as u64;
        while pending.front().is_some_and(|&(_, due)| due <= now) {
            let (packet, _) = pending.pop_front().unwrap();
            if tx.send(packet).is_err() {
                return;
            }
            delivered += 1;
        }
        // Include packets awaiting propagation in the finite pending-packet budget.
        const QUEUE_LIMIT: usize = 5000;
        match rx.try_recv() {
            Ok(Some(packet)) => {
                if pending.len() < QUEUE_LIMIT {
                    let depart = next_send_ns.max(now).saturating_add(interval_ns);
                    let due = depart.saturating_add(latency_us.saturating_mul(1000));
                    pending.push_back((packet, due));
                    next_send_ns = depart;
                }
            }
            Ok(None) => thread::yield_now(),
            Err(_) => received_closed = true,
        }
        if received_closed && pending.is_empty() {
            break;
        }
        if last_report.elapsed() >= Duration::from_secs(1) {
            println!(
                "router: {:.2} kpps (queue={})",
                delivered as f64 / last_report.elapsed().as_secs_f64() / 1000.0,
                pending.len()
            );
            delivered = 0;
            last_report = Instant::now();
        }
    }
}

// CLI setup, event loop, and once-per-second reports.
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 && !(args.len() == 6 && args[4] == "--duration-secs") {
        eprintln!(
            "Usage: {} <loss-%> <latency-ms> <rate-Mbps> [--duration-secs <seconds>]\n\
             rate-Mbps=0 disables link rate limiting; latency is one-way; losses are not retransmitted.",
            args.first().map_or("mem_transport", String::as_str)
        );
        std::process::exit(1);
    }
    let loss_pct: f64 = args[1].parse().expect("loss-% must be a number");
    assert!(
        loss_pct.is_finite() && (0.0..=100.0).contains(&loss_pct),
        "loss-% must be in 0..=100"
    );
    let latency_ms: u64 = args[2].parse().expect("latency-ms must be an integer");
    let latency_us = latency_ms
        .checked_mul(1000)
        .expect("latency-ms is too large");
    let rate_mbps: f64 = args[3].parse().expect("rate-Mbps must be a number");
    assert!(
        rate_mbps.is_finite() && rate_mbps >= 0.0,
        "rate-Mbps must be finite and nonnegative"
    );
    let end = if args.len() == 6 {
        let secs: u64 = args[5]
            .parse()
            .expect("duration-secs must be a positive integer");
        assert!(secs > 0, "duration-secs must be positive");
        Some(
            Instant::now()
                .checked_add(Duration::from_secs(secs))
                .expect("duration-secs is too large"),
        )
    } else {
        None
    };

    let (tx_data, rx_data) = unbounded();
    let (tx_router, rx_router) = unbounded();
    let (tx_ack, rx_ack) = unbounded();
    let router = thread::spawn(move || router_task(latency_us, rate_mbps, rx_data, tx_router, end));
    let receiver = thread::spawn(move || receiver_task(loss_pct, rx_router, tx_ack, end));
    pin_to_core(0);
    // The simulated path's known propagation and serialization cannot be loss.
    // Leave a one-second allowance for scheduling and delayed ACKs.
    let minimum_loss_timeout_us = latency_us
        .saturating_add(packet_service_ns(rate_mbps).div_ceil(1000))
        .saturating_add(1_000_000);
    let mut transport = MemTransport::new(tx_data, rx_ack, minimum_loss_timeout_us);
    let mut bbr = Bbr::new();
    bbr.init(&mut transport);
    let mut last_report = Instant::now();
    let mut last_delivered = 0;
    loop {
        if end.is_some_and(|end| Instant::now() >= end) {
            break;
        }
        let mut active = transport.process_acks(&mut bbr);
        active |= transport.expire_losses(&mut bbr);
        while transport.maybe_send(&mut bbr) {
            active = true;
        }
        if !active {
            thread::yield_now();
        }
        if last_report.elapsed() >= Duration::from_secs(1) {
            let throughput = (transport.delivered - last_delivered) as f64 * f64::from(MSS) * 8.0
                / 1_000_000.0
                / last_report.elapsed().as_secs_f64();
            println!(
                "stats: cwnd={} inflight={} delivered={} lost={} pacing={:.2} Mbps srtt={:?} min_rtt={:?} throughput={:.2} Mbps",
                transport.cwnd,
                transport.in_flight,
                transport.delivered,
                transport.cumulative_lost,
                transport.pacing_rate as f64 * 8.0 / 1_000_000.0,
                transport
                    .srtt_us
                    .map(|rtt| Duration::from_micros(u64::from(rtt))),
                transport
                    .min_rtt_us()
                    .map(|rtt| Duration::from_micros(u64::from(rtt))),
                throughput,
            );
            last_delivered = transport.delivered;
            last_report = Instant::now();
        }
    }
    println!(
        "finished: delivered={} lost={} inflight={}",
        transport.delivered, transport.cumulative_lost, transport.in_flight
    );
    drop(transport);
    router.join().expect("router thread panicked");
    receiver.join().expect("receiver thread panicked");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_ack_batch_expires_without_another_packet() {
        let now = Instant::now();
        let mut batch = AckBatch::default();
        for seq in 0..10 {
            batch.receive(seq, now);
        }
        assert!(!batch.ready(now + ACK_DELAY - Duration::from_micros(1)));
        assert!(batch.ready(now + ACK_DELAY));
        assert_eq!(batch.take().ack_seq, 9);
        assert!(!batch.ready(now + ACK_DELAY));
        batch.receive(11, now + ACK_DELAY);
        let ack = batch.take();
        assert_eq!(ack.missing, [10]);
        assert_eq!(ack.ack_seq, 11);
    }

    #[test]
    fn delivery_interval_covers_both_send_and_ack_phases() {
        let mut packet = SentPacket {
            sent_us: 500,
            first_sent_us: 100,
            delivered_us: 400,
            delivered: 20,
            tx_in_flight: 10,
            cumulative_lost: 0,
            is_app_limited: false,
        };
        let rate = packet.delivery_rate(600, 30).unwrap();
        assert_eq!(rate.interval_us.get(), 400);
        assert_eq!(rate.delivered, 10);
        assert_eq!(rate.prior_delivered, 20);
        packet.delivered_us = 50;
        assert_eq!(
            packet.delivery_rate(600, 30).unwrap().interval_us.get(),
            550
        );
        packet.first_sent_us = packet.sent_us;
        packet.delivered_us = 600;
        assert!(packet.delivery_rate(600, 30).is_none());
        assert!(packet.delivery_rate(600, 19).is_none());
    }

    #[test]
    fn send_limit_evidence_survives_ack_accounting_and_clears_when_pacer_blocks() {
        let (tx_data, _rx_data) = unbounded();
        let (tx_ack, rx_ack) = unbounded();
        let mut transport = MemTransport::new(tx_data, rx_ack, 1_000_000);
        let mut bbr = Bbr::new();
        bbr.init(&mut transport);
        assert_eq!(transport.in_flight, 0);
        assert_eq!(transport.seq, 0);
        assert!(transport.sent.is_empty());
        assert!(!transport.is_cwnd_limited());

        // Fixed credit and a zero rate make both send limits independent of wall-clock timing.
        transport.cwnd = 2;
        transport.pacing_rate = 0;
        transport.tokens_available = f64::from(MSS) * 2.0;
        assert!(transport.maybe_send(&mut bbr));
        assert!(transport.maybe_send(&mut bbr));
        assert!(!transport.maybe_send(&mut bbr));
        assert!(transport.is_cwnd_limited());
        assert_eq!(transport.sent[&0].tx_in_flight, 1);
        assert_eq!(transport.sent[&1].tx_in_flight, 2);
        assert_eq!(transport.sent[&1].cumulative_lost, 0);

        // Both ACK callbacks must see the send-side limit, not the shrinking post-ACK flight.
        for ack_seq in 0..2 {
            tx_ack
                .send(AckPacket {
                    ack_seq,
                    missing: Vec::new(),
                    is_delayed: false,
                })
                .unwrap();
        }
        assert!(transport.process_acks(&mut bbr));
        assert_eq!(transport.in_flight, 0);
        assert_eq!(transport.delivered, 2);
        assert!(transport.is_cwnd_limited());

        // A new pass with window space but no pacing credit must replace that evidence.
        transport.pacing_rate = 0;
        transport.tokens_available = 0.0;
        assert!(!transport.maybe_send(&mut bbr));
        assert!(!transport.is_cwnd_limited());
    }
}
