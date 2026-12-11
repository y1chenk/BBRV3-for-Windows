//! Google `BBRv3` transport adapter and ACK-accounting reference model.
//!
//! The active sender gets packet-timed samples from the TCP scoreboard in
//! vendor/tcpip. The independent byte-oriented sampler exercises invariants
//! for cumulative acknowledgements, SACK and retransmission in unit tests.

use bbr::v3::{Bbr, CongestionState, CwndEvent, LossSample, ModelSnapshot, RateSample, Transport};
use std::num::NonZeroU32;
mod transport;
pub use transport::WanController;

/// Quantities from the TCP send scoreboard after processing an event. Packet
/// counts refer to logical wire segments. Rates at this boundary are bytes/s.
#[derive(Clone, Copy, Debug, Default)]
pub struct SenderView {
    pub delivered_packets: u64,
    pub in_flight_packets: u32,
    pub cwnd_limited: bool,
    pub app_limited: bool,
    pub srtt_us: Option<u32>,
    pub min_rtt_us: Option<u32>,
    pub next_departure_us: u64,
}

struct ControllerIo {
    now: u64,
    mss: u32,
    window: u32,
    pacing: u64,
    ssthresh: u32,
    min_rtt: Option<u32>,
    state: CongestionState,
    limited_until: Option<u64>,
    random: u64,
    view: SenderView,
}

const fn low_u32(value: u64) -> u32 {
    let [a, b, c, d, _, _, _, _] = value.to_le_bytes();
    u32::from_le_bytes([a, b, c, d])
}

impl Transport for ControllerIo {
    // A millisecond wrapping clock retains Linux-style signed tick distances
    // across long idle periods. Delivery sampling still uses microseconds.
    const TIMER_HZ: u32 = 1_000;
    fn now_ticks(&self) -> u32 {
        low_u32(self.now / 1000)
    }
    fn now_us(&self) -> u64 {
        self.now
    }
    fn mss(&self) -> u32 {
        self.mss
    }
    fn delivered(&self) -> u64 {
        self.view.delivered_packets
    }
    fn packets_in_flight(&self) -> u32 {
        self.view.in_flight_packets
    }
    fn cwnd(&self) -> u32 {
        self.window
    }
    fn set_cwnd(&mut self, value: u32) {
        self.window = value;
    }
    fn cwnd_clamp(&self) -> u32 {
        (i32::MAX as u32 / self.mss).max(1)
    }
    fn pacing_rate(&self) -> u64 {
        self.pacing
    }
    fn set_pacing_rate(&mut self, value: u64) {
        self.pacing = value;
    }
    fn max_pacing_rate(&self) -> u64 {
        u64::MAX
    }
    fn min_rtt_us(&self) -> Option<u32> {
        self.min_rtt
    }
    fn srtt_us(&self) -> Option<u32> {
        self.view.srtt_us
    }
    fn is_cwnd_limited(&self) -> bool {
        self.view.cwnd_limited
    }
    fn congestion_state(&self) -> CongestionState {
        self.state
    }
    fn is_app_limited(&self) -> bool {
        self.view.app_limited || self.limited_until.is_some()
    }
    fn mark_app_limited_until(&mut self, value: u64) {
        self.limited_until = Some(value);
    }
    fn next_departure_us(&self) -> u64 {
        self.view.next_departure_us.max(self.now)
    }
    fn set_ssthresh(&mut self, value: u32) {
        self.ssthresh = value;
    }
    fn random_below(&mut self, upper: u32) -> u32 {
        let reject_below = upper.wrapping_neg() % upper;
        loop {
            self.random ^= self.random >> 12;
            self.random ^= self.random << 25;
            self.random ^= self.random >> 27;
            let value = (self.random.wrapping_mul(2_685_821_657_736_338_717) >> 32) as u32;
            if value >= reject_below {
                return value % upper;
            }
        }
    }
}

/// One WAN sender targeting Google's pinned `BBRv3` controller.
///
/// The vendored fixed-point controller tracks commit
/// `674859761ded9f32690c7bdaf22ef585531452ed`. Its only local change is
/// a read-only telemetry accessor; recovery detection belongs to TCP.
pub struct BbrV3Engine {
    model: Bbr,
    io: ControllerIo,
}

impl BbrV3Engine {
    #[must_use]
    pub fn new(now_us: u64, mss: NonZeroU32, handshake_rtt_us: Option<u32>, seed: u64) -> Self {
        let mss = mss.get();
        let rtt = handshake_rtt_us.filter(|&v| v != u32::MAX);
        let mut io = ControllerIo {
            now: now_us,
            mss,
            window: (14_600 / mss).clamp(2, 10),
            pacing: 0,
            ssthresh: u32::MAX,
            min_rtt: rtt,
            state: CongestionState::Open,
            limited_until: None,
            random: if seed == 0 {
                0x42e2_93c5_96f6_2af1
            } else {
                seed
            },
            view: SenderView {
                srtt_us: rtt,
                ..SenderView::default()
            },
        };
        let mut model = Bbr::new();
        model.init(&mut io);
        Self { model, io }
    }

    pub fn observe_sender(&mut self, now_us: u64, mss: NonZeroU32, view: SenderView) {
        self.io.now = now_us;
        self.io.mss = mss.get();
        self.io.view = view;
        if let Some(rtt) = view.min_rtt_us {
            self.io.min_rtt = Some(rtt);
        }
        if self.io.limited_until.is_some_and(|end| {
            i32::from_ne_bytes(
                low_u32(view.delivered_packets)
                    .wrapping_sub(low_u32(end))
                    .to_ne_bytes(),
            ) > 0
        }) {
            self.io.limited_until = None;
        }
    }

    pub fn on_ack(&mut self, sample: &RateSample) {
        self.model.update(&mut self.io, sample);
    }

    pub fn on_loss(&mut self, lost: LossSample) {
        self.model.on_packet_lost(&mut self.io, Some(lost));
    }

    pub fn transition(&mut self, state: CongestionState) {
        if self.io.state != state {
            self.model.set_state(&mut self.io, state);
            self.io.state = state;
        }
    }

    pub fn spurious_recovery(&mut self) {
        self.io.window = self.model.undo_cwnd(&mut self.io);
    }

    pub fn on_idle_restart(&mut self) {
        self.model.cwnd_event(&mut self.io, CwndEvent::TxStart);
    }
    pub fn on_tail_loss_repaired(&mut self, limited: bool) {
        self.model.cwnd_event(
            &mut self.io,
            CwndEvent::TlpRecovery {
                is_app_limited: limited,
            },
        );
    }
    #[must_use]
    pub const fn forced_app_limited(&self) -> bool {
        self.io.limited_until.is_some()
    }
    #[must_use]
    pub const fn window_packets(&self) -> u32 {
        self.io.window
    }
    #[must_use]
    pub const fn window_bytes(&self) -> u32 {
        self.io.window.saturating_mul(self.io.mss)
    }
    #[must_use]
    pub const fn ssthresh_bytes(&self) -> u32 {
        self.io.ssthresh.saturating_mul(self.io.mss)
    }
    #[must_use]
    pub const fn pacing_bytes_per_second(&self) -> u64 {
        self.io.pacing
    }
    #[must_use]
    pub fn model(&self) -> ModelSnapshot {
        self.model.model_snapshot()
    }
    #[must_use]
    pub fn max_bandwidth_bps(&self) -> u64 {
        let scaled = u128::from(self.model().max_bw_q24) * u128::from(self.io.mss) * 8_000_000;
        u64::try_from(scaled >> 24).unwrap_or(u64::MAX)
    }
}

#[derive(Clone, Copy, Debug)]
struct Transmission {
    id: u64,
    sent_us: u64,
    first_sent_us: u64,
    delivered_at_us: u64,
    delivered_bytes: u64,
    tx_in_flight_bytes: u64,
    app_limited: bool,
    retransmitted: bool,
}

/// Metadata for a distinct interval of TCP sequence space. A range is credited
/// at most once, even when a cumulative ACK subsequently covers a SACK.
#[derive(Debug)]
pub struct SentRange {
    transmission: Transmission,
    pending_bytes: u32,
}

impl SentRange {
    /// Split a still-outstanding range at an ACK/SACK boundary. The original
    /// becomes the suffix. Both pieces retain their physical send-time stamp.
    pub const fn split_prefix(&mut self, bytes: NonZeroU32) -> Option<Self> {
        let bytes = bytes.get();
        if bytes >= self.pending_bytes {
            return None;
        }
        self.pending_bytes -= bytes;
        Some(Self {
            transmission: self.transmission,
            pending_bytes: bytes,
        })
    }
}

/// One ACK event with newly delivered bytes. Delivery and round accounting
/// advance even when a timestamp cannot produce a valid rate or RTT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckSample {
    pub newly_acked_bytes: u64,
    pub total_delivered_bytes: u64,
    pub prior_delivered_bytes: u64,
    pub tx_in_flight_bytes: u64,
    pub interval_us: u64,
    pub delivery_rate_bps: Option<u64>,
    pub rtt_us: Option<u64>,
    pub app_limited: bool,
    pub round_start: bool,
    pub round: u64,
}

#[derive(Debug, Default)]
pub struct DeliverySampler {
    delivered_bytes: u64,
    delivered_at_us: u64,
    first_sent_us: u64,
    last_tx_id: u64,
    app_limited_until: Option<u64>,
    next_round_delivered: u64,
    round: u64,
}

impl DeliverySampler {
    /// Call when the sender actually ran out of application data while
    /// permitted to send. A full receive or congestion window is different.
    pub fn mark_app_limited(&mut self, in_flight_bytes: u64) {
        let end = self.delivered_bytes.saturating_add(in_flight_bytes).max(1);
        self.app_limited_until = Some(self.app_limited_until.unwrap_or(0).max(end));
    }

    /// In-flight is the TCP sender's estimate immediately before transmitting
    /// this segment. SYN and FIN consume sequence numbers but carry no credit.
    pub fn on_send(
        &mut self,
        now_us: u64,
        payload_bytes: NonZeroU32,
        in_flight_before: u64,
    ) -> SentRange {
        let bytes = payload_bytes.get();
        SentRange {
            transmission: self.stamp(now_us, bytes, in_flight_before, false),
            pending_bytes: bytes,
        }
    }

    /// The retransmission shares sequence space with the original send. Keep
    /// the outstanding byte count and suppress ambiguous RTT measurements.
    pub fn on_retransmit(
        &mut self,
        now_us: u64,
        range: &mut SentRange,
        in_flight_before: u64,
    ) -> bool {
        if range.pending_bytes == 0 {
            return false;
        }
        range.transmission = self.stamp(now_us, range.pending_bytes, in_flight_before, true);
        true
    }

    fn stamp(
        &mut self,
        now_us: u64,
        bytes: u32,
        in_flight_before: u64,
        retransmitted: bool,
    ) -> Transmission {
        if in_flight_before == 0 {
            self.first_sent_us = now_us;
            self.delivered_at_us = now_us;
        }
        self.last_tx_id = self.last_tx_id.saturating_add(1);
        Transmission {
            id: self.last_tx_id,
            sent_us: now_us,
            first_sent_us: self.first_sent_us,
            delivered_at_us: self.delivered_at_us,
            delivered_bytes: self.delivered_bytes,
            tx_in_flight_bytes: in_flight_before.saturating_add(u64::from(bytes)),
            app_limited: self.app_limited_until.is_some(),
            retransmitted,
        }
    }

    /// Supply every newly covered payload range for this one ACK. Range order
    /// is immaterial. Duplicate ACKs return None. The caller enforces TCP
    /// sequence/window validation before the sampler sees a range.
    pub fn on_ack<'a>(
        &mut self,
        now_us: u64,
        ranges: impl IntoIterator<Item = &'a mut SentRange>,
        known_min_rtt_us: Option<u64>,
    ) -> Option<AckSample> {
        let mut newest: Option<Transmission> = None;
        let mut newly_acked_bytes = 0_u64;
        let mut ambiguous_rtt = false;
        for range in ranges {
            let tx = range.transmission;
            if range.pending_bytes == 0 || now_us < tx.sent_us {
                continue;
            }
            newly_acked_bytes = newly_acked_bytes
                .saturating_add(u64::from(std::mem::take(&mut range.pending_bytes)));
            ambiguous_rtt |= tx.retransmitted;
            if newest.is_none_or(|old| (tx.sent_us, tx.id) > (old.sent_us, old.id)) {
                newest = Some(tx);
            }
        }
        let tx = newest?;
        self.delivered_bytes = self.delivered_bytes.saturating_add(newly_acked_bytes);
        self.first_sent_us = tx.sent_us;
        self.delivered_at_us = now_us;
        if self
            .app_limited_until
            .is_some_and(|end| self.delivered_bytes > end)
        {
            self.app_limited_until = None;
        }
        let round_start = tx.delivered_bytes >= self.next_round_delivered;
        if round_start {
            self.round = self.round.saturating_add(1);
            self.next_round_delivered = self.delivered_bytes;
        }
        let send_elapsed_us = tx.sent_us - tx.first_sent_us;
        let ack_elapsed_us = now_us - tx.delivered_at_us;
        let interval_us = send_elapsed_us.max(ack_elapsed_us);
        let delivered = self.delivered_bytes - tx.delivered_bytes;
        let delivery_rate_bps = (interval_us != 0 && interval_us >= known_min_rtt_us.unwrap_or(0))
            .then(|| {
                let bps = u128::from(delivered) * 8_000_000 / u128::from(interval_us);
                u64::try_from(bps).unwrap_or(u64::MAX)
            });
        let rtt_us = (!ambiguous_rtt && now_us > tx.sent_us).then_some(now_us - tx.sent_us);
        Some(AckSample {
            newly_acked_bytes,
            total_delivered_bytes: self.delivered_bytes,
            prior_delivered_bytes: tx.delivered_bytes,
            tx_in_flight_bytes: tx.tx_in_flight_bytes,
            interval_us,
            delivery_rate_bps,
            rtt_us,
            app_limited: tx.app_limited,
            round_start,
            round: self.round,
        })
    }
}

/// Exact packet fraction for validated loss events or accurate CE feedback.
/// An empty sample (including unavailable CE feedback) must be omitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketRatio {
    marked: u64,
    total: u64,
}

impl PacketRatio {
    #[must_use]
    pub fn new(marked: u64, total: u64) -> Option<Self> {
        (total != 0 && marked <= total).then_some(Self { marked, total })
    }

    #[must_use]
    pub fn above_percent(self, threshold: u8) -> bool {
        u128::from(self.marked) * 100 > u128::from(self.total) * u128::from(threshold)
    }

    #[must_use]
    pub fn parts_per_million(self) -> u32 {
        u32::try_from(
            (u128::from(self.marked) * 1_000_000 + u128::from(self.total / 2))
                / u128::from(self.total),
        )
        .unwrap_or(u32::MAX)
    }
}

/// Low-pass telemetry with gain 1/16 per completed measurement round.
///
/// Seed with an explicit prior when required; otherwise the first observation
/// sets the initial value. One instance can track loss and another negotiated ECN.
#[derive(Default, Debug)]
pub struct RoundEwma {
    ppm: Option<u32>,
}

impl RoundEwma {
    pub fn observe(&mut self, ratio: PacketRatio) -> u32 {
        let sample = ratio.parts_per_million();
        let current = self.ppm.map_or(sample, |old| (15 * old + sample + 8) / 16);
        self.ppm = Some(current);
        current
    }

    #[must_use]
    pub const fn value_ppm(&self) -> Option<u32> {
        self.ppm
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbr::v3::DeliveryRate;
    use std::num::NonZeroU64;

    fn bytes(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).unwrap()
    }

    fn round(engine: &mut BbrV3Engine, prior: u64, now: u64, rtt: u32, flight: u32) {
        let count = 20;
        let view = SenderView {
            delivered_packets: prior + u64::from(count),
            in_flight_packets: flight,
            cwnd_limited: true,
            srtt_us: Some(rtt),
            ..Default::default()
        };
        engine.observe_sender(now, bytes(1460), view);
        engine.on_ack(&RateSample {
            delivery: Some(DeliveryRate {
                delivered: count,
                prior_delivered: prior,
                interval_us: NonZeroU64::new(100_000).unwrap(),
            }),
            newly_acked: count,
            tx_in_flight: flight + count,
            prior_in_flight: flight + count,
            rtt_us: Some(rtt),
            ..Default::default()
        });
    }

    #[test]
    fn upstream_gain_transitions_and_minimum_survive_rtt_inflation() {
        let mut engine = BbrV3Engine::new(0, bytes(1460), Some(100_000), 19);
        assert_eq!(engine.model().state, "Startup");
        for index in 0..3 {
            round(
                &mut engine,
                index * 20,
                (index + 1) * 100_000,
                100_000,
                1000,
            );
            assert_eq!(engine.model().state, "Startup");
        }
        assert_eq!(engine.model().pacing_gain_q8, 710);
        round(&mut engine, 60, 400_000, 170_000, 1000);
        assert_eq!(engine.model().state, "Drain");
        assert_eq!(engine.model().pacing_gain_q8, 128);
        assert_eq!(engine.model().min_rtt_us, Some(100_000));
        for i in 4..8 {
            round(&mut engine, i * 20, (i + 1) * 100_000, 150_000, 8);
        }
        assert_eq!(engine.model().state, "ProbeBW");
        assert!(engine.max_bandwidth_bps().abs_diff(2_336_000) < 1024);
    }

    #[test]
    fn probe_rtt_requires_drain_duration_and_a_completed_round() {
        let mut engine = BbrV3Engine::new(0, bytes(1460), Some(100_000), 77);
        for i in 0..50 {
            round(&mut engine, i * 20, (i + 1) * 100_000, 120_000, 10);
        }
        round(&mut engine, 1000, 5_100_000, 130_000, 1);
        assert_eq!(engine.model().state, "ProbeRTT");
        round(&mut engine, 1020, 5_299_000, 130_000, 1);
        assert_eq!(engine.model().state, "ProbeRTT");
        round(&mut engine, 1040, 5_310_000, 105_000, 1);
        assert_eq!(engine.model().state, "ProbeBW");
    }

    #[test]
    fn two_dropped_segments_per_hundred_retransmit_without_duplicate_delivery() {
        let mut sampler = DeliverySampler::default();
        let mut flight: Vec<_> = (0..100)
            .map(|i| sampler.on_send(i * 10, bytes(1000), i * 1000))
            .collect();
        let selective = flight
            .iter_mut()
            .enumerate()
            .filter_map(|(i, seg)| if i == 20 || i == 70 { None } else { Some(seg) });
        assert_eq!(
            sampler
                .on_ack(100_000, selective, None)
                .unwrap()
                .newly_acked_bytes,
            98_000
        );
        assert!(sampler.on_retransmit(110_000, &mut flight[20], 0));
        assert!(sampler.on_retransmit(110_010, &mut flight[70], 1000));
        let complete = sampler.on_ack(210_010, &mut flight, None).unwrap();
        assert_eq!(complete.total_delivered_bytes, 100_000);
        assert_eq!(complete.newly_acked_bytes, 2000);
        assert_eq!(complete.rtt_us, None);
    }

    #[test]
    fn cumulative_ack_counts_all_payload_and_uses_newest_send() {
        let mut sampler = DeliverySampler::default();
        let mut first = sampler.on_send(0, bytes(1500), 0);
        let mut last = sampler.on_send(10_000, bytes(1500), 1500);
        let result = sampler
            .on_ack(100_000, [&mut last, &mut first], None)
            .unwrap();
        assert_eq!(result.newly_acked_bytes, 3000);
        assert_eq!(result.tx_in_flight_bytes, 3000);
        assert_eq!(result.delivery_rate_bps, Some(240_000));
        assert_eq!(result.rtt_us, Some(90_000));
        assert_eq!(result.round, 1);
        assert!(
            sampler
                .on_ack(110_000, [&mut first, &mut last], None)
                .is_none()
        );
    }

    #[test]
    fn compressed_acks_cannot_outrun_the_measured_send_interval() {
        let mut sampler = DeliverySampler::default();
        let mut a = sampler.on_send(0, bytes(1400), 0);
        let mut b = sampler.on_send(40_000, bytes(1400), 1400);
        sampler.on_ack(80_000, [&mut a], None).unwrap();
        let mut c = sampler.on_send(90_000, bytes(1400), 1400);
        sampler.on_ack(100_000, [&mut b], None).unwrap();
        let result = sampler.on_ack(100_001, [&mut c], None).unwrap();
        assert_eq!(result.prior_delivered_bytes, 1400);
        assert_eq!(result.interval_us, 90_000);
        assert_eq!(result.delivery_rate_bps, Some(248_888));
    }

    #[test]
    fn partial_sack_then_cumulative_ack_credits_each_byte_once() {
        let mut sampler = DeliverySampler::default();
        let mut suffix = sampler.on_send(0, bytes(1460), 0);
        let mut prefix = suffix.split_prefix(bytes(1000)).unwrap();
        assert!(suffix.split_prefix(bytes(460)).is_none());
        let sack = sampler.on_ack(50_000, [&mut suffix], None).unwrap();
        assert_eq!(sack.newly_acked_bytes, 460);
        let ack = sampler
            .on_ack(51_000, [&mut prefix, &mut suffix], None)
            .unwrap();
        assert_eq!(ack.newly_acked_bytes, 1000);
        assert_eq!(ack.total_delivered_bytes, 1460);
        assert!(!ack.round_start);
    }

    #[test]
    fn same_timestamp_uses_transmit_order_for_stretched_acks() {
        let mut sampler = DeliverySampler::default();
        let mut first = sampler.on_send(1, bytes(1400), 0);
        sampler.mark_app_limited(1400);
        let mut second = sampler.on_send(1, bytes(1400), 1400);
        let result = sampler
            .on_ack(100_001, [&mut second, &mut first], None)
            .unwrap();
        assert!(result.app_limited);
        assert_eq!(result.tx_in_flight_bytes, 2800);
    }

    #[test]
    fn retransmitted_data_is_credited_once_and_has_no_unambiguous_rtt() {
        let mut sampler = DeliverySampler::default();
        let mut range = sampler.on_send(0, bytes(1460), 0);
        assert!(sampler.on_retransmit(200_000, &mut range, 0));
        let result = sampler
            .on_ack(210_000, [&mut range], Some(100_000))
            .unwrap();
        assert_eq!(result.total_delivered_bytes, 1460);
        assert_eq!(result.delivery_rate_bps, None);
        assert_eq!(result.rtt_us, None);
        assert!(!sampler.on_retransmit(250_000, &mut range, 0));
    }

    #[test]
    fn zero_time_and_duplicate_acks_do_not_fabricate_delivery_rates() {
        let mut sampler = DeliverySampler::default();
        let mut zero = sampler.on_send(0, bytes(10), 0);
        let sample = sampler.on_ack(0, [&mut zero], None).unwrap();
        assert_eq!((sample.rtt_us, sample.delivery_rate_bps), (None, None));
        assert!(sampler.on_ack(1, [&mut zero], None).is_none());
        let mut next = sampler.on_send(20, bytes(20), 0);
        assert!(sampler.on_ack(19, [&mut next], None).is_none());
        let valid = sampler.on_ack(40, [&mut next], Some(20)).unwrap();
        assert_eq!(valid.delivery_rate_bps, Some(8_000_000));
        assert_eq!(valid.total_delivered_bytes, 30);
    }

    #[test]
    fn empty_flight_restarts_the_clock_after_an_idle_gap() {
        let mut sampler = DeliverySampler::default();
        let mut first = sampler.on_send(0, bytes(1400), 0);
        sampler.on_ack(100_000, [&mut first], None).unwrap();
        let mut next = sampler.on_send(9_000_000, bytes(1400), 0);
        let result = sampler.on_ack(9_100_000, [&mut next], None).unwrap();
        assert_eq!(result.delivery_rate_bps, Some(112_000));
        assert_eq!(result.round, 2);
    }

    #[test]
    fn application_bubble_follows_the_packet_until_it_is_delivered() {
        let mut sampler = DeliverySampler::default();
        let mut a = sampler.on_send(0, bytes(1000), 0);
        sampler.mark_app_limited(1000);
        let mut b = sampler.on_send(5, bytes(1000), 1000);
        assert!(!sampler.on_ack(100, [&mut a], None).unwrap().app_limited);
        assert!(sampler.on_ack(105, [&mut b], None).unwrap().app_limited);
        let mut c = sampler.on_send(200, bytes(1000), 0);
        assert!(!sampler.on_ack(300, [&mut c], None).unwrap().app_limited);
    }

    #[test]
    fn rtt_inflation_changes_the_observed_rate_of_identical_flights() {
        let mut sampler = DeliverySampler::default();
        for (start, delay, expected_bps) in [
            (0, 100_000, 100_000_000),
            (1_000_000, 200_000, 50_000_000),
            (2_000_000, 100_000, 100_000_000),
        ] {
            let mut burst = sampler.on_send(start, bytes(1_250_000), 0);
            let result = sampler
                .on_ack(start + delay, [&mut burst], Some(100_000))
                .unwrap();
            assert_eq!(result.rtt_us, Some(delay));
            assert_eq!(result.delivery_rate_bps, Some(expected_bps));
        }
    }

    #[test]
    fn strict_two_percent_test_uses_exact_counts_including_large_flights() {
        for (losses, exceeds) in [(199, false), (200, false), (201, true)] {
            let ratio = PacketRatio::new(losses, 10_000).unwrap();
            assert_eq!(ratio.above_percent(2), exceeds);
        }
        let total = u64::MAX - u64::MAX % 100;
        assert!(
            !PacketRatio::new(total / 50, total)
                .unwrap()
                .above_percent(2)
        );
        assert!(
            PacketRatio::new(total / 50 + 1, total)
                .unwrap()
                .above_percent(2)
        );
        assert!(PacketRatio::new(0, 0).is_none());
        assert!(PacketRatio::new(2, 1).is_none());
    }

    #[test]
    fn per_round_loss_and_ce_telemetry_keep_separate_histories() {
        let mut loss = RoundEwma::default();
        let mut ecn = RoundEwma::default();
        assert_eq!(loss.value_ppm(), None);
        assert_eq!(loss.observe(PacketRatio::new(2, 100).unwrap()), 20_000);
        assert_eq!(loss.observe(PacketRatio::new(0, 100).unwrap()), 18_750);
        assert_eq!(ecn.value_ppm(), None);
        ecn.observe(PacketRatio::new(0, 100).unwrap());
        assert_eq!(ecn.observe(PacketRatio::new(16, 100).unwrap()), 10_000);
        assert_eq!(loss.value_ppm(), Some(18_750));
    }
}
