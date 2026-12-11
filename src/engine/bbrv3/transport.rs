use super::{BbrV3Engine, PacketRatio, RoundEwma, SenderView};
use crate::telemetry::server::FlowStats;
use bbr::v3::{CongestionState, DeliveryRate, LossSample, RateSample};
use std::{
    num::{NonZeroU32, NonZeroU64},
    sync::Arc,
    time::Duration,
};
use tcpip::{
    Instant,
    tcp::congestion::{
        Congestion, CongestionEvent, Lost, PacketFeedback, RateSample as TcpAck, Sender,
    },
};

pub struct WanController {
    engine: BbrV3Engine,
    stats: Arc<FlowStats>,
    view: SenderView,
    mss: NonZeroU32,
    lost_in_round: u64,
    delivered_in_round: u64,
    round_end: u64,
    loss: RoundEwma,
    delivered_bytes: u64,
    last_bytes: u64,
    last_us: u64,
    idle: bool,
    seed: u64,
    initialized: bool,
}
impl WanController {
    pub fn new(mss: u32, seed: u64, stats: Arc<FlowStats>) -> Self {
        let mss = NonZeroU32::new(mss).unwrap_or(NonZeroU32::MIN);
        Self {
            engine: BbrV3Engine::new(0, mss, None, seed),
            stats,
            view: SenderView::default(),
            mss,
            lost_in_round: 0,
            delivered_in_round: 0,
            round_end: 0,
            loss: RoundEwma::default(),
            delivered_bytes: 0,
            last_bytes: 0,
            last_us: 0,
            idle: false,
            seed,
            initialized: false,
        }
    }
    fn refresh(&mut self, now: Instant, sender: &Sender) {
        self.mss = NonZeroU32::new(sender.mss).unwrap_or(self.mss);
        self.view.srtt_us = sender
            .smoothed_rtt
            .and_then(|d| u32::try_from(d.as_micros()).ok())
            .filter(|&r| r != u32::MAX);
        self.view.min_rtt_us = sender
            .min_rtt
            .and_then(|d| u32::try_from(d.as_micros()).ok())
            .filter(|&r| r != u32::MAX);
        self.view.app_limited = sender.app_limited;
        self.view.cwnd_limited = sender.window_limited;
        if !self.initialized
            && let Some(rtt) = self.view.srtt_us
        {
            self.engine = BbrV3Engine::new(now.as_micros(), self.mss, Some(rtt), self.seed);
            self.initialized = true;
        }
        self.engine
            .observe_sender(now.as_micros(), self.mss, self.view);
    }
}
impl Congestion for WanController {
    fn on_sent(&mut self, now: Instant, _bytes: u32, sender: &Sender) {
        self.refresh(now, sender);
        if self.idle {
            self.engine.on_idle_restart();
            self.idle = false;
        }
    }
    fn packet_loss(
        &mut self,
        now: Instant,
        s: PacketFeedback,
        count: u32,
        app: bool,
        sender: &Sender,
    ) {
        self.view.delivered_packets = s.delivered;
        self.view.in_flight_packets = s.flight;
        self.view.next_departure_us = s.next_departure_us;
        self.refresh(now, sender);
        self.lost_in_round += u64::from(count);
        if let Some(n) = NonZeroU32::new(count) {
            self.engine.on_loss(LossSample {
                tx_in_flight: s.tx_flight,
                lost: s.lost,
                packet_count: n,
                is_app_limited: app,
            });
        }
    }
    fn on_lost(&mut self, _now: Instant, _lost: &Lost, _sender: &Sender) {}
    fn on_ack(&mut self, now: Instant, s: &TcpAck, sender: &Sender) {
        let w = s.wire;
        self.view.delivered_packets = w.delivered;
        self.view.in_flight_packets = w.flight;
        self.view.next_departure_us = w.next_departure_us;
        self.refresh(now, sender);
        let us = now.as_micros();
        let delivery = s.rate.and_then(|_| {
            let elapsed = u64::try_from(s.interval.as_micros()).ok()?;
            let interval = NonZeroU64::new(elapsed)?;
            let count = u32::try_from(w.delivered.checked_sub(w.prior_delivered)?).ok()?;
            if count > i32::MAX as u32
                || elapsed > i64::MAX as u64
                || (u64::from(count) << 24).div_ceil(elapsed) > u64::from(u32::MAX)
            {
                return None;
            }
            Some(DeliveryRate {
                delivered: count,
                prior_delivered: w.prior_delivered,
                interval_us: interval,
            })
        });
        if w.tlp_repair {
            self.engine.on_tail_loss_repaired(s.app_limited);
        }
        self.engine.on_ack(&RateSample {
            delivery,
            rtt_us: s
                .rtt
                .and_then(|d| u32::try_from(d.as_micros()).ok())
                .filter(|&r| r != u32::MAX),
            newly_acked: w.newly_delivered,
            newly_lost: w.newly_lost,
            prior_in_flight: w.prior_flight,
            tx_in_flight: w.tx_flight,
            lost: w.lost,
            is_app_limited: s.app_limited,
            is_ack_delayed: w.delayed_ack,
            is_acking_tlp_retransmission: w.acking_tlp,
        });
        self.delivered_in_round += u64::from(w.newly_delivered);
        if delivery.is_some() && w.prior_delivered >= self.round_end {
            if let Some(r) = PacketRatio::new(
                self.lost_in_round,
                self.lost_in_round + self.delivered_in_round,
            ) {
                self.loss.observe(r);
            }
            self.round_end = w.delivered;
            self.delivered_in_round = 0;
            self.lost_in_round = 0;
        }
        self.delivered_bytes += u64::from(s.delivered);
        if self.last_us == 0 {
            self.last_us = us;
        }
        let elapsed = us.saturating_sub(self.last_us);
        let throughput = if elapsed >= 250_000 {
            let bps = u64::try_from(
                (u128::from(self.delivered_bytes - self.last_bytes) * 8_000_000)
                    / u128::from(elapsed),
            )
            .unwrap_or(u64::MAX);
            self.last_bytes = self.delivered_bytes;
            self.last_us = us;
            Some((us, bps))
        } else {
            None
        };
        self.stats.update(
            &self.engine,
            self.loss.value_ppm().unwrap_or(0),
            self.delivered_bytes,
            throughput,
        );
    }
    fn on_congestion(&mut self, now: Instant, event: CongestionEvent, sender: &Sender) {
        self.refresh(now, sender);
        match event {
            CongestionEvent::Loss => self.engine.transition(CongestionState::Recovery),
            CongestionEvent::Timeout { .. } => self.engine.transition(CongestionState::Loss),
            CongestionEvent::Ecn => {}
        }
    }
    fn on_recovered(&mut self, now: Instant, undone: bool) {
        self.engine
            .observe_sender(now.as_micros(), self.mss, self.view);
        if undone {
            self.engine.spurious_recovery();
        }
        self.engine.transition(CongestionState::Open);
    }
    fn on_idle(&mut self, _now: Instant, _idle: Duration) {
        self.idle = true;
    }
    fn window(&self) -> u32 {
        self.engine.window_bytes()
    }
    fn slow_start_threshold(&self) -> u32 {
        self.engine.ssthresh_bytes()
    }
    fn pacing_rate(&self) -> Option<u64> {
        Some(self.engine.pacing_bytes_per_second().max(1))
    }
    fn forced_app_limited(&self) -> bool {
        self.engine.forced_app_limited()
    }
    fn per_segment_pacing(&self) -> bool {
        true
    }
    fn answers_marks(&self) -> bool {
        false
    }
    fn name(&self) -> &'static str {
        "google-bbr3"
    }
}
