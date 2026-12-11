//! CUBIC (RFC 9438), counting bytes, with a first slow start that HyStart++ (RFC 9406) ends.

use std::time::Duration;

use super::{Congestion, CongestionEvent, Prr, RateSample, Sender, after_idle, initial_window};
use crate::time::Instant;

/// How fast the window leaves its peak, in packets a second cubed (RFC 9438, section 5.1, C).
const C: f64 = 0.4;
/// What is left of a window that has lost data, in hundredths (RFC 9438, section 4.6).
const BETA: u64 = 70;
/// What is left of a window whose data was marked, in hundredths (RFC 8511).
const BETA_MARKED: u64 = 85;
/// How many packets a round trip adds to the window Reno is thought to have, until that
/// window is back where the last reduction began: 3 * (1 - 0.7) / (1 + 0.7) (RFC 9438,
/// section 4.3).
const ALPHA: f64 = 0.9 / 1.7;
/// What a peak that was not reached again is lowered to, as a part of the window: (1 + 0.7) /
/// 2 (RFC 9438, section 4.7).
const FAST_CONVERGENCE: f64 = 0.85;

/// The least and the most that a round trip has to take longer than the one before for slow
/// start to end (RFC 9406, section 4.3).
const MIN_RTT_THRESH: Duration = Duration::from_millis(4);
const MAX_RTT_THRESH: Duration = Duration::from_millis(16);
/// The part of the last round trip's time that it has to take longer.
const MIN_RTT_DIVISOR: u32 = 8;
/// How many round-trip times a round has to measure before they count.
const N_RTT_SAMPLE: u32 = 8;
/// How much slower than slow start the conservative slow start grows.
const CSS_GROWTH_DIVISOR: u32 = 4;
/// How many round trips the conservative slow start lasts.
const CSS_ROUNDS: u32 = 5;
/// How many packets one acknowledgment adds at most when the connection sends in bursts (L).
const BURST_LIMIT: u32 = 8;

/// What the first slow start watches to end before it has overrun the path (RFC 9406).
#[derive(Clone, Copy, Debug)]
struct HyStart {
    /// How many bytes had been delivered when the round began; data sent after that ends it.
    round: u64,
    /// The shortest round-trip time of the round before.
    last: Option<Duration>,
    /// The shortest round-trip time of this round.
    current: Option<Duration>,
    /// How many round-trip times this round has measured.
    samples: u32,
    /// The conservative slow start that a longer round trip has begun.
    conservative: Option<Conservative>,
}

/// The slower growth in which HyStart++ finds out whether slow start was right to end.
#[derive(Clone, Copy, Debug)]
struct Conservative {
    /// The round-trip time that began it; a shorter one takes slow start up again.
    baseline: Duration,
    /// How many rounds it has lasted.
    rounds: u32,
    /// Acknowledged bytes that have not yet added up to a byte of growth.
    credit: u32,
}

/// A stretch of congestion avoidance: from a reduction, or the end of a slow start, to the
/// next congestion.
#[derive(Clone, Copy, Debug)]
struct Stage {
    /// When it began, moved on by the time in which the window had no reason to grow.
    began: Instant,
    /// How many seconds the curve takes to the peak (K).
    to_peak: f64,
    /// The window Reno is thought to have by now, in bytes (W_est).
    reno: f64,
}

/// What a congestion changed, to put back if it turns out not to have been one (RFC 9438,
/// section 4.9).
#[derive(Clone, Copy, Debug)]
struct Before {
    window: u32,
    threshold: u32,
    prior: u32,
    peak: Option<f64>,
    stage: Option<Stage>,
    credit: f64,
    start: Option<HyStart>,
}

/// CUBIC: after a reduction the window follows a cubic curve in time that flattens at the
/// size at which data was last lost and steepens beyond it, and is never below what Reno
/// would have.
#[derive(Clone, Debug)]
pub struct Cubic {
    mss: u32,
    window: u32,
    threshold: u32,
    /// Growth in congestion avoidance that has not yet added up to a byte.
    credit: f64,
    /// The window when the threshold was last set (cwnd_prior).
    prior: u32,
    /// The window at which the curve flattens, in bytes (W_max). None when no congestion
    /// has told where that is: the curve then flattens where its stage begins.
    peak: Option<f64>,
    /// The congestion avoidance that is under way.
    stage: Option<Stage>,
    /// Since when the window has not grown because the connection did not use it.
    held_since: Option<Instant>,
    /// HyStart++, as long as the first slow start lasts.
    start: Option<HyStart>,
    /// What the last congestion changed.
    before: Option<Before>,
    /// The reduction that is under way while a loss is repaired.
    reduction: Option<Prr>,
}

impl Cubic {
    /// CUBIC for packets of `mss` bytes.
    pub fn new(mss: u32) -> Cubic {
        let window = initial_window(mss);
        Cubic {
            mss,
            window,
            threshold: u32::MAX,
            credit: 0.0,
            prior: window,
            peak: None,
            stage: None,
            held_since: None,
            start: Some(HyStart {
                round: 0,
                last: None,
                current: None,
                samples: 0,
                conservative: None,
            }),
            before: None,
            reduction: None,
        }
    }

    /// The first slow start: the window grows by what is acknowledged until a round trip
    /// takes clearly longer than the one before, then at a quarter of that pace for a few
    /// rounds, in which a round trip that is short again takes slow start up again.
    fn start_slowly(&mut self, mut start: HyStart, sample: &RateSample, sender: &Sender) {
        if sample.delivered > 0 && sample.prior_delivered >= start.round {
            // Data that was sent after the round began is acknowledged: the round is over,
            // and the next one begins with this acknowledgment (RFC 9406, section 4.2), as
            // with Linux. The acknowledgments of the first window are all of one round.
            start.round = sender.delivered;
            if let Some(conservative) = &mut start.conservative {
                conservative.rounds += 1;
                if conservative.rounds >= CSS_ROUNDS {
                    // The round trips stayed long: congestion avoidance from here on, on a
                    // curve that flattens here (RFC 9438, section 4.10).
                    self.threshold = self.window;
                    self.prior = self.window;
                    self.start = None;
                    return;
                }
            }
            start.last = start.current;
            start.current = None;
            start.samples = 0;
        }
        if sender.window_limited && sample.acked > 0 {
            let limit = if sender.paced {
                u32::MAX
            } else {
                BURST_LIMIT.saturating_mul(self.mss)
            };
            let growth = sample.delivered.min(limit);
            match &mut start.conservative {
                None => self.window = self.window.saturating_add(growth),
                Some(conservative) => {
                    conservative.credit = conservative.credit.saturating_add(growth);
                    self.window = self
                        .window
                        .saturating_add(conservative.credit / CSS_GROWTH_DIVISOR);
                    conservative.credit %= CSS_GROWTH_DIVISOR;
                }
            }
        }
        if let Some(rtt) = sample.rtt {
            start.current = Some(start.current.map_or(rtt, |current| current.min(rtt)));
            start.samples = start.samples.saturating_add(1);
        }
        if start.samples >= N_RTT_SAMPLE
            && let Some(current) = start.current
        {
            match (start.conservative, start.last) {
                (Some(conservative), _) if current < conservative.baseline => {
                    start.conservative = None
                }
                (None, Some(last)) => {
                    let longer = (last / MIN_RTT_DIVISOR).clamp(MIN_RTT_THRESH, MAX_RTT_THRESH);
                    if current >= last.saturating_add(longer) {
                        start.conservative = Some(Conservative {
                            baseline: current,
                            rounds: 0,
                            credit: 0,
                        });
                    }
                }
                _ => {}
            }
        }
        self.start = Some(start);
    }

    /// Congestion avoidance: an acknowledgment that moved on delivered `delivered` bytes at
    /// `now`.
    fn avoid(&mut self, now: Instant, delivered: u32, sender: &Sender) {
        let window = f64::from(self.window);
        let peak = *self.peak.get_or_insert(window);
        let mut stage = match self.stage {
            Some(stage) => stage,
            None => Stage {
                began: now,
                to_peak: ((peak - window) / (C * f64::from(self.mss))).cbrt(),
                reno: window,
            },
        };
        let elapsed = now.since(stage.began).as_secs_f64();
        let rtt = sender.smoothed_rtt.map_or(0.0, |rtt| rtt.as_secs_f64());
        // Reno adds a packet for every window that is delivered; less, until its window is
        // back where the reduction began, to make up for having reduced by less than half.
        let alpha = if stage.reno >= f64::from(self.prior) {
            1.0
        } else {
            ALPHA
        };
        stage.reno += alpha * f64::from(self.mss) * f64::from(delivered) / window;
        if curve(self.mss, peak, stage.to_peak, elapsed) < stage.reno {
            // The curve is below what Reno would have: the window is Reno's.
            self.window = self.window.max(stage.reno as u32);
        } else {
            // A window's worth of acknowledgments takes the window to where the curve is a
            // round trip from now, by at most half as much again.
            let target =
                curve(self.mss, peak, stage.to_peak, elapsed + rtt).clamp(window, 1.5 * window);
            self.credit += (target - window) * f64::from(delivered) / window;
            let whole = self.credit as u32;
            self.window = self.window.saturating_add(whole);
            self.credit -= f64::from(whole);
        }
        self.stage = Some(stage);
    }
}

/// The window of the curve `elapsed` seconds into a stage, in bytes (RFC 9438, figure 1).
fn curve(mss: u32, peak: f64, to_peak: f64, elapsed: f64) -> f64 {
    let from_peak = elapsed - to_peak;
    C * f64::from(mss) * from_peak * from_peak * from_peak + peak
}

impl Congestion for Cubic {
    fn on_sent(&mut self, _now: Instant, bytes: u32, sender: &Sender) {
        self.mss = sender.mss;
        if let Some(reduction) = &mut self.reduction {
            reduction.on_sent(bytes);
        }
    }

    fn on_ack(&mut self, now: Instant, sample: &RateSample, sender: &Sender) {
        self.mss = sender.mss;
        if let Some(reduction) = &mut self.reduction {
            if let Some(window) = reduction.on_ack(sample, sender) {
                self.window = window;
            }
            return;
        }
        if let Some(start) = self.start {
            self.start_slowly(start, sample, sender);
            return;
        }
        if !sender.window_limited {
            self.held_since.get_or_insert(now);
            return;
        }
        if let (Some(since), Some(stage)) = (self.held_since.take(), &mut self.stage) {
            // The time in which the window was not used is none in which the curve moved on
            // (RFC 9438, section 5.8).
            stage.began = (stage.began + now.since(since)).min(now);
        }
        if sample.acked == 0 {
            return;
        }
        // What counts is what this acknowledgment delivered: data that a SACK block had
        // reported before has had its share.
        let mut delivered = sample.delivered;
        if self.window < self.threshold {
            // Slow start: one byte more for every byte delivered, up to the threshold.
            let growth = delivered.min(self.threshold - self.window);
            self.window = self.window.saturating_add(growth);
            delivered -= growth;
        }
        if delivered > 0 {
            self.avoid(now, delivered, sender);
        }
    }

    fn on_congestion(&mut self, _now: Instant, event: CongestionEvent, sender: &Sender) {
        self.mss = sender.mss;
        if event == (CongestionEvent::Timeout { repeated: true }) {
            self.window = sender.in_flight.saturating_add(self.mss);
            return;
        }
        self.before = Some(Before {
            window: self.window,
            threshold: self.threshold,
            prior: self.prior,
            peak: self.peak,
            stage: self.stage,
            credit: self.credit,
            start: self.start,
        });
        let flight = u64::from(sender.flight.min(self.window));
        let floor = self.mss.saturating_mul(2);
        self.prior = self.window;
        self.stage = None;
        self.credit = 0.0;
        self.held_since = None;
        self.start = None;
        match event {
            CongestionEvent::Timeout { .. } => {
                // The curve of the congestion avoidance that follows flattens where that
                // begins (RFC 9438, section 4.8).
                self.peak = None;
                self.threshold = ((flight * BETA / 100) as u32).max(floor);
                self.reduction = None;
                self.window = sender.in_flight.saturating_add(self.mss);
            }
            CongestionEvent::Loss | CongestionEvent::Ecn => {
                // A window that did not get back to its peak gives way to other flows: the
                // peak is taken to be lower still (RFC 9438, section 4.7).
                let window = f64::from(self.window);
                let short = self.peak.is_some_and(|peak| window < peak);
                self.peak = Some(if short {
                    window * FAST_CONVERGENCE
                } else {
                    window
                });
                let left = if event == CongestionEvent::Ecn {
                    BETA_MARKED
                } else {
                    BETA
                };
                let reduced = (flight * left / 100) as u32;
                self.threshold = reduced.max(floor);
                // A mark takes the window down to one packet if need be, a loss to two (RFC
                // 9438, figure 5).
                let target = if event == CongestionEvent::Ecn {
                    reduced.max(self.mss)
                } else {
                    self.threshold
                };
                let reduction = Prr::new(target, sender);
                self.window = reduction.opening(self.window, sender);
                self.reduction = Some(reduction);
            }
        }
    }

    fn on_recovered(&mut self, _now: Instant, undone: bool) {
        if let Some(reduction) = self.reduction.take() {
            self.window = reduction.target();
        }
        if !undone {
            return;
        }
        // A window that has grown beyond what it was is left as it is.
        if let Some(before) = self.before.take()
            && self.window < self.prior
        {
            self.window = before.window;
            self.threshold = before.threshold;
            self.prior = before.prior;
            self.peak = before.peak;
            self.stage = before.stage;
            self.credit = before.credit;
            self.start = before.start;
            self.held_since = None;
        }
    }

    fn on_idle(&mut self, now: Instant, idle: Duration) {
        (self.window, self.threshold) = after_idle(self.window, self.threshold, idle, self.mss);
        if self.held_since.is_none()
            && let Some(stage) = &mut self.stage
        {
            // The curve stands still while nothing is sent (RFC 9438, section 5.8).
            stage.began = (stage.began + idle).min(now);
        }
    }

    fn window(&self) -> u32 {
        self.window
    }

    fn slow_start_threshold(&self) -> u32 {
        self.threshold
    }

    fn pacing_rate(&self) -> Option<u64> {
        None
    }

    fn name(&self) -> &'static str {
        "cubic"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSS: u32 = 1000;

    fn sender(flight: u32) -> Sender {
        Sender {
            mss: MSS,
            in_flight: flight,
            flight,
            sacked: 0,
            smoothed_rtt: None,
            min_rtt: None,
            delivered: 0,
            lost: 0,
            window_limited: true,
            app_limited: false,
            paced: true,
        }
    }

    fn ack(cubic: &mut Cubic, now: Instant, acked: u32, rtt: Option<Duration>) {
        let sample = RateSample {
            delivered: acked,
            acked,
            ..RateSample::default()
        };
        cubic.on_ack(
            now,
            &sample,
            &Sender {
                smoothed_rtt: rtt,
                ..sender(cubic.window())
            },
        );
    }

    /// A window of `window` bytes that has left slow start without a loss.
    fn grown(window: u32) -> Cubic {
        let mut cubic = Cubic::new(MSS);
        let more = window - cubic.window();
        ack(&mut cubic, Instant::ZERO, more, None);
        assert_eq!(
            (cubic.window(), cubic.slow_start_threshold()),
            (window, u32::MAX)
        );
        cubic
    }

    /// A window of 100 packets that has lost one and repaired it: 70 packets are left.
    fn reduced() -> Cubic {
        let mut cubic = grown(100_000);
        cubic.on_congestion(Instant::ZERO, CongestionEvent::Loss, &sender(100_000));
        cubic.on_recovered(Instant::ZERO, false);
        assert_eq!(
            (cubic.window(), cubic.slow_start_threshold()),
            (70_000, 70_000)
        );
        cubic
    }

    /// Acknowledges packet after packet from `from` until `until`, a window in every round
    /// trip of `rtt`. Returns when the next one would arrive.
    fn flow(cubic: &mut Cubic, from: Instant, until: Instant, rtt: Duration) -> Instant {
        let mut now = from;
        while now < until {
            ack(cubic, now, MSS, Some(rtt));
            now += rtt * MSS / cubic.window();
        }
        now
    }

    fn seconds(seconds: f64) -> Instant {
        Instant::from_nanos((seconds * 1e9) as u64)
    }

    #[test]
    fn the_curve_is_the_cubic_function_of_the_rfc() {
        // W_max = 100 packets, 70 at the start: K = cbrt((100 - 70) / 0.4) = 4.2172 s, and
        // W_cubic(t) = 0.4 * (t - K)^3 + 100 packets.
        let to_peak = 75f64.cbrt();
        let at = |elapsed: f64| curve(MSS, 100_000.0, to_peak, elapsed).round();
        assert_eq!(at(0.0), 70_000.0);
        assert_eq!(at(1.0), 86_681.0);
        assert_eq!(at(2.0), 95_640.0);
        assert_eq!(at(3.0), 99_279.0);
        assert_eq!(at(to_peak), 100_000.0);
        assert_eq!(at(to_peak + 2.0), 103_200.0);
        let mut cubic = reduced();
        ack(&mut cubic, Instant::ZERO, MSS, None);
        let stage = cubic.stage.unwrap();
        assert_eq!(cubic.peak, Some(100_000.0));
        assert!(
            (stage.to_peak - 4.217_163).abs() < 1e-6,
            "{}",
            stage.to_peak
        );
    }

    #[test]
    fn the_window_follows_the_curve_to_its_peak_and_beyond() {
        // With round trips of 200 ms the window is between where the curve is now and where
        // it is a round trip from now: slowing down toward the 100 packets it had when it
        // lost one, then speeding up beyond them.
        let rtt = Duration::from_millis(200);
        let mut cubic = reduced();
        let mut now = Instant::ZERO;
        let expected = [
            (1.0, 86_681, 89_014),
            (2.0, 95_640, 96_717),
            (3.0, 99_279, 99_579),
            (4.0, 99_996, 100_000),
            (4.217_163, 100_000, 100_003),
            (6.217_163, 103_200, 104_259),
        ];
        for (at, curve_now, curve_ahead) in expected {
            now = flow(&mut cubic, now, seconds(at), rtt);
            let window = cubic.window();
            assert!(
                window + MSS >= curve_now && window <= curve_ahead,
                "{window} at {at} s"
            );
        }
        assert_eq!(cubic.slow_start_threshold(), 70_000);
    }

    #[test]
    fn a_curve_slower_than_reno_gives_way_to_reno() {
        // With round trips of 10 ms the curve has hardly moved when Reno has grown: every
        // window acknowledged adds 3 * 0.3 / 1.7 = 0.53 packets.
        let rtt = Duration::from_millis(10);
        let mut cubic = reduced();
        let mut now = Instant::ZERO;
        for _ in 0..70 {
            ack(&mut cubic, now, MSS, Some(rtt));
            now += rtt / 70;
        }
        assert!(
            (70_520..=70_530).contains(&cubic.window()),
            "{}",
            cubic.window()
        );
        // Once Reno would be back at the 100 packets it had, a window adds a whole packet.
        while cubic.window() < 100_000 {
            ack(&mut cubic, now, MSS, Some(rtt));
            now += rtt * MSS / cubic.window();
        }
        let window = cubic.window();
        for _ in 0..100 {
            ack(&mut cubic, now, MSS, Some(rtt));
            now += rtt / 100;
        }
        assert!(
            (window + 990..=window + 1000).contains(&cubic.window()),
            "{} after {window}",
            cubic.window()
        );
    }

    #[test]
    fn a_peak_that_was_not_reached_again_is_lowered() {
        let mut cubic = reduced();
        assert_eq!(cubic.peak, Some(100_000.0));
        // Lost again at 70 packets, below the peak of 100: the peak is 70 * (1 + 0.7) / 2.
        cubic.on_congestion(Instant::ZERO, CongestionEvent::Loss, &sender(70_000));
        cubic.on_recovered(Instant::ZERO, false);
        assert_eq!(cubic.peak, Some(59_500.0));
        assert_eq!(
            (cubic.window(), cubic.slow_start_threshold()),
            (49_000, 49_000)
        );
        // Grown beyond the peak before the next loss: the peak is where that happens.
        flow(
            &mut cubic,
            Instant::ZERO,
            seconds(8.0),
            Duration::from_millis(200),
        );
        let window = cubic.window();
        assert!(window > 59_500, "{window}");
        cubic.on_congestion(seconds(8.0), CongestionEvent::Loss, &sender(window));
        assert_eq!(cubic.peak, Some(f64::from(window)));
    }

    #[test]
    fn the_window_comes_down_to_seven_tenths_in_step_with_what_is_delivered() {
        let mut cubic = grown(20_000);
        cubic.on_congestion(Instant::ZERO, CongestionEvent::Loss, &sender(20_000));
        assert_eq!(
            (cubic.window(), cubic.slow_start_threshold()),
            (20_000, 14_000)
        );
        // Of every ten packets delivered seven may be sent.
        let delivered = RateSample {
            delivered: 1000,
            ..RateSample::default()
        };
        cubic.on_ack(
            Instant::ZERO,
            &delivered,
            &Sender {
                in_flight: 18_000,
                ..sender(20_000)
            },
        );
        assert_eq!(cubic.window(), 18_700);
        cubic.on_ack(
            Instant::ZERO,
            &delivered,
            &Sender {
                in_flight: 17_000,
                ..sender(20_000)
            },
        );
        assert_eq!(cubic.window(), 18_400);
        cubic.on_sent(Instant::ZERO, 1000, &sender(17_000));
        cubic.on_ack(
            Instant::ZERO,
            &delivered,
            &Sender {
                in_flight: 17_000,
                ..sender(20_000)
            },
        );
        assert_eq!(cubic.window(), 18_100);
        cubic.on_recovered(Instant::ZERO, false);
        assert_eq!(
            (cubic.window(), cubic.slow_start_threshold()),
            (14_000, 14_000),
            "the repair ends at the threshold"
        );
    }

    #[test]
    fn a_mark_reduces_by_less_than_a_loss_and_down_to_one_packet() {
        let mut cubic = grown(20_000);
        cubic.on_congestion(Instant::ZERO, CongestionEvent::Ecn, &sender(20_000));
        cubic.on_recovered(Instant::ZERO, false);
        assert_eq!(
            (cubic.window(), cubic.slow_start_threshold()),
            (17_000, 17_000)
        );
        // The threshold is never below two packets; a marked window goes on down to one.
        cubic.on_congestion(Instant::ZERO, CongestionEvent::Ecn, &sender(1100));
        cubic.on_recovered(Instant::ZERO, false);
        assert_eq!((cubic.window(), cubic.slow_start_threshold()), (1000, 2000));
        let mut cubic = grown(20_000);
        cubic.on_congestion(Instant::ZERO, CongestionEvent::Loss, &sender(1500));
        cubic.on_recovered(Instant::ZERO, false);
        assert_eq!((cubic.window(), cubic.slow_start_threshold()), (2000, 2000));
    }

    #[test]
    fn a_timeout_starts_again_from_one_packet_and_the_curve_from_the_threshold() {
        let mut cubic = reduced();
        flow(
            &mut cubic,
            Instant::ZERO,
            seconds(1.0),
            Duration::from_millis(200),
        );
        let window = cubic.window();
        cubic.on_congestion(
            seconds(2.0),
            CongestionEvent::Timeout { repeated: false },
            &Sender {
                in_flight: 0,
                ..sender(window)
            },
        );
        let threshold = (u64::from(window) * 7 / 10) as u32;
        assert_eq!(
            (cubic.window(), cubic.slow_start_threshold()),
            (1000, threshold)
        );
        // The timer runs out again with nothing acknowledged, on a path that takes smaller
        // packets by now: one of those, and the threshold stands.
        cubic.on_congestion(
            seconds(2.4),
            CongestionEvent::Timeout { repeated: true },
            &Sender {
                in_flight: 0,
                mss: 600,
                ..sender(1000)
            },
        );
        assert_eq!(
            (cubic.window(), cubic.slow_start_threshold()),
            (600, threshold)
        );
        cubic.on_congestion(
            seconds(2.8),
            CongestionEvent::Timeout { repeated: true },
            &Sender {
                in_flight: 0,
                ..sender(1000)
            },
        );
        assert_eq!(
            (cubic.window(), cubic.slow_start_threshold()),
            (1000, threshold)
        );
        cubic.on_recovered(seconds(2.0), false);
        // Slow start up to the threshold: what one acknowledgment has beyond it is counted
        // in congestion avoidance.
        ack(
            &mut cubic,
            seconds(3.0),
            threshold,
            Some(Duration::from_millis(200)),
        );
        assert!(
            (threshold..threshold + MSS).contains(&cubic.window()),
            "{}",
            cubic.window()
        );
        // The curve flattens where congestion avoidance begins, and leaves from there.
        let stage = cubic.stage.unwrap();
        assert_eq!(
            (cubic.peak, stage.to_peak, stage.began),
            (Some(f64::from(threshold)), 0.0, seconds(3.0))
        );
        flow(
            &mut cubic,
            seconds(3.0),
            seconds(6.0),
            Duration::from_millis(200),
        );
        // Three seconds on: 0.4 * 3^3 = 10.8 packets above, 13.1 a round trip later.
        let window = cubic.window();
        assert!(
            (threshold + 9_800..=threshold + 13_107).contains(&window),
            "{window} from {threshold}"
        );
    }

    #[test]
    fn a_congestion_that_was_none_is_undone() {
        // Found out before the repair has ended.
        let mut cubic = reduced();
        let now = flow(
            &mut cubic,
            Instant::ZERO,
            seconds(1.0),
            Duration::from_millis(200),
        );
        let (window, stage, peak, prior) = (
            cubic.window(),
            cubic.stage.unwrap(),
            cubic.peak,
            cubic.prior,
        );
        cubic.on_congestion(now, CongestionEvent::Loss, &sender(window));
        assert_eq!(
            (cubic.peak, cubic.prior, cubic.stage.is_none()),
            (Some(f64::from(window) * 0.85), window, true)
        );
        cubic.on_recovered(now, true);
        assert_eq!(
            (
                cubic.window(),
                cubic.slow_start_threshold(),
                cubic.peak,
                cubic.prior
            ),
            (window, 70_000, peak, prior)
        );
        let restored = cubic.stage.unwrap();
        assert_eq!(
            (restored.began, restored.to_peak, restored.reno),
            (stage.began, stage.to_peak, stage.reno)
        );
        // Found out after the repair has ended.
        cubic.on_congestion(
            now,
            CongestionEvent::Timeout { repeated: false },
            &Sender {
                in_flight: 0,
                ..sender(window)
            },
        );
        cubic.on_recovered(now, false);
        assert_eq!((cubic.window(), cubic.peak), (1000, None));
        cubic.on_recovered(now, true);
        assert_eq!(
            (
                cubic.window(),
                cubic.slow_start_threshold(),
                cubic.peak,
                cubic.prior
            ),
            (window, 70_000, peak, prior)
        );
        // In the first slow start: HyStart++ goes on.
        let mut cubic = grown(40_000);
        cubic.on_congestion(Instant::ZERO, CongestionEvent::Loss, &sender(40_000));
        assert!(cubic.start.is_none());
        cubic.on_recovered(Instant::ZERO, false);
        cubic.on_recovered(Instant::ZERO, true);
        assert_eq!(
            (cubic.window(), cubic.slow_start_threshold(), cubic.peak),
            (40_000, u32::MAX, None)
        );
        assert!(cubic.start.is_some());
    }

    #[test]
    fn a_window_that_has_outgrown_what_it_was_is_not_put_back() {
        let mut cubic = reduced();
        cubic.on_congestion(Instant::ZERO, CongestionEvent::Loss, &sender(70_000));
        cubic.on_recovered(Instant::ZERO, false);
        assert_eq!(cubic.window(), 49_000);
        flow(
            &mut cubic,
            Instant::ZERO,
            seconds(20.0),
            Duration::from_millis(200),
        );
        let (window, peak) = (cubic.window(), cubic.peak);
        assert!(window > 70_000, "{window}");
        cubic.on_recovered(seconds(20.0), true);
        assert_eq!(
            (cubic.window(), cubic.slow_start_threshold(), cubic.peak),
            (window, 49_000, peak)
        );
    }

    #[test]
    fn a_window_that_was_not_used_does_not_grow() {
        let limited = |cubic: &Cubic| Sender {
            window_limited: false,
            ..sender(cubic.window() / 2)
        };
        let acked = RateSample {
            delivered: 5000,
            acked: 5000,
            ..RateSample::default()
        };
        // In the first slow start.
        let mut cubic = Cubic::new(MSS);
        cubic.on_ack(Instant::ZERO, &acked, &limited(&cubic));
        assert_eq!(cubic.window(), 10_000);
        // In congestion avoidance.
        let mut cubic = reduced();
        flow(
            &mut cubic,
            Instant::ZERO,
            seconds(1.0),
            Duration::from_millis(200),
        );
        let window = cubic.window();
        cubic.on_ack(seconds(2.0), &acked, &limited(&cubic));
        assert_eq!(cubic.window(), window);
        // In a slow start after a timeout.
        cubic.on_congestion(
            seconds(2.0),
            CongestionEvent::Timeout { repeated: false },
            &Sender {
                in_flight: 0,
                ..sender(window)
            },
        );
        cubic.on_recovered(seconds(2.0), false);
        cubic.on_ack(seconds(3.0), &acked, &limited(&cubic));
        assert_eq!(cubic.window(), 1000);
    }

    #[test]
    fn only_acknowledgments_that_move_on_make_the_window_grow_by_what_they_deliver() {
        let reported = RateSample {
            delivered: 3000,
            ..RateSample::default()
        };
        let moved_on = RateSample {
            delivered: 1000,
            acked: 4000,
            ..RateSample::default()
        };
        // In the first slow start.
        let mut cubic = Cubic::new(MSS);
        cubic.on_ack(Instant::ZERO, &reported, &sender(10_000));
        assert_eq!(cubic.window(), 10_000);
        cubic.on_ack(Instant::ZERO, &moved_on, &sender(10_000));
        assert_eq!(cubic.window(), 11_000);
        // In a slow start after a timeout.
        cubic.on_congestion(
            Instant::ZERO,
            CongestionEvent::Timeout { repeated: false },
            &Sender {
                in_flight: 0,
                ..sender(11_000)
            },
        );
        cubic.on_recovered(Instant::ZERO, false);
        cubic.on_ack(Instant::ZERO, &reported, &sender(1000));
        assert_eq!(cubic.window(), 1000);
        cubic.on_ack(Instant::ZERO, &moved_on, &sender(1000));
        assert_eq!(cubic.window(), 2000);
        // In congestion avoidance.
        let mut cubic = reduced();
        cubic.on_ack(Instant::ZERO, &reported, &sender(70_000));
        assert!(cubic.stage.is_none());
        cubic.on_ack(Instant::ZERO, &moved_on, &sender(70_000));
        assert_eq!(
            cubic.stage.unwrap().reno.round(),
            70_008.0,
            "0.53 packets for a window, and a seventieth of a window"
        );
    }

    #[test]
    fn the_curve_stands_still_while_the_connection_is_idle() {
        let rtt = Duration::from_millis(200);
        let mut steady = reduced();
        flow(&mut steady, Instant::ZERO, seconds(2.0), rtt);
        // Nothing sent for ten seconds: the curve goes on where it was.
        let mut idle = reduced();
        let paused = flow(&mut idle, Instant::ZERO, seconds(1.0), rtt);
        idle.on_idle(paused + Duration::from_secs(10), Duration::from_secs(10));
        flow(
            &mut idle,
            paused + Duration::from_secs(10),
            seconds(12.0),
            rtt,
        );
        assert_eq!(idle.window(), steady.window());
        assert_eq!(idle.stage.unwrap().began, seconds(10.0));
        // Ten seconds of acknowledgments for a window that is not used: the same.
        let mut held = reduced();
        let paused = flow(&mut held, Instant::ZERO, seconds(1.0), rtt);
        for tenth in 0..100 {
            let now = paused + Duration::from_millis(100 * tenth);
            let sample = RateSample {
                delivered: MSS,
                acked: MSS,
                ..RateSample::default()
            };
            held.on_ack(
                now,
                &sample,
                &Sender {
                    window_limited: false,
                    smoothed_rtt: Some(rtt),
                    ..sender(MSS)
                },
            );
        }
        flow(
            &mut held,
            paused + Duration::from_secs(10),
            seconds(12.0),
            rtt,
        );
        assert_eq!(held.window(), steady.window());
        // What an idle time shorter than that would have left of the curve's time is all it
        // takes away.
        let mut early = reduced();
        ack(&mut early, seconds(5.0), MSS, Some(rtt));
        early.on_idle(seconds(6.0), Duration::from_secs(10));
        assert_eq!(early.stage.unwrap().began, seconds(6.0));
    }

    #[test]
    fn a_window_that_idles_for_minutes_shrinks() {
        let mut cubic = reduced();
        cubic.on_idle(seconds(700.0), Duration::from_secs(700));
        assert_eq!(
            (cubic.window(), cubic.slow_start_threshold()),
            (17_500, 70_000)
        );
    }

    /// A first slow start, a round trip at a time.
    struct Start {
        cubic: Cubic,
        delivered: u64,
        paced: bool,
    }

    impl Start {
        fn new(paced: bool) -> Start {
            Start {
                cubic: Cubic::new(MSS),
                delivered: 0,
                paced,
            }
        }

        /// A flight of `packets` packets, sent at once, is acknowledged packet by packet,
        /// each after `rtt` milliseconds.
        fn round(&mut self, packets: u32, rtt: u64) {
            let sent_at = self.delivered;
            for _ in 0..packets {
                self.one(sent_at, rtt);
            }
        }

        /// One packet that was sent when `sent_at` bytes had been delivered is acknowledged.
        fn one(&mut self, sent_at: u64, rtt: u64) {
            self.delivered += u64::from(MSS);
            let sample = RateSample {
                delivered: MSS,
                acked: MSS,
                prior_delivered: sent_at,
                rtt: Some(Duration::from_millis(rtt)),
                ..RateSample::default()
            };
            let sender = Sender {
                delivered: self.delivered,
                paced: self.paced,
                ..sender(self.cubic.window())
            };
            self.cubic.on_ack(Instant::ZERO, &sample, &sender);
        }

        fn conservative(&self) -> bool {
            self.cubic
                .start
                .is_some_and(|start| start.conservative.is_some())
        }
    }

    /// A slow start that three round trips of 50 ms have taken to 80 packets.
    fn started() -> Start {
        let mut start = Start::new(true);
        for packets in [10, 20, 40] {
            start.round(packets, 50);
        }
        assert_eq!(start.cubic.window(), 80_000);
        assert!(!start.conservative());
        start
    }

    #[test]
    fn a_round_trip_that_takes_longer_slows_the_first_slow_start_down() {
        // 55 ms after 50 ms is within what a round trip may vary by: an eighth, 6.25 ms.
        let mut start = started();
        start.round(80, 55);
        assert!(!start.conservative());
        assert_eq!(start.cubic.window(), 160_000);
        // 57 ms is not, once eight acknowledgments of the round have said so: the first of
        // them begins the round.
        let mut start = started();
        let sent_at = start.delivered;
        for _ in 0..7 {
            start.one(sent_at, 57);
        }
        assert!(!start.conservative());
        start.one(sent_at, 57);
        assert!(start.conservative());
        assert_eq!(start.cubic.window(), 88_000);
        // From here on the window grows by a quarter of what is acknowledged.
        for _ in 0..72 {
            start.one(sent_at, 57);
        }
        assert_eq!(
            (start.cubic.window(), start.cubic.slow_start_threshold()),
            (88_000 + 72 * 250, u32::MAX)
        );
    }

    #[test]
    fn the_acknowledgments_of_the_first_window_are_one_round() {
        // The packets of the first window wait behind one another: those behind the first
        // take longer, and are not held against it.
        let mut start = Start::new(true);
        start.one(0, 50);
        for _ in 1..10 {
            start.one(0, 60);
        }
        assert!(!start.conservative());
        assert_eq!(start.cubic.window(), 20_000);
    }

    #[test]
    fn the_longer_round_trip_is_at_least_four_and_at_most_sixteen_milliseconds_longer() {
        let rounds = |before: u64, after: u64| {
            let mut start = Start::new(true);
            start.round(10, before);
            start.round(20, before);
            start.round(20, after);
            start.conservative()
        };
        assert!(!rounds(8, 11), "an eighth of 8 ms is too little to tell");
        assert!(rounds(8, 12));
        assert!(!rounds(400, 415));
        assert!(
            rounds(400, 416),
            "an eighth of 400 ms is more than it takes"
        );
    }

    #[test]
    fn a_round_trip_that_is_short_again_takes_slow_start_up_again() {
        let mut start = started();
        start.round(80, 60);
        assert!(start.conservative());
        let window = start.cubic.window();
        // Once eight acknowledgments of a round have taken 50 ms again; until then each adds
        // a quarter of itself.
        start.round(100, 50);
        assert!(!start.conservative());
        assert_eq!(start.cubic.window(), window + 8 * 250 + 92_000);
        assert_eq!(start.cubic.slow_start_threshold(), u32::MAX);
        // And a longer one slows it down again.
        start.round(100, 60);
        assert!(start.conservative());
    }

    #[test]
    fn five_slow_rounds_end_the_first_slow_start() {
        let mut start = started();
        // The round in which the round trips became longer counts as the first.
        for _ in 0..5 {
            assert_eq!(start.cubic.slow_start_threshold(), u32::MAX);
            start.round(80, 60);
        }
        assert!(start.conservative());
        // The first acknowledgment of the next flight ends the fifth round.
        let sent_at = start.delivered;
        start.one(sent_at, 60);
        let window = start.cubic.window();
        assert_eq!(start.cubic.slow_start_threshold(), window);
        assert!(start.cubic.start.is_none());
        assert_eq!(window, 80_000 + 8_000 + (72 + 4 * 80) * 250);
        // Congestion avoidance on a curve that flattens here.
        start.one(sent_at, 60);
        let stage = start.cubic.stage.unwrap();
        assert_eq!(
            (start.cubic.peak, stage.to_peak, start.cubic.prior),
            (Some(f64::from(window)), 0.0, window)
        );
        assert!(start.cubic.window() < window + MSS);
    }

    #[test]
    fn an_acknowledgment_adds_at_most_eight_packets_to_a_window_that_is_sent_in_bursts() {
        let acked = RateSample {
            delivered: 20_000,
            acked: 20_000,
            ..RateSample::default()
        };
        let mut cubic = Cubic::new(MSS);
        cubic.on_ack(
            Instant::ZERO,
            &acked,
            &Sender {
                paced: false,
                ..sender(10_000)
            },
        );
        assert_eq!(cubic.window(), 18_000);
        let mut cubic = Cubic::new(MSS);
        cubic.on_ack(
            Instant::ZERO,
            &acked,
            &Sender {
                paced: true,
                ..sender(10_000)
            },
        );
        assert_eq!(cubic.window(), 30_000);
    }

    #[test]
    fn later_slow_starts_take_no_notice_of_the_round_trip_time() {
        let mut start = started();
        let lost = Sender {
            in_flight: 0,
            ..sender(80_000)
        };
        start.cubic.on_congestion(
            Instant::ZERO,
            CongestionEvent::Timeout { repeated: false },
            &lost,
        );
        start.cubic.on_recovered(Instant::ZERO, false);
        assert_eq!(
            (start.cubic.window(), start.cubic.slow_start_threshold()),
            (1000, 56_000)
        );
        assert!(start.cubic.start.is_none());
        // Round trips of 50 ms, then of 90 ms: the window doubles all the same, in bursts
        // of any size, up to the threshold.
        start.paced = false;
        start.round(1, 50);
        start.round(2, 50);
        start.round(4, 50);
        start.round(8, 50);
        start.round(16, 90);
        assert_eq!(start.cubic.window(), 32_000);
        let sample = RateSample {
            delivered: 20_000,
            acked: 20_000,
            ..RateSample::default()
        };
        start.cubic.on_ack(
            Instant::ZERO,
            &sample,
            &Sender {
                paced: false,
                ..sender(32_000)
            },
        );
        assert_eq!(start.cubic.window(), 52_000);
    }
}
