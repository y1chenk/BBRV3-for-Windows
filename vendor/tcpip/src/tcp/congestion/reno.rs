//! Reno (RFC 5681), counting bytes.

use std::time::Duration;

use super::{Congestion, CongestionEvent, Prr, RateSample, Sender, after_idle, initial_window};
use crate::time::Instant;

/// Reno: the window doubles every round trip in slow start, grows by one packet every round
/// trip after that, and halves when data is lost.
#[derive(Clone, Debug)]
pub struct Reno {
    mss: u32,
    window: u32,
    threshold: u32,
    /// Bytes acknowledged in congestion avoidance that have not yet added up to a packet's
    /// worth of growth.
    credit: u32,
    /// The window and threshold from before the last congestion, to put back if it turns out
    /// not to have been one.
    before: Option<(u32, u32)>,
    /// The reduction that is under way while a loss is repaired.
    reduction: Option<Prr>,
}

impl Reno {
    /// Reno for packets of `mss` bytes.
    pub fn new(mss: u32) -> Reno {
        Reno {
            mss,
            window: initial_window(mss),
            threshold: u32::MAX,
            credit: 0,
            before: None,
            reduction: None,
        }
    }
}

impl Congestion for Reno {
    fn on_sent(&mut self, _now: Instant, bytes: u32, sender: &Sender) {
        self.mss = sender.mss;
        if let Some(reduction) = &mut self.reduction {
            reduction.on_sent(bytes);
        }
    }

    fn on_ack(&mut self, _now: Instant, sample: &RateSample, sender: &Sender) {
        self.mss = sender.mss;
        if let Some(reduction) = &mut self.reduction {
            if let Some(window) = reduction.on_ack(sample, sender) {
                self.window = window;
            }
            return;
        }
        if !sender.window_limited || sample.acked == 0 {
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
        // Congestion avoidance: one packet more for every window delivered.
        self.credit = self.credit.saturating_add(delivered);
        while self.credit >= self.window {
            self.credit -= self.window;
            self.window = self.window.saturating_add(self.mss);
        }
    }

    fn on_congestion(&mut self, _now: Instant, event: CongestionEvent, sender: &Sender) {
        self.mss = sender.mss;
        if event == (CongestionEvent::Timeout { repeated: true }) {
            self.window = sender.in_flight.saturating_add(self.mss);
            return;
        }
        self.before = Some((self.window, self.threshold));
        self.threshold = (sender.flight.min(self.window) / 2).max(2 * self.mss);
        self.credit = 0;
        match event {
            CongestionEvent::Timeout { .. } => {
                // What is still on its way, and one packet: the one that goes again (RFC
                // 5681, section 3.1, with what RFC 8985 leaves in flight after a timeout).
                self.reduction = None;
                self.window = sender.in_flight.saturating_add(self.mss);
            }
            CongestionEvent::Loss | CongestionEvent::Ecn => {
                let reduction = Prr::new(self.threshold, sender);
                self.window = reduction.opening(self.window, sender);
                self.reduction = Some(reduction);
            }
        }
    }

    fn on_recovered(&mut self, _now: Instant, undone: bool) {
        if let Some(reduction) = self.reduction.take() {
            self.window = reduction.target();
        }
        if undone && let Some((window, threshold)) = self.before.take() {
            self.window = self.window.max(window);
            self.threshold = threshold;
        }
    }

    fn on_idle(&mut self, _now: Instant, idle: Duration) {
        (self.window, self.threshold) = after_idle(self.window, self.threshold, idle, self.mss);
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
        "reno"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sender(flight: u32) -> Sender {
        Sender {
            mss: 1000,
            in_flight: flight,
            flight,
            sacked: 0,
            smoothed_rtt: None,
            min_rtt: None,
            delivered: 0,
            lost: 0,
            window_limited: true,
            app_limited: false,
            paced: false,
        }
    }

    fn ack(reno: &mut Reno, acked: u32) {
        let sample = RateSample {
            delivered: acked,
            acked,
            ..RateSample::default()
        };
        reno.on_ack(Instant::ZERO, &sample, &sender(reno.window()));
    }

    #[test]
    fn the_window_grows_fast_then_slowly_and_halves_on_loss() {
        let mut reno = Reno::new(1000);
        assert_eq!(
            (reno.window(), reno.slow_start_threshold()),
            (10_000, u32::MAX)
        );
        ack(&mut reno, 10_000);
        assert_eq!(
            reno.window(),
            20_000,
            "slow start doubles the window in a round trip"
        );
        reno.on_congestion(Instant::ZERO, CongestionEvent::Loss, &sender(20_000));
        reno.on_recovered(Instant::ZERO, false);
        assert_eq!(
            (reno.window(), reno.slow_start_threshold()),
            (10_000, 10_000)
        );
        for _ in 0..10 {
            ack(&mut reno, 1000);
        }
        assert_eq!(
            reno.window(),
            11_000,
            "a window of acknowledgments adds a packet"
        );
        // A timeout with nothing left in flight: one packet.
        reno.on_congestion(
            Instant::ZERO,
            CongestionEvent::Timeout { repeated: false },
            &Sender {
                in_flight: 0,
                ..sender(11_000)
            },
        );
        assert_eq!((reno.window(), reno.slow_start_threshold()), (1000, 5500));
        // The timer runs out again with nothing acknowledged, on a path that takes smaller
        // packets by now: one of those, and the threshold stands.
        reno.on_congestion(
            Instant::ZERO,
            CongestionEvent::Timeout { repeated: true },
            &Sender {
                in_flight: 0,
                mss: 600,
                ..sender(1000)
            },
        );
        assert_eq!((reno.window(), reno.slow_start_threshold()), (600, 5500));
        reno.on_congestion(
            Instant::ZERO,
            CongestionEvent::Timeout { repeated: true },
            &Sender {
                in_flight: 0,
                ..sender(1000)
            },
        );
        assert_eq!((reno.window(), reno.slow_start_threshold()), (1000, 5500));
        ack(&mut reno, 6000);
        assert_eq!(reno.window(), 5500, "slow start ends at the threshold");
        reno.on_congestion(Instant::ZERO, CongestionEvent::Ecn, &sender(1500));
        assert_eq!(
            reno.slow_start_threshold(),
            2000,
            "the threshold is never below two packets"
        );
    }

    #[test]
    fn the_window_comes_down_in_step_with_what_is_delivered() {
        let mut reno = Reno::new(1000);
        ack(&mut reno, 10_000);
        reno.on_congestion(Instant::ZERO, CongestionEvent::Loss, &sender(20_000));
        assert_eq!(reno.slow_start_threshold(), 10_000);
        // Two packets delivered while nineteen and then eighteen are in flight: one may go.
        let delivered = RateSample {
            delivered: 1000,
            ..RateSample::default()
        };
        reno.on_ack(
            Instant::ZERO,
            &delivered,
            &Sender {
                in_flight: 18_000,
                ..sender(20_000)
            },
        );
        assert_eq!(reno.window(), 18_500);
        reno.on_ack(
            Instant::ZERO,
            &delivered,
            &Sender {
                in_flight: 17_000,
                ..sender(20_000)
            },
        );
        assert_eq!(reno.window(), 18_000);
        reno.on_sent(Instant::ZERO, 1000, &sender(17_000));
        reno.on_ack(
            Instant::ZERO,
            &delivered,
            &Sender {
                in_flight: 17_000,
                ..sender(20_000)
            },
        );
        assert_eq!(reno.window(), 17_500);
        reno.on_recovered(Instant::ZERO, false);
        assert_eq!(reno.window(), 10_000, "the repair ends at the threshold");
    }

    #[test]
    fn a_window_that_was_not_used_does_not_grow() {
        let mut reno = Reno::new(1000);
        let limited = Sender {
            window_limited: false,
            ..sender(2000)
        };
        reno.on_ack(
            Instant::ZERO,
            &RateSample {
                delivered: 5000,
                acked: 5000,
                ..RateSample::default()
            },
            &limited,
        );
        assert_eq!(reno.window(), 10_000);
    }

    #[test]
    fn a_congestion_that_was_none_is_undone() {
        let mut reno = Reno::new(1000);
        ack(&mut reno, 30_000);
        reno.on_congestion(
            Instant::ZERO,
            CongestionEvent::Timeout { repeated: false },
            &Sender {
                in_flight: 0,
                ..sender(40_000)
            },
        );
        assert_eq!(reno.window(), 1000);
        reno.on_recovered(Instant::ZERO, true);
        assert_eq!(
            (reno.window(), reno.slow_start_threshold()),
            (40_000, u32::MAX)
        );
        // Found out after the repair has ended.
        reno.on_congestion(Instant::ZERO, CongestionEvent::Loss, &sender(40_000));
        reno.on_recovered(Instant::ZERO, false);
        assert_eq!(
            (reno.window(), reno.slow_start_threshold()),
            (20_000, 20_000)
        );
        reno.on_recovered(Instant::ZERO, true);
        assert_eq!(
            (reno.window(), reno.slow_start_threshold()),
            (40_000, u32::MAX)
        );
        reno.on_idle(Instant::ZERO, Duration::from_secs(700));
        assert_eq!(
            (reno.window(), reno.slow_start_threshold()),
            (10_000, u32::MAX)
        );
    }
}
