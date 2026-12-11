//! Proportional rate reduction (RFC 9937): how a window comes down to its new size while a
//! loss is repaired.

use super::{RateSample, Sender};

/// The reduction of a window from what was in flight when a loss showed to the slow start
/// threshold the controller has chosen. While more is in flight than the threshold, what is
/// sent is in proportion to what is delivered; once less is, what was delivered may be sent
/// again, and a packet more for every acknowledgment that shows progress.
#[derive(Clone, Debug)]
pub struct Prr {
    /// The size the window is to have at the end.
    target: u32,
    /// How many bytes could still be delivered when the reduction began (RecoverFS).
    flight: u32,
    /// How many bytes were delivered since.
    delivered: u64,
    /// How many bytes were sent since.
    out: u64,
}

impl Prr {
    /// Begins a reduction to `target` bytes for the connection `sender` describes.
    pub fn new(target: u32, sender: &Sender) -> Prr {
        Prr {
            target,
            flight: sender.flight.saturating_sub(sender.sacked).max(1),
            delivered: 0,
            out: 0,
        }
    }

    /// The size the window is to have at the end.
    pub fn target(&self) -> u32 {
        self.target
    }

    /// The window as the reduction begins, before an acknowledgment has said what was
    /// delivered: what is in flight, and room for what goes out again first. A reduction that
    /// a timer begins, which no acknowledgment comes with, starts so, as Linux starts it.
    pub fn opening(&self, window: u32, sender: &Sender) -> u32 {
        window.min(sender.in_flight.saturating_add(sender.mss))
    }

    /// Notes that `bytes` bytes were sent.
    pub fn on_sent(&mut self, bytes: u32) {
        self.out += u64::from(bytes);
    }

    /// The window after an acknowledgment, or none when the acknowledgment delivered
    /// nothing and the window stays as it is.
    pub fn on_ack(&mut self, sample: &RateSample, sender: &Sender) -> Option<u32> {
        if sample.delivered == 0 {
            return None;
        }
        self.delivered += u64::from(sample.delivered);
        let (target, in_flight) = (u64::from(self.target), u64::from(sender.in_flight));
        let mut send = if in_flight > target {
            let share =
                (u128::from(self.delivered) * u128::from(target)).div_ceil(u128::from(self.flight));
            (share.min(u128::from(u64::MAX)) as u64).saturating_sub(self.out)
        } else {
            let mut send = self
                .delivered
                .saturating_sub(self.out)
                .max(u64::from(sample.delivered));
            // An acknowledgment that moves on and tells of no further loss shows that the
            // repair goes well.
            if sample.acked > 0 && sample.lost == 0 {
                send += u64::from(sender.mss);
            }
            send.min(target - in_flight)
        };
        if self.out == 0 && send == 0 {
            // The repair starts with what was lost going out again.
            send = u64::from(sender.mss);
        }
        Some((in_flight + send).min(u64::from(u32::MAX)) as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sender(in_flight: u32, flight: u32) -> Sender {
        Sender {
            mss: 1000,
            in_flight,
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

    fn sample(delivered: u32, acked: u32, lost: u32) -> RateSample {
        RateSample {
            delivered,
            acked,
            lost,
            ..RateSample::default()
        }
    }

    #[test]
    fn what_is_sent_follows_what_is_delivered() {
        // Twenty packets in flight, one lost, the window is to halve (RFC 9937, section 8):
        // every second packet delivered lets one out.
        let mut prr = Prr::new(10_000, &sender(19_000, 20_000));
        let mut in_flight = 19_000u32;
        let mut sent = 0;
        for _ in 0..18 {
            in_flight -= 1000;
            let window = prr
                .on_ack(&sample(1000, 0, 0), &sender(in_flight, 20_000))
                .unwrap();
            while in_flight + 1000 <= window {
                in_flight += 1000;
                sent += 1;
                prr.on_sent(1000);
            }
        }
        assert_eq!(sent, 9, "half of what was delivered");
        assert_eq!(in_flight, 10_000);
    }

    #[test]
    fn the_first_acknowledgment_lets_the_lost_packet_out() {
        let mut prr = Prr::new(9000, &sender(10_000, 10_000));
        // What is in flight is at the target already, and nothing was sent: one packet goes.
        assert_eq!(
            prr.on_ack(&sample(1000, 0, 1000), &sender(9000, 10_000)),
            Some(10_000)
        );
        assert_eq!(prr.on_ack(&sample(0, 0, 0), &sender(9000, 10_000)), None);
    }

    #[test]
    fn a_flight_below_the_target_is_filled_again() {
        // Most of the flight was lost: what is delivered goes out again, and a packet more
        // while acknowledgments move on without telling of more loss.
        let mut prr = Prr::new(10_000, &sender(4000, 20_000));
        assert_eq!(
            prr.on_ack(&sample(1000, 1000, 0), &sender(3000, 20_000)),
            Some(5000)
        );
        prr.on_sent(2000);
        // More loss: only what was delivered.
        assert_eq!(
            prr.on_ack(&sample(1000, 0, 1000), &sender(3000, 20_000)),
            Some(4000)
        );
        // Never beyond the target.
        assert_eq!(
            prr.on_ack(&sample(9000, 9000, 0), &sender(9500, 20_000)),
            Some(10_000)
        );
        assert_eq!(prr.target(), 10_000);
    }
}
