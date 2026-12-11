//! The round-trip time of a connection and the retransmission timeout that follows from it
//! (RFC 6298).

use std::time::Duration;

use crate::time::Instant;

/// The timeout before any round trip has been measured.
pub(crate) const INITIAL_RTO: Duration = Duration::from_secs(1);
/// The least a timeout exceeds the smoothed round-trip time by.
pub(crate) const MIN_RTO: Duration = Duration::from_millis(200);
/// The longest timeout.
pub(crate) const MAX_RTO: Duration = Duration::from_secs(120);
/// How long a minimum counts before a later one replaces it.
const MIN_WINDOW: Duration = Duration::from_secs(300);
/// The least a round trip counts as: one that a clock measures as no time at all, as the
/// packets of a stack to itself take, has taken some all the same.
pub(crate) const SHORTEST: Duration = Duration::from_micros(1);

/// What a connection knows about its round-trip time.
#[derive(Clone, Debug)]
pub(crate) struct Rtt {
    /// The smoothed round-trip time; none before the first measurement.
    srtt: Option<Duration>,
    /// The smoothed deviation of the measurements from `srtt`.
    rttvar: Duration,
    /// The latest measurement.
    latest: Duration,
    /// The smallest measurement of the last five minutes, and when it was made.
    min: Option<(Duration, Instant)>,
    /// How many measurements were made.
    samples: u64,
}

impl Default for Rtt {
    fn default() -> Rtt {
        Rtt::new()
    }
}

impl Rtt {
    pub fn new() -> Rtt {
        Rtt {
            srtt: None,
            rttvar: Duration::ZERO,
            latest: Duration::ZERO,
            min: None,
            samples: 0,
        }
    }

    /// Takes a measurement made at `now`.
    pub fn sample(&mut self, now: Instant, measured: Duration) {
        let measured = measured.max(SHORTEST);
        self.latest = measured;
        self.samples += 1;
        match self.srtt {
            None => {
                self.srtt = Some(measured);
                self.rttvar = measured / 2;
            }
            Some(srtt) => {
                // RTTVAR <- 3/4 RTTVAR + 1/4 |SRTT - R'|, then SRTT <- 7/8 SRTT + 1/8 R'.
                self.rttvar = (self.rttvar * 3 + srtt.abs_diff(measured)) / 4;
                self.srtt = Some((srtt * 7 + measured) / 8);
            }
        }
        match self.min {
            Some((min, at)) if measured > min && now.since(at) < MIN_WINDOW => {}
            _ => self.min = Some((measured, now)),
        }
    }

    /// The smoothed round-trip time, if one was measured.
    pub fn smoothed(&self) -> Option<Duration> {
        self.srtt
    }

    /// The smoothed deviation.
    pub fn variation(&self) -> Duration {
        self.rttvar
    }

    /// The latest measurement.
    pub fn latest(&self) -> Duration {
        self.latest
    }

    /// The smallest measurement of the last five minutes.
    pub fn min(&self) -> Option<Duration> {
        self.min.map(|(min, _)| min)
    }

    /// How many measurements were made.
    pub fn samples(&self) -> u64 {
        self.samples
    }

    /// The retransmission timeout: SRTT + max(200 ms, 4 * RTTVAR), in whole milliseconds and
    /// no more than the longest timeout. The 200 milliseconds are what a peer may delay its
    /// acknowledgment by: on a path of any round-trip time, an acknowledgment that was held
    /// back for that long still arrives before the timer runs out. Linux counts the same way.
    pub fn rto(&self) -> Duration {
        match self.srtt {
            None => INITIAL_RTO,
            Some(srtt) => {
                let timeout = srtt + (self.rttvar * 4).max(MIN_RTO);
                Duration::from_millis(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX))
                    .min(MAX_RTO)
            }
        }
    }

    /// The timeout after `backoff` timeouts in a row, each of which doubles it.
    pub fn backed_off(&self, backoff: u32) -> Duration {
        self.rto()
            .saturating_mul(1u32 << backoff.min(16))
            .min(MAX_RTO)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    #[test]
    fn the_timeout_follows_the_measurements() {
        let mut rtt = Rtt::new();
        assert_eq!(
            (rtt.rto(), rtt.smoothed(), rtt.min()),
            (INITIAL_RTO, None, None)
        );
        let now = Instant::from_secs(1);
        // The first measurement: SRTT = R, RTTVAR = R / 2, RTO = SRTT + 4 * RTTVAR.
        rtt.sample(now, ms(100));
        assert_eq!(
            (rtt.smoothed(), rtt.variation(), rtt.rto()),
            (Some(ms(100)), ms(50), ms(300))
        );
        // RTTVAR = 3/4 * 50 + 1/4 * |100 - 200| = 62.5, SRTT = 7/8 * 100 + 1/8 * 200 = 112.5.
        rtt.sample(now, ms(200));
        assert_eq!(
            (rtt.smoothed(), rtt.variation()),
            (
                Some(Duration::from_micros(112_500)),
                Duration::from_micros(62_500)
            )
        );
        assert_eq!(rtt.rto(), ms(362), "112.5 and 250, in whole milliseconds");
        assert_eq!(
            (rtt.latest(), rtt.min(), rtt.samples()),
            (ms(200), Some(ms(100)), 2)
        );
    }

    #[test]
    fn the_timeout_stays_within_its_bounds() {
        let mut rtt = Rtt::new();
        let now = Instant::from_secs(1);
        for _ in 0..50 {
            rtt.sample(now, ms(1));
        }
        assert_eq!(
            rtt.rto(),
            ms(1) + MIN_RTO,
            "steady measurements leave the 200 milliseconds a peer may hold its acknowledgment back"
        );
        assert_eq!(rtt.backed_off(3), ms(1608));
        assert_eq!(rtt.backed_off(30), MAX_RTO);
        for _ in 0..50 {
            rtt.sample(now, Duration::from_secs(200));
        }
        assert_eq!(rtt.rto(), MAX_RTO);
        let mut rtt = Rtt::new();
        rtt.sample(now, Duration::ZERO);
        assert!(rtt.smoothed().unwrap() > Duration::ZERO);
    }

    #[test]
    fn a_minimum_is_forgotten_after_five_minutes() {
        let mut rtt = Rtt::new();
        rtt.sample(Instant::from_secs(0), ms(10));
        rtt.sample(Instant::from_secs(100), ms(30));
        assert_eq!(rtt.min(), Some(ms(10)));
        rtt.sample(Instant::from_secs(299), ms(8));
        assert_eq!(rtt.min(), Some(ms(8)));
        rtt.sample(Instant::from_secs(600), ms(30));
        assert_eq!(rtt.min(), Some(ms(30)));
    }
}
