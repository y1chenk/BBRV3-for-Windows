//! Congestion control: how much a connection may have in flight, and how fast it may send.

mod bbr;
mod cubic;
mod prr;
mod reno;

use std::sync::Arc;
use std::time::Duration;

pub use bbr::Bbr;
pub use cubic::Cubic;
pub use prr::Prr;
pub use reno::Reno;

use crate::time::Instant;

/// What a congestion controller is told about the connection it controls.
#[derive(Clone, Copy, Debug)]
pub struct Sender {
    /// The largest payload of one packet, in bytes.
    pub mss: u32,
    /// How many bytes are on their way: sent, neither acknowledged nor reported as received
    /// nor counted as lost, and what was sent again of those that were. In
    /// [`Congestion::on_sent`] this is the count before the bytes that are being sent.
    pub in_flight: u32,
    /// What a reduction starts from: the bytes that were sent and not acknowledged before the
    /// event that is being handled (RFC 5681, section 3.1, FlightSize), or what one round
    /// trip has acknowledged of late if that is more (RFC 7661, section 4.5.1, pipeACK).
    pub flight: u32,
    /// How many of those bytes the peer had reported as received by then: they are not
    /// delivered again while a loss is repaired (RFC 9937, section 6.1).
    pub sacked: u32,
    /// The smoothed round-trip time, once one was measured.
    pub smoothed_rtt: Option<Duration>,
    /// The smallest round-trip time of the last minutes.
    pub min_rtt: Option<Duration>,
    /// How many bytes the peer has acknowledged or reported as received in all.
    pub delivered: u64,
    /// How many bytes were counted as lost in all.
    pub lost: u64,
    /// Whether the connection has used its whole window lately; one that the application or
    /// the peer's window holds back gives no reason to enlarge it.
    pub window_limited: bool,
    /// Whether the application has nothing more to send at the moment.
    pub app_limited: bool,
    /// Whether the connection spreads what it sends over time.
    pub paced: bool,
}

/// What an acknowledgment says about the path.
#[derive(Clone, Copy, Debug, Default)]
pub struct RateSample {
    /// Packet-unit feedback from the transmission scoreboard, for controllers
    /// whose model is specified in segments rather than bytes.
    pub wire: PacketFeedback,
    /// How many bytes this acknowledgment newly reported as delivered, cumulatively or in
    /// SACK blocks.
    pub delivered: u32,
    /// How many bytes it acknowledged cumulatively.
    pub acked: u32,
    /// How many bytes it made the connection count as lost.
    pub lost: u32,
    /// How many packets the delivered bytes arrived in at the peer, as far as the connection
    /// can tell.
    pub packets: u32,
    /// The rate at which data was delivered over the time the sample spans, in bytes a
    /// second. None when the acknowledgment gave no sample: it reported nothing new, or the
    /// sample spans less than the smallest round-trip time.
    pub rate: Option<u64>,
    /// How long the sample spans.
    pub interval: Duration,
    /// How many bytes were delivered over that time.
    pub span_delivered: u64,
    /// How many bytes had been delivered in all when the latest packet this acknowledgment
    /// reports was sent. A packet for which this is at least what [`Sender::delivered`] was
    /// at the start of a round trip ends that round trip.
    pub prior_delivered: u64,
    /// How many bytes were in flight right after that packet was sent.
    pub tx_in_flight: u32,
    /// How many bytes were counted as lost between its being sent and now.
    pub span_lost: u32,
    /// Whether the application had nothing to send for part of that time.
    pub app_limited: bool,
    /// The round-trip time this acknowledgment measured.
    pub rtt: Option<Duration>,
    /// Whether the acknowledgment echoed a congestion mark.
    pub ecn: bool,
    /// How many bytes were in flight before this acknowledgment.
    pub prior_in_flight: u32,
}

/// Segment counts for one validated ACK. Pure SYN/FIN have zero data credit.
#[derive(Clone, Copy, Debug, Default)]
pub struct PacketFeedback {
    /// Next transmit deadline in the stack's monotonic microsecond clock.
    pub next_departure_us: u64,
    /// Total data segments delivered.
    pub delivered: u64,
    /// First delivery credits on this ACK.
    pub newly_delivered: u32,
    /// Delivery total at sampled transmission.
    pub prior_delivered: u64,
    /// Losses since sampled transmission.
    pub lost: u32,
    /// Losses declared on this ACK.
    pub newly_lost: u32,
    /// Flight including sampled transmission.
    pub tx_flight: u32,
    /// Flight before this ACK.
    pub prior_flight: u32,
    /// Flight after ACK and loss accounting.
    pub flight: u32,
    /// Receiver delay can contaminate this RTT.
    pub delayed_ack: bool,
    /// A tail probe repaired a loss.
    pub tlp_repair: bool,
    /// ACK covers a tail retransmission.
    pub acking_tlp: bool,
}

/// A stretch of data that the connection has come to count as lost.
#[derive(Clone, Copy, Debug)]
pub struct Lost {
    /// How many bytes it has.
    pub bytes: u32,
    /// How many bytes were in flight right after it was last sent.
    pub tx_in_flight: u32,
    /// How many bytes were counted as lost since it was last sent, itself included.
    pub lost_since: u32,
    /// Whether the application had nothing to send when it was sent.
    pub app_limited: bool,
}

/// What tells a connection that the path is congested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CongestionEvent {
    /// Data was lost and is being repaired while more data flows.
    Loss,
    /// The retransmission timer ran out.
    Timeout {
        /// Whether it ran out before and nothing was acknowledged since: the window is one
        /// packet above what is on its way once more, and what the controller made of the
        /// first timeout stands (RFC 5681, section 3.1).
        repeated: bool,
    },
    /// The peer echoed a congestion mark.
    Ecn,
}

/// A congestion control algorithm. One value controls one connection.
///
/// The connection calls [`Congestion::on_lost`] for every stretch an acknowledgment or a
/// timer makes it count as lost, then [`Congestion::on_congestion`] if that starts a
/// repair, then [`Congestion::on_ack`] for the acknowledgment itself. While it repairs a
/// loss the window is still the controller's to set: [`Prr`] does what RFC 9937 asks of a
/// controller that reduces its window by a factor.
pub trait Congestion: Send {
    /// Packet metadata for a newly detected loss, before the recovery decision.
    fn packet_loss(
        &mut self,
        _now: Instant,
        _sample: PacketFeedback,
        _count: u32,
        _app_limited: bool,
        _sender: &Sender,
    ) {
    }
    /// Whether this sender deliberately constrained data during ProbeRTT.
    fn forced_app_limited(&self) -> bool {
        false
    }
    /// Schedule individual segments on a device without transmit offload.
    fn per_segment_pacing(&self) -> bool {
        false
    }
    /// Data is being sent: `bytes` bytes, new or again.
    fn on_sent(&mut self, now: Instant, bytes: u32, sender: &Sender);
    /// An acknowledgment arrived.
    fn on_ack(&mut self, now: Instant, sample: &RateSample, sender: &Sender);
    /// A stretch of data counts as lost.
    fn on_lost(&mut self, now: Instant, lost: &Lost, sender: &Sender) {
        let _ = (now, lost, sender);
    }
    /// The path showed congestion.
    fn on_congestion(&mut self, now: Instant, event: CongestionEvent, sender: &Sender);
    /// Everything that was outstanding when the congestion showed is acknowledged. `undone`
    /// says that the congestion turned out not to have been one: what it changed is put
    /// back. That may be found out after the repair has ended, so this may be called with
    /// `undone` after it was called without.
    fn on_recovered(&mut self, now: Instant, undone: bool);
    /// The handshake is done, after the SYN of this end went again: the connection starts
    /// with a window of one packet (RFC 5681, section 3.1). Unless the algorithm says
    /// otherwise, that is a timeout and a repair that ends at once.
    fn on_handshake_repeated(&mut self, now: Instant, sender: &Sender) {
        self.on_congestion(now, CongestionEvent::Timeout { repeated: false }, sender);
        self.on_recovered(now, false);
    }
    /// The connection sends again after sending nothing for `idle`, which is longer than its
    /// retransmission timeout.
    fn on_idle(&mut self, now: Instant, idle: Duration);
    /// How many bytes may be in flight.
    fn window(&self) -> u32;
    /// The window below which the connection is in slow start.
    fn slow_start_threshold(&self) -> u32;
    /// How fast to send, in bytes a second, when the algorithm sets the pace itself.
    fn pacing_rate(&self) -> Option<u64>;
    /// Whether the algorithm slows down when the peer echoes a congestion mark. A connection
    /// whose algorithm does not, does not ask routers to mark its packets (RFC 3168,
    /// section 5).
    fn answers_marks(&self) -> bool {
        true
    }
    /// The name of the algorithm.
    fn name(&self) -> &'static str;
}

/// The window a connection starts with: ten packets, at most 14,600 bytes and at least two
/// packets (RFC 6928).
pub fn initial_window(mss: u32) -> u32 {
    mss.saturating_mul(10)
        .min(mss.saturating_mul(2).max(14_600))
}

/// How long a window that the connection does not use is kept as it is (RFC 7661, section
/// 4.4, the non-validated period).
const UNUSED_WINDOW_KEPT: Duration = Duration::from_secs(300);

/// What becomes of a window and a slow start threshold that were not used for `idle`
/// (RFC 7661, section 4.4.3): for every five minutes, the threshold remembers three
/// quarters of the window and the window halves, down to the initial window.
pub fn after_idle(window: u32, threshold: u32, idle: Duration, mss: u32) -> (u32, u32) {
    let (mut window, mut threshold) = (window, threshold);
    let floor = initial_window(mss);
    let mut periods = idle.as_secs() / UNUSED_WINDOW_KEPT.as_secs();
    while periods > 0 && window > floor {
        threshold = threshold.max(window / 4 * 3);
        window = (window / 2).max(floor);
        periods -= 1;
    }
    (window, threshold)
}

/// Makes a controller for a connection with packets of the given size.
pub type Build = Arc<dyn Fn(u32) -> Box<dyn Congestion> + Send + Sync>;

/// Which congestion control a connection uses.
#[derive(Clone, Default)]
pub enum Algorithm {
    /// Reno (RFC 5681).
    Reno,
    /// CUBIC (RFC 9438), leaving slow start by HyStart++ (RFC 9406).
    #[default]
    Cubic,
    /// BBR (draft-ietf-ccwg-bbr).
    Bbr,
    /// An algorithm of the application's own.
    Other(Build),
}

impl std::fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Algorithm::Reno => "Reno",
            Algorithm::Cubic => "Cubic",
            Algorithm::Bbr => "Bbr",
            Algorithm::Other(_) => "Other",
        })
    }
}

impl Algorithm {
    /// A controller for a connection with packets of `mss` bytes. Whatever the controller
    /// chooses at random, it derives from `seed`.
    pub fn build(&self, mss: u32, seed: u64) -> Box<dyn Congestion> {
        match self {
            Algorithm::Reno => Box::new(Reno::new(mss)),
            Algorithm::Cubic => Box::new(Cubic::new(mss)),
            Algorithm::Bbr => Box::new(Bbr::new(mss, seed)),
            Algorithm::Other(build) => build(mss),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_starts_at_ten_packets() {
        assert_eq!(initial_window(1000), 10_000);
        assert_eq!(initial_window(1460), 14_600);
        assert_eq!(initial_window(9000), 18_000);
        assert_eq!(initial_window(536), 5_360);
    }

    #[test]
    fn a_window_that_is_not_used_shrinks_every_five_minutes() {
        let minutes = |count: u64| Duration::from_secs(count * 60);
        assert_eq!(
            after_idle(80_000, 20_000, minutes(4), 1000),
            (80_000, 20_000)
        );
        assert_eq!(
            after_idle(80_000, 20_000, minutes(5), 1000),
            (40_000, 60_000)
        );
        assert_eq!(
            after_idle(80_000, 20_000, minutes(11), 1000),
            (20_000, 60_000)
        );
        assert_eq!(
            after_idle(80_000, u32::MAX, minutes(60), 1000),
            (10_000, u32::MAX)
        );
        assert_eq!(
            after_idle(6000, 3000, minutes(60), 1000),
            (6000, 3000),
            "a window below the initial one stays"
        );
    }
}
