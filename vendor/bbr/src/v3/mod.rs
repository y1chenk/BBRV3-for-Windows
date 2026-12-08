// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright 2025-2026 Zk2u
//! Allocation-free BBRv3 congestion control for packet transports.
//!
//! [`Bbr`] makes congestion decisions. [`Transport`] supplies connection state and
//! receives the congestion window and pacing rate. The transport owns packet
//! storage, rate sampling, loss detection, recovery, and enforcement of both limits.
//! The controller uses fixed algorithm parameters and does not respond to ECN.
//!
//! # Event order
//!
//! Create one controller per connection with [`Bbr::new`], then call [`Bbr::init`].
//! For each transport event:
//!
//! 1. Cache the event clocks. Account for newly delivered and lost packets.
//! 2. Report each newly declared loss with [`Bbr::on_packet_lost`], before recovery reduces the
//!    window.
//! 3. Report congestion-state transitions with [`Bbr::set_state`].
//! 4. Make [`Transport::congestion_state`] reflect the new state, then call [`Bbr::update`] for the
//!    ACK.
//! 5. Enforce the resulting window and pacing rate when sending.
//!
//! Capture [`RateSample::prior_in_flight`] before ACK accounting. All other live
//! transport counters must reflect that accounting before callbacks.
//! A packet's saved send metadata is not a snapshot of the current ACK.
//! Use [`Bbr::cwnd_event`] for idle restart and repaired tail loss.
//! Use [`Bbr::undo_cwnd`] only after the transport establishes that loss was spurious.
//!
//! # Units and valid ranges
//!
//! Windows, flights, delivery counts, losses, and send quanta are packets.
//! MSS is bytes per packet. Pacing rates are bytes per second.
//! Timestamps and RTT observations are unscaled microseconds, except for
//! [`Transport::now_ticks`], which uses [`Transport::TIMER_HZ`].
//! Adapters that track bytes must convert packet quantities consistently.
//!
//! Delivery rates use packets per microsecond, scaled by `2^24` internally.
//! [`DeliveryRate`] states the sample range requirements.
//! Packet counts, rates, and intermediate arithmetic must fit the reference's
//! fixed-width representation. The controller does not validate these invariants.
//! In particular, a nonzero interval alone does not make a delivery sample valid.
//!
//! Compared timer values and delivery boundaries must be less than `2^31`
//! ticks or packets apart. Delivery comparisons use the low 32 bits of the
//! cumulative counter, so ordinary counter wrap is supported.
//! Keep the event clocks consistent as described by [`Transport`].
//!
//! The [BBR specification](https://datatracker.ietf.org/doc/draft-ietf-ccwg-bbr/)
//! describes delivery-rate sampling and the bandwidth and RTT model.

#![deny(missing_docs)]

use core::{
    cmp::{max, min},
    num::{NonZeroU32, NonZeroU64},
};

const BW_SCALE: u32 = 24;
const BW_UNIT: u64 = 1 << BW_SCALE;
const GAIN_SCALE: u32 = 8;
const UNIT: u32 = 1 << GAIN_SCALE;
const STARTUP_PACING_GAIN: u32 = UNIT * 277 / 100 + 1;
const STARTUP_CWND_GAIN: u32 = UNIT * 2;
const DRAIN_GAIN: u32 = UNIT / 2;
const MIN_CWND: u32 = 4;
const LOSS_THRESHOLD: u32 = UNIT * 2 / 100;
const LOSS_REDUCTION: u32 = UNIT - UNIT * 30 / 100;
const MIN_RTT_WINDOW_SECONDS: u32 = 10;
const PROBE_RTT_WINDOW_MS: u32 = 5_000;
const PROBE_RTT_DURATION_MS: u32 = 200;
const ACK_EPOCH_RESET: u32 = 1 << 20;

/// The transport's congestion state, independent of BBR's internal operating mode.
///
/// Report transitions through [`Bbr::set_state`]. These states describe recovery,
/// not commands to change the BBR algorithm or enable ECN processing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum CongestionState {
    /// Normal operation without a congestion-recovery episode.
    #[default]
    Open,
    /// Reordering or duplicate ACKs without entry into loss recovery.
    Disorder,
    /// A congestion-window-reduction episode distinct from loss recovery.
    Cwr,
    /// Recovery from detected loss without a retransmission timeout.
    Recovery,
    /// Timeout loss, with a policy distinct from ordinary [`Self::Recovery`].
    Loss,
}

/// A valid delivery-rate observation from a sampled packet's send metadata.
///
/// The transport derives both intervals from its delivery sampler. This
/// observation is not the current ACK's packet count divided by its arrival gap.
/// Select the applicable packet metadata when one ACK acknowledges multiple packets.
///
/// `delivered` must be at most [`i32::MAX`]. `interval_us` must be at most
/// [`i64::MAX`] microseconds. The rate `ceil(delivered * 2^24 / interval_us)`
/// must fit `u32`. A zero delivered count is valid with a valid interval.
#[derive(Clone, Copy, Debug)]
pub struct DeliveryRate {
    /// Packets delivered since the sampled packet's saved delivery counter.
    pub delivered: u32,
    /// The larger of the sample's send interval and ACK-delivery interval, in microseconds.
    ///
    /// This interval must be positive. It is not the sampled packet's RTT.
    pub interval_us: NonZeroU64,
    /// Cumulative delivered counter saved when the sampled packet was sent, in packets.
    ///
    /// This uses the same counter as [`Transport::delivered`] and identifies packet-timed rounds.
    pub prior_delivered: u64,
}

/// Measurements for one ACK, after delivery and loss accounting.
///
/// `newly_acked` and `newly_lost` describe only this ACK.
/// `delivery`, `tx_in_flight`, `lost`, and `is_app_limited` describe the sampled
/// packet and its measurement interval. Do not substitute current flight or
/// cumulative loss totals for those sampled values.
///
/// [`Default`] contains no delivery-rate or RTT observation and zero packet counts.
/// Missing observations do not remove the need to report ACK and loss counts.
#[derive(Clone, Copy, Debug, Default)]
pub struct RateSample {
    /// Delivery-rate observation, or `None` when no valid interval or count is available.
    pub delivery: Option<DeliveryRate>,
    /// RTT observation in microseconds, or `None` when no RTT observation is available.
    ///
    /// `Some(0)` is a measured RTT rounded below one microsecond, not unknown RTT.
    /// Measured values must be below `u32::MAX`, which the minimum-RTT model reserves for unknown
    /// RTT.
    pub rtt_us: Option<u32>,
    /// Packets newly delivered by this ACK, without recounting earlier deliveries.
    pub newly_acked: u32,
    /// Packets newly declared lost while processing this ACK.
    pub newly_lost: u32,
    /// Packets in flight immediately before processing this ACK.
    pub prior_in_flight: u32,
    /// Packets in flight when the sampled packet was sent, including that packet.
    pub tx_in_flight: u32,
    /// Packets lost since the sampled packet's saved cumulative loss counter.
    ///
    /// This is current cumulative losses minus the send-time counter.
    /// It is neither the send-time counter itself nor necessarily [`Self::newly_lost`].
    pub lost: u32,
    /// Whether the delivery sampler marked this sample as application-limited.
    ///
    /// Use the sampled packet's metadata, not the transport's current marker.
    /// Such samples can raise the bandwidth estimate but do not lower its maximum.
    pub is_app_limited: bool,
    /// Whether the RTT observation can include delay from the receiver's ACK policy.
    ///
    /// A delayed ACK can reduce the RTT minimum, but cannot refresh an expired
    /// probe minimum with a larger RTT.
    pub is_ack_delayed: bool,
    /// Whether this ACK covers the sequence retransmitted by a tail-loss probe.
    ///
    /// This flag prevents a round-boundary reset of the latest delivery filters.
    /// It does not replace [`CwndEvent::TlpRecovery`] when the probe repairs loss.
    pub is_acking_tlp_retransmission: bool,
}

/// Send-time measurements for one packet or coalesced group newly declared lost.
///
/// Pass this sample to [`Bbr::on_packet_lost`] after updating cumulative losses.
/// Use `None` instead when the send metadata is unavailable.
#[derive(Clone, Copy, Debug)]
pub struct LossSample {
    /// Send-time flight in packets, including this packet or coalesced group.
    pub tx_in_flight: u32,
    /// Current cumulative losses minus the cumulative losses saved at send time, in packets.
    ///
    /// Include this newly lost packet or group in the current total.
    /// Do not supply the cumulative counter itself.
    pub lost: u32,
    /// Positive number of packets in this lost packet or coalesced group.
    ///
    /// Normally this count does not exceed either [`Self::tx_in_flight`] or
    /// [`Self::lost`]. Their differences must fit a nonnegative `i32`.
    pub packet_count: NonZeroU32,
    /// Whether the lost packet's send metadata marks its data as application-limited.
    pub is_app_limited: bool,
}

/// Notifications for [`Bbr::cwnd_event`] outside ordinary ACK processing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CwndEvent {
    /// Transmission resumes after an idle period.
    ///
    /// Report this while the transport's application-limited marker is active.
    /// BBR ignores this event when [`Transport::is_app_limited`] is false.
    TxStart,
    /// A tail-loss probe repairs loss of one packet.
    ///
    /// This reports repaired loss, not merely transmission or acknowledgment of a probe.
    TlpRecovery {
        /// Whether the original data, not the retransmission, was application-limited.
        is_app_limited: bool,
    },
}

/// Connection state and environment hooks supplied by a packet transport.
///
/// Getters expose current state. Setters must update the state that later getters
/// return, including later calls within the same controller callback.
/// The controller does not send packets or enforce these outputs itself.
///
/// # Clocks
///
/// Cache both clocks at the start of each event. All clock reads during that
/// event must return the cached values, even when a callback reads them repeatedly.
/// [`Self::now_us`] is monotonic. [`Self::now_ticks`] is a wrapping timer clock
/// for RTT filter windows and ProbeRTT deadlines.
///
/// [`Self::TIMER_HZ`] must be positive. Ten seconds in timer ticks must fit a
/// positive signed 32-bit distance. The default clock uses microsecond ticks.
/// Override both timer hooks when the transport uses a different timer frequency.
///
/// # Application-limited samples
///
/// The transport owns an application-limited delivery marker. Save its status
/// in each packet's send metadata for future rate and loss samples.
/// [`Self::mark_app_limited_until`] replaces this marker during ProbeRTT, when
/// BBR deliberately limits flight. Clear the marker only after delivery passes
/// its boundary, not when the application next supplies data.
///
/// The optional hooks have defaults for a transport without offload bursts,
/// pacing backlog, or receiver ACK control. Override them to describe the actual
/// send path, not to tune the BBR algorithm.
pub trait Transport {
    /// Positive number of timer ticks per second for [`Self::now_ticks`].
    ///
    /// The default is one million ticks per second. See the trait's clock range requirements.
    const TIMER_HZ: u32 = 1_000_000;
    /// Cached wrapping timer clock in units of `1 / TIMER_HZ` seconds.
    ///
    /// The default returns the low 32 bits of [`Self::now_us`].
    /// A different [`Self::TIMER_HZ`] requires a matching override.
    fn now_ticks(&self) -> u32 {
        self.now_us() as u32
    }
    /// Monotonic microsecond timestamp cached for the current transport event.
    fn now_us(&self) -> u64;
    /// Cumulative packets delivered, after accounting for the current event.
    ///
    /// Count each packet once, including delivery reported through selective acknowledgments.
    /// Packet metadata and [`DeliveryRate::prior_delivered`] must use this same counter.
    fn delivered(&self) -> u64;
    /// Current packets in flight after delivery and loss accounting.
    ///
    /// This includes transmitted packets still outstanding in the network.
    /// It excludes packets retired as delivered or lost.
    fn packets_in_flight(&self) -> u32;
    /// Current congestion window in packets.
    ///
    /// Supply a positive initial window before [`Bbr::init`].
    fn cwnd(&self) -> u32;
    /// Store the congestion window in packets for subsequent sends and getter calls.
    ///
    /// A smaller window does not cancel outstanding packets. It restricts new sends.
    fn set_cwnd(&mut self, cwnd: u32);
    /// Positive maximum segment size used to convert packet rates to bytes per second.
    ///
    /// Return bytes per packet, consistent with the transport's packet-count accounting.
    fn mss(&self) -> u32;
    /// Current pacing rate in bytes per second.
    fn pacing_rate(&self) -> u64;
    /// Store the pacing rate in bytes per second.
    ///
    /// Apply the new rate to the send scheduler without granting extra pacing credit.
    fn set_pacing_rate(&mut self, rate: u64);
    /// Positive pacing-rate ceiling in bytes per second.
    ///
    /// Use `u64::MAX` when the transport imposes no rate ceiling.
    fn max_pacing_rate(&self) -> u64;
    /// Whether recent sending was constrained by the congestion window.
    ///
    /// Retain send-side evidence of this constraint across ACK processing.
    /// Lack of application data or pacing credit alone must not set this flag.
    /// Multiple sending limits can coexist.
    /// Do not infer it from post-ACK flight: ACK accounting already removes delivered packets.
    /// The controller uses this evidence when increasing flight during bandwidth probing.
    fn is_cwnd_limited(&self) -> bool;
    /// Return a uniformly distributed integer in `0..upper`.
    ///
    /// The controller supplies a positive `upper` to randomize bandwidth-probe timing.
    fn random_below(&mut self, upper: u32) -> u32;
    /// Smoothed RTT in unscaled microseconds, or `None` before an observation exists.
    ///
    /// `Some(0)` is an observed RTT rounded below one microsecond.
    /// Initial pacing clamps that value to one microsecond.
    /// Only `None` selects the provisional one-millisecond RTT for initial pacing.
    /// Convert any transport-specific fractional scaling before returning this value.
    fn srtt_us(&self) -> Option<u32>;
    /// Raw minimum RTT in microseconds available at [`Bbr::init`], or `None` if unknown.
    ///
    /// This is not the smoothed RTT. `Some(0)` is a valid measured minimum.
    /// Measured values must be below `u32::MAX`, which the controller reserves for unknown RTT.
    fn min_rtt_us(&self) -> Option<u32>;
    /// Current congestion state, consistent with transitions reported to [`Bbr::set_state`].
    fn congestion_state(&self) -> CongestionState;
    /// Whether the transport's application-limited delivery marker is currently active.
    ///
    /// This is live marker state, not the status of a packet sampled by the current ACK.
    fn is_app_limited(&self) -> bool;
    /// Replace the application-limited marker with this cumulative delivered boundary, in packets.
    ///
    /// Save the marker's active status in subsequently transmitted packet metadata.
    /// Keep it active until [`Self::delivered`] passes the boundary using wrapping
    /// delivery comparisons. Equality does not clear the marker.
    /// The controller supplies a boundary whose low 32 bits are nonzero.
    /// Do not extend it with `max`, clear it on send, or mark only the current ACK.
    fn mark_app_limited_until(&mut self, delivered: u64);

    /// Maximum permitted congestion window in packets.
    ///
    /// The default `u32::MAX` adds no transport-specific limit.
    /// Supply a positive limit. A limit below four packets overrides BBR's usual minimum.
    fn cwnd_clamp(&self) -> u32 {
        u32::MAX
    }
    /// Window in packets saved by the transport before BBR initialization.
    ///
    /// BBR reads this only in [`Bbr::init`] to seed its recovery snapshot.
    /// The default zero means that no earlier window is available.
    fn prior_cwnd(&self) -> u32 {
        0
    }
    /// Positive packet count of a send or offload burst at the current pacing rate.
    ///
    /// The argument is BBR's minimum RTT in microseconds. `None` means unknown RTT,
    /// while `Some(0)` is a valid measured minimum.
    /// Offload adapters include the minimum-RTT allowance used by their send path.
    /// BBR budgets three quanta in its window and projects flight at the next departure.
    /// Return a count whose three-quantum budget fits `u32`.
    /// The default is one packet for a transport without coalescing.
    fn send_quantum(&self, _min_rtt_us: Option<u32>) -> u32 {
        1
    }
    /// Earliest scheduled departure of the next send quantum, in monotonic microseconds.
    ///
    /// Use the same clock as [`Self::now_us`].
    /// This describes queued pacing work, not an RTT or a time relative to this event.
    /// The default returns the event time and represents no pacing backlog.
    fn next_departure_us(&self) -> u64 {
        self.now_us()
    }
    /// Request receiver behavior that favors prompt ACKs when `enabled` is true.
    ///
    /// Initialization requests this mode. The default ignores the request.
    /// This hook does not generate ACKs or supply RTT samples.
    fn set_fast_ack_mode(&mut self, _enabled: bool) {}
    /// Store a slow-start threshold in packets for optional transport monitoring.
    ///
    /// Initialization supplies `0x7fff_ffff`. Leaving Startup supplies a model-based threshold.
    /// The default ignores this output. BBR never reads it as a control input.
    fn set_ssthresh(&mut self, _ssthresh: u32) {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum BbrMode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum ProbePhase {
    Up,
    Down,
    Cruise,
    Refill,
}

impl ProbePhase {
    fn pacing_gain(self) -> u32 {
        match self {
            Self::Up => UNIT * 5 / 4,
            Self::Down => UNIT * 91 / 100,
            Self::Cruise | Self::Refill => UNIT,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum AckPhase {
    Init,
    Refilling,
    ProbeStarting,
    ProbeFeedback,
    ProbeStopping,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum UndoState {
    None,
    Startup,
    ProbeBwUp,
}

/// Per-connection BBRv3 model and state machine without allocation or runtime dependencies.
///
/// [`Self::new`] and [`Default`] create an uninitialized controller.
/// Call [`Self::init`] with the connection's transport before any event callback.
/// Reinitialization discards all previous model and recovery state.
///
/// The transport retains the congestion window and pacing rate.
/// Controller callbacks read and update them through [`Transport`].
/// Honor both limits when sending. A window reduction can leave current flight
/// above the window, which prevents new sends rather than removing outstanding data.
///
/// Follow the module's event order when ACKs also report loss or change
/// the transport's congestion state.
#[derive(Clone, Debug)]
pub struct Bbr {
    min_rtt_us: u32,
    min_rtt_stamp: u32,
    probe_rtt_done_stamp: u32,
    probe_rtt_min_us: u32,
    probe_rtt_min_stamp: u32,
    next_rtt_delivered: u64,
    cycle_mstamp: u64,
    mode: BbrMode,
    prev_ca_state: CongestionState,
    round_start: bool,
    bw_probe_up_rounds: u32,
    try_fast_path: bool,
    idle_restart: bool,
    probe_rtt_round_done: bool,
    init_cwnd: u32,
    pacing_gain: u32,
    cwnd_gain: u32,
    full_bw_reached: bool,
    full_bw_cnt: u32,
    cycle_idx: ProbePhase,
    has_seen_rtt: bool,
    undo_state: UndoState,
    prior_cwnd: u32,
    full_bw: u32,
    ack_epoch_mstamp: u64,
    extra_acked: [u16; 2],
    ack_epoch_acked: u32,
    extra_acked_win_rtts: u32,
    extra_acked_win_idx: usize,
    full_bw_now: bool,
    loss_yet_in_recovery: bool,
    drain_rounds: u32,
    loss_round_delivered: u64,
    undo_bw_lo: u32,
    undo_inflight_lo: u32,
    undo_inflight_hi: u32,
    bw_latest: u32,
    bw_lo: u32,
    bw_hi: [u32; 2],
    inflight_latest: u32,
    inflight_lo: u32,
    inflight_hi: u32,
    bw_probe_up_cnt: u32,
    bw_probe_up_acks: u32,
    probe_wait_us: u32,
    bw_probe_samples: bool,
    prev_probe_too_high: bool,
    stopped_risky_probe: bool,
    rounds_since_probe: u32,
    loss_round_start: bool,
    loss_in_round: bool,
    ack_phase: AckPhase,
    loss_events_in_round: u32,
    initialized: bool,
}

// Both timestamps and round boundaries use the reference's signed 32-bit distance.
fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
fn after(a: u32, b: u32) -> bool {
    before(b, a)
}
fn counter_before(a: u64, b: u64) -> bool {
    before(a as u32, b as u32)
}

/// Read-only model values for the Windows relay's per-connection telemetry.
#[derive(Clone, Copy, Debug)]
pub struct ModelSnapshot {
    /// Primary operating state.
    pub state: &'static str,
    /// Current ProbeBW subphase while probing bandwidth.
    pub phase: Option<&'static str>,
    /// Peak delivery rate in packets per microsecond, scaled by 2^24.
    pub max_bw_q24: u32,
    /// Path propagation estimate in microseconds.
    pub min_rtt_us: Option<u32>,
    /// Long-term flight limit in packets, once learned.
    pub inflight_hi: Option<u32>,
    /// Current pacing gain, scaled by 256.
    pub pacing_gain_q8: u32,
}

impl Bbr {
    /// Observe the current model without changing any controller state.
    pub fn model_snapshot(&self) -> ModelSnapshot {
        ModelSnapshot {
            state: match self.mode {
                BbrMode::Startup => "Startup",
                BbrMode::Drain => "Drain",
                BbrMode::ProbeBw => "ProbeBW",
                BbrMode::ProbeRtt => "ProbeRTT",
            },
            phase: (self.mode == BbrMode::ProbeBw).then_some(match self.cycle_idx {
                ProbePhase::Up => "UP",
                ProbePhase::Down => "DOWN",
                ProbePhase::Cruise => "CRUISE",
                ProbePhase::Refill => "REFILL",
            }),
            max_bw_q24: self.max_bw(),
            min_rtt_us: (self.min_rtt_us != u32::MAX).then_some(self.min_rtt_us),
            inflight_hi: (self.inflight_hi != u32::MAX).then_some(self.inflight_hi),
            pacing_gain_q8: self.pacing_gain,
        }
    }
}

impl Default for Bbr {
    fn default() -> Self {
        Self::new()
    }
}

impl Bbr {
    /// Construct an uninitialized controller without reading a transport.
    ///
    /// This is also the behavior of [`Default`].
    /// Call [`Self::init`] before any event callback.
    pub const fn new() -> Self {
        Self {
            min_rtt_us: 0,
            min_rtt_stamp: 0,
            probe_rtt_done_stamp: 0,
            probe_rtt_min_us: 0,
            probe_rtt_min_stamp: 0,
            next_rtt_delivered: 0,
            cycle_mstamp: 0,
            mode: BbrMode::Startup,
            prev_ca_state: CongestionState::Open,
            round_start: false,
            bw_probe_up_rounds: 0,
            try_fast_path: false,
            idle_restart: false,
            probe_rtt_round_done: false,
            init_cwnd: 0,
            pacing_gain: 0,
            cwnd_gain: 0,
            full_bw_reached: false,
            full_bw_cnt: 0,
            cycle_idx: ProbePhase::Up,
            has_seen_rtt: false,
            undo_state: UndoState::None,
            prior_cwnd: 0,
            full_bw: 0,
            ack_epoch_mstamp: 0,
            extra_acked: [0; 2],
            ack_epoch_acked: 0,
            extra_acked_win_rtts: 0,
            extra_acked_win_idx: 0,
            full_bw_now: false,
            loss_yet_in_recovery: false,
            drain_rounds: 0,
            loss_round_delivered: 0,
            undo_bw_lo: 0,
            undo_inflight_lo: 0,
            undo_inflight_hi: 0,
            bw_latest: 0,
            bw_lo: 0,
            bw_hi: [0; 2],
            inflight_latest: 0,
            inflight_lo: 0,
            inflight_hi: 0,
            bw_probe_up_cnt: 0,
            bw_probe_up_acks: 0,
            probe_wait_us: 0,
            bw_probe_samples: false,
            prev_probe_too_high: false,
            stopped_risky_probe: false,
            rounds_since_probe: 0,
            loss_round_start: false,
            loss_in_round: false,
            ack_phase: AckPhase::Init,
            loss_events_in_round: 0,
            initialized: false,
        }
    }

    /// Initialize or reset the controller from the transport's current connection state.
    ///
    /// Supply a positive congestion window, valid RTT observations, and cached event
    /// clocks through [`Transport`]. The controller starts in Startup.
    /// It records the initial window, delivery boundary, raw minimum RTT, and prior recovery
    /// window. Its saved initial-window fallback is at most 127 packets.
    ///
    /// This sets initial pacing from the current window and [`Transport::srtt_us`],
    /// subject to [`Transport::max_pacing_rate`]. It does not change the current window.
    /// It also requests fast ACK mode and writes the monitoring slow-start threshold.
    /// Repeated calls reset all model, phase, filter, and undo state.
    pub fn init<T: Transport>(&mut self, transport: &mut T) {
        *self = Self::new();
        self.initialized = true;
        self.init_cwnd = min(127, transport.cwnd());
        self.prior_cwnd = transport.prior_cwnd();
        transport.set_ssthresh(0x7fff_ffff);
        self.next_rtt_delivered = transport.delivered();
        self.probe_rtt_min_us = transport.min_rtt_us().unwrap_or(u32::MAX);
        self.min_rtt_us = self.probe_rtt_min_us;
        self.probe_rtt_min_stamp = transport.now_ticks();
        self.min_rtt_stamp = self.probe_rtt_min_stamp;
        self.init_pacing_rate(transport);
        self.ack_epoch_mstamp = transport.now_us();
        self.loss_round_delivered = transport.delivered().wrapping_add(1);
        self.reset_lower_bounds();
        self.inflight_hi = u32::MAX;
        self.bw_probe_up_cnt = u32::MAX;
        transport.set_fast_ack_mode(true);
    }

    fn max_bw(&self) -> u32 {
        max(self.bw_hi[0], self.bw_hi[1])
    }
    fn bw(&self) -> u32 {
        min(self.max_bw(), self.bw_lo)
    }

    fn pacing_rate<T: Transport>(&self, transport: &T, bw: u32, gain: u32) -> u64 {
        // Keep each truncation at the same stage as the reference fixed-point math.
        let rate = (bw as u64)
            .wrapping_mul(transport.mss() as u64)
            .wrapping_mul(gain as u64)
            >> GAIN_SCALE;
        let rate = rate.wrapping_mul(10_000 * 99) >> BW_SCALE;
        min(max(rate, 1), transport.max_pacing_rate())
    }

    fn init_pacing_rate<T: Transport>(&mut self, transport: &mut T) {
        let rtt = match transport.srtt_us() {
            Some(rtt) => {
                self.has_seen_rtt = true;
                max(rtt, 1)
            }
            None => 1_000,
        };
        let bw = ((transport.cwnd() as u64 * BW_UNIT) / rtt as u64) as u32;
        let rate = self.pacing_rate(transport, bw, STARTUP_PACING_GAIN);
        transport.set_pacing_rate(rate);
    }

    fn set_pacing_rate<T: Transport>(&mut self, transport: &mut T, gain: u32) {
        let rate = self.pacing_rate(transport, self.bw(), gain);
        if !self.has_seen_rtt && transport.srtt_us().is_some() {
            self.init_pacing_rate(transport);
        }
        if self.full_bw_reached || rate > transport.pacing_rate() {
            transport.set_pacing_rate(rate);
        }
    }

    fn save_cwnd<T: Transport>(&mut self, transport: &T) {
        if self.prev_ca_state < CongestionState::Recovery && self.mode != BbrMode::ProbeRtt {
            self.prior_cwnd = transport.cwnd();
        } else {
            self.prior_cwnd = max(self.prior_cwnd, transport.cwnd());
        }
    }

    /// Process an idle restart or a tail-loss probe that repairs one packet.
    ///
    /// For [`CwndEvent::TxStart`], preserve the active application-limited marker
    /// until this call. Without that marker, the controller ignores the event.
    /// An accepted restart begins a new ACK-aggregation epoch and suppresses immediate ProbeRTT
    /// entry. A later valid delivery sample with a positive delivered count clears that
    /// suppression. A restart in ProbeBW can adjust pacing toward the model's unit gain.
    /// A restart in ProbeRTT can complete an expired probe and restore its saved window.
    ///
    /// [`CwndEvent::TlpRecovery`] records one repaired loss and can end an excessive
    /// bandwidth probe. Supply the original data's application-limited status.
    /// The event does not declare which packets to retransmit or update transport counters.
    pub fn cwnd_event<T: Transport>(&mut self, transport: &mut T, event: CwndEvent) {
        match event {
            CwndEvent::TxStart => {
                if !transport.is_app_limited() {
                    return;
                }
                self.idle_restart = true;
                self.ack_epoch_mstamp = transport.now_us();
                self.ack_epoch_acked = 0;
                if self.mode == BbrMode::ProbeBw {
                    self.set_pacing_rate(transport, UNIT);
                } else if self.mode == BbrMode::ProbeRtt {
                    self.check_probe_rtt_done(transport);
                }
            }
            CwndEvent::TlpRecovery { is_app_limited } => {
                self.note_loss(transport);
                if !self.bw_probe_samples {
                    return;
                }
                let flight = self.inflight_latest.wrapping_add(1);
                if Self::inflight_too_high(flight, 1) {
                    self.handle_inflight_too_high(transport, flight, is_app_limited);
                }
            }
        }
    }

    fn bdp(&self, bw: u32, gain: u32) -> u32 {
        if self.min_rtt_us == u32::MAX {
            return self.init_cwnd;
        }
        let product = (bw as u64 * self.min_rtt_us as u64).wrapping_mul(gain as u64);
        (((product >> GAIN_SCALE).wrapping_add(BW_UNIT - 1)) / BW_UNIT) as u32
    }

    fn quantum<T: Transport>(&self, transport: &T) -> u32 {
        transport.send_quantum(if self.min_rtt_us == u32::MAX {
            None
        } else {
            Some(self.min_rtt_us)
        })
    }

    fn quantization_budget<T: Transport>(&self, transport: &T, cwnd: u32) -> u32 {
        let cwnd = max(max(cwnd, self.quantum(transport).wrapping_mul(3)), MIN_CWND);
        if self.mode == BbrMode::ProbeBw && self.cycle_idx == ProbePhase::Up {
            cwnd.wrapping_add(2)
        } else {
            cwnd
        }
    }

    fn inflight<T: Transport>(&self, transport: &T, bw: u32, gain: u32) -> u32 {
        self.quantization_budget(transport, self.bdp(bw, gain))
    }

    fn packets_in_network<T: Transport>(&self, transport: &T, flight: u32) -> u32 {
        let interval = transport
            .next_departure_us()
            .saturating_sub(transport.now_us());
        let delivered = ((self.bw() as u64).wrapping_mul(interval) >> BW_SCALE) as u32;
        let flight = if self.pacing_gain > UNIT {
            flight.wrapping_add(self.quantum(transport))
        } else {
            flight
        };
        flight.saturating_sub(delivered)
    }

    fn probe_rtt_cwnd(&self) -> u32 {
        max(MIN_CWND, self.bdp(self.bw(), UNIT / 2))
    }

    fn set_cwnd<T: Transport>(&mut self, transport: &mut T, acked: u32) {
        let mut cwnd = transport.cwnd();
        if acked != 0 {
            let aggregation_cap = (self.bw() as u64 * 100_000 / BW_UNIT) as u32;
            let aggregation = min(
                max(self.extra_acked[0], self.extra_acked[1]) as u32,
                aggregation_cap,
            );
            let target = self.quantization_budget(
                transport,
                self.bdp(self.bw(), self.cwnd_gain)
                    .wrapping_add(aggregation),
            );
            self.try_fast_path = false;
            if self.full_bw_reached {
                cwnd = cwnd.wrapping_add(acked);
                if cwnd >= target {
                    cwnd = target;
                    self.try_fast_path = true;
                }
            } else if cwnd < target || cwnd < 2 * self.init_cwnd {
                cwnd = cwnd.wrapping_add(acked);
            } else {
                self.try_fast_path = true;
            }
            cwnd = max(cwnd, MIN_CWND);
        }
        cwnd = min(cwnd, transport.cwnd_clamp());
        if self.mode == BbrMode::ProbeRtt {
            cwnd = min(cwnd, self.probe_rtt_cwnd());
        }
        transport.set_cwnd(cwnd);
    }

    fn update_round<T: Transport>(&mut self, transport: &T, sample: &RateSample) {
        self.round_start = false;
        if let Some(rate) = sample.delivery
            && !counter_before(rate.prior_delivered, self.next_rtt_delivered)
        {
            self.next_rtt_delivered = transport.delivered();
            self.round_start = true;
        }
    }

    fn sample_bw(sample: &RateSample) -> u32 {
        match sample.delivery {
            Some(rate) => (rate.delivered as u64 * BW_UNIT).div_ceil(rate.interval_us.get()) as u32,
            None => 0,
        }
    }

    fn update_ack_aggregation<T: Transport>(&mut self, transport: &T, sample: &RateSample) {
        if sample.newly_acked == 0 || sample.delivery.is_none() {
            return;
        }
        if self.round_start {
            self.extra_acked_win_rtts = min(31, self.extra_acked_win_rtts + 1);
            let rounds = if self.full_bw_reached { 5 } else { 1 };
            if self.extra_acked_win_rtts >= rounds {
                self.extra_acked_win_rtts = 0;
                self.extra_acked_win_idx ^= 1;
                self.extra_acked[self.extra_acked_win_idx] = 0;
            }
        }
        let elapsed = transport.now_us().saturating_sub(self.ack_epoch_mstamp) as u32;
        let mut expected = (self.bw() as u64 * elapsed as u64 / BW_UNIT) as u32;
        if self.ack_epoch_acked <= expected
            || self.ack_epoch_acked.wrapping_add(sample.newly_acked) >= ACK_EPOCH_RESET
        {
            self.ack_epoch_acked = 0;
            self.ack_epoch_mstamp = transport.now_us();
            expected = 0;
        }
        self.ack_epoch_acked = min(
            ACK_EPOCH_RESET - 1,
            self.ack_epoch_acked.wrapping_add(sample.newly_acked),
        );
        let extra = min(
            self.ack_epoch_acked.wrapping_sub(expected),
            transport.cwnd(),
        );
        if extra > self.extra_acked[self.extra_acked_win_idx] as u32 {
            self.extra_acked[self.extra_acked_win_idx] = extra as u16;
        }
    }

    fn milliseconds_to_ticks<T: Transport>(milliseconds: u32) -> u32 {
        (milliseconds as u64 * T::TIMER_HZ as u64).div_ceil(1_000) as u32
    }

    fn check_probe_rtt_done<T: Transport>(&mut self, transport: &mut T) {
        if self.probe_rtt_done_stamp == 0
            || !after(transport.now_ticks(), self.probe_rtt_done_stamp)
        {
            return;
        }
        self.probe_rtt_min_stamp = transport.now_ticks();
        transport.set_cwnd(max(transport.cwnd(), self.prior_cwnd));
        self.reset_lower_bounds();
        if self.full_bw_reached {
            self.mode = BbrMode::ProbeBw;
            self.start_probe_down(transport);
            self.start_probe_cruise();
        } else {
            self.mode = BbrMode::Startup;
        }
    }

    fn update_min_rtt<T: Transport>(&mut self, transport: &mut T, sample: &RateSample) {
        let now = transport.now_ticks();
        let probe_window = Self::milliseconds_to_ticks::<T>(PROBE_RTT_WINDOW_MS);
        let probe_expired = after(now, self.probe_rtt_min_stamp.wrapping_add(probe_window));
        if let Some(rtt) = sample.rtt_us
            && (rtt < self.probe_rtt_min_us || (probe_expired && !sample.is_ack_delayed))
        {
            self.probe_rtt_min_us = rtt;
            self.probe_rtt_min_stamp = now;
        }
        let min_rtt_deadline = self
            .min_rtt_stamp
            .wrapping_add(MIN_RTT_WINDOW_SECONDS.wrapping_mul(T::TIMER_HZ));
        if self.probe_rtt_min_us <= self.min_rtt_us || after(now, min_rtt_deadline) {
            self.min_rtt_us = self.probe_rtt_min_us;
            self.min_rtt_stamp = self.probe_rtt_min_stamp;
        }
        if probe_expired && !self.idle_restart && self.mode != BbrMode::ProbeRtt {
            self.mode = BbrMode::ProbeRtt;
            self.save_cwnd(transport);
            self.probe_rtt_done_stamp = 0;
            self.ack_phase = AckPhase::ProbeStopping;
            self.next_rtt_delivered = transport.delivered();
        }
        if self.mode == BbrMode::ProbeRtt {
            let boundary = transport
                .delivered()
                .wrapping_add(transport.packets_in_flight() as u64);
            // The low counter word reserves zero for an inactive app-limited marker.
            let boundary = if boundary as u32 == 0 {
                boundary.wrapping_add(1)
            } else {
                boundary
            };
            transport.mark_app_limited_until(boundary);
            if self.probe_rtt_done_stamp == 0
                && transport.packets_in_flight() <= self.probe_rtt_cwnd()
            {
                self.probe_rtt_done_stamp =
                    now.wrapping_add(Self::milliseconds_to_ticks::<T>(PROBE_RTT_DURATION_MS));
                self.probe_rtt_round_done = false;
                self.next_rtt_delivered = transport.delivered();
            } else if self.probe_rtt_done_stamp != 0 {
                if self.round_start {
                    self.probe_rtt_round_done = true;
                }
                if self.probe_rtt_round_done {
                    self.check_probe_rtt_done(transport);
                }
            }
        }
        if sample.delivery.is_some_and(|rate| rate.delivered > 0) {
            self.idle_restart = false;
        }
    }

    fn update_gains(&mut self) {
        (self.pacing_gain, self.cwnd_gain) = match self.mode {
            BbrMode::Startup => (STARTUP_PACING_GAIN, STARTUP_CWND_GAIN),
            BbrMode::Drain => (DRAIN_GAIN, STARTUP_CWND_GAIN),
            BbrMode::ProbeBw => (
                self.cycle_idx.pacing_gain(),
                UNIT * 2
                    + if self.cycle_idx == ProbePhase::Up {
                        UNIT / 4
                    } else {
                        0
                    },
            ),
            BbrMode::ProbeRtt => (UNIT, UNIT),
        };
    }

    fn reset_full_bw(&mut self) {
        self.full_bw = 0;
        self.full_bw_cnt = 0;
        self.full_bw_now = false;
    }

    fn target_inflight<T: Transport>(&self, transport: &T) -> u32 {
        min(self.inflight(transport, self.bw(), UNIT), transport.cwnd())
    }

    fn is_probing_bandwidth(&self) -> bool {
        self.mode == BbrMode::Startup
            || (self.mode == BbrMode::ProbeBw
                && matches!(self.cycle_idx, ProbePhase::Refill | ProbePhase::Up))
    }

    fn raise_inflight_slope<T: Transport>(&mut self, transport: &T) {
        let growth = 1 << self.bw_probe_up_rounds;
        self.bw_probe_up_rounds = min(self.bw_probe_up_rounds + 1, 30);
        self.bw_probe_up_cnt = max(transport.cwnd() / growth, 1);
    }

    fn probe_inflight_upward<T: Transport>(&mut self, transport: &T, sample: &RateSample) {
        if !transport.is_cwnd_limited() || transport.cwnd() < self.inflight_hi {
            return;
        }
        self.bw_probe_up_acks = self.bw_probe_up_acks.wrapping_add(sample.newly_acked);
        if self.bw_probe_up_acks >= self.bw_probe_up_cnt {
            let delta = self.bw_probe_up_acks / self.bw_probe_up_cnt;
            self.bw_probe_up_acks -= delta * self.bw_probe_up_cnt;
            self.inflight_hi = self.inflight_hi.wrapping_add(delta);
            self.try_fast_path = false;
        }
        if self.round_start {
            self.raise_inflight_slope(transport);
        }
    }

    fn inflight_too_high(flight: u32, lost: u32) -> bool {
        lost != 0
            && flight != 0
            && lost > ((flight as u64 * LOSS_THRESHOLD as u64) >> GAIN_SCALE) as u32
    }

    fn inflight_from_lost(sample: LossSample) -> u32 {
        let count = sample.packet_count.get();
        let flight_prev = sample.tx_in_flight.wrapping_sub(count) as i32;
        let lost_prev = sample.lost.wrapping_sub(count) as i32;
        if flight_prev < 0 || lost_prev < 0 {
            return u32::MAX;
        }
        let budget = (flight_prev as u64 * LOSS_THRESHOLD as u64 + UNIT as u64 - 1) >> GAIN_SCALE;
        let prefix = if lost_prev as u64 >= budget {
            0
        } else {
            ((budget - lost_prev as u64) << GAIN_SCALE) / (UNIT - LOSS_THRESHOLD) as u64
        };
        (flight_prev as u64 + prefix) as u32
    }

    fn inflight_with_headroom(&self) -> u32 {
        if self.inflight_hi == u32::MAX {
            return u32::MAX;
        }
        let headroom = max(
            ((self.inflight_hi as u64 * (UNIT * 15 / 100) as u64) >> GAIN_SCALE) as u32,
            1,
        );
        max(
            self.inflight_hi.wrapping_sub(headroom) as i32,
            MIN_CWND as i32,
        ) as u32
    }

    fn bound_cwnd<T: Transport>(&self, transport: &mut T) {
        let cap = match (self.mode, self.cycle_idx) {
            (BbrMode::ProbeBw, ProbePhase::Cruise) | (BbrMode::ProbeRtt, _) => {
                self.inflight_with_headroom()
            }
            (BbrMode::ProbeBw, _) => self.inflight_hi,
            _ => u32::MAX,
        };
        transport.set_cwnd(min(
            transport.cwnd(),
            max(MIN_CWND, min(cap, self.inflight_lo)),
        ));
    }

    fn adapt_lower_bounds<T: Transport>(&mut self, transport: &T) {
        if self.is_probing_bandwidth() {
            return;
        }
        if self.loss_in_round {
            if self.bw_lo == u32::MAX {
                self.bw_lo = self.max_bw();
            }
            if self.inflight_lo == u32::MAX {
                self.inflight_lo = transport.cwnd();
            }
            self.bw_lo = max(
                self.bw_latest,
                ((self.bw_lo as u64 * LOSS_REDUCTION as u64) >> GAIN_SCALE) as u32,
            );
            self.inflight_lo = max(
                self.inflight_latest,
                ((self.inflight_lo as u64 * LOSS_REDUCTION as u64) >> GAIN_SCALE) as u32,
            );
        }
        self.bw_lo = max(1, self.bw_lo);
    }

    fn reset_lower_bounds(&mut self) {
        self.bw_lo = u32::MAX;
        self.inflight_lo = u32::MAX;
    }

    fn reset_congestion_signals(&mut self) {
        self.loss_in_round = false;
        self.bw_latest = 0;
        self.inflight_latest = 0;
    }

    fn update_latest_delivery<T: Transport>(
        &mut self,
        transport: &T,
        sample: &RateSample,
        bw: u32,
    ) {
        self.loss_round_start = false;
        let Some(rate) = sample.delivery else {
            return;
        };
        if sample.newly_acked == 0 {
            return;
        }
        self.bw_latest = max(self.bw_latest, bw);
        self.inflight_latest = max(self.inflight_latest, rate.delivered);
        if !counter_before(rate.prior_delivered, self.loss_round_delivered) {
            self.loss_round_delivered = transport.delivered();
            self.loss_round_start = true;
        }
    }

    fn update_congestion_signals<T: Transport>(
        &mut self,
        transport: &T,
        sample: &RateSample,
        bw: u32,
    ) {
        if sample.delivery.is_none() || sample.newly_acked == 0 {
            return;
        }
        if !sample.is_app_limited || bw >= self.max_bw() {
            self.bw_hi[1] = max(bw, self.bw_hi[1]);
        }
        self.loss_in_round |= sample.newly_lost != 0;
        if !self.loss_round_start {
            return;
        }
        self.adapt_lower_bounds(transport);
        self.loss_in_round = false;
    }

    fn set_phase(&mut self, phase: ProbePhase) {
        self.cycle_idx = phase;
        self.try_fast_path = false;
    }

    fn start_probe_refill<T: Transport>(&mut self, transport: &T) {
        self.reset_lower_bounds();
        self.bw_probe_up_rounds = 0;
        self.bw_probe_up_acks = 0;
        self.stopped_risky_probe = false;
        self.ack_phase = AckPhase::Refilling;
        self.next_rtt_delivered = transport.delivered();
        self.set_phase(ProbePhase::Refill);
    }

    fn start_probe_up<T: Transport>(&mut self, transport: &T, bw: u32) {
        self.ack_phase = AckPhase::ProbeStarting;
        self.next_rtt_delivered = transport.delivered();
        self.cycle_mstamp = transport.now_us();
        self.reset_full_bw();
        self.full_bw = bw;
        self.set_phase(ProbePhase::Up);
        self.raise_inflight_slope(transport);
    }

    fn start_probe_down<T: Transport>(&mut self, transport: &mut T) {
        self.reset_congestion_signals();
        self.bw_probe_up_cnt = u32::MAX;
        self.rounds_since_probe = transport.random_below(2);
        self.probe_wait_us = 2_000_000 + transport.random_below(1_000_000);
        self.cycle_mstamp = transport.now_us();
        self.ack_phase = AckPhase::ProbeStopping;
        self.next_rtt_delivered = transport.delivered();
        self.set_phase(ProbePhase::Down);
    }

    fn start_probe_cruise(&mut self) {
        if self.inflight_lo != u32::MAX {
            self.inflight_lo = min(self.inflight_lo, self.inflight_hi);
        }
        self.set_phase(ProbePhase::Cruise);
    }

    fn handle_inflight_too_high<T: Transport>(
        &mut self,
        transport: &mut T,
        flight: u32,
        app_limited: bool,
    ) {
        self.prev_probe_too_high = true;
        self.bw_probe_samples = false;
        if !app_limited {
            self.inflight_hi = max(
                flight,
                ((self.target_inflight(transport) as u64 * LOSS_REDUCTION as u64) >> GAIN_SCALE)
                    as u32,
            );
        }
        if self.mode == BbrMode::ProbeBw && self.cycle_idx == ProbePhase::Up {
            self.undo_state = UndoState::ProbeBwUp;
            self.start_probe_down(transport);
        }
    }

    fn adapt_upper_bounds<T: Transport>(&mut self, transport: &mut T, sample: &RateSample) -> bool {
        if self.ack_phase == AckPhase::ProbeStarting && self.round_start {
            self.ack_phase = AckPhase::ProbeFeedback;
        }
        if self.ack_phase == AckPhase::ProbeStopping && self.round_start {
            self.bw_probe_samples = false;
            self.ack_phase = AckPhase::Init;
            if self.mode == BbrMode::ProbeBw && !sample.is_app_limited && self.bw_hi[1] != 0 {
                self.bw_hi[0] = self.bw_hi[1];
                self.bw_hi[1] = 0;
            }
            if self.mode == BbrMode::ProbeBw
                && self.stopped_risky_probe
                && !self.prev_probe_too_high
            {
                self.start_probe_refill(transport);
                return true;
            }
        }
        if Self::inflight_too_high(sample.tx_in_flight, sample.lost) {
            if self.bw_probe_samples {
                self.handle_inflight_too_high(
                    transport,
                    sample.tx_in_flight,
                    sample.is_app_limited,
                );
            }
        } else {
            if self.inflight_hi == u32::MAX {
                return false;
            }
            if sample.tx_in_flight > self.inflight_hi {
                self.inflight_hi = sample.tx_in_flight;
            }
            if self.mode == BbrMode::ProbeBw && self.cycle_idx == ProbePhase::Up {
                self.probe_inflight_upward(transport, sample);
            }
        }
        false
    }

    fn check_probe_time<T: Transport>(&mut self, transport: &T) -> bool {
        let deadline = self.cycle_mstamp.wrapping_add(self.probe_wait_us as u64);
        // Phase deadlines use a nonnegative, wrapping 32-bit microsecond delta.
        let elapsed = max(transport.now_us().wrapping_sub(deadline) as i64, 0) as u32;
        let rounds = min(63, self.target_inflight(transport));
        if elapsed > 0 || self.rounds_since_probe >= rounds {
            self.start_probe_refill(transport);
            true
        } else {
            false
        }
    }

    fn update_cycle_phase<T: Transport>(
        &mut self,
        transport: &mut T,
        sample: &RateSample,
        bw: u32,
    ) {
        if !self.full_bw_reached {
            return;
        }
        if self.adapt_upper_bounds(transport, sample) || self.mode != BbrMode::ProbeBw {
            return;
        }
        let flight = self.packets_in_network(transport, sample.prior_in_flight);
        match self.cycle_idx {
            ProbePhase::Cruise => {
                self.check_probe_time(transport);
            }
            ProbePhase::Refill => {
                if self.round_start {
                    self.bw_probe_samples = true;
                    self.start_probe_up(transport, bw);
                }
            }
            ProbePhase::Up => {
                let done = if self.prev_probe_too_high && flight >= self.inflight_hi {
                    self.stopped_risky_probe = true;
                    true
                } else if transport.is_cwnd_limited() && transport.cwnd() >= self.inflight_hi {
                    self.reset_full_bw();
                    self.full_bw = bw;
                    false
                } else {
                    self.full_bw_now
                };
                if done {
                    self.prev_probe_too_high = false;
                    self.start_probe_down(transport);
                }
            }
            ProbePhase::Down => {
                if self.check_probe_time(transport) {
                    return;
                }
                if flight <= self.inflight_with_headroom()
                    && flight <= self.inflight(transport, self.max_bw(), UNIT)
                {
                    self.start_probe_cruise();
                }
            }
        }
    }

    fn check_startup_loss<T: Transport>(&mut self, transport: &T, sample: &RateSample) {
        if self.full_bw_reached {
            return;
        }
        if sample.newly_lost != 0 {
            self.loss_events_in_round = min(self.loss_events_in_round + 1, 15);
        }
        if self.loss_round_start
            && transport.congestion_state() == CongestionState::Recovery
            && self.loss_events_in_round >= 6
            && Self::inflight_too_high(sample.tx_in_flight, sample.lost)
        {
            self.undo_state = UndoState::Startup;
            self.full_bw_reached = true;
            self.inflight_hi = max(
                self.inflight(transport, self.max_bw(), UNIT),
                self.inflight_latest,
            );
            return;
        }
        if self.loss_round_start {
            self.loss_events_in_round = 0;
        }
    }

    fn check_full_bw(&mut self, sample: &RateSample, bw: u32) {
        if self.full_bw_now || sample.is_app_limited {
            return;
        }
        let threshold = ((self.full_bw as u64 * (UNIT * 5 / 4) as u64) >> GAIN_SCALE) as u32;
        if bw >= threshold {
            self.reset_full_bw();
            self.full_bw = bw;
            return;
        }
        if !self.round_start {
            return;
        }
        self.full_bw_cnt += 1;
        self.full_bw_now = self.full_bw_cnt >= 3;
        self.full_bw_reached |= self.full_bw_now;
    }

    fn check_drain<T: Transport>(&mut self, transport: &mut T) {
        if self.mode == BbrMode::Startup && self.full_bw_reached {
            self.mode = BbrMode::Drain;
            self.drain_rounds = 0;
            transport.set_ssthresh(self.inflight(transport, self.max_bw(), UNIT));
            self.reset_congestion_signals();
        }
        if self.mode == BbrMode::Drain {
            if self.round_start {
                self.drain_rounds += 1;
            }
            let flight = self.packets_in_network(transport, transport.packets_in_flight());
            let target = self.inflight(transport, self.max_bw(), UNIT);
            if flight <= target || self.drain_rounds > 3 {
                self.mode = BbrMode::ProbeBw;
                self.start_probe_down(transport);
            }
        }
    }

    /// Process one ACK using normalized measurements and current transport state.
    ///
    /// Update transport delivery, loss, and flight counters first.
    /// Report newly declared losses with [`Self::on_packet_lost`] before recovery
    /// reduces the window. Report any state transition with [`Self::set_state`].
    /// Then expose the current state through [`Transport::congestion_state`].
    /// Keep the same cached event clocks across these callbacks.
    ///
    /// Call this even when [`RateSample::delivery`] or [`RateSample::rtt_us`] is absent.
    /// Preserve the ACK's real packet counts and flags in that case.
    /// The callback updates the model and transport control outputs as needed.
    /// It can also replace the application-limited marker during ProbeRTT.
    /// The transport must enforce the resulting congestion window and pacing rate.
    ///
    /// An uninitialized controller ignores this callback.
    /// This does not initialize the controller or make other pre-initialization callbacks valid.
    pub fn update<T: Transport>(&mut self, transport: &mut T, sample: &RateSample) {
        if !self.initialized {
            return;
        }
        self.update_round(transport, sample);
        if self.round_start {
            self.rounds_since_probe = min(self.rounds_since_probe + 1, 255);
        }
        let bw = Self::sample_bw(sample);
        self.update_latest_delivery(transport, sample, bw);
        let mut update_model = true;
        let mut skip_control = false;
        if self.try_fast_path && sample.is_app_limited && bw < self.max_bw() && !self.loss_in_round
        {
            let mode = self.mode;
            let min_rtt = self.min_rtt_us;
            self.check_drain(transport);
            self.update_cycle_phase(transport, sample, bw);
            self.update_min_rtt(transport, sample);
            skip_control = self.mode == mode && self.min_rtt_us == min_rtt && self.try_fast_path;
            update_model = false;
        }
        if !skip_control {
            if update_model {
                self.update_congestion_signals(transport, sample, bw);
                self.update_ack_aggregation(transport, sample);
                self.check_startup_loss(transport, sample);
                self.check_full_bw(sample, bw);
                self.check_drain(transport);
                self.update_cycle_phase(transport, sample, bw);
                self.update_min_rtt(transport, sample);
            }
            self.update_gains();
            self.set_pacing_rate(transport, self.pacing_gain);
            self.set_cwnd(transport, sample.newly_acked);
            self.bound_cwnd(transport);
        }
        if self.loss_round_start && !sample.is_acking_tlp_retransmission {
            self.bw_latest = bw;
            self.inflight_latest = sample.delivery.map_or(0, |rate| rate.delivered);
        }
        self.prev_ca_state = transport.congestion_state();
    }

    fn note_loss<T: Transport>(&mut self, transport: &T) {
        if !self.loss_in_round {
            self.loss_round_delivered = transport.delivered();
        }
        self.loss_in_round = true;
    }

    fn save_for_undo<T: Transport>(&mut self, transport: &T) {
        self.save_cwnd(transport);
        self.undo_bw_lo = self.bw_lo;
        self.undo_inflight_lo = self.inflight_lo;
        self.undo_inflight_hi = self.inflight_hi;
        self.undo_state = UndoState::None;
    }

    /// Report a packet or coalesced group newly declared lost, before recovery reduces the window.
    ///
    /// Account for the loss in the transport first. Supply send-time flight and
    /// the matching loss delta in [`LossSample`], not current flight or cumulative losses.
    /// Report each newly lost packet or group once.
    ///
    /// The first loss notification in a recovery episode saves the window and
    /// model bounds for [`Self::undo_cwnd`]. Subsequent notifications preserve that snapshot.
    /// A transition below [`CongestionState::Recovery`] permits a fresh snapshot.
    /// Excessive loss during a bandwidth probe can reduce its flight bound and stop probing.
    ///
    /// `None` still records loss and saves undo state when send metadata is unavailable,
    /// such as after a receiver withdraws a selective acknowledgment.
    /// It skips only the send-metadata-based assessment of excessive flight.
    pub fn on_packet_lost<T: Transport>(&mut self, transport: &mut T, sample: Option<LossSample>) {
        if !self.loss_yet_in_recovery {
            self.loss_yet_in_recovery = true;
            self.save_for_undo(transport);
        }
        self.note_loss(transport);
        if !self.bw_probe_samples {
            return;
        }
        if let Some(sample) = sample
            && Self::inflight_too_high(sample.tx_in_flight, sample.lost)
        {
            self.handle_inflight_too_high(
                transport,
                Self::inflight_from_lost(sample),
                sample.is_app_limited,
            );
        }
    }

    /// Report a transition in the transport's congestion state.
    ///
    /// This does not set [`Transport::congestion_state`] or implement transport recovery.
    /// The transport must expose `new_state` before the next [`Self::update`].
    /// Do not collapse timeout [`CongestionState::Loss`] into ordinary
    /// [`CongestionState::Recovery`].
    ///
    /// A transition below Recovery permits the next loss notification to save a fresh undo
    /// snapshot. Timeout Loss resets bandwidth-growth detection and can establish a lower
    /// flight bound. Leaving timeout Loss can restore the saved window.
    /// Report packet loss through [`Self::on_packet_lost`] before recovery reduces that window.
    pub fn set_state<T: Transport>(&mut self, transport: &mut T, new_state: CongestionState) {
        if new_state < CongestionState::Recovery {
            self.loss_yet_in_recovery = false;
        }
        if new_state == CongestionState::Loss {
            self.prev_ca_state = CongestionState::Loss;
            self.reset_full_bw();
            if !self.is_probing_bandwidth() && self.inflight_lo == u32::MAX {
                self.inflight_lo = max(transport.cwnd(), self.prior_cwnd);
            }
        } else if self.prev_ca_state == CongestionState::Loss {
            transport.set_cwnd(max(transport.cwnd(), self.prior_cwnd));
            self.try_fast_path = false;
        }
    }

    /// Undo a loss episode after the transport establishes that the loss was spurious.
    ///
    /// Use this with the snapshot saved by [`Self::on_packet_lost`].
    /// The callback clears loss signals and restores saved bounds without reducing
    /// any bound that already permits more bandwidth or flight.
    /// It can resume Startup or restart bandwidth probing if loss interrupted those phases.
    /// Undo does not interrupt ProbeRTT. Normal probe-completion criteria still apply.
    ///
    /// This raises the transport window to at least the saved window, then applies
    /// current model and phase limits through an ACK update with no new measurements.
    /// It therefore updates control outputs even when no ordinary ACK callback follows.
    /// Keep event clocks and transport counters current.
    ///
    /// Returns the resulting congestion window in packets, which can remain below
    /// the saved window because current model or phase limits still apply.
    /// This does not retract transport loss counters, retransmissions, or congestion-state
    /// transitions.
    pub fn undo_cwnd<T: Transport>(&mut self, transport: &mut T) -> u32 {
        self.reset_full_bw();
        self.loss_in_round = false;
        self.loss_events_in_round = 0;
        self.loss_round_start = false;
        self.loss_round_delivered = transport.delivered();
        self.bw_lo = max(self.bw_lo, self.undo_bw_lo);
        self.inflight_lo = max(self.inflight_lo, self.undo_inflight_lo);
        self.inflight_hi = max(self.inflight_hi, self.undo_inflight_hi);
        self.try_fast_path = false;
        if self.undo_state == UndoState::Startup && self.mode != BbrMode::Startup {
            self.full_bw_reached = false;
            if self.mode != BbrMode::ProbeRtt {
                self.mode = BbrMode::Startup;
            }
        } else if self.undo_state == UndoState::ProbeBwUp
            && !(self.mode == BbrMode::ProbeBw && self.cycle_idx == ProbePhase::Up)
            && self.mode != BbrMode::ProbeRtt
        {
            self.mode = BbrMode::ProbeBw;
            self.start_probe_refill(transport);
        }
        self.undo_state = UndoState::None;
        transport.set_cwnd(max(transport.cwnd(), self.prior_cwnd));
        let sample = RateSample {
            prior_in_flight: transport.packets_in_flight(),
            ..RateSample::default()
        };
        self.update(transport, &sample);
        transport.cwnd()
    }
}

#[cfg(test)]
mod tests;
