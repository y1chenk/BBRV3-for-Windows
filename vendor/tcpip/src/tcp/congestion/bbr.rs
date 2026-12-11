//! BBR (draft-ietf-ccwg-bbr-04): the connection keeps a model of the path, the rate at which
//! it delivers and the time a round trip takes, paces what it sends at that rate and keeps
//! little more in flight than the path holds. It probes for more rate and for a shorter round
//! trip in turns, and takes loss as a bound on what the path bears.
//!
//! The names of the state and of the steps are those of the draft, whose sections the
//! comments give. Rates are in bytes a second, volumes in bytes, gains in hundredths.

use std::collections::VecDeque;
use std::time::Duration;

use super::{Congestion, CongestionEvent, Lost, RateSample, Sender, initial_window};
use crate::time::Instant;

/// The pacing gain of Startup, 4 * ln(2): the least that lets the rate double every round
/// (section 2.4).
const STARTUP_PACING_GAIN: u64 = 277;
/// The pacing gain of Drain, which empties in a round what Startup has queued.
const DRAIN_PACING_GAIN: u64 = 35;
/// The pacing gains of ProbeBW_DOWN and ProbeBW_UP (sections 5.3.3.1 and 5.3.3.4).
const DOWN_PACING_GAIN: u64 = 90;
const UP_PACING_GAIN: u64 = 125;
/// The cwnd gain of most states, of ProbeBW_UP and of ProbeRTT (sections 2.5, 5.3.3.4 and
/// 2.13.2).
const DEFAULT_CWND_GAIN: u64 = 200;
const UP_CWND_GAIN: u64 = 225;
const PROBE_RTT_CWND_GAIN: u64 = 50;
/// How far below the estimated rate the connection paces, in hundredths (section 2.4).
const PACING_MARGIN_PERCENT: u64 = 1;
/// The share of what is in flight that may be lost in a round trip (section 2.7).
const LOSS_THRESH: u64 = 2;
/// What a round trip with loss leaves of the short-term bounds.
const BETA: u64 = 70;
/// The share of the long-term bound on what is in flight that is left free for others.
const HEADROOM: u64 = 15;
/// How many packets the window always has room for (BBR.MinPipeCwnd).
const MIN_PIPE_PACKETS: u64 = 4;
/// How many ProbeBW cycles the largest rate is remembered for (section 2.10).
const MAX_BW_FILTER_LEN: u64 = 2;
/// How many round trips the largest burst of acknowledgments is remembered for (section 2.11).
const EXTRA_ACKED_FILTER_LEN: u64 = 10;
/// By how much the rate has to grow in a round for the path not to count as full, and how
/// many rounds without that growth say that it is (section 5.3.1.2).
const FULL_BW_GROWTH: u64 = 125;
const FULL_BW_ROUNDS: u32 = 3;
/// How many separate stretches a round trip has to lose for loss to end Startup (section
/// 5.3.1.3).
const STARTUP_FULL_LOSS_COUNT: u32 = 6;
/// How long the shortest round-trip time is remembered for (section 2.13.1).
const MIN_RTT_FILTER_LEN: Duration = Duration::from_secs(10);
/// How long ProbeRTT keeps little in flight, and how long the connection goes without a
/// shorter round trip before it enters ProbeRTT (section 2.13.2).
const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);
const PROBE_RTT_INTERVAL: Duration = Duration::from_secs(5);
/// The most that goes out at once (section 5.6.3).
const MAX_SEND_QUANTUM: u64 = 64 * 1024;
/// The most rounds ProbeBW waits before it probes again (section 5.3.3.5.2), and the most
/// rounds of ProbeBW_UP that double the growth of the long-term bound (section 5.3.3.6).
const MAX_RENO_ROUNDS: u64 = 63;
const MAX_PROBE_UP_ROUNDS: u32 = 30;
/// A bound that is not set: the draft's Infinity.
const UNBOUNDED: u64 = u64::MAX;

/// The states of the draft's state machine (section 5.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Startup,
    Drain,
    ProbeBwDown,
    ProbeBwCruise,
    ProbeBwRefill,
    ProbeBwUp,
    ProbeRtt,
}

impl State {
    /// IsInAProbeBWState().
    fn in_probe_bw(self) -> bool {
        matches!(
            self,
            State::ProbeBwDown | State::ProbeBwCruise | State::ProbeBwRefill | State::ProbeBwUp
        )
    }

    /// BBR.pacing_gain (section 5.6.1).
    fn pacing_gain(self) -> u64 {
        match self {
            State::Startup => STARTUP_PACING_GAIN,
            State::Drain => DRAIN_PACING_GAIN,
            State::ProbeBwDown => DOWN_PACING_GAIN,
            State::ProbeBwUp => UP_PACING_GAIN,
            State::ProbeBwCruise | State::ProbeBwRefill | State::ProbeRtt => 100,
        }
    }

    /// BBR.cwnd_gain (section 5.6.1).
    fn cwnd_gain(self) -> u64 {
        match self {
            State::ProbeBwUp => UP_CWND_GAIN,
            State::ProbeRtt => PROBE_RTT_CWND_GAIN,
            _ => DEFAULT_CWND_GAIN,
        }
    }
}

/// What the acknowledgments that arrive tell about a probe for more rate (BBR.ack_phase).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AckPhase {
    /// Nothing to wait for.
    Settled,
    /// Of data sent before the probe.
    ProbeStarting,
    /// Of data sent while probing.
    ProbeFeedback,
    /// Of the last data sent while probing; a round on, the largest rate of the cycle is in.
    ProbeStopping,
    /// Of data sent while the path was filled again.
    Refilling,
}

/// The repair of a loss that is under way.
#[derive(Clone, Copy, Debug)]
enum Repair {
    /// Fast recovery, begun when `since` bytes had been delivered.
    Fast { since: u64 },
    /// After a retransmission timeout.
    Timeout,
}

/// One acknowledgment as the steps of the draft see it.
struct Ack<'a> {
    now: Instant,
    sample: &'a RateSample,
    sender: &'a Sender,
    /// RS.delivery_rate: nothing when the acknowledgment gave no sample.
    rate: u64,
    /// Whether it reported data as delivered that was not before.
    news: bool,
    /// RS.is_app_limited.
    app_limited: bool,
}

/// The largest of the values of the last `window` units of a time that never goes back.
#[derive(Clone, Debug, Default)]
struct MaxFilter {
    /// The values that are or may become the largest, with their times, oldest and largest
    /// first.
    samples: VecDeque<(u64, u64)>,
}

impl MaxFilter {
    /// Takes `value` at `time` and returns the largest value of the window that ends there.
    fn update(&mut self, value: u64, time: u64, window: u64) -> u64 {
        while self
            .samples
            .back()
            .is_some_and(|&(_, other)| other <= value)
        {
            self.samples.pop_back();
        }
        // A larger value of the same time is remembered for as long as this one would be.
        if self.samples.back().is_none_or(|&(at, _)| at != time) {
            self.samples.push_back((time, value));
        }
        while self
            .samples
            .front()
            .is_some_and(|&(at, _)| time.saturating_sub(at) >= window)
        {
            self.samples.pop_front();
        }
        self.samples.front().map_or(value, |&(_, largest)| largest)
    }
}

/// SplitMix64: where BBR's random choices come from.
#[derive(Clone, Debug)]
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        mixed ^ (mixed >> 31)
    }

    /// A number below `bound`, any as likely as any other.
    fn below(&mut self, bound: u64) -> u64 {
        ((u128::from(self.next()) * u128::from(bound)) >> 64) as u64
    }
}

/// `percent` hundredths of `value`.
fn percent(value: u64, percent: u64) -> u64 {
    (u128::from(value) * u128::from(percent) / 100).min(u128::from(u64::MAX)) as u64
}

/// How many bytes `rate` bytes a second make in `time`.
fn volume(rate: u64, time: Duration) -> u64 {
    (u128::from(rate).saturating_mul(time.as_nanos()) / 1_000_000_000).min(u128::from(u64::MAX))
        as u64
}

/// IsInflightTooHigh(): whether more than the tolerated share of `in_flight` was lost
/// (section 5.5.10.2).
fn inflight_too_high(lost: u64, in_flight: u64) -> bool {
    u128::from(lost) * 100 > u128::from(in_flight) * u128::from(LOSS_THRESH)
}

/// BBR: the pace is the estimated rate of the path times a gain, the window what the path
/// holds at that rate in its shortest round trip times a gain, and the state says which
/// gains and which bounds apply.
#[derive(Clone, Debug)]
pub struct Bbr {
    mss: u32,
    /// C.InitialCwnd.
    initial_window: u64,
    random: Random,
    /// Whether a call has told what time it is. The moments that the draft notes when the
    /// connection begins are those of the first call.
    begun: bool,
    state: State,

    /// C.cwnd.
    window: u64,
    /// C.pacing_rate.
    pacing_rate: u64,
    /// Whether the pacing rate has a measured round-trip time behind it. Until then the
    /// connection is not told to pace.
    rtt_seen: bool,
    /// C.send_quantum.
    send_quantum: u64,
    /// The window from before a repair or ProbeRTT cut it (BBR.prior_cwnd).
    prior_cwnd: u64,
    /// The repair of a loss that is under way.
    repair: Option<Repair>,
    /// The counts of delivered bytes between which data that is sent counts as sent while
    /// the application had nothing to send, because ProbeRTT held the connection back
    /// (MarkConnectionAppLimited() in section 5.3.4.3).
    limited: Option<(u64, u64)>,

    /// How many round trips have passed (section 5.5.1).
    round_count: u64,
    /// Whether the acknowledgment that is being handled began a round trip.
    round_start: bool,
    /// How many bytes had been delivered when the round trip began; data sent after that
    /// ends it.
    next_round_delivered: u64,
    /// Whether the connection sends again after it had nothing in flight (section 5.4).
    idle_restart: bool,

    /// The largest rates of the last two ProbeBW cycles (section 5.5.3).
    max_bw_filter: MaxFilter,
    max_bw: u64,
    /// The time of that filter: how many ProbeBW cycles have passed (section 5.5.6).
    cycle_count: u64,
    /// The rate that loss in this cycle allows (section 2.8.1).
    bw_shortterm: u64,
    /// The smaller of the two: the rate the connection goes by.
    bw: u64,

    /// The shortest round-trip time of the last ten seconds; none is the draft's Infinity.
    min_rtt: Option<Duration>,
    min_rtt_stamp: Instant,
    /// The shortest round-trip time since the last ProbeRTT, and when it was measured
    /// (section 2.13.2).
    probe_rtt_min_delay: Option<Duration>,
    probe_rtt_min_stamp: Instant,
    /// Whether that is so long ago that a shorter one has to be looked for.
    probe_rtt_expired: bool,
    /// When ProbeRTT has kept little in flight for long enough; none until little is.
    probe_rtt_done_stamp: Option<Instant>,
    /// Whether it has done so for a round trip.
    probe_rtt_round_done: bool,

    /// The largest bursts of acknowledgments of the last round trips (section 5.5.9).
    extra_acked_filter: MaxFilter,
    extra_acked: u64,
    extra_acked_interval_start: Instant,
    extra_acked_delivered: u64,
    /// What has to be in flight to use the path fully (section 5.6.4.2).
    max_inflight: u64,
    /// What may be in flight before the path loses too much, as the last probes found
    /// (section 2.8.2).
    inflight_longterm: u64,
    /// What may be in flight after the loss of this cycle.
    inflight_shortterm: u64,

    /// The largest rate and the most that was delivered at a time in the round trip that
    /// counts losses (section 2.9).
    bw_latest: u64,
    inflight_latest: u64,
    /// How many bytes had been delivered when that round trip began.
    loss_round_delivered: u64,
    /// Whether the acknowledgment that is being handled ended it.
    loss_round_start: bool,
    /// Whether it has seen loss.
    loss_in_round: bool,
    /// How many separate stretches it has lost.
    loss_ranges_in_round: u32,

    /// Whether the connection has ever used all the rate there is (section 2.12).
    full_bw_reached: bool,
    /// Whether it has since it last began to look.
    full_bw_now: bool,
    /// The rate that later rounds have to exceed by a quarter.
    full_bw: u64,
    /// How many rounds in a row have not.
    full_bw_count: u32,

    /// When the ProbeBW cycle began, and how long it waits before it probes (section
    /// 5.3.3.5.3).
    cycle_stamp: Instant,
    bw_probe_wait: Duration,
    /// How many round trips have passed since the last probe, counted from a random zero
    /// or one.
    rounds_since_bw_probe: u64,
    ack_phase: AckPhase,
    /// How many rounds ProbeBW_UP has raised the long-term bound for, how many bytes were
    /// acknowledged toward the next byte it is raised by, and how many it takes for one
    /// (section 5.3.3.6).
    bw_probe_up_rounds: u32,
    bw_probe_up_acks: u64,
    probe_up_cnt: u64,
    /// Whether loss is still to be taken as an answer to the last probe.
    bw_probe_samples: bool,
}

impl Bbr {
    /// BBR for packets of `mss` bytes. What it chooses at random follows from `seed`.
    pub fn new(mss: u32, seed: u64) -> Bbr {
        let window = u64::from(initial_window(mss));
        let mut bbr = Bbr {
            mss,
            initial_window: window,
            random: Random(seed),
            begun: false,
            state: State::Startup,
            window,
            pacing_rate: 0,
            rtt_seen: false,
            send_quantum: 0,
            prior_cwnd: 0,
            repair: None,
            limited: None,
            round_count: 0,
            round_start: false,
            next_round_delivered: 0,
            idle_restart: false,
            max_bw_filter: MaxFilter::default(),
            max_bw: 0,
            cycle_count: 0,
            bw_shortterm: UNBOUNDED,
            bw: 0,
            min_rtt: None,
            min_rtt_stamp: Instant::ZERO,
            probe_rtt_min_delay: None,
            probe_rtt_min_stamp: Instant::ZERO,
            probe_rtt_expired: false,
            probe_rtt_done_stamp: None,
            probe_rtt_round_done: false,
            extra_acked_filter: MaxFilter::default(),
            extra_acked: 0,
            extra_acked_interval_start: Instant::ZERO,
            extra_acked_delivered: 0,
            max_inflight: window,
            inflight_longterm: UNBOUNDED,
            inflight_shortterm: UNBOUNDED,
            bw_latest: 0,
            inflight_latest: 0,
            loss_round_delivered: 0,
            loss_round_start: false,
            loss_in_round: false,
            loss_ranges_in_round: 0,
            full_bw_reached: false,
            full_bw_now: false,
            full_bw: 0,
            full_bw_count: 0,
            cycle_stamp: Instant::ZERO,
            bw_probe_wait: Duration::ZERO,
            rounds_since_bw_probe: 0,
            ack_phase: AckPhase::Settled,
            bw_probe_up_rounds: 0,
            bw_probe_up_acks: 0,
            probe_up_cnt: UNBOUNDED,
            bw_probe_samples: false,
        };
        bbr.init_pacing_rate(None);
        bbr
    }

    /// What of BBROnInit() (section 5.2.1) needs the time and the connection: done on the
    /// first call. The first round-trip time the connection has measured sets the initial
    /// pacing rate.
    fn begin(&mut self, now: Instant, sender: &Sender) {
        self.mss = sender.mss;
        let smoothed_rtt = sender.smoothed_rtt.filter(|rtt| !rtt.is_zero());
        if !self.begun {
            self.begun = true;
            self.min_rtt = smoothed_rtt;
            self.min_rtt_stamp = now;
            self.probe_rtt_min_stamp = now;
            self.extra_acked_interval_start = now;
            self.cycle_stamp = now;
        }
        if !self.rtt_seen && smoothed_rtt.is_some() {
            self.init_pacing_rate(smoothed_rtt);
        }
    }

    /// BBRInitPacingRate() (section 5.6.2): the initial window in a round trip, or in a
    /// millisecond as long as none was measured, at the gain of Startup.
    fn init_pacing_rate(&mut self, rtt: Option<Duration>) {
        let rtt = rtt.filter(|rtt| !rtt.is_zero());
        let nanos = rtt.unwrap_or(Duration::from_millis(1)).as_nanos();
        let rate =
            u128::from(self.initial_window) * 1_000_000_000 * u128::from(STARTUP_PACING_GAIN)
                / (100 * nanos);
        self.pacing_rate = rate.clamp(1, u128::from(u64::MAX)) as u64;
        self.rtt_seen = rtt.is_some();
        self.set_send_quantum();
    }

    // The state machine (section 5.3).

    /// BBREnterStartup().
    fn enter_startup(&mut self) {
        self.state = State::Startup;
    }

    /// BBREnterDrain().
    fn enter_drain(&mut self) {
        self.state = State::Drain;
    }

    /// BBRStartProbeBW_DOWN(), which BBREnterProbeBW() comes to as well.
    fn start_probe_bw_down(&mut self, now: Instant, delivered: u64) {
        self.reset_congestion_signals();
        self.probe_up_cnt = UNBOUNDED;
        self.pick_probe_wait();
        self.cycle_stamp = now;
        self.ack_phase = AckPhase::ProbeStopping;
        self.start_round(delivered);
        self.state = State::ProbeBwDown;
    }

    /// BBRStartProbeBW_CRUISE().
    fn start_probe_bw_cruise(&mut self) {
        self.state = State::ProbeBwCruise;
    }

    /// BBRStartProbeBW_REFILL().
    fn start_probe_bw_refill(&mut self, delivered: u64) {
        self.reset_short_term_model();
        self.bw_probe_up_rounds = 0;
        self.bw_probe_up_acks = 0;
        self.ack_phase = AckPhase::Refilling;
        self.start_round(delivered);
        self.state = State::ProbeBwRefill;
    }

    /// BBRStartProbeBW_UP().
    fn start_probe_bw_up(&mut self, ack: &Ack) {
        self.ack_phase = AckPhase::ProbeStarting;
        self.start_round(ack.sender.delivered);
        self.reset_full_bw();
        self.full_bw = ack.rate;
        self.state = State::ProbeBwUp;
        self.raise_inflight_longterm_slope();
    }

    /// BBREnterProbeRTT().
    fn enter_probe_rtt(&mut self) {
        self.state = State::ProbeRtt;
    }

    /// BBRExitProbeRTT() (section 5.3.4.4): back to cruising, or to Startup if that has
    /// not found the rate of the path yet.
    fn exit_probe_rtt(&mut self, now: Instant, delivered: u64) {
        self.reset_short_term_model();
        if self.full_bw_reached {
            self.start_probe_bw_down(now, delivered);
            self.start_probe_bw_cruise();
        } else {
            self.enter_startup();
        }
    }

    // Round trips (section 5.5.1).

    /// BBRStartRound().
    fn start_round(&mut self, delivered: u64) {
        self.next_round_delivered = delivered;
    }

    /// BBRUpdateRound().
    fn update_round(&mut self, ack: &Ack) {
        if ack.news && ack.sample.prior_delivered >= self.next_round_delivered {
            self.start_round(ack.sender.delivered);
            self.round_count += 1;
            self.rounds_since_bw_probe += 1;
            self.round_start = true;
        } else {
            self.round_start = false;
        }
    }

    // The model of the path, acknowledgment by acknowledgment (section 5.2.3).

    /// BBRUpdateModelAndState().
    fn update_model_and_state(&mut self, ack: &Ack) {
        self.update_latest_delivery_signals(ack);
        self.update_congestion_signals(ack);
        self.update_ack_aggregation(ack);
        self.check_full_bw_reached(ack);
        self.check_startup_done(ack);
        self.check_drain_done(ack);
        self.update_probe_bw_cycle_phase(ack);
        self.update_min_rtt(ack);
        self.check_probe_rtt(ack);
        self.advance_latest_delivery_signals(ack);
        self.bound_bw_for_model();
    }

    /// BBRUpdateLatestDeliverySignals() (section 5.5.10.3).
    fn update_latest_delivery_signals(&mut self, ack: &Ack) {
        self.loss_round_start = false;
        self.bw_latest = self.bw_latest.max(ack.rate);
        self.inflight_latest = self.inflight_latest.max(ack.sample.span_delivered);
        if ack.news && ack.sample.prior_delivered >= self.loss_round_delivered {
            self.loss_round_delivered = ack.sender.delivered;
            self.loss_round_start = true;
        }
    }

    /// BBRAdvanceLatestDeliverySignals().
    fn advance_latest_delivery_signals(&mut self, ack: &Ack) {
        if self.loss_round_start {
            self.bw_latest = ack.rate;
            self.inflight_latest = ack.sample.span_delivered;
        }
    }

    /// BBRResetCongestionSignals().
    fn reset_congestion_signals(&mut self) {
        self.loss_in_round = false;
        self.loss_ranges_in_round = 0;
        self.bw_latest = 0;
        self.inflight_latest = 0;
    }

    /// BBRUpdateCongestionSignals().
    fn update_congestion_signals(&mut self, ack: &Ack) {
        self.update_max_bw(ack);
        if !self.loss_round_start {
            return;
        }
        self.adapt_lower_bounds_from_congestion();
        self.loss_in_round = false;
    }

    /// BBRUpdateMaxBw() (section 5.5.5): a sample of a time when the application had
    /// nothing to send counts only if it is larger than what is known.
    fn update_max_bw(&mut self, ack: &Ack) {
        self.update_round(ack);
        if ack.rate > 0 && (ack.rate >= self.max_bw || !ack.app_limited) {
            self.max_bw = self
                .max_bw_filter
                .update(ack.rate, self.cycle_count, MAX_BW_FILTER_LEN);
        }
    }

    /// BBRAdaptLowerBoundsFromCongestion(): once a round trip, a connection that is not
    /// probing for more comes down toward what was delivered if data was lost.
    fn adapt_lower_bounds_from_congestion(&mut self) {
        if self.is_probing_bw() || !self.loss_in_round {
            return;
        }
        // BBRInitLowerBounds().
        if self.bw_shortterm == UNBOUNDED {
            self.bw_shortterm = self.max_bw;
        }
        if self.inflight_shortterm == UNBOUNDED {
            self.inflight_shortterm = self.window;
        }
        // BBRLossLowerBounds().
        self.bw_shortterm = self.bw_latest.max(percent(self.bw_shortterm, BETA));
        self.inflight_shortterm = self
            .inflight_latest
            .max(percent(self.inflight_shortterm, BETA));
    }

    /// BBRResetShortTermModel().
    fn reset_short_term_model(&mut self) {
        self.bw_shortterm = UNBOUNDED;
        self.inflight_shortterm = UNBOUNDED;
    }

    /// BBRBoundBWForModel().
    fn bound_bw_for_model(&mut self) {
        self.bw = self.max_bw.min(self.bw_shortterm);
    }

    /// BBRIsProbingBW().
    fn is_probing_bw(&self) -> bool {
        matches!(
            self.state,
            State::Startup | State::ProbeBwRefill | State::ProbeBwUp
        )
    }

    /// BBRUpdateACKAggregation() (section 5.5.9): how much more was acknowledged than the
    /// rate accounts for, since acknowledgments last came no faster than the rate.
    fn update_ack_aggregation(&mut self, ack: &Ack) {
        let interval = ack.now.since(self.extra_acked_interval_start);
        let mut expected_delivered = volume(self.bw, interval);
        if self.extra_acked_delivered <= expected_delivered {
            self.extra_acked_delivered = 0;
            self.extra_acked_interval_start = ack.now;
            expected_delivered = 0;
        }
        self.extra_acked_delivered = self
            .extra_acked_delivered
            .saturating_add(u64::from(ack.sample.delivered));
        let extra = self
            .extra_acked_delivered
            .saturating_sub(expected_delivered)
            .min(self.window);
        let filter_len = if self.full_bw_reached {
            EXTRA_ACKED_FILTER_LEN
        } else {
            1
        };
        self.extra_acked = self
            .extra_acked_filter
            .update(extra, self.round_count, filter_len);
    }

    /// BBRResetFullBW().
    fn reset_full_bw(&mut self) {
        self.full_bw = 0;
        self.full_bw_count = 0;
        self.full_bw_now = false;
    }

    /// BBRCheckFullBWReached() (section 5.3.1.2): three rounds in which the rate has not
    /// grown by a quarter say that there is no more rate to be had.
    fn check_full_bw_reached(&mut self, ack: &Ack) {
        if self.full_bw_now || !self.round_start || ack.app_limited {
            return;
        }
        if u128::from(ack.rate) * 100 >= u128::from(self.full_bw) * u128::from(FULL_BW_GROWTH) {
            self.reset_full_bw();
            self.full_bw = ack.rate;
            return;
        }
        self.full_bw_count += 1;
        self.full_bw_now = self.full_bw_count >= FULL_BW_ROUNDS;
        if self.full_bw_now {
            self.full_bw_reached = true;
        }
    }

    /// BBRCheckStartupDone().
    fn check_startup_done(&mut self, ack: &Ack) {
        self.check_startup_high_loss(ack);
        if self.state == State::Startup && self.full_bw_reached {
            self.enter_drain();
        }
    }

    /// BBRCheckStartupHighLoss() (section 5.3.1.3): a round trip of fast recovery that lost
    /// six stretches or more, and more than the tolerated share, says that the path is full.
    /// What was in flight then is the long-term bound.
    fn check_startup_high_loss(&mut self, ack: &Ack) {
        if !self.loss_round_start {
            return;
        }
        let ranges = std::mem::take(&mut self.loss_ranges_in_round);
        if self.state != State::Startup || self.full_bw_reached {
            return;
        }
        let repaired_for_a_round = matches!(self.repair, Some(Repair::Fast { since }) if ack.sample.prior_delivered >= since);
        let lost_too_much = inflight_too_high(
            u64::from(ack.sample.span_lost),
            u64::from(ack.sample.tx_in_flight),
        );
        if repaired_for_a_round && ranges >= STARTUP_FULL_LOSS_COUNT && lost_too_much {
            self.full_bw_reached = true;
            self.inflight_longterm = self.bdp().max(self.inflight_latest);
        }
    }

    /// BBRCheckDrainDone() (section 5.3.2).
    fn check_drain_done(&mut self, ack: &Ack) {
        if self.state == State::Drain
            && u64::from(ack.sender.in_flight) <= self.inflight(self.bw, 100)
        {
            self.start_probe_bw_down(ack.now, ack.sender.delivered);
        }
    }

    // ProbeBW (section 5.3.3.6).

    /// BBRUpdateProbeBWCyclePhase().
    fn update_probe_bw_cycle_phase(&mut self, ack: &Ack) {
        if !self.full_bw_reached || !ack.news {
            return;
        }
        // Whether the long-term bound is what holds the connection back, before this
        // acknowledgment moves the bound on.
        let at_bound = ack.sender.window_limited && self.window >= self.inflight_longterm;
        self.adapt_long_term_model(ack);
        match self.state {
            State::ProbeBwDown => {
                if !self.is_time_to_probe_bw(ack) && self.is_time_to_cruise(ack.sender) {
                    self.start_probe_bw_cruise();
                }
            }
            State::ProbeBwCruise => {
                self.is_time_to_probe_bw(ack);
            }
            State::ProbeBwRefill => {
                // A round trip has filled the path again: what is lost from here on tells
                // of the probe.
                if self.round_start {
                    self.bw_probe_samples = true;
                    self.start_probe_bw_up(ack);
                }
            }
            State::ProbeBwUp => {
                if self.is_time_to_go_down(ack, at_bound) {
                    self.start_probe_bw_down(ack.now, ack.sender.delivered);
                }
            }
            State::Startup | State::Drain | State::ProbeRtt => {}
        }
    }

    /// BBRIsTimeToProbeBW(): begins to fill the path again if it is.
    fn is_time_to_probe_bw(&mut self, ack: &Ack) -> bool {
        if ack.now > self.cycle_stamp + self.bw_probe_wait || self.is_reno_coexistence_probe_time()
        {
            self.start_probe_bw_refill(ack.sender.delivered);
            return true;
        }
        false
    }

    /// BBRPickProbeWait(): two to three seconds, and a round more or less.
    fn pick_probe_wait(&mut self) {
        self.rounds_since_bw_probe = self.random.below(2);
        self.bw_probe_wait =
            Duration::from_secs(2) + Duration::from_nanos(self.random.below(1_000_000_000));
    }

    /// BBRIsRenoCoexistenceProbeTime(): as many rounds as Reno would take to add what the
    /// path holds, a packet a round, and at most 63 (section 5.3.3.5.2).
    fn is_reno_coexistence_probe_time(&self) -> bool {
        let reno_rounds = self.target_inflight() / u64::from(self.mss).max(1);
        self.rounds_since_bw_probe >= reno_rounds.min(MAX_RENO_ROUNDS)
    }

    /// BBRTargetInflight().
    fn target_inflight(&self) -> u64 {
        self.bdp().min(self.window)
    }

    /// BBRIsTimeToCruise().
    fn is_time_to_cruise(&self, sender: &Sender) -> bool {
        let in_flight = u64::from(sender.in_flight);
        in_flight <= self.inflight_with_headroom() && in_flight <= self.inflight(self.max_bw, 100)
    }

    /// BBRIsTimeToGoDown(): the rate has stopped growing, unless it was the long-term
    /// bound that kept it from growing (`at_bound`).
    fn is_time_to_go_down(&mut self, ack: &Ack, at_bound: bool) -> bool {
        if at_bound {
            self.reset_full_bw();
            self.full_bw = ack.rate;
        } else if self.full_bw_now {
            return true;
        }
        false
    }

    /// BBRInflightWithHeadroom().
    fn inflight_with_headroom(&self) -> u64 {
        if self.inflight_longterm == UNBOUNDED {
            return UNBOUNDED;
        }
        let headroom = percent(self.inflight_longterm, HEADROOM).max(u64::from(self.mss));
        self.inflight_longterm
            .saturating_sub(headroom)
            .max(self.min_pipe_cwnd())
    }

    /// BBRRaiseInflightLongtermSlope(): the bound grows by a packet in the first round of
    /// ProbeBW_UP and by twice as much in every round after.
    fn raise_inflight_longterm_slope(&mut self) {
        let growth_this_round = (u64::from(self.mss) << self.bw_probe_up_rounds).max(1);
        self.bw_probe_up_rounds = (self.bw_probe_up_rounds + 1).min(MAX_PROBE_UP_ROUNDS);
        self.probe_up_cnt = (self.window / growth_this_round).max(1);
    }

    /// BBRProbeInflightLongtermUpward().
    fn probe_inflight_longterm_upward(&mut self, ack: &Ack) {
        if !ack.sender.window_limited || self.window < self.inflight_longterm {
            return;
        }
        self.bw_probe_up_acks = self
            .bw_probe_up_acks
            .saturating_add(u64::from(ack.sample.delivered));
        if self.bw_probe_up_acks >= self.probe_up_cnt {
            let delta = self.bw_probe_up_acks / self.probe_up_cnt;
            self.bw_probe_up_acks -= delta * self.probe_up_cnt;
            self.inflight_longterm = self.inflight_longterm.saturating_add(delta);
        }
        if self.round_start {
            self.raise_inflight_longterm_slope();
        }
    }

    /// BBRAdaptLongTermModel(). The largest rate of a cycle is in a round trip after
    /// ProbeBW_UP has ended: that is when the cycle before it is forgotten, once in a
    /// cycle (section 5.5.6).
    fn adapt_long_term_model(&mut self, ack: &Ack) {
        if self.ack_phase == AckPhase::ProbeStarting && self.round_start {
            self.ack_phase = AckPhase::ProbeFeedback;
        }
        if self.ack_phase == AckPhase::ProbeStopping && self.round_start {
            self.ack_phase = AckPhase::Settled;
            if self.state.in_probe_bw() && !ack.app_limited {
                self.cycle_count += 1;
            }
        }
        let tx_in_flight = u64::from(ack.sample.tx_in_flight);
        if inflight_too_high(u64::from(ack.sample.span_lost), tx_in_flight)
            || self.inflight_longterm == UNBOUNDED
        {
            return;
        }
        // Little was lost: the bound is at least what was in flight.
        self.inflight_longterm = self.inflight_longterm.max(tx_in_flight);
        if self.state == State::ProbeBwUp {
            self.probe_inflight_longterm_upward(ack);
        }
    }

    // ProbeRTT and the shortest round-trip time (section 5.3.4.3).

    /// BBRUpdateMinRTT().
    fn update_min_rtt(&mut self, ack: &Ack) {
        self.probe_rtt_expired = ack.now > self.probe_rtt_min_stamp + PROBE_RTT_INTERVAL;
        if let Some(rtt) = ack.sample.rtt
            && (self.probe_rtt_expired || self.probe_rtt_min_delay.is_none_or(|least| rtt < least))
        {
            self.probe_rtt_min_delay = Some(rtt);
            self.probe_rtt_min_stamp = ack.now;
        }
        let min_rtt_expired = ack.now > self.min_rtt_stamp + MIN_RTT_FILTER_LEN;
        let shorter = match (self.probe_rtt_min_delay, self.min_rtt) {
            (Some(delay), Some(least)) => delay < least,
            (delay, _) => delay.is_some(),
        };
        if shorter || min_rtt_expired {
            self.min_rtt = self.probe_rtt_min_delay;
            self.min_rtt_stamp = self.probe_rtt_min_stamp;
        }
    }

    /// BBRCheckProbeRTT().
    fn check_probe_rtt(&mut self, ack: &Ack) {
        if self.state != State::ProbeRtt && self.probe_rtt_expired && !self.idle_restart {
            self.enter_probe_rtt();
            self.save_cwnd();
            self.probe_rtt_done_stamp = None;
            self.ack_phase = AckPhase::ProbeStopping;
            self.start_round(ack.sender.delivered);
        }
        if self.state == State::ProbeRtt {
            self.handle_probe_rtt(ack);
        }
        if ack.sample.span_delivered > 0 {
            self.idle_restart = false;
        }
    }

    /// BBRHandleProbeRTT(): once little enough is in flight, it stays so for 200 ms and a
    /// round trip.
    fn handle_probe_rtt(&mut self, ack: &Ack) {
        self.mark_app_limited(ack.sender);
        match self.probe_rtt_done_stamp {
            None => {
                if u64::from(ack.sender.in_flight) <= self.probe_rtt_cwnd() {
                    self.probe_rtt_done_stamp = Some(ack.now + PROBE_RTT_DURATION);
                    self.probe_rtt_round_done = false;
                    self.start_round(ack.sender.delivered);
                }
            }
            Some(_) => {
                if self.round_start {
                    self.probe_rtt_round_done = true;
                }
                if self.probe_rtt_round_done {
                    self.check_probe_rtt_done(ack.now, ack.sender.delivered);
                }
            }
        }
    }

    /// BBRCheckProbeRTTDone().
    fn check_probe_rtt_done(&mut self, now: Instant, delivered: u64) {
        if self.probe_rtt_done_stamp.is_some_and(|done| now > done) {
            // The next ProbeRTT is due an interval from now.
            self.probe_rtt_min_stamp = now;
            self.restore_cwnd();
            self.exit_probe_rtt(now, delivered);
        }
    }

    /// MarkConnectionAppLimited(): the rates of what is sent from now until all that is in
    /// flight is delivered are those of a connection that was held back. The controller
    /// cannot mark the connection, so it remembers the stretch itself.
    fn mark_app_limited(&mut self, sender: &Sender) {
        let until = sender.delivered.saturating_add(u64::from(sender.in_flight));
        let from = match self.limited {
            Some((from, end)) if sender.delivered <= end => from,
            _ => sender.delivered,
        };
        self.limited = Some((from, until));
    }

    /// Whether data that was sent when `delivered` bytes had been delivered was sent while
    /// ProbeRTT held the connection back.
    fn marked(&self, delivered: u64) -> bool {
        self.limited
            .is_some_and(|(from, until)| (from..=until).contains(&delivered))
    }

    /// BBRHandleRestartFromIdle() (section 5.4.1).
    fn handle_restart_from_idle(&mut self, now: Instant, sender: &Sender) {
        let app_limited = sender.app_limited
            || self
                .limited
                .is_some_and(|(_, until)| sender.delivered <= until);
        if sender.in_flight != 0 || !app_limited {
            return;
        }
        self.idle_restart = true;
        self.extra_acked_interval_start = now;
        if self.state.in_probe_bw() {
            self.set_pacing_rate_with_gain(100);
        } else if self.state == State::ProbeRtt {
            self.check_probe_rtt_done(now, sender.delivered);
        }
    }

    // Loss (sections 5.2.4 and 5.5.10.2).

    /// BBRHandleLostPacket().
    fn handle_lost_packet(&mut self, now: Instant, lost: &Lost, sender: &Sender) {
        // BBRNoteLoss().
        if !self.loss_in_round {
            self.loss_round_delivered = sender.delivered;
        }
        self.loss_in_round = true;
        self.loss_ranges_in_round = self.loss_ranges_in_round.saturating_add(1);
        if !self.bw_probe_samples {
            return;
        }
        if inflight_too_high(u64::from(lost.lost_since), u64::from(lost.tx_in_flight)) {
            let tx_in_flight = inflight_at_loss(lost);
            self.handle_inflight_too_high(now, tx_in_flight, lost.app_limited, sender);
        }
    }

    /// BBRHandleInflightTooHigh(): a probe has lost too much. What was in flight when it
    /// did is the long-term bound, and not less than seven tenths of what was aimed at.
    fn handle_inflight_too_high(
        &mut self,
        now: Instant,
        tx_in_flight: u64,
        app_limited: bool,
        sender: &Sender,
    ) {
        self.bw_probe_samples = false;
        if !app_limited {
            self.inflight_longterm = tx_in_flight.max(percent(self.target_inflight(), BETA));
        }
        if self.state == State::ProbeBwUp {
            self.start_probe_bw_down(now, sender.delivered);
        }
    }

    // The pace and the window (section 5.6).

    /// BBRUpdateControlParameters().
    fn update_control_parameters(&mut self, ack: &Ack) {
        self.set_pacing_rate(ack);
        self.set_send_quantum();
        self.set_cwnd(ack);
    }

    /// BBRSetPacingRate(). A round-trip time that this acknowledgment is the first to
    /// measure sets the initial rate.
    fn set_pacing_rate(&mut self, ack: &Ack) {
        if !self.rtt_seen && ack.sample.rtt.is_some() {
            self.init_pacing_rate(ack.sample.rtt);
        }
        self.set_pacing_rate_with_gain(self.state.pacing_gain());
    }

    /// BBRSetPacingRateWithGain(): until the path was found to be full the rate only
    /// rises. A rate of nothing, which would stop the connection for good, is never set.
    fn set_pacing_rate_with_gain(&mut self, pacing_gain: u64) {
        let rate =
            u128::from(self.bw) * u128::from(pacing_gain) * u128::from(100 - PACING_MARGIN_PERCENT)
                / 10_000;
        let rate = rate.min(u128::from(u64::MAX)) as u64;
        if rate > 0 && (self.full_bw_reached || rate > self.pacing_rate) {
            self.pacing_rate = rate;
        }
    }

    /// BBRSetSendQuantum() (section 5.6.3).
    fn set_send_quantum(&mut self) {
        self.send_quantum = (self.pacing_rate / 1000)
            .min(MAX_SEND_QUANTUM)
            .max(2 * u64::from(self.mss));
    }

    /// BBR.MinPipeCwnd.
    fn min_pipe_cwnd(&self) -> u64 {
        MIN_PIPE_PACKETS * u64::from(self.mss)
    }

    /// BBRBDPMultiple(): `gain` hundredths of what the path holds at the rate `bw`.
    fn bdp_multiple(&self, bw: u64, gain: u64) -> u64 {
        match self.min_rtt {
            Some(min_rtt) => percent(volume(bw, min_rtt), gain),
            None => self.initial_window,
        }
    }

    /// BBR.bdp.
    fn bdp(&self) -> u64 {
        self.bdp_multiple(self.bw, 100)
    }

    /// BBRQuantizationBudget(), with BBRUpdateOffloadBudget(): room for three quanta.
    fn quantization_budget(&self, inflight_cap: u64) -> u64 {
        let offload_budget = 3 * self.send_quantum;
        let inflight_cap = inflight_cap.max(offload_budget).max(self.min_pipe_cwnd());
        if self.state == State::ProbeBwUp {
            inflight_cap.saturating_add(2 * u64::from(self.mss))
        } else {
            inflight_cap
        }
    }

    /// BBRInflight().
    fn inflight(&self, bw: u64, gain: u64) -> u64 {
        self.quantization_budget(self.bdp_multiple(bw, gain))
    }

    /// BBRUpdateMaxInflight().
    fn update_max_inflight(&mut self) {
        let inflight_cap = self
            .bdp_multiple(self.bw, self.state.cwnd_gain())
            .saturating_add(self.extra_acked);
        self.max_inflight = self.quantization_budget(inflight_cap);
    }

    /// BBRSaveCwnd() (section 5.6.4.4).
    fn save_cwnd(&mut self) {
        if self.repair.is_none() && self.state != State::ProbeRtt {
            self.prior_cwnd = self.window;
        } else {
            self.prior_cwnd = self.prior_cwnd.max(self.window);
        }
    }

    /// BBRRestoreCwnd().
    fn restore_cwnd(&mut self) {
        self.window = self.window.max(self.prior_cwnd);
    }

    /// BBRProbeRTTCwnd() (section 5.6.4.5).
    fn probe_rtt_cwnd(&self) -> u64 {
        self.bdp_multiple(self.bw, PROBE_RTT_CWND_GAIN)
            .max(self.min_pipe_cwnd())
    }

    /// BBRSetCwnd() (section 5.6.4.6): the window grows by what is acknowledged, up to
    /// what the model says is needed once the path was found to be full.
    fn set_cwnd(&mut self, ack: &Ack) {
        let newly_acked = u64::from(ack.sample.delivered);
        self.update_max_inflight();
        if self.full_bw_reached {
            self.window = self
                .window
                .saturating_add(newly_acked)
                .min(self.max_inflight);
        } else if self.window < self.max_inflight || ack.sender.delivered < self.initial_window {
            self.window = self.window.saturating_add(newly_acked);
        }
        self.window = self.window.max(self.min_pipe_cwnd());
        // BBRBoundCwndForProbeRTT().
        if self.state == State::ProbeRtt {
            self.window = self.window.min(self.probe_rtt_cwnd());
        }
        self.bound_cwnd_for_model();
    }

    /// BBRBoundCwndForModel() (section 5.6.4.7).
    fn bound_cwnd_for_model(&mut self) {
        let cap = match self.state {
            State::ProbeBwDown | State::ProbeBwRefill | State::ProbeBwUp => self.inflight_longterm,
            State::ProbeBwCruise | State::ProbeRtt => self.inflight_with_headroom(),
            State::Startup | State::Drain => UNBOUNDED,
        };
        let cap = cap.min(self.inflight_shortterm).max(self.min_pipe_cwnd());
        self.window = self.window.min(cap);
    }
}

/// BBRInflightAtLoss(): how much was in flight when the loss of a stretch crossed the
/// tolerated share, which may have been in the middle of it.
fn inflight_at_loss(lost: &Lost) -> u64 {
    let size = u64::from(lost.bytes);
    let inflight_prev = u64::from(lost.tx_in_flight).saturating_sub(size);
    let lost_prev = u64::from(lost.lost_since).saturating_sub(size);
    let lost_prefix =
        (LOSS_THRESH * inflight_prev).saturating_sub(100 * lost_prev) / (100 - LOSS_THRESH);
    inflight_prev + lost_prefix
}

impl Congestion for Bbr {
    fn on_sent(&mut self, now: Instant, _bytes: u32, sender: &Sender) {
        self.begin(now, sender);
        self.handle_restart_from_idle(now, sender);
    }

    fn on_ack(&mut self, now: Instant, sample: &RateSample, sender: &Sender) {
        self.begin(now, sender);
        let ack = Ack {
            now,
            sample,
            sender,
            rate: sample.rate.unwrap_or(0),
            news: sample.delivered > 0,
            app_limited: sample.app_limited || self.marked(sample.prior_delivered),
        };
        self.update_model_and_state(&ack);
        self.update_control_parameters(&ack);
    }

    fn on_lost(&mut self, now: Instant, lost: &Lost, sender: &Sender) {
        self.begin(now, sender);
        self.handle_lost_packet(now, lost, sender);
    }

    fn on_congestion(&mut self, now: Instant, event: CongestionEvent, sender: &Sender) {
        self.begin(now, sender);
        match event {
            // BBROnEnterFastRecovery() (section 5.6.4.4).
            CongestionEvent::Loss => {
                self.save_cwnd();
                self.repair = Some(Repair::Fast {
                    since: sender.delivered,
                });
            }
            // BBROnEnterRTO(): room for the one packet that goes again, each time the timer
            // runs out.
            CongestionEvent::Timeout { .. } => {
                self.save_cwnd();
                self.repair = Some(Repair::Timeout);
                self.window = u64::from(sender.in_flight) + u64::from(self.mss);
            }
            // The draft defines no answer to a mark (section 3.7).
            CongestionEvent::Ecn => {}
        }
    }

    fn on_recovered(&mut self, _now: Instant, undone: bool) {
        // The window is what it was before the repair, until the model bounds it again
        // with the next acknowledgment.
        if self.repair.take().is_some() || undone {
            self.restore_cwnd();
        }
    }

    /// No repair is under way, and there is no window from before it to put back: the
    /// window starts at one packet and grows from there as in Startup, as Linux has it.
    fn on_handshake_repeated(&mut self, now: Instant, sender: &Sender) {
        self.begin(now, sender);
        self.window = u64::from(sender.in_flight) + u64::from(self.mss);
    }

    fn on_idle(&mut self, _now: Instant, _idle: Duration) {}

    fn window(&self) -> u32 {
        self.window.min(u64::from(u32::MAX)) as u32
    }

    fn slow_start_threshold(&self) -> u32 {
        u32::MAX
    }

    fn pacing_rate(&self) -> Option<u64> {
        self.rtt_seen.then_some(self.pacing_rate)
    }

    /// The draft defines no answer to marks, and says that a connection which asks for
    /// them has to give one (section 3.7): the connection does not ask.
    fn answers_marks(&self) -> bool {
        false
    }

    fn name(&self) -> &'static str {
        "bbr"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSS: u32 = 1000;
    /// 10 Mbit/s, and a round trip of 40 ms: such a path holds 50 packets.
    const RATE: u64 = 1_250_000;
    const RTT: Duration = Duration::from_millis(40);
    const BDP: u32 = 50_000;

    fn ms(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    /// An acknowledgment as a test hands it to the controller.
    #[derive(Clone, Copy)]
    struct Shape {
        /// The delivery rate it measured.
        rate: u64,
        /// How many bytes it newly reported as delivered.
        bytes: u32,
        /// How many bytes are in flight after it.
        in_flight: u32,
        rtt: Duration,
        /// Whether the data it reports was sent after the acknowledgment before it, which
        /// ends a round trip.
        ends_round: bool,
        app_limited: bool,
        tx_in_flight: u32,
        span_lost: u32,
        window_limited: bool,
        /// How long after the acknowledgment before it arrives.
        after: Duration,
    }

    /// A round trip of the path in one acknowledgment, with as much in flight as the path
    /// holds.
    const ROUND: Shape = Shape {
        rate: RATE,
        bytes: BDP,
        in_flight: BDP,
        rtt: RTT,
        ends_round: true,
        app_limited: false,
        tx_in_flight: BDP,
        span_lost: 0,
        window_limited: false,
        after: RTT,
    };
    /// The same with three times as much in flight.
    const QUEUED: Shape = Shape {
        in_flight: 3 * BDP,
        ..ROUND
    };

    /// A controller and the connection a test plays for it.
    struct Drive {
        bbr: Bbr,
        now: Instant,
        delivered: u64,
    }

    impl Drive {
        /// A connection that has measured its round trip in the handshake and sends its
        /// first data, long after the stack was built.
        fn new() -> Drive {
            let mut drive = Drive {
                bbr: Bbr::new(MSS, 7),
                now: Instant::from_secs(100),
                delivered: 0,
            };
            drive.send(0, false);
            drive
        }

        fn sender(&self, in_flight: u32) -> Sender {
            Sender {
                mss: MSS,
                in_flight,
                flight: in_flight,
                sacked: 0,
                smoothed_rtt: Some(RTT),
                min_rtt: Some(RTT),
                delivered: self.delivered,
                lost: 0,
                window_limited: false,
                app_limited: false,
                paced: true,
            }
        }

        fn send(&mut self, in_flight: u32, app_limited: bool) {
            self.bbr.on_sent(
                self.now,
                MSS,
                &Sender {
                    app_limited,
                    ..self.sender(in_flight)
                },
            );
        }

        fn ack(&mut self, shape: Shape) {
            self.now += shape.after;
            let prior_delivered = if shape.ends_round {
                self.delivered
            } else {
                self.bbr
                    .next_round_delivered
                    .min(self.bbr.loss_round_delivered)
                    .checked_sub(1)
                    .expect("a round trip has begun")
            };
            self.delivered += u64::from(shape.bytes);
            let sample = RateSample {
                delivered: shape.bytes,
                wire: Default::default(),
                acked: shape.bytes,
                lost: 0,
                packets: 1,
                rate: Some(shape.rate),
                interval: RTT,
                span_delivered: volume(shape.rate, RTT),
                prior_delivered,
                tx_in_flight: shape.tx_in_flight,
                span_lost: shape.span_lost,
                app_limited: shape.app_limited,
                rtt: Some(shape.rtt),
                ecn: false,
                prior_in_flight: shape.in_flight + shape.bytes,
            };
            let sender = Sender {
                window_limited: shape.window_limited,
                ..self.sender(shape.in_flight)
            };
            self.bbr.on_ack(self.now, &sample, &sender);
        }

        /// A round trip in fifty acknowledgments of a packet each.
        fn spread(&mut self, shape: Shape) {
            for packet in 0..50 {
                self.ack(Shape {
                    bytes: MSS,
                    ends_round: packet == 49,
                    after: Duration::from_micros(800),
                    ..shape
                });
            }
        }

        fn lose(&mut self, bytes: u32, tx_in_flight: u32, app_limited: bool) {
            let lost = Lost {
                bytes,
                tx_in_flight,
                lost_since: bytes,
                app_limited,
            };
            self.bbr
                .on_lost(self.now, &lost, &self.sender(tx_in_flight - bytes));
        }

        fn congestion(&mut self, event: CongestionEvent, in_flight: u32) {
            self.bbr
                .on_congestion(self.now, event, &self.sender(in_flight));
        }

        /// Round trips of 10 ms each until the connection fills the path again to probe.
        fn refill(&mut self, shape: Shape) {
            for _ in 0..60 {
                self.ack(Shape {
                    bytes: (shape.rate / 100) as u32,
                    after: ms(10),
                    ..shape
                });
                if self.bbr.state == State::ProbeBwRefill {
                    return;
                }
            }
            panic!("no probe in sixty round trips");
        }
    }

    /// A connection that Startup has taken to the rate of the path, with a queue to drain.
    fn drained() -> Drive {
        let mut drive = Drive::new();
        for _ in 0..4 {
            drive.ack(QUEUED);
        }
        assert_eq!(
            (drive.bbr.state, drive.bbr.bw, drive.bbr.window()),
            (State::Drain, RATE, 150_000)
        );
        drive
    }

    /// One that cruises at the rate of the path.
    fn cruising() -> Drive {
        let mut drive = drained();
        drive.ack(ROUND);
        assert_eq!(
            (drive.bbr.state, drive.bbr.window()),
            (State::ProbeBwCruise, 150_000)
        );
        drive
    }

    /// One that has begun to probe for more.
    fn probing() -> Drive {
        let mut drive = cruising();
        drive.refill(ROUND);
        drive.ack(ROUND);
        assert_eq!(drive.bbr.state, State::ProbeBwUp);
        drive
    }

    #[test]
    fn nothing_is_paced_before_a_round_trip_is_measured() {
        let mut bbr = Bbr::new(MSS, 1);
        assert_eq!(
            (
                bbr.window(),
                bbr.slow_start_threshold(),
                bbr.pacing_rate(),
                bbr.name()
            ),
            (10_000, u32::MAX, None, "bbr")
        );
        let unmeasured = Sender {
            smoothed_rtt: None,
            min_rtt: None,
            ..Drive::new().sender(0)
        };
        bbr.on_sent(Instant::from_secs(1), MSS, &unmeasured);
        assert_eq!((bbr.pacing_rate(), bbr.min_rtt), (None, None));
        // The first round trip: the initial window in 40 ms, 2.77 times over.
        let sample = RateSample {
            delivered: MSS,
            acked: MSS,
            rate: Some(25_000),
            span_delivered: 1000,
            rtt: Some(RTT),
            ..RateSample::default()
        };
        bbr.on_ack(
            Instant::from_secs(1) + RTT,
            &sample,
            &Sender {
                smoothed_rtt: Some(RTT),
                delivered: 1000,
                ..unmeasured
            },
        );
        assert_eq!((bbr.pacing_rate(), bbr.min_rtt), (Some(692_500), Some(RTT)));
        // A connection that has measured one when it first sends paces from the start.
        assert_eq!(Drive::new().bbr.pacing_rate(), Some(692_500));
    }

    #[test]
    fn startup_paces_at_2_77_times_the_rate_and_the_window_grows_by_what_is_delivered() {
        let mut drive = Drive::new();
        drive.ack(Shape {
            rate: RATE / 4,
            ..QUEUED
        });
        // 312,500 * 2.77 * 0.99.
        assert_eq!(
            (drive.bbr.state, drive.bbr.max_bw, drive.bbr.pacing_rate()),
            (State::Startup, RATE / 4, Some(856_968))
        );
        assert_eq!((drive.bbr.window(), drive.bbr.send_quantum), (60_000, 2000));
        // The pace only rises until the path was found to be full.
        drive.ack(Shape {
            rate: RATE / 8,
            ..QUEUED
        });
        assert_eq!(
            (drive.bbr.bw, drive.bbr.pacing_rate(), drive.bbr.window()),
            (RATE / 4, Some(856_968), 110_000)
        );
        drive.ack(Shape {
            rate: RATE,
            ..QUEUED
        });
        assert_eq!(
            (
                drive.bbr.state,
                drive.bbr.pacing_rate(),
                drive.bbr.send_quantum
            ),
            (State::Startup, Some(3_427_875), 3427)
        );
    }

    #[test]
    fn three_rounds_without_a_quarter_more_rate_end_startup() {
        let mut drive = Drive::new();
        for rate in [RATE / 4, RATE / 2, RATE] {
            drive.ack(Shape { rate, ..QUEUED });
        }
        assert_eq!((drive.bbr.full_bw, drive.bbr.full_bw_count), (RATE, 0));
        // 24% more is not enough.
        drive.ack(Shape {
            rate: RATE * 124 / 100,
            ..QUEUED
        });
        assert_eq!((drive.bbr.full_bw, drive.bbr.full_bw_count), (RATE, 1));
        // A round in which the application had nothing to send says nothing.
        drive.ack(Shape {
            app_limited: true,
            ..QUEUED
        });
        // Nor does an acknowledgment in the middle of a round.
        drive.ack(Shape {
            ends_round: false,
            ..QUEUED
        });
        assert_eq!(drive.bbr.full_bw_count, 1);
        drive.ack(QUEUED);
        assert_eq!(
            (drive.bbr.state, drive.bbr.full_bw_reached),
            (State::Startup, false)
        );
        drive.ack(QUEUED);
        assert_eq!(
            (
                drive.bbr.state,
                drive.bbr.full_bw_reached,
                drive.bbr.full_bw_now
            ),
            (State::Drain, true, true)
        );
    }

    #[test]
    fn heavy_loss_ends_startup() {
        // A round trip of fast recovery that lost `ranges` stretches, `lost` bytes of the
        // 60 packets in flight.
        let round = |ranges: u32, repaired: bool, lost: u32| {
            let mut drive = Drive::new();
            drive.ack(QUEUED);
            for _ in 0..ranges {
                drive.lose(1000, 60_000, false);
            }
            if repaired {
                drive.congestion(CongestionEvent::Loss, 54_000);
            }
            drive.ack(Shape {
                span_lost: lost,
                tx_in_flight: 60_000,
                ..QUEUED
            });
            drive.bbr
        };
        let bbr = round(6, true, 6000);
        assert_eq!(
            (bbr.state, bbr.full_bw_reached, bbr.full_bw_now),
            (State::Drain, true, false)
        );
        // What the path holds, or what the round delivered at a time if that was more.
        assert_eq!(bbr.inflight_longterm, 50_000);
        // Less than six stretches, no fast recovery, or 2% lost and no more: Startup goes on.
        for bbr in [
            round(5, true, 6000),
            round(6, false, 6000),
            round(6, true, 1200),
        ] {
            assert_eq!(
                (bbr.state, bbr.full_bw_reached, bbr.inflight_longterm),
                (State::Startup, false, UNBOUNDED)
            );
        }
        // Loss does not lower the short-term bounds of a connection that is probing.
        assert_eq!(round(6, true, 1200).bw_shortterm, UNBOUNDED);
    }

    #[test]
    fn drain_paces_slowly_until_what_is_in_flight_fits_the_path() {
        let mut drive = drained();
        // 0.35 * 0.99 of the rate.
        assert_eq!(drive.bbr.pacing_rate(), Some(433_125));
        drive.ack(Shape {
            in_flight: BDP + MSS,
            ..ROUND
        });
        assert_eq!(drive.bbr.state, State::Drain);
        // Nothing bounds what may be in flight: ProbeBW_DOWN is over at once.
        drive.ack(ROUND);
        assert_eq!(
            (drive.bbr.state, drive.bbr.pacing_rate()),
            (State::ProbeBwCruise, Some(1_237_500))
        );
        assert_eq!(drive.bbr.cycle_stamp, drive.now);
    }

    #[test]
    fn cruising_ends_after_two_to_three_seconds() {
        let mut drive = cruising();
        let wait = drive.bbr.bw_probe_wait;
        assert!((ms(2000)..ms(3000)).contains(&wait), "{wait:?}");
        drive.ack(Shape {
            ends_round: false,
            after: wait,
            ..ROUND
        });
        assert_eq!(drive.bbr.state, State::ProbeBwCruise);
        drive.ack(Shape {
            ends_round: false,
            after: Duration::from_nanos(1),
            ..ROUND
        });
        assert_eq!(drive.bbr.state, State::ProbeBwRefill);
    }

    #[test]
    fn cruising_ends_after_as_many_rounds_as_the_path_holds_packets() {
        // 50 packets: Reno would take 50 round trips to add as many. One of them may have
        // been counted before the first.
        let mut drive = cruising();
        let counted = drive.bbr.rounds_since_bw_probe;
        assert!(counted <= 1);
        for _ in counted..49 {
            drive.ack(Shape {
                bytes: 12_500,
                after: ms(10),
                ..ROUND
            });
            assert_eq!(drive.bbr.state, State::ProbeBwCruise);
        }
        drive.ack(Shape {
            bytes: 12_500,
            after: ms(10),
            ..ROUND
        });
        assert_eq!(drive.bbr.state, State::ProbeBwRefill);
        // At most 63 rounds, however much the path holds.
        let mut drive = cruising();
        drive.ack(Shape {
            rate: 4 * RATE,
            ..ROUND
        });
        assert_eq!(drive.bbr.target_inflight(), 200_000);
        for _ in drive.bbr.rounds_since_bw_probe..62 {
            drive.ack(Shape {
                rate: 4 * RATE,
                bytes: 50_000,
                after: ms(10),
                ..ROUND
            });
            assert_eq!(drive.bbr.state, State::ProbeBwCruise);
        }
        drive.ack(Shape {
            rate: 4 * RATE,
            bytes: 50_000,
            after: ms(10),
            ..ROUND
        });
        assert_eq!(drive.bbr.state, State::ProbeBwRefill);
    }

    #[test]
    fn a_round_fills_the_path_before_the_connection_probes_with_a_quarter_more() {
        let mut drive = cruising();
        drive.refill(ROUND);
        assert_eq!(
            (
                drive.bbr.state,
                drive.bbr.pacing_rate(),
                drive.bbr.bw_probe_samples
            ),
            (State::ProbeBwRefill, Some(1_237_500), false)
        );
        drive.ack(Shape {
            ends_round: false,
            ..ROUND
        });
        assert_eq!(drive.bbr.state, State::ProbeBwRefill);
        drive.ack(ROUND);
        // 1.25 * 0.99 of the rate; 2.25 times what the path holds, the burst of 50 packets
        // that the acknowledgments come in, and two packets.
        assert_eq!(
            (drive.bbr.state, drive.bbr.pacing_rate(), drive.bbr.window()),
            (State::ProbeBwUp, Some(1_546_875), 164_500)
        );
        assert_eq!(
            (
                drive.bbr.bw_probe_samples,
                drive.bbr.full_bw,
                drive.bbr.full_bw_now
            ),
            (true, RATE, false)
        );
    }

    #[test]
    fn probing_ends_when_three_rounds_bring_no_more_rate() {
        let queued = Shape {
            in_flight: BDP + 10_000,
            ..ROUND
        };
        let mut drive = probing();
        let cycle = drive.bbr.cycle_count;
        drive.ack(queued);
        drive.ack(queued);
        assert_eq!(drive.bbr.state, State::ProbeBwUp);
        drive.ack(queued);
        // 0.9 * 0.99 of the rate, and twice what the path holds with the burst.
        assert_eq!(
            (drive.bbr.state, drive.bbr.pacing_rate(), drive.bbr.window()),
            (State::ProbeBwDown, Some(1_113_750), 150_000)
        );
        // A round trip later the largest rate of the cycle is in: the cycle before the last
        // is forgotten.
        assert_eq!(
            (drive.bbr.cycle_count, drive.bbr.ack_phase),
            (cycle, AckPhase::ProbeStopping)
        );
        drive.ack(queued);
        assert_eq!(
            (drive.bbr.state, drive.bbr.cycle_count, drive.bbr.ack_phase),
            (State::ProbeBwDown, cycle + 1, AckPhase::Settled)
        );
        drive.ack(queued);
        assert_eq!(
            (drive.bbr.state, drive.bbr.cycle_count),
            (State::ProbeBwDown, cycle + 1)
        );
        // The queue is gone: cruise.
        drive.ack(ROUND);
        assert_eq!(drive.bbr.state, State::ProbeBwCruise);
        // A rate that keeps growing by a quarter keeps the connection probing.
        let mut drive = probing();
        for rate in [
            RATE * 5 / 4,
            RATE * 25 / 16,
            RATE * 125 / 64,
            RATE * 625 / 256,
        ] {
            drive.ack(Shape { rate, ..queued });
            assert_eq!(
                (drive.bbr.state, drive.bbr.max_bw),
                (State::ProbeBwUp, rate)
            );
        }
    }

    #[test]
    fn a_queue_that_stays_does_not_keep_the_connection_from_probing_again() {
        let queued = Shape {
            in_flight: BDP + 10_000,
            ..ROUND
        };
        let mut drive = probing();
        for _ in 0..3 {
            drive.ack(queued);
        }
        assert_eq!(drive.bbr.state, State::ProbeBwDown);
        drive.ack(Shape {
            after: drive.bbr.bw_probe_wait,
            ..queued
        });
        assert_eq!(drive.bbr.state, State::ProbeBwDown);
        drive.ack(Shape {
            after: ms(1),
            ..queued
        });
        assert_eq!(drive.bbr.state, State::ProbeBwRefill);
    }

    #[test]
    fn loss_while_probing_bounds_what_may_be_in_flight() {
        // One packet of a hundred is within what is tolerated.
        let mut drive = probing();
        drive.lose(1000, 100_000, false);
        assert_eq!(
            (drive.bbr.state, drive.bbr.inflight_longterm),
            (State::ProbeBwUp, UNBOUNDED)
        );
        // Three are not. The loss passed 2% when 97,000 + 0.02 * 97,000 / 0.98 bytes were
        // in flight.
        drive.lose(3000, 100_000, false);
        assert_eq!(
            (
                drive.bbr.state,
                drive.bbr.inflight_longterm,
                drive.bbr.bw_probe_samples
            ),
            (State::ProbeBwDown, 98_979, false)
        );
        // One answer to a probe.
        drive.lose(9000, 50_000, false);
        assert_eq!(drive.bbr.inflight_longterm, 98_979);
        // The window is bounded, and ProbeBW_DOWN lasts until 15% of the bound are free.
        drive.ack(Shape {
            in_flight: 84_134,
            ..ROUND
        });
        assert_eq!(
            (drive.bbr.state, drive.bbr.window()),
            (State::ProbeBwDown, 98_979)
        );
        drive.ack(ROUND);
        assert_eq!(
            (drive.bbr.state, drive.bbr.window()),
            (State::ProbeBwCruise, 84_133)
        );
        // Little lost with more in flight than the bound: the bound was too low.
        drive.ack(Shape {
            tx_in_flight: 120_000,
            span_lost: 2400,
            ..ROUND
        });
        assert_eq!(drive.bbr.inflight_longterm, 120_000);
        drive.ack(Shape {
            tx_in_flight: 130_000,
            span_lost: 2601,
            ..ROUND
        });
        assert_eq!(drive.bbr.inflight_longterm, 120_000);

        // A bound below what the path holds: the headroom is what ProbeBW_DOWN waits for.
        let mut drive = probing();
        drive.lose(3000, 60_000, false);
        assert_eq!(
            (drive.bbr.state, drive.bbr.inflight_longterm),
            (State::ProbeBwDown, 58_163)
        );
        drive.ack(ROUND);
        assert_eq!(drive.bbr.state, State::ProbeBwDown);
        drive.ack(Shape {
            in_flight: 49_439,
            ..ROUND
        });
        assert_eq!(
            (drive.bbr.state, drive.bbr.window()),
            (State::ProbeBwCruise, 49_439)
        );

        // Never less than seven tenths of what the connection aimed at: the 50 packets the
        // path holds.
        let mut drive = probing();
        drive.lose(1000, 20_000, false);
        assert_eq!(
            (drive.bbr.state, drive.bbr.inflight_longterm),
            (State::ProbeBwDown, 35_000)
        );

        // Data sent while the application had little to send ends the probe and sets no
        // bound.
        let mut drive = probing();
        drive.lose(3000, 100_000, true);
        assert_eq!(
            (drive.bbr.state, drive.bbr.inflight_longterm),
            (State::ProbeBwDown, UNBOUNDED)
        );
    }

    #[test]
    fn the_loss_of_a_stretch_passes_the_tolerated_share_in_its_middle() {
        // 100 packets in flight after a stretch of ten, nothing lost before: 2% of what was
        // in flight were lost 1837 bytes into it.
        let lost = Lost {
            bytes: 10_000,
            tx_in_flight: 100_000,
            lost_since: 10_000,
            app_limited: false,
        };
        assert_eq!(inflight_at_loss(&lost), 91_836);
        // Too much was lost before it already.
        let lost = Lost {
            bytes: 10_000,
            tx_in_flight: 100_000,
            lost_since: 15_000,
            app_limited: false,
        };
        assert_eq!(inflight_at_loss(&lost), 90_000);
        assert!(inflight_too_high(2001, 100_000));
        assert!(!inflight_too_high(2000, 100_000));
    }

    #[test]
    fn a_window_at_its_bound_raises_the_bound_twice_as_fast_every_round() {
        let mut drive = probing();
        drive.lose(3000, 100_000, false);
        drive.ack(ROUND);
        drive.refill(ROUND);
        drive.ack(ROUND);
        assert_eq!(
            (
                drive.bbr.state,
                drive.bbr.inflight_longterm,
                drive.bbr.window()
            ),
            (State::ProbeBwUp, 98_979, 98_979)
        );
        // Every round trip acknowledges 50 packets, half of the window: half a packet more
        // in the first, then one, two, four.
        let full = Shape {
            window_limited: true,
            in_flight: 98_000,
            ..ROUND
        };
        let mut bounds = Vec::new();
        for _ in 0..4 {
            drive.spread(full);
            bounds.push(drive.bbr.inflight_longterm);
            assert_eq!(
                (drive.bbr.state, drive.bbr.window),
                (State::ProbeBwUp, drive.bbr.inflight_longterm)
            );
        }
        assert_eq!(bounds, [99_499, 100_521, 102_521, 106_687]);
        // The rate did not grow in these rounds, but it was the bound that kept it from
        // growing. A window that is not used up to the bound leaves the bound alone, and
        // three rounds end the probe.
        let free = Shape {
            window_limited: false,
            ..full
        };
        drive.spread(free);
        drive.spread(free);
        assert_eq!(
            (drive.bbr.state, drive.bbr.inflight_longterm),
            (State::ProbeBwUp, 106_687)
        );
        drive.spread(free);
        assert_eq!(
            (drive.bbr.state, drive.bbr.inflight_longterm),
            (State::ProbeBwDown, 106_687)
        );
    }

    #[test]
    fn loss_while_not_probing_lowers_the_short_term_bounds_and_the_next_probe_lifts_them() {
        let mut drive = cruising();
        // A round at eight tenths of the rate, without loss: nothing changes.
        let slow = Shape {
            rate: RATE * 8 / 10,
            ..ROUND
        };
        drive.ack(slow);
        assert_eq!(
            (
                drive.bbr.bw,
                drive.bbr.bw_shortterm,
                drive.bbr.inflight_shortterm
            ),
            (RATE, UNBOUNDED, UNBOUNDED)
        );
        // With loss: down to what the round delivered, and not below seven tenths of the
        // rate and of the window of 150 packets.
        drive.lose(1000, 50_000, false);
        assert_eq!(drive.bbr.bw_shortterm, UNBOUNDED);
        drive.ack(slow);
        assert_eq!(
            (
                drive.bbr.bw,
                drive.bbr.bw_shortterm,
                drive.bbr.inflight_shortterm
            ),
            (1_000_000, 1_000_000, 105_000)
        );
        assert_eq!(
            (
                drive.bbr.max_bw,
                drive.bbr.pacing_rate(),
                drive.bbr.window()
            ),
            (RATE, Some(990_000), 105_000)
        );
        // Seven tenths of the bounds when a round with loss delivered less than that.
        let slower = Shape {
            rate: RATE / 2,
            ..ROUND
        };
        drive.ack(slower);
        assert_eq!(
            (drive.bbr.bw_shortterm, drive.bbr.inflight_shortterm),
            (1_000_000, 105_000)
        );
        drive.lose(1000, 50_000, false);
        drive.ack(slower);
        assert_eq!(
            (
                drive.bbr.bw_shortterm,
                drive.bbr.inflight_shortterm,
                drive.bbr.window()
            ),
            (700_000, 73_500, 73_500)
        );
        // The probe starts from the long-term model.
        drive.refill(ROUND);
        assert_eq!(
            (
                drive.bbr.bw,
                drive.bbr.bw_shortterm,
                drive.bbr.inflight_shortterm
            ),
            (RATE, UNBOUNDED, UNBOUNDED)
        );
    }

    #[test]
    fn five_seconds_without_a_shorter_round_trip_bring_probe_rtt() {
        let mut drive = cruising();
        let measured = drive.bbr.probe_rtt_min_stamp;
        drive.ack(Shape {
            after: (measured + PROBE_RTT_INTERVAL).since(drive.now),
            ..ROUND
        });
        assert_ne!(drive.bbr.state, State::ProbeRtt);
        // Half of what the path holds stays in the window.
        drive.ack(ROUND);
        assert_eq!(
            (drive.bbr.state, drive.bbr.window(), drive.bbr.pacing_rate()),
            (State::ProbeRtt, 25_000, Some(1_237_500))
        );
        assert_eq!(
            (drive.bbr.prior_cwnd, drive.bbr.probe_rtt_done_stamp),
            (150_000, None)
        );
        // Once no more is in flight, 200 ms and a round trip have to pass.
        let packet = Shape {
            bytes: MSS,
            ends_round: false,
            after: ms(1),
            ..ROUND
        };
        drive.ack(Shape {
            in_flight: 26_000,
            ..packet
        });
        assert_eq!(drive.bbr.probe_rtt_done_stamp, None);
        drive.ack(Shape {
            in_flight: 25_000,
            ..packet
        });
        let done = drive.now + PROBE_RTT_DURATION;
        assert_eq!(drive.bbr.probe_rtt_done_stamp, Some(done));
        // The round trip is over when the 200 ms are: a moment more ends ProbeRTT.
        let mut other = Drive {
            bbr: drive.bbr.clone(),
            ..drive
        };
        other.ack(Shape {
            in_flight: 25_000,
            ends_round: true,
            after: ms(200),
            ..packet
        });
        assert_eq!(other.bbr.state, State::ProbeRtt);
        other.ack(Shape {
            in_flight: 25_000,
            ..packet
        });
        assert_eq!(other.bbr.state, State::ProbeBwCruise);
        // The 200 ms are over before the round trip is.
        drive.ack(Shape {
            in_flight: 25_000,
            after: ms(201),
            ..packet
        });
        assert_eq!(
            (drive.bbr.state, drive.bbr.window()),
            (State::ProbeRtt, 25_000)
        );
        drive.ack(Shape {
            in_flight: 25_000,
            ends_round: true,
            ..packet
        });
        // The window is what it was, the connection cruises, and the next ProbeRTT is due
        // five seconds from now.
        assert_eq!(
            (drive.bbr.state, drive.bbr.window()),
            (State::ProbeBwCruise, 150_000)
        );
        assert_eq!(
            (drive.bbr.probe_rtt_min_stamp, drive.bbr.bw_shortterm),
            (drive.now, UNBOUNDED)
        );
        // What was sent in ProbeRTT tells nothing of the rate of the path: the round that
        // ends next does not move the ProbeBW cycles on.
        let cycle = drive.bbr.cycle_count;
        assert_eq!(drive.bbr.ack_phase, AckPhase::ProbeStopping);
        drive.ack(ROUND);
        assert_eq!(
            (drive.bbr.cycle_count, drive.bbr.ack_phase),
            (cycle, AckPhase::Settled)
        );
    }

    #[test]
    fn a_shorter_round_trip_puts_probe_rtt_off() {
        let mut drive = cruising();
        drive.ack(Shape {
            after: ms(4000),
            rtt: ms(39),
            ..ROUND
        });
        assert_eq!(
            (drive.bbr.min_rtt, drive.bbr.probe_rtt_min_stamp),
            (Some(ms(39)), drive.now)
        );
        drive.ack(Shape {
            after: ms(2000),
            ..ROUND
        });
        assert_ne!(drive.bbr.state, State::ProbeRtt);
        drive.ack(Shape {
            after: ms(3001),
            ..ROUND
        });
        assert_eq!(drive.bbr.state, State::ProbeRtt);
    }

    #[test]
    fn probe_rtt_before_the_path_was_found_to_be_full_returns_to_startup() {
        let mut drive = Drive::new();
        drive.ack(QUEUED);
        drive.ack(Shape {
            after: ms(5001),
            ..QUEUED
        });
        assert_eq!(
            (drive.bbr.state, drive.bbr.window(), drive.bbr.prior_cwnd),
            (State::ProbeRtt, 25_000, 60_000)
        );
        drive.ack(Shape {
            bytes: MSS,
            in_flight: 20_000,
            ends_round: false,
            ..ROUND
        });
        drive.ack(Shape {
            bytes: MSS,
            in_flight: 20_000,
            after: ms(201),
            ..ROUND
        });
        assert_eq!(
            (drive.bbr.state, drive.bbr.full_bw_reached),
            (State::Startup, false)
        );
        assert!(drive.bbr.window() >= 60_000);
    }

    #[test]
    fn the_shortest_round_trip_time_is_forgotten_after_ten_seconds() {
        let mut drive = Drive::new();
        let began = drive.now;
        drive.ack(QUEUED);
        assert_eq!(
            (drive.bbr.min_rtt, drive.bbr.min_rtt_stamp),
            (Some(RTT), began)
        );
        // Six seconds on the round trips take 60 ms: ProbeRTT looks for a shorter one.
        drive.ack(Shape {
            after: ms(6000),
            rtt: ms(60),
            ..QUEUED
        });
        let measured = drive.now;
        assert_eq!(
            (
                drive.bbr.min_rtt,
                drive.bbr.probe_rtt_min_delay,
                drive.bbr.state
            ),
            (Some(RTT), Some(ms(60)), State::ProbeRtt)
        );
        // Ten seconds after the 40 ms were measured they no longer count.
        drive.ack(Shape {
            after: ms(4000),
            rtt: ms(60),
            ..QUEUED
        });
        assert_eq!(
            (drive.bbr.min_rtt, drive.bbr.min_rtt_stamp),
            (Some(ms(60)), measured)
        );
    }

    #[test]
    fn a_timeout_leaves_room_for_one_packet_and_the_window_comes_back() {
        let mut drive = cruising();
        drive.congestion(CongestionEvent::Timeout { repeated: false }, 0);
        assert_eq!((drive.bbr.window(), drive.bbr.prior_cwnd), (1000, 150_000));
        // The timer runs out again with nothing acknowledged, on a path that takes smaller
        // packets by now: one of those, and the window to come back to is the same.
        let smaller = Sender {
            mss: 600,
            ..drive.sender(0)
        };
        drive.bbr.on_congestion(
            drive.now,
            CongestionEvent::Timeout { repeated: true },
            &smaller,
        );
        assert_eq!((drive.bbr.window(), drive.bbr.prior_cwnd), (600, 150_000));
        drive.congestion(CongestionEvent::Timeout { repeated: true }, 0);
        assert_eq!(drive.bbr.window(), 1000);
        // It grows by what is delivered.
        drive.ack(ROUND);
        assert_eq!(drive.bbr.window(), 51_000);
        drive.bbr.on_recovered(drive.now, false);
        assert_eq!(drive.bbr.window(), 150_000);
        // With data still on its way, one packet more than that.
        drive.congestion(CongestionEvent::Timeout { repeated: false }, 7000);
        assert_eq!(drive.bbr.window(), 8000);
        drive.bbr.on_recovered(drive.now, true);
        assert_eq!(drive.bbr.window(), 150_000);
    }

    #[test]
    fn a_repair_leaves_the_window_to_the_model_and_ends_with_the_window_it_began_with() {
        let slow = Shape {
            rate: RATE * 8 / 10,
            ..ROUND
        };
        let mut drive = cruising();
        drive.ack(slow);
        drive.lose(1000, 50_000, false);
        drive.congestion(CongestionEvent::Loss, 49_000);
        assert_eq!(
            (drive.bbr.window(), drive.bbr.prior_cwnd),
            (150_000, 150_000)
        );
        // The round with the loss bounds the window.
        drive.ack(slow);
        assert_eq!(drive.bbr.window(), 105_000);
        // A timeout during the repair keeps what was saved.
        drive.congestion(CongestionEvent::Timeout { repeated: false }, 0);
        assert_eq!((drive.bbr.window(), drive.bbr.prior_cwnd), (1000, 150_000));
        drive.bbr.on_recovered(drive.now, false);
        assert_eq!(drive.bbr.window(), 150_000);
        // The model bounds it again with the next acknowledgment.
        drive.ack(slow);
        assert_eq!(drive.bbr.window(), 105_000);
        // Found out later that nothing was lost.
        drive.bbr.on_recovered(drive.now, true);
        assert_eq!(drive.bbr.window(), 150_000);
        // Without a repair there is nothing to put back.
        drive.ack(slow);
        drive.bbr.on_recovered(drive.now, false);
        assert_eq!(drive.bbr.window(), 105_000);
    }

    #[test]
    fn a_mark_changes_nothing() {
        let mut drive = cruising();
        drive.congestion(CongestionEvent::Ecn, 50_000);
        drive.bbr.on_recovered(drive.now, false);
        drive.ack(ROUND);
        assert_eq!(
            (drive.bbr.state, drive.bbr.window(), drive.bbr.pacing_rate()),
            (State::ProbeBwCruise, 150_000, Some(1_237_500))
        );
        assert_eq!(
            (
                drive.bbr.bw_shortterm,
                drive.bbr.inflight_shortterm,
                drive.bbr.inflight_longterm
            ),
            (UNBOUNDED, UNBOUNDED, UNBOUNDED)
        );
    }

    #[test]
    fn the_largest_value_of_a_window_is_kept() {
        let mut filter = MaxFilter::default();
        assert_eq!(filter.update(10, 0, 2), 10);
        assert_eq!(filter.update(5, 0, 2), 10);
        assert_eq!(filter.update(7, 1, 2), 10);
        assert_eq!(filter.update(6, 2, 2), 7, "the 10 is two units old");
        assert_eq!(filter.update(3, 3, 2), 6);
        assert_eq!(filter.update(8, 3, 2), 8);
        assert_eq!(filter.update(1, 9, 2), 1);
        assert_eq!(filter.update(4, 9, 1), 4);
        assert_eq!(filter.update(2, 10, 1), 2);
    }

    #[test]
    fn the_largest_rate_of_the_last_two_cycles_is_the_rate_of_the_path() {
        let half = Shape {
            rate: RATE / 2,
            ..ROUND
        };
        let cycle = |drive: &mut Drive| {
            drive.refill(half);
            drive.ack(half);
            for _ in 0..4 {
                drive.ack(Shape {
                    in_flight: BDP + 10_000,
                    ..half
                });
            }
            assert_eq!(drive.bbr.state, State::ProbeBwDown);
            drive.ack(Shape {
                in_flight: 10_000,
                ..half
            });
            assert_eq!(drive.bbr.state, State::ProbeBwCruise);
        };
        let mut drive = cruising();
        drive.ack(ROUND);
        let began = drive.bbr.cycle_count;
        // The path has become half as fast. A cycle on its old rate is still remembered.
        cycle(&mut drive);
        assert_eq!(
            (drive.bbr.cycle_count, drive.bbr.max_bw, drive.bbr.bw),
            (began + 1, RATE, RATE)
        );
        // Another cycle on it is not.
        cycle(&mut drive);
        assert_eq!(
            (drive.bbr.cycle_count, drive.bbr.max_bw, drive.bbr.bw),
            (began + 2, RATE / 2, RATE / 2)
        );
    }

    #[test]
    fn a_rate_measured_while_the_application_had_little_to_send_counts_only_if_it_is_larger() {
        let mut drive = cruising();
        drive.ack(Shape {
            rate: RATE / 2,
            app_limited: true,
            ..ROUND
        });
        drive.ack(Shape {
            rate: RATE / 2,
            app_limited: true,
            ..ROUND
        });
        assert_eq!(drive.bbr.max_bw_filter.samples, [(0, RATE)]);
        drive.ack(Shape {
            rate: RATE / 2,
            ..ROUND
        });
        assert_eq!(drive.bbr.max_bw_filter.samples, [(0, RATE), (1, RATE / 2)]);
        drive.ack(Shape {
            rate: 2 * RATE,
            app_limited: true,
            ..ROUND
        });
        assert_eq!((drive.bbr.max_bw, drive.bbr.bw), (2 * RATE, 2 * RATE));
    }

    #[test]
    fn acknowledgments_that_come_in_bursts_widen_the_window() {
        // Acknowledgments at the rate of the path, a quarter of a round trip apart: none
        // brings more than the rate accounts for since the one before.
        let steady = Shape {
            bytes: 12_500,
            after: ms(10),
            ..ROUND
        };
        let mut drive = cruising();
        drive.ack(Shape {
            after: ms(100),
            ..steady
        });
        for _ in 0..10 {
            drive.ack(steady);
        }
        assert_eq!(
            (
                drive.bbr.extra_acked,
                drive.bbr.max_inflight,
                drive.bbr.window()
            ),
            (12_500, 112_500, 112_500)
        );
        // 60 packets a millisecond later: all but the 1250 bytes of that millisecond are
        // more, on top of the last acknowledgment.
        drive.ack(Shape {
            bytes: 60_000,
            after: ms(1),
            ..ROUND
        });
        assert_eq!(
            (
                drive.bbr.extra_acked,
                drive.bbr.max_inflight,
                drive.bbr.window()
            ),
            (71_250, 171_250, 171_250)
        );
        // Ten round trips later the burst is forgotten.
        drive.ack(Shape {
            after: ms(100),
            ..steady
        });
        for _ in 0..8 {
            drive.ack(steady);
        }
        assert_eq!(drive.bbr.extra_acked, 71_250);
        drive.ack(steady);
        assert_eq!(
            (
                drive.bbr.extra_acked,
                drive.bbr.max_inflight,
                drive.bbr.window()
            ),
            (12_500, 112_500, 112_500)
        );
    }

    #[test]
    fn a_connection_that_was_idle_paces_at_the_rate_it_knows() {
        let mut drive = probing();
        let window = drive.bbr.window();
        assert_eq!(drive.bbr.pacing_rate(), Some(1_546_875));
        // Data in flight, or an application that was never out of data: no restart.
        drive.send(1000, true);
        drive.send(0, false);
        assert_eq!(
            (drive.bbr.pacing_rate(), drive.bbr.idle_restart),
            (Some(1_546_875), false)
        );
        drive.now += ms(500);
        drive.send(0, true);
        assert_eq!(
            (
                drive.bbr.pacing_rate(),
                drive.bbr.idle_restart,
                drive.bbr.window()
            ),
            (Some(1_237_500), true, window)
        );
        assert_eq!(drive.bbr.extra_acked_interval_start, drive.now);
        drive.ack(ROUND);
        assert!(!drive.bbr.idle_restart);
        // Idle for longer than ProbeRTT is apart: the idle time has drained the queue.
        drive.now += ms(6000);
        drive.send(0, true);
        drive.ack(ROUND);
        assert_ne!(drive.bbr.state, State::ProbeRtt);
        assert_eq!(
            (drive.bbr.probe_rtt_min_stamp, drive.bbr.idle_restart),
            (drive.now, false)
        );
        drive.ack(ROUND);
        assert_ne!(drive.bbr.state, State::ProbeRtt);
    }

    #[test]
    fn a_connection_that_idles_in_probe_rtt_leaves_it_when_it_sends_again() {
        let mut drive = cruising();
        drive.ack(Shape {
            after: ms(5000),
            ..ROUND
        });
        drive.ack(Shape {
            bytes: MSS,
            in_flight: 20_000,
            ends_round: false,
            ..ROUND
        });
        assert_eq!(
            (drive.bbr.state, drive.bbr.window()),
            (State::ProbeRtt, 25_000)
        );
        // Too early.
        drive.now += ms(200);
        drive.send(0, false);
        assert_eq!(drive.bbr.state, State::ProbeRtt);
        drive.now += ms(1);
        drive.send(0, false);
        assert_eq!(
            (
                drive.bbr.state,
                drive.bbr.window(),
                drive.bbr.probe_rtt_min_stamp
            ),
            (State::ProbeBwCruise, 150_000, drive.now)
        );
    }

    #[test]
    fn what_is_chosen_at_random_follows_from_the_seed() {
        assert_eq!(Random(0).next(), 0xE220_A839_7B1D_CDAF);
        let pick = |seed: u64| {
            let mut bbr = Bbr::new(MSS, seed);
            bbr.pick_probe_wait();
            (bbr.bw_probe_wait, bbr.rounds_since_bw_probe)
        };
        let picks: Vec<_> = (0..100).map(pick).collect();
        assert!(
            picks
                .iter()
                .all(|(wait, rounds)| (ms(2000)..ms(3000)).contains(wait) && *rounds <= 1)
        );
        assert!(
            picks.iter().any(|(_, rounds)| *rounds == 0)
                && picks.iter().any(|(_, rounds)| *rounds == 1)
        );
        let mut waits: Vec<_> = picks.iter().map(|(wait, _)| *wait).collect();
        waits.sort();
        waits.dedup();
        assert_eq!(waits.len(), 100);
        assert!(
            waits[0] < ms(2050) && waits[99] > ms(2950),
            "{:?} to {:?}",
            waits[0],
            waits[99]
        );
        assert_eq!(pick(42), pick(42));
    }

    /// How long the connection of the model waits for an acknowledgment before it takes all
    /// that is in flight for lost.
    const TIMEOUT: Duration = Duration::from_secs(1);

    /// How long `bytes` bytes take at `rate` bytes a second.
    fn time_of(bytes: u32, rate: u64) -> Duration {
        Duration::from_nanos(u64::from(bytes) * 1_000_000_000 / rate)
    }

    /// A packet of the model that is on its way, with what the estimation of the delivery
    /// rate notes when it is sent (draft, section 4.1.2.2).
    struct Packet {
        /// Which packet of the stream it carries.
        number: u64,
        sent: Instant,
        delivered: u64,
        delivered_time: Instant,
        first_send_time: Instant,
        app_limited: bool,
        tx_in_flight: u32,
        lost: u64,
        /// When its acknowledgment arrives; never, if the queue had no room for it.
        acknowledged: Option<Instant>,
    }

    /// A model of a path and of a connection that sends over it what its controller allows:
    /// a bottleneck of a fixed rate with a queue in front, a fixed delay there and back,
    /// and a receiver that acknowledges every packet. Lost packets are sent again first.
    struct Path {
        bbr: Bbr,
        now: Instant,
        /// The bottleneck: how many bytes a second it passes, how many bytes it holds, and
        /// when it will have passed what it holds.
        rate: u64,
        queue: u64,
        busy_until: Instant,
        /// How long a round trip takes apart from the bottleneck.
        delay: Duration,
        /// What is in flight, in the order it was sent.
        packets: VecDeque<Packet>,
        /// The packets to send again.
        resend: VecDeque<u64>,
        next_number: u64,
        in_flight: u32,
        /// How many bytes the application has ready; `u64::MAX` for as many as can be sent.
        backlog: u64,
        /// C.delivered, C.delivered_time, C.first_send_time, C.app_limited and C.lost of the
        /// draft.
        delivered: u64,
        delivered_time: Instant,
        first_send_time: Instant,
        app_limited: u64,
        lost: u64,
        /// When the pace allows the next packet.
        next_send: Instant,
        smoothed_rtt: Duration,
        min_rtt: Duration,
        /// How much had been delivered when the window last held the connection back.
        window_used: Option<u64>,
        /// The repair that is under way: the first packet that is not part of it, and how
        /// many bytes of the packets before that are not delivered yet.
        repair: Option<(u64, u64)>,
        timeouts: u32,
        /// The states the controller has been in.
        states: Vec<State>,
    }

    impl Path {
        /// A path of `rate` bytes a second and `delay` there and back, with room for `queue`
        /// bytes at the bottleneck, and a connection whose handshake has measured the delay.
        fn new(rate: u64, delay: Duration, queue: u64) -> Path {
            Path {
                bbr: Bbr::new(MSS, 11),
                now: Instant::ZERO,
                rate,
                queue,
                busy_until: Instant::ZERO,
                delay,
                packets: VecDeque::new(),
                resend: VecDeque::new(),
                next_number: 0,
                in_flight: 0,
                backlog: u64::MAX,
                delivered: 0,
                delivered_time: Instant::ZERO,
                first_send_time: Instant::ZERO,
                app_limited: 0,
                lost: 0,
                next_send: Instant::ZERO,
                smoothed_rtt: delay,
                min_rtt: delay,
                window_used: None,
                repair: None,
                timeouts: 0,
                states: vec![State::Startup],
            }
        }

        /// What the path holds in a round trip of one packet at a time.
        fn bdp(&self) -> u64 {
            volume(self.rate, self.delay + time_of(MSS, self.rate))
        }

        fn sender(&self, flight: u32) -> Sender {
            Sender {
                mss: MSS,
                in_flight: self.in_flight,
                flight,
                sacked: 0,
                smoothed_rtt: Some(self.smoothed_rtt),
                min_rtt: Some(self.min_rtt),
                delivered: self.delivered,
                lost: self.lost,
                window_limited: false,
                app_limited: self.app_limited != 0,
                paced: true,
            }
        }

        /// CheckIfApplicationLimited() (draft, section 4.1.2.4).
        fn check_app_limited(&mut self) {
            if self.backlog < u64::from(MSS)
                && self.resend.is_empty()
                && self.in_flight < self.bbr.window()
            {
                self.app_limited = (self.delivered + u64::from(self.in_flight)).max(1);
            }
        }

        /// The application has `bytes` more to send.
        fn write(&mut self, bytes: u64) {
            self.check_app_limited();
            self.backlog = self.backlog.saturating_add(bytes);
        }

        /// Whether there is a packet to send and room for it in the window.
        fn may_send(&mut self) -> bool {
            if self.resend.is_empty() && self.backlog < u64::from(MSS) {
                return false;
            }
            if self.in_flight + MSS > self.bbr.window() {
                self.window_used = Some(self.delivered);
                return false;
            }
            true
        }

        /// Runs the model until `until`, and shows `watch` what every event has left.
        fn run(&mut self, until: Instant, mut watch: impl FnMut(&Path)) {
            loop {
                let acknowledged = self.packets.iter().find_map(|packet| packet.acknowledged);
                let send = if self.may_send() {
                    Some(self.next_send.max(self.now))
                } else {
                    None
                };
                let timeout = match (acknowledged, self.packets.back()) {
                    (None, Some(last)) => Some(last.sent + TIMEOUT),
                    _ => None,
                };
                let next = [acknowledged, send, timeout].into_iter().flatten().min();
                let Some(next) = next.filter(|next| *next <= until) else {
                    self.now = until;
                    return;
                };
                self.now = next;
                if acknowledged == Some(next) {
                    self.acknowledge();
                } else if send == Some(next) {
                    self.send();
                } else {
                    self.time_out();
                }
                if self.states.last() != Some(&self.bbr.state) {
                    self.states.push(self.bbr.state);
                }
                watch(self);
            }
        }

        /// Sends a packet: one that was lost, or the next of the stream.
        fn send(&mut self) {
            let number = self.resend.pop_front().unwrap_or_else(|| {
                if self.backlog != u64::MAX {
                    self.backlog -= u64::from(MSS);
                }
                self.next_number += 1;
                self.next_number - 1
            });
            let sender = self.sender(self.in_flight);
            self.bbr.on_sent(self.now, MSS, &sender);
            if self.in_flight == 0 {
                self.first_send_time = self.now;
                self.delivered_time = self.now;
            }
            self.in_flight += MSS;
            // The bottleneck takes the packet if what it holds leaves room.
            let held = volume(self.rate, self.busy_until.since(self.now));
            let acknowledged = (held + u64::from(MSS) <= self.queue).then(|| {
                self.busy_until = self.busy_until.max(self.now) + time_of(MSS, self.rate);
                self.busy_until + self.delay
            });
            self.packets.push_back(Packet {
                number,
                sent: self.now,
                delivered: self.delivered,
                delivered_time: self.delivered_time,
                first_send_time: self.first_send_time,
                app_limited: self.app_limited != 0,
                tx_in_flight: self.in_flight,
                lost: self.lost,
                acknowledged,
            });
            if let Some(rate) = self.bbr.pacing_rate() {
                self.next_send = self.next_send.max(self.now) + time_of(MSS, rate);
            }
        }

        /// Counts the packets up to `count` as lost and tells the controller of the stretch.
        fn lose(&mut self, count: usize, flight: u32) {
            let dropped: Vec<Packet> = self.packets.drain(..count).collect();
            let (Some(first), Some(last)) = (dropped.first(), dropped.last()) else {
                return;
            };
            let bytes = dropped.len() as u32 * MSS;
            self.in_flight -= bytes;
            self.lost += u64::from(bytes);
            self.resend
                .extend(dropped.iter().map(|packet| packet.number));
            let lost = Lost {
                bytes,
                tx_in_flight: last.tx_in_flight,
                lost_since: (self.lost - first.lost) as u32,
                app_limited: first.app_limited,
            };
            let sender = self.sender(flight);
            self.bbr.on_lost(self.now, &lost, &sender);
        }

        /// How many bytes of the packets before `point` are still to be delivered.
        fn unrepaired(&self, point: u64) -> u64 {
            let waiting = self.resend.iter().filter(|number| **number < point).count();
            let flying = self
                .packets
                .iter()
                .filter(|packet| packet.number < point)
                .count();
            (waiting + flying) as u64 * u64::from(MSS)
        }

        /// The acknowledgment of the first packet that got through arrives. Those sent before
        /// it are lost.
        fn acknowledge(&mut self) {
            self.check_app_limited();
            let flight = self.in_flight;
            let arrived = self
                .packets
                .iter()
                .position(|packet| packet.acknowledged.is_some())
                .expect("an acknowledgment is due");
            let packet = self
                .packets
                .remove(arrived)
                .expect("the packet is in flight");
            self.in_flight -= MSS;
            self.delivered += u64::from(MSS);
            self.delivered_time = self.now;
            let lost_before = self.lost;
            self.lose(arrived, flight);
            match self.repair {
                None if self.lost > lost_before => {
                    self.repair = Some((self.next_number, self.unrepaired(self.next_number)));
                    let sender = self.sender(flight);
                    self.bbr
                        .on_congestion(self.now, CongestionEvent::Loss, &sender);
                }
                Some((point, _)) => {
                    let unrepaired = self.unrepaired(point);
                    self.repair = (unrepaired > 0).then_some((point, unrepaired));
                    if unrepaired == 0 {
                        self.bbr.on_recovered(self.now, false);
                    }
                }
                None => {}
            }
            // The round-trip time and the delivery rate (draft, section 4.1.2.3).
            let rtt = self.now.since(packet.sent);
            self.smoothed_rtt = (self.smoothed_rtt * 7 + rtt) / 8;
            self.min_rtt = self.min_rtt.min(rtt);
            if self.app_limited != 0 && self.delivered > self.app_limited {
                self.app_limited = 0;
            }
            let interval = packet
                .sent
                .since(packet.first_send_time)
                .max(self.now.since(packet.delivered_time));
            self.first_send_time = packet.sent;
            let span_delivered = self.delivered - packet.delivered;
            let rate = (interval >= self.min_rtt)
                .then(|| (u128::from(span_delivered) * 1_000_000_000 / interval.as_nanos()) as u64);
            let sample = RateSample {
                wire: Default::default(),
                delivered: MSS,
                acked: MSS,
                lost: (self.lost - lost_before) as u32,
                packets: 1,
                rate,
                interval,
                span_delivered,
                prior_delivered: packet.delivered,
                tx_in_flight: packet.tx_in_flight,
                span_lost: (self.lost - packet.lost) as u32,
                app_limited: packet.app_limited,
                rtt: Some(rtt),
                ecn: false,
                prior_in_flight: flight,
            };
            let window_limited = self
                .window_used
                .is_some_and(|mark| packet.delivered <= mark);
            let sender = Sender {
                window_limited,
                ..self.sender(flight)
            };
            self.bbr.on_ack(self.now, &sample, &sender);
        }

        /// No acknowledgment is on its way: all that is in flight is lost.
        fn time_out(&mut self) {
            self.check_app_limited();
            let flight = self.in_flight;
            self.lose(self.packets.len(), flight);
            self.timeouts += 1;
            self.repair = Some((self.next_number, self.unrepaired(self.next_number)));
            let sender = self.sender(flight);
            self.bbr.on_congestion(
                self.now,
                CongestionEvent::Timeout { repeated: false },
                &sender,
            );
        }
    }

    /// The path of the tests above: 10 Mbit/s, 40 ms, and a queue for two round trips.
    fn path() -> Path {
        Path::new(RATE, RTT, 100_000)
    }

    fn seconds(seconds: f64) -> Instant {
        Instant::from_nanos((seconds * 1e9) as u64)
    }

    #[test]
    fn startup_finds_the_rate_of_the_path_and_drain_empties_the_queue() {
        let mut path = path();
        let mut left_startup = None;
        let mut left_drain = None;
        path.run(seconds(2.0), |path| {
            if path.bbr.state != State::Startup && left_startup.is_none() {
                left_startup = Some((path.now, path.bbr.max_bw, path.in_flight));
            }
            if path.bbr.state.in_probe_bw() && left_drain.is_none() {
                left_drain = Some((path.now, path.in_flight));
            }
        });
        // Nothing bounds what may be in flight, so ProbeBW_DOWN is over with the
        // acknowledgment that ends Drain.
        assert_eq!(
            path.states[..3],
            [State::Startup, State::Drain, State::ProbeBwCruise]
        );
        // Startup has doubled its rate until three round trips brought no more: it knows the
        // rate of the bottleneck, and has queued up to twice what the path holds.
        let (at, max_bw, in_flight) = left_startup.unwrap();
        assert!(at < seconds(0.5), "{at:?}");
        assert!((RATE * 99 / 100..=RATE).contains(&max_bw), "{max_bw}");
        assert!(u64::from(in_flight) > path.bdp() * 3 / 2, "{in_flight}");
        // Drain is over when no more than the path holds is in flight.
        let (at, in_flight) = left_drain.unwrap();
        assert!(at < seconds(0.7), "{at:?}");
        assert!(u64::from(in_flight) <= path.bdp(), "{in_flight}");
        assert_eq!((path.lost, path.timeouts), (0, 0));
        assert!(path.bbr.state.in_probe_bw());
        assert_eq!((path.bbr.max_bw, path.bbr.min_rtt), (RATE, Some(RTT)));
    }

    #[test]
    fn probing_keeps_the_rate_and_about_what_the_path_holds_in_flight() {
        let mut path = path();
        path.run(seconds(1.0), |_| {});
        let bdp = path.bdp();
        let delivered = path.delivered;
        let (mut least, mut most, mut sum, mut count) = (u64::MAX, 0, 0, 0);
        let mut most_in_cruise = 0;
        path.run(seconds(5.0), |path| {
            assert!(
                path.bbr.state.in_probe_bw(),
                "{:?} at {:?}",
                path.bbr.state,
                path.now
            );
            assert_eq!((path.bbr.max_bw, path.bbr.bw), (RATE, RATE));
            let in_flight = u64::from(path.in_flight);
            assert!(
                in_flight <= u64::from(path.bbr.window())
                    && path.bbr.window <= path.bbr.max_inflight
            );
            least = least.min(in_flight);
            most = most.max(in_flight);
            sum += in_flight;
            count += 1;
            if path.bbr.state == State::ProbeBwCruise {
                most_in_cruise = most_in_cruise.max(in_flight);
            }
        });
        // Through all four phases, and on to the next cycle.
        let cycle = [
            State::ProbeBwCruise,
            State::ProbeBwRefill,
            State::ProbeBwUp,
            State::ProbeBwDown,
            State::ProbeBwCruise,
        ];
        assert_eq!(path.states[2..7], cycle, "{:?}", path.states);
        // Between what the path holds, less the tenth that ProbeBW_DOWN paces below the
        // rate, and that 2.25 times over, with two packets, that ProbeBW_UP allows; on
        // the whole and while cruising, what the path holds.
        assert!(least >= bdp * 85 / 100, "{least}");
        assert!(most <= bdp * 225 / 100 + 3 * u64::from(MSS), "{most}");
        assert!(
            (bdp * 95 / 100..=bdp * 125 / 100).contains(&(sum / count)),
            "{}",
            sum / count
        );
        assert!(most_in_cruise <= bdp + u64::from(MSS), "{most_in_cruise}");
        // The path is used: within 2% of all it could carry in four seconds.
        assert!(
            path.delivered - delivered >= 4 * RATE * 98 / 100,
            "{}",
            path.delivered - delivered
        );
        assert_eq!((path.lost, path.timeouts), (0, 0));
    }

    #[test]
    fn probe_rtt_comes_after_five_seconds_and_cuts_the_window_to_half_of_what_the_path_holds() {
        let mut path = path();
        let mut entered = None;
        let mut left = None;
        let (mut least_window, mut least_in_flight) = (u32::MAX, u32::MAX);
        path.run(seconds(8.0), |path| {
            if path.bbr.state == State::ProbeRtt {
                entered.get_or_insert(path.now);
                least_window = least_window.min(path.bbr.window());
                least_in_flight = least_in_flight.min(path.in_flight);
            } else if entered.is_some() && left.is_none() {
                left = Some((path.now, path.bbr.state, path.bbr.window()));
            }
        });
        // The shortest round trip was measured right at the start.
        let entered = entered.unwrap();
        assert!(
            (seconds(5.0)..seconds(5.1)).contains(&entered),
            "{entered:?}"
        );
        // Half of 1,250,000 bytes a second for 40 ms.
        assert_eq!(least_window, 25_000);
        assert!(least_in_flight <= 25_000, "{least_in_flight}");
        // 200 ms and a round trip once that little is in flight, then back to cruising with
        // the window from before.
        let (at, state, window) = left.unwrap();
        assert!(
            (ms(240)..ms(340)).contains(&at.since(entered)),
            "{:?}",
            at.since(entered)
        );
        assert_eq!(state, State::ProbeBwCruise);
        assert!(window >= 100_000, "{window}");
        assert_eq!(
            path.states
                .iter()
                .filter(|state| **state == State::ProbeRtt)
                .count(),
            1
        );
        assert_eq!((path.bbr.max_bw, path.lost), (RATE, 0));
    }

    #[test]
    fn a_path_that_becomes_half_as_fast_is_followed() {
        let mut path = path();
        path.run(seconds(3.0), |_| {});
        assert_eq!(path.bbr.bw, RATE);
        path.rate = RATE / 2;
        let cycle = path.bbr.cycle_count;
        // The queue is deep enough for nothing to be lost: the window, twice what the path
        // held, is all that bounds what is in flight, until the old rate is two ProbeBW
        // cycles old. Each ProbeRTT on the way starts the wait for the next probe again.
        let mut forgotten = None;
        path.run(seconds(16.0), |path| {
            if path.bbr.max_bw < RATE && forgotten.is_none() {
                forgotten = Some((path.now, path.bbr.cycle_count));
            }
        });
        let (at, cycles) = forgotten.unwrap();
        assert!(at < seconds(15.0), "{at:?}");
        assert_eq!((cycles, path.lost), (cycle + 2, 0));
        assert_eq!((path.bbr.max_bw, path.bbr.bw), (RATE / 2, RATE / 2));
        // From then on the connection sends what the path carries, and the queue that the
        // old rate had built is gone.
        let delivered = path.delivered;
        let mut most = 0;
        path.run(seconds(20.0), |path| most = most.max(path.in_flight));
        assert!(
            u64::from(most) <= path.bdp() * 225 / 100 + 3 * u64::from(MSS),
            "{most}"
        );
        assert!(path.smoothed_rtt < RTT * 2, "{:?}", path.smoothed_rtt);
        assert!(
            path.delivered - delivered >= 4 * (RATE / 2) * 97 / 100,
            "{}",
            path.delivered - delivered
        );
        assert_eq!(path.bbr.max_bw, RATE / 2);
    }

    #[test]
    fn a_shallow_queue_ends_startup_by_loss() {
        // 100 Mbit/s and 40 ms hold 500 packets; the queue holds 20. Startup overruns it as
        // soon as it sends faster than the path.
        let mut path = Path::new(10 * RATE, RTT, 20_000);
        let mut left_startup = None;
        path.run(seconds(2.0), |path| {
            if path.bbr.state != State::Startup && left_startup.is_none() {
                left_startup = Some((
                    path.now,
                    path.bbr.full_bw_now,
                    path.bbr.inflight_longterm,
                    path.lost,
                    path.repair.is_some(),
                ));
            }
        });
        let (at, plateau, inflight_longterm, lost, repairing) = left_startup.unwrap();
        // Not by three rounds without growth: by a round of fast recovery with heavy loss,
        // which leaves a bound on what may be in flight.
        assert!(at < seconds(0.6), "{at:?}");
        assert!(!plateau && repairing);
        assert!(lost >= 6000, "{lost}");
        assert!(
            (path.bdp() / 2..=path.bdp() * 2).contains(&inflight_longterm),
            "{inflight_longterm}"
        );
        assert_eq!(path.states[..2], [State::Startup, State::Drain]);
        assert_eq!(path.timeouts, 0);
        // The connection goes on at the rate of the path.
        assert!(path.bbr.state.in_probe_bw());
        assert!(
            (10 * RATE * 9 / 10..=10 * RATE).contains(&path.bbr.max_bw),
            "{}",
            path.bbr.max_bw
        );
    }

    #[test]
    fn a_connection_restarts_from_idle_at_the_rate_it_knows() {
        let mut path = path();
        while path.bbr.state != State::ProbeBwUp {
            assert!(path.now < seconds(4.0), "no probe in four seconds");
            let next = path.now + ms(10);
            path.run(next, |_| {});
        }
        // The application has nothing more to send while the connection probes at a quarter
        // more than the rate; what is in flight is delivered.
        path.backlog = 0;
        let stopped = path.now;
        path.run(stopped + ms(500), |_| {});
        assert_eq!((path.in_flight, path.bbr.max_bw), (0, RATE));
        assert_eq!(
            (
                path.bbr.state,
                path.bbr.pacing_rate(),
                path.app_limited != 0
            ),
            (State::ProbeBwUp, Some(1_546_875), true)
        );
        let window = path.bbr.window();
        // Seven seconds later it has again: by then a ProbeRTT would be due.
        path.run(stopped + ms(7500), |_| {});
        path.write(u64::MAX);
        let states = path.states.len();
        let delivered = path.delivered;
        let mut first = true;
        path.run(stopped + ms(8500), |path| {
            if std::mem::take(&mut first) {
                // The first packet: the pace is the rate, less the margin of 1%, and the
                // window is what it was.
                assert_eq!((path.in_flight, path.bbr.idle_restart), (MSS, true));
                assert_eq!(
                    (path.bbr.pacing_rate(), path.bbr.window()),
                    (Some(RATE * 99 / 100), window)
                );
            }
        });
        // The time without data stood in for ProbeRTT.
        assert!(
            path.states[states..]
                .iter()
                .all(|state| state.in_probe_bw()),
            "{:?}",
            &path.states[states..]
        );
        assert!(!path.bbr.idle_restart);
        assert_eq!((path.bbr.max_bw, path.lost), (RATE, 0));
        // No slow start: but for the first round trip, the second has carried what the path
        // can.
        assert!(
            path.delivered - delivered >= RATE * 93 / 100,
            "{}",
            path.delivered - delivered
        );
    }

    #[test]
    fn a_connection_that_the_application_holds_back_keeps_the_rate_it_has_measured() {
        let mut path = path();
        path.run(seconds(2.0), |_| {});
        assert_eq!(path.bbr.max_bw, RATE);
        // From here on the application writes two packets every 8 ms: a fifth of the rate.
        path.backlog = 0;
        let delivered = path.delivered;
        let cycle = path.bbr.cycle_count;
        while path.now < seconds(12.0) {
            path.write(2000);
            let next = path.now + ms(8);
            path.run(next, |_| {});
        }
        let carried = path.delivered - delivered;
        assert!((2_400_000..=2_600_000).contains(&carried), "{carried}");
        // Ten seconds, four or more ProbeBW cycles and two ProbeRTTs later.
        assert_eq!(
            (path.bbr.max_bw, path.bbr.bw, path.bbr.cycle_count),
            (RATE, RATE, cycle)
        );
        assert!(
            path.states
                .iter()
                .filter(|state| **state == State::ProbeRtt)
                .count()
                >= 1
        );
        assert_eq!(path.lost, 0);
    }
}
