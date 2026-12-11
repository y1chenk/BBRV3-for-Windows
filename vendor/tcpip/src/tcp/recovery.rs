//! Finding out what was lost and what to do about it: RACK-TLP on connections whose peer
//! reports what it has received (RFC 8985), duplicate acknowledgments on the others (RFC
//! 6582), a timeout that looks before it sends everything again (RFC 5682), and taking back
//! a reduction that data proves to have been needless (RFC 3522, RFC 2883).

use std::time::Duration;

use smallvec::SmallVec;

use super::congestion::{CongestionEvent, Lost, RateSample};
use super::conn::Tcb;
use super::input::Segment;
use super::rtt::SHORTEST;
use super::send::{Dropped, Sent, Tally};
use super::seq::{before, widen};
use crate::buffer::Pressure;
use crate::ip::Context;
use crate::time::Instant;
use crate::wire::tcp::Flags;

/// How many acknowledgments in a row that acknowledge nothing new tell of a loss.
pub(crate) const DUP_THRESH: u32 = 3;
/// What a peer may delay an acknowledgment by: a probe for a single packet waits that much
/// longer (RFC 8985, section 7.2).
const MAX_ACK_DELAY: Duration = Duration::from_millis(200);
/// What a probe for more than one packet waits on top of two round trips.
const PROBE_SLACK: Duration = Duration::from_millis(2);
/// How long a probe waits before any round trip has been measured.
const FIRST_PROBE: Duration = Duration::from_secs(1);
/// For how many repairs a reordering window that reports of duplicates have widened stays
/// wide (RFC 8985, section 6.2, step 4).
const REORDER_PERSIST: u32 = 16;

/// Where a connection is with the data it has sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    /// Everything arrives in order, as far as the acknowledgments tell.
    Open,
    /// Acknowledgments tell of data that arrived out of order; nothing counts as lost yet.
    Disorder,
    /// Data counts as lost and is being sent again while more data flows.
    Recovery,
    /// The retransmission timer has run out.
    Loss,
}

/// What the retransmission timer of a connection waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wait {
    /// For the retransmission timeout.
    Timeout,
    /// For the moment to probe for the loss of the last packets of a flight.
    Probe,
    /// For the time that data sent before something that has arrived may still take.
    Reorder,
}

/// What a connection knows about losses.
#[derive(Clone, Debug)]
pub(crate) struct Recovery {
    pub phase: Phase,
    /// The next offset to send when the phase began; the phase ends when it is acknowledged.
    pub high: u64,
    /// The repair that is under way began with a congestion mark, not with a loss.
    pub by_mark: bool,
    /// The congestion control was told of congestion when the repair that is under way
    /// began, and is told when it ends. A repair of what went missing for another reason,
    /// such as packets too large for the path, goes without.
    pub reduced: bool,
    pub wait: Wait,
    /// When the retransmission timeout last started to count (RFC 6298, section 5): when
    /// data was sent with nothing outstanding, when new data was acknowledged, when the
    /// timeout or a probe went out. Waiting to probe or for late data does not move it.
    pub timer_base: Instant,
    /// Of what the peer has reported, the stretch that was sent last.
    pub rack: Option<Sent>,
    /// The round trip that stretch took.
    pub rack_rtt: Duration,
    /// The highest offset the peer has reported as received.
    pub fack: u64,
    /// Data has been seen to arrive out of order.
    pub reordering_seen: bool,
    /// The farthest that data has arrived behind data sent after it, in bytes.
    pub reordering: u64,
    /// How many quarters of the smallest round-trip time later data is given to arrive.
    pub reorder_mult: u32,
    /// For how many more repairs that stays above one.
    pub reorder_persist: u32,
    /// Until this offset is acknowledged, further reports of duplicates widen nothing.
    pub dsack_round: Option<u64>,
    /// The next offset to send when the last probe went out, while its fate is unknown.
    pub probe_end: Option<u64>,
    /// That probe was data sent again.
    pub probe_again: bool,
    /// Output is to send a probe.
    pub probe_due: bool,
    /// No probe is scheduled until new data is sent or acknowledged.
    pub no_probe: bool,
    /// A round trip was measured since the last probe.
    pub rtt_since_probe: bool,
    /// The timeout may yet turn out to have been needless (RFC 5682).
    pub frto: bool,
    /// Output is to send new data before anything else.
    pub frto_new: bool,
    /// Nothing that counts as lost is sent again before the next acknowledgment.
    pub hold_lost: bool,
    /// The first outstanding offset when the reduction that may be undone was made.
    pub undo: Option<u64>,
    /// How many bytes were sent again since and not reported as duplicates; none before
    /// anything was sent again.
    pub undo_retrans: Option<u64>,
    /// The timestamp of the first packet that was sent again since.
    pub retrans_stamp: Option<u32>,
    /// How many bytes duplicate acknowledgments stand for, on a connection whose peer does
    /// not report what it has received.
    pub reno_sacked: u64,
    /// Duplicate acknowledgments of this offset are left over from a repair that is done
    /// (RFC 6582, section 3.2, step 2).
    pub hold: Option<u64>,
}

impl Recovery {
    pub fn new() -> Recovery {
        Recovery {
            phase: Phase::Open,
            high: 0,
            by_mark: false,
            reduced: false,
            wait: Wait::Timeout,
            timer_base: Instant::ZERO,
            rack: None,
            rack_rtt: Duration::ZERO,
            fack: 0,
            reordering_seen: false,
            reordering: 0,
            reorder_mult: 1,
            reorder_persist: 0,
            dsack_round: None,
            probe_end: None,
            probe_again: false,
            probe_due: false,
            no_probe: false,
            rtt_since_probe: true,
            frto: false,
            frto_new: false,
            hold_lost: false,
            undo: None,
            undo_retrans: None,
            retrans_stamp: None,
            reno_sacked: 0,
            hold: None,
        }
    }
}

/// What the SACK option of a segment reports.
#[derive(Default)]
struct Reports {
    /// Data that arrived twice (RFC 2883).
    duplicate: Option<(u64, u64)>,
    /// Data that arrived beyond what is acknowledged.
    blocks: SmallVec<[(u64, u64); 4]>,
}

impl Reports {
    /// Reads the blocks of `seg`, which acknowledges everything before `ack`.
    fn of(conn: &Tcb, seg: &Segment, ack: u64) -> Reports {
        let mut reports = Reports::default();
        if !conn.sack {
            return reports;
        }
        let (una, nxt) = (conn.snd.una, conn.snd.nxt);
        let base = conn.seq(una);
        let wide = |(left, right): (u32, u32)| (widen(left, base, una), widen(right, base, una));
        let blocks = seg.options.sack_blocks();
        for (index, block) in blocks.iter().enumerate() {
            let (left, right) = wide(*block);
            if left < 0 || left >= right || right > nxt as i64 {
                continue;
            }
            let (left, right) = (left as u64, right as u64);
            if index == 0 {
                // The first block tells of a duplicate when it lies before what is
                // acknowledged, or within the second block (RFC 2883, section 4).
                let within_second = blocks.get(1).is_some_and(|second| {
                    let (start, end) = wide(*second);
                    start <= left as i64 && right as i64 <= end
                });
                if right <= ack || within_second {
                    // Too old to be about anything this connection still knows of.
                    if left + conn.snd.max_wnd.max(1) >= una {
                        reports.duplicate = Some((left, right));
                    }
                    continue;
                }
            }
            if right > una {
                reports.blocks.push((left.max(una), right));
            }
        }
        reports
    }
}

/// Tells the congestion control of every stretch that has come to count as lost. Returns
/// how many bytes that was.
fn report_lost(
    conn: &mut Tcb,
    now: Instant,
    dropped: &mut Vec<Dropped>,
    flight: (u64, u64),
) -> u64 {
    let mut bytes = 0;
    let clamp = |value: u64| value.min(u64::from(u32::MAX)) as u32;
    for stretch in dropped.drain(..) {
        conn.snd.rate.lost += stretch.bytes;
        conn.snd.rate.lost_packets += u64::from(stretch.packets);
        bytes += stretch.bytes;
        let lost = Lost {
            bytes: clamp(stretch.bytes),
            tx_in_flight: stretch.stamp.in_flight,
            lost_since: clamp(conn.snd.rate.lost - stretch.stamp.lost),
            app_limited: stretch.stamp.app_limited,
        };
        let view = conn.view(flight);
        if stretch.packets != 0 {
            let wire = super::congestion::PacketFeedback {
                next_departure_us: conn.snd.pace.next_departure().as_micros(),
                delivered: conn.snd.rate.delivered_packets,
                flight: conn.snd.records.flight_packets,
                tx_flight: stretch.stamp.flight_packets,
                lost: clamp(conn.snd.rate.lost_packets - stretch.stamp.lost_packets),
                ..Default::default()
            };
            conn.snd
                .cc
                .packet_loss(now, wire, stretch.packets, stretch.stamp.app_limited, &view);
        }
        conn.snd.cc.on_lost(now, &lost, &view);
    }
    conn.counted.bytes_lost += bytes;
    bytes
}

/// How long data that was sent before something that has arrived is given to arrive itself,
/// on top of a round trip (RFC 8985, section 6.2, step 4).
fn reorder_window(conn: &mut Tcb, duplicate_reported: bool) -> Duration {
    let (una, nxt) = (conn.snd.una, conn.snd.nxt);
    let sacked = conn.snd.records.sacked;
    let threshold = u64::from(DUP_THRESH - 1) * u64::from(conn.snd.mss);
    let dupacks = conn.snd.dupacks;
    let loss = &mut conn.snd.loss;
    if loss.dsack_round.is_some_and(|round| una >= round) {
        loss.dsack_round = None;
    }
    if loss.dsack_round.is_none() && duplicate_reported {
        // The peer has had something twice: what was taken for lost may only have been
        // late. For a round trip, and once for each, the window widens by a quarter of the
        // smallest round-trip time.
        loss.dsack_round = Some(nxt);
        loss.reorder_mult = loss.reorder_mult.saturating_add(1);
        loss.reorder_persist = REORDER_PERSIST;
    }
    if !loss.reordering_seen
        && (matches!(loss.phase, Phase::Recovery | Phase::Loss)
            || sacked > threshold
            || dupacks >= DUP_THRESH)
    {
        return Duration::ZERO;
    }
    let quarter = conn.snd.rtt.min().unwrap_or_default() / 4;
    let window = quarter.saturating_mul(loss.reorder_mult);
    conn.snd
        .rtt
        .smoothed()
        .map_or(window, |srtt| window.min(srtt))
}

/// Counts as lost what was sent long enough before something that has arrived (RFC 8985,
/// section 6.2, step 5), and sets the timer for what has a little time left.
fn detect(conn: &mut Tcb, now: Instant, duplicate_reported: bool, dropped: &mut Vec<Dropped>) {
    let Some(rack) = conn.snd.loss.rack else {
        return;
    };
    let wait = conn.snd.loss.rack_rtt + reorder_window(conn, duplicate_reported);
    match conn.snd.records.detect(rack, wait, now, dropped) {
        Some(left) => {
            conn.timers.retransmit = Some(now + left);
            conn.snd.loss.wait = Wait::Reorder;
        }
        None if conn.snd.loss.wait == Wait::Reorder => conn.timers.retransmit = None,
        None => {}
    }
}

/// Starts the repair of a loss: the congestion control reduces its window.
fn enter_recovery(conn: &mut Tcb, now: Instant, flight: (u64, u64), event: CongestionEvent) {
    let (una, nxt) = (conn.snd.una, conn.snd.nxt);
    let loss = &mut conn.snd.loss;
    loss.phase = Phase::Recovery;
    loss.by_mark = event == CongestionEvent::Ecn;
    loss.reduced = true;
    loss.high = nxt;
    loss.undo = Some(una);
    loss.undo_retrans = None;
    loss.retrans_stamp = None;
    loss.probe_end = None;
    conn.counted.recoveries += 1;
    // The peer is told that the window came down, so that it stops echoing marks.
    conn.cwr_pending = conn.ecn;
    let view = conn.view(flight);
    conn.snd.cc.on_congestion(now, event, &view);
}

/// Whether the reduction of the window may be taken back: everything that was sent again
/// was reported as a duplicate (RFC 2883), or the acknowledgment echoes a timestamp from
/// before anything was sent again and so answers a first copy (RFC 3522).
fn may_undo(conn: &Tcb, echo: Option<u32>) -> bool {
    conn.snd.loss.undo.is_some()
        && (conn.snd.loss.undo_retrans == Some(0) || answers_original(conn, echo))
}

/// Whether the timestamp an acknowledgment echoes is from before anything was sent again.
fn answers_original(conn: &Tcb, echo: Option<u32>) -> bool {
    matches!((conn.snd.loss.retrans_stamp, echo), (Some(stamp), Some(echo)) if before(echo, stamp))
}

/// Takes back the reduction of the window, and with `unmark` also that anything counts as
/// lost.
fn undo(conn: &mut Tcb, now: Instant, unmark: bool) {
    if unmark {
        conn.snd.records.unmark_lost();
    }
    conn.snd.cc.on_recovered(now, true);
    conn.counted.spurious += 1;
    let loss = &mut conn.snd.loss;
    loss.undo = None;
    loss.undo_retrans = None;
    loss.retrans_stamp = None;
}

/// Ends a repair: everything that was outstanding when it began is acknowledged.
fn finish(conn: &mut Tcb, now: Instant, echo: Option<u32>) {
    if may_undo(conn, echo) {
        undo(conn, now, false);
    } else if std::mem::take(&mut conn.snd.loss.reduced) {
        conn.snd.cc.on_recovered(now, false);
        let loss = &mut conn.snd.loss;
        if loss.reorder_persist > 0 {
            loss.reorder_persist -= 1;
            if loss.reorder_persist == 0 {
                loss.reorder_mult = 1;
            }
        }
    }
    let (una, sack) = (conn.snd.una, conn.sack);
    let loss = &mut conn.snd.loss;
    // Without reports of what arrived, duplicate acknowledgments of the last byte of the
    // repair are echoes of it: they start no new one.
    loss.hold = (!sack && una == loss.high).then_some(una);
    loss.phase = Phase::Open;
    loss.frto = false;
    loss.frto_new = false;
    loss.reno_sacked = 0;
    loss.retrans_stamp = None;
    conn.snd.dupacks = 0;
}

/// An acknowledgment while the connection repairs a timeout (RFC 5682, section 3.1, in the
/// variant for connections that are told what arrived).
fn in_loss(
    conn: &mut Tcb,
    now: Instant,
    tally: &Tally,
    advanced: bool,
    duplicate: bool,
    echo: Option<u32>,
) {
    let recovered = conn.snd.una >= conn.snd.loss.high;
    if advanced && may_undo(conn, echo) {
        undo(conn, now, true);
        finish(conn, now, None);
        return;
    }
    if conn.snd.loss.frto {
        if tally.original_delivered && !tally.retransmitted_acked {
            // Data that was never sent again has arrived: not everything was lost, and the
            // acknowledgments that were waited for are coming in (step 3.b).
            undo(conn, now, true);
            finish(conn, now, None);
            return;
        }
        let nxt = conn.snd.nxt;
        let loss = &mut conn.snd.loss;
        if nxt > loss.high {
            // New data was sent, and this is how the peer answers it: a duplicate or a
            // report of data behind a gap says that the loss was real (step 3.a).
            if tally.sacked > 0 || duplicate {
                loss.frto = false;
            }
        } else if advanced && !recovered {
            // The first acknowledgment after the timeout moves on: new data goes out before
            // anything else is sent again (step 2.b).
            loss.frto_new = true;
        }
    }
    if recovered {
        finish(conn, now, echo);
    }
}

/// What an acknowledgment that is acceptable does to the sending half of a connection: it
/// takes what it acknowledges and reports out of what is outstanding, measures the round
/// trip and the rate, finds losses, and tells the congestion control. `ack` is the offset
/// the segment acknowledges, which may be before what is acknowledged already. `marked` says
/// that the segment echoes a congestion mark.
pub(crate) fn on_ack(
    context: &mut Context<'_>,
    conn: &mut Tcb,
    ack: u64,
    seg: &Segment,
    window_changed: bool,
    marked: bool,
) {
    let now = context.now;
    let mss = u64::from(conn.snd.mss);
    let clamp = |value: u64| value.min(u64::from(u32::MAX)) as u32;
    let prior_una = conn.snd.una;
    let outstanding = conn.snd.nxt - prior_una;
    let prior_in_flight = conn.in_flight();
    let prior_lost = conn.snd.rate.lost;
    let prior_reno = conn.snd.loss.reno_sacked;
    let flight = (
        outstanding,
        (conn.snd.records.sacked + prior_reno).min(outstanding),
    );
    let advanced = ack > prior_una;
    let echo = match (conn.ts, seg.options.timestamp) {
        (Some(_), Some((_, echo))) if echo != 0 => Some(echo),
        _ => None,
    };
    let reports = Reports::of(conn, seg, ack);
    conn.snd.loss.hold_lost = false;

    let mut tally = Tally::new(
        now,
        echo.map(|echo| (echo, conn.ts_offset)),
        conn.snd.rtt.min(),
        conn.snd.loss.fack,
    );
    if conn.snd.loss.frto {
        tally.original_below = conn.snd.loss.high;
    }
    let prior_flight_packets = conn.snd.records.flight_packets;
    let prior_lost_packets = conn.snd.rate.lost_packets;
    let acking_tlp =
        conn.snd.loss.probe_again && conn.snd.loss.probe_end.is_some_and(|end| ack >= end);
    let mut data_acked = 0;
    if advanced {
        conn.snd.records.acknowledge(ack, &mut tally);
        let data_before = conn.snd.queue.start();
        conn.snd.una = ack;
        conn.snd
            .queue
            .acknowledge(&context.inner.memory, ack.min(conn.snd.queue.end()));
        data_acked = conn.snd.queue.start() - data_before;
        conn.counted.bytes_acked += data_acked;
        // What went out through the next hop has arrived: the next hop is reachable, and
        // its interface need not ask it (RFC 4861, section 7.3.1).
        if let Some((path, _)) = &conn.path {
            path.confirm(context.now);
        }
    }
    if !reports.blocks.is_empty() {
        let cut = conn.snd.records.bound(conn.record_limit());
        for (left, right) in &reports.blocks {
            conn.snd
                .records
                .sack((*left).max(conn.snd.una), *right, cut, &mut tally);
        }
    }

    // An acknowledgment that says nothing new: no data, no other window, nothing more
    // acknowledged. While data is outstanding it is a duplicate (RFC 5681, section 2): a
    // peer that reports nothing else tells of data beyond a gap this way, and each one
    // stands for a packet that has left the network.
    let says_nothing = ack == prior_una
        && seg.len == 0
        && !window_changed
        && !seg.flags.intersects(Flags::SYN | Flags::FIN);
    let duplicate = says_nothing && outstanding > 0;
    let packets = seg.packets.max(1);
    let (una, nxt) = (conn.snd.una, conn.snd.nxt);
    if conn.sack {
        if tally.sacked > 0 {
            conn.snd.dupacks = conn.snd.dupacks.saturating_add(packets);
        } else if advanced && conn.snd.records.sacked == 0 {
            conn.snd.dupacks = 0;
        }
    } else {
        let lost = conn.snd.records.lost;
        let loss = &mut conn.snd.loss;
        if duplicate
            && loss.hold != Some(prior_una)
            && (loss.phase != Phase::Loss || nxt > loss.high)
        {
            conn.snd.dupacks = conn.snd.dupacks.saturating_add(packets);
            let holes = lost.max(mss).min(outstanding);
            loss.reno_sacked =
                (loss.reno_sacked + u64::from(packets) * mss).min(outstanding - holes);
            tally.delivered = loss.reno_sacked - prior_reno;
        } else if advanced {
            conn.snd.dupacks = 0;
            // The acknowledgment took a hole; the rest of what it acknowledges are packets
            // that duplicates have told of already.
            let told = prior_reno.min(tally.acked.saturating_sub(mss));
            tally.delivered = tally.acked - told;
            let partial = loss.phase == Phase::Recovery && ack < loss.high;
            loss.reno_sacked = if partial {
                (prior_reno - told).min((nxt - una).saturating_sub(mss))
            } else {
                0
            };
        }
    }

    // What was delivered is counted before anything is found to be lost: the congestion
    // control is told of both against the same count.
    conn.snd.rate.count(now, tally.delivered);
    conn.snd.rate.delivered_packets += u64::from(tally.delivered_packets);

    // The round trip: of data that was sent once, to the microsecond; failing that, of the
    // timestamp the acknowledgment echoes, to the millisecond. A timestamp that has not
    // moved on says less than a millisecond: it counts as one, as Linux counts it, and
    // never as nothing, which would have the congestion control take the path for one
    // without delay.
    let rtt = tally.rtt.or(tally.sacked_rtt).or_else(|| {
        let elapsed = conn.timestamp(now).wrapping_sub(echo.filter(|_| advanced)?);
        (elapsed < 1 << 31).then(|| Duration::from_millis(u64::from(elapsed.max(1))))
    });
    let rtt = rtt.map(|rtt| rtt.max(SHORTEST));
    if let Some(rtt) = rtt {
        conn.snd.rtt.sample(now, rtt);
        conn.snd.loss.rtt_since_probe = true;
    }
    if advanced {
        conn.snd.backoff = 0;
        conn.snd.retries = 0;
        conn.snd.probes = 0;
        conn.snd.stalled_since = None;
        // The timer starts anew for what is still outstanding (RFC 6298, section 5.3).
        conn.timers.retransmit = None;
        conn.snd.loss.timer_base = now;
        conn.snd.loss.no_probe = false;
        if conn.snd.loss.hold.is_some_and(|hold| una > hold) {
            conn.snd.loss.hold = None;
        }
    }

    // What the peer has had of late (RFC 8985, section 6.2, steps 2 and 3).
    let loss = &mut conn.snd.loss;
    if let Some((sent, took)) = tally.rack {
        loss.rack_rtt = took;
        if loss.rack.is_none_or(|rack| sent > rack) {
            loss.rack = Some(sent);
        }
    }
    loss.fack = tally.fack.max(una);
    if let Some(distance) = tally.reordering {
        loss.reordering_seen = true;
        loss.reordering = loss.reordering.max(distance);
    }
    if let Some((left, right)) = reports.duplicate {
        conn.counted.duplicates_reported += 1;
        // A duplicate of what was sent again since the reduction, whether this very
        // acknowledgment or an earlier one acknowledges it, as Linux counts it.
        if let (Some(marker), Some(again)) = (loss.undo, loss.undo_retrans)
            && right <= ack
            && right > marker
        {
            loss.undo_retrans = Some(again.saturating_sub(right - left));
        }
    }

    // The answer to a probe (RFC 8985, section 7.4.2).
    let mut probe_repaired = false;
    if let Some(end) = loss.probe_end
        && ack >= end
    {
        if !loss.probe_again || reports.duplicate.is_some_and(|(_, right)| right == end) {
            // New data that arrived, or both copies of old data did: nothing was lost.
            loss.probe_end = None;
        } else if ack > end {
            // The probe filled a hole that nothing else told of.
            loss.probe_end = None;
            probe_repaired = true;
        } else if says_nothing && seg.options.sack_blocks().is_empty() {
            // The answer to the copy, from a peer that reports no duplicates: both copies
            // arrived, though nothing may be outstanding any more, as Linux takes it.
            loss.probe_end = None;
        }
    }

    let mut hold_marking = false;
    let mut dropped = Vec::new();
    match conn.snd.loss.phase {
        Phase::Loss => {
            in_loss(conn, now, &tally, advanced, duplicate, echo);
        }
        Phase::Recovery if advanced => {
            // A reduction for a mark lasts until something that was sent after it is
            // acknowledged: by then the peer has heard of it and echoes the mark no more.
            let done = if conn.snd.loss.by_mark {
                una > conn.snd.loss.high
            } else {
                una >= conn.snd.loss.high
            };
            if done {
                finish(conn, now, echo);
            } else if conn.snd.loss.by_mark {
                // Nothing is lost: the acknowledgments move on through what was sent.
            } else if answers_original(conn, echo) {
                // The hole was filled by data that was late, as the timestamp shows. While
                // copies are on their way nothing more counts as lost; once none is, the
                // loss was none.
                if conn.snd.records.retransmitted == 0 {
                    undo(conn, now, true);
                    finish(conn, now, None);
                } else {
                    hold_marking = true;
                }
            } else if !conn.sack {
                // The acknowledgment took the first hole and stops at the next (RFC 6582,
                // section 3.2, step 3).
                conn.snd.records.lose_first(mss, &mut dropped);
            }
        }
        _ => {}
    }
    if conn.snd.loss.phase != Phase::Loss
        && conn.snd.loss.undo.is_some()
        && conn.snd.loss.undo_retrans == Some(0)
    {
        // Every packet that was sent again has arrived twice: nothing was lost.
        undo(conn, now, false);
        if conn.snd.loss.phase == Phase::Recovery {
            finish(conn, now, None);
        }
    }

    if conn.sack {
        if !hold_marking {
            detect(conn, now, reports.duplicate.is_some(), &mut dropped);
        }
    } else if (matches!(conn.snd.loss.phase, Phase::Open | Phase::Disorder)
        || (conn.snd.loss.phase == Phase::Recovery && conn.snd.loss.by_mark))
        && conn.snd.dupacks >= DUP_THRESH
        && conn.snd.records.lost == 0
    {
        // The first packet that is outstanding; a probe for a larger path MTU is one
        // packet, however long.
        let probe = conn
            .search
            .as_ref()
            .and_then(|search| search.probe)
            .filter(|(start, _, _)| *start == una);
        conn.snd.records.lose_first(
            probe.map_or(mss, |(start, end, _)| end - start),
            &mut dropped,
        );
    }
    report_lost(conn, now, &mut dropped, flight);
    if conn.snd.records.lost > 0 {
        // A loss while the window comes down for a mark: the same reduction covers it, and
        // from here on it is a loss that is repaired.
        conn.snd.loss.by_mark = false;
    }
    if probe_fate(context, conn) && matches!(conn.snd.loss.phase, Phase::Open | Phase::Disorder) {
        // A probe for a larger path MTU went missing and nothing else did: its size was
        // the reason. What it carried goes again in packets of the size that passes, and
        // the window stays (RFC 4821, section 7.7).
        resend_without_reduction(conn);
    }
    if matches!(conn.snd.loss.phase, Phase::Open | Phase::Disorder) {
        if conn.snd.records.lost > 0 {
            enter_recovery(conn, now, flight, CongestionEvent::Loss);
        } else if marked && conn.snd.nxt > conn.snd.una {
            // A router has marked a packet where it might have dropped it: the window comes
            // down as for a loss, once for everything that is on its way (RFC 3168, section
            // 6.1.2).
            enter_recovery(conn, now, flight, CongestionEvent::Ecn);
        } else {
            if probe_repaired || marked {
                // One reduction, for the loss the probe has repaired or for the mark on
                // the last of what was sent; there is nothing left to repair.
                let event = if marked {
                    CongestionEvent::Ecn
                } else {
                    CongestionEvent::Loss
                };
                let view = conn.view(flight);
                conn.snd.cc.on_congestion(now, event, &view);
                conn.snd.cc.on_recovered(now, false);
                conn.cwr_pending = conn.ecn;
            }
            let disorder = conn.snd.records.sacked > 0 || conn.snd.loss.reno_sacked > 0;
            conn.snd.loss.phase = if disorder {
                Phase::Disorder
            } else {
                Phase::Open
            };
        }
    }

    // A SYN and a FIN take a place in the stream each and carry nothing: the congestion
    // control is told of data.
    let flags = tally.acked - data_acked;
    let mut sample = RateSample {
        wire: super::congestion::PacketFeedback {
            next_departure_us: conn.snd.pace.next_departure().as_micros(),
            delivered: conn.snd.rate.delivered_packets,
            newly_delivered: tally.delivered_packets,
            newly_lost: clamp(conn.snd.rate.lost_packets - prior_lost_packets),
            prior_flight: prior_flight_packets,
            flight: conn.snd.records.flight_packets,
            delayed_ack: prior_flight_packets == 1
                && tally.delivered_packets == 1
                && seg.len == 0
                && !tally.retransmitted_acked
                && tally.sacked == 0,
            tlp_repair: probe_repaired,
            acking_tlp,
            ..Default::default()
        },
        delivered: clamp(tally.delivered.saturating_sub(flags)),
        acked: clamp(data_acked),
        lost: clamp(conn.snd.rate.lost - prior_lost),
        packets,
        rtt,
        ecn: marked,
        prior_in_flight: clamp(prior_in_flight),
        ..RateSample::default()
    };
    conn.snd
        .rate
        .sample(&tally, conn.snd.rtt.min(), &mut sample);
    conn.snd
        .pipe_ack
        .on_ack(now, tally.acked, una, nxt, conn.snd.rtt.smoothed());
    let view = conn.view(flight);
    conn.snd.cc.on_ack(now, &sample, &view);
    if advanced && context.inner.memory.pressure() == Pressure::Low {
        // The send buffer holds two windows: one that is on its way and one to follow it.
        let wanted = 2 * u64::from(conn.snd.cc.window());
        conn.snd.buffer = conn
            .snd
            .buffer
            .max(wanted.min(u64::from(conn.options.send_buffer.1)));
    }
    if advanced && conn.send_room() >= conn.snd.buffer / 3 {
        conn.wake_writer(&mut context.wakers);
    }
}

/// The retransmission timer has run out while it waited to probe (RFC 8985, section 7.3).
pub(crate) fn probe_timeout(conn: &mut Tcb, now: Instant) {
    let loss = &mut conn.snd.loss;
    loss.no_probe = true;
    // Whether or not a probe goes out, the timeout counts from here.
    loss.timer_base = now;
    // One probe at a time, and none before a round trip was measured since the last: a
    // path that has become slower is not answered with probes.
    if loss.probe_end.is_none() && loss.rtt_since_probe {
        loss.probe_due = true;
    }
}

/// The retransmission timer has run out while it waited for data that may have been late:
/// by now it counts as lost.
pub(crate) fn reorder_timeout(context: &mut Context<'_>, conn: &mut Tcb) {
    let now = context.now;
    let flight = conn.flight();
    conn.snd.loss.wait = Wait::Timeout;
    let mut dropped = Vec::new();
    detect(conn, now, false, &mut dropped);
    report_lost(conn, now, &mut dropped, flight);
    if probe_fate(context, conn) && matches!(conn.snd.loss.phase, Phase::Open | Phase::Disorder) {
        resend_without_reduction(conn);
    }
    if matches!(conn.snd.loss.phase, Phase::Open | Phase::Disorder) && conn.snd.records.lost > 0 {
        enter_recovery(conn, now, flight, CongestionEvent::Loss);
    }
}

/// What a retransmission timeout does to what is outstanding (RFC 6298, section 5; RFC
/// 8985, section 6.3; RFC 5682, section 3.1, step 1). `first` says that this is not one
/// more timeout in a row.
pub(crate) fn on_timeout(context: &mut Context<'_>, conn: &mut Tcb, first: bool) {
    let now = context.now;
    let (una, nxt) = (conn.snd.una, conn.snd.nxt);
    // A handshake has nothing in flight to halve: its timeout halves the window the
    // connection would have started with.
    let flight = if conn.is_synchronized() {
        conn.flight()
    } else {
        (u64::from(conn.snd.cc.window()), 0)
    };
    // With reports of what arrived, only what has had its time counts as lost; without,
    // everything does.
    let wait = if !conn.sack {
        None
    } else if conn.snd.loss.rack.is_some() {
        Some(conn.snd.loss.rack_rtt + reorder_window(conn, false))
    } else {
        Some(Duration::MAX)
    };
    let mut dropped = Vec::new();
    conn.snd.records.lose_on_timeout(wait, now, &mut dropped);
    report_lost(conn, now, &mut dropped, flight);
    probe_fate(context, conn);
    let loss = &mut conn.snd.loss;
    // The timeout is looked into before everything goes again, unless it interrupts a
    // repair that is under way.
    loss.frto = !first || una >= loss.high;
    loss.frto_new = false;
    loss.hold_lost = false;
    loss.phase = Phase::Loss;
    loss.high = nxt;
    loss.reno_sacked = 0;
    loss.hold = None;
    loss.probe_end = None;
    loss.probe_due = false;
    loss.wait = Wait::Timeout;
    loss.timer_base = now;
    if first {
        loss.undo = Some(una);
        loss.undo_retrans = None;
        loss.retrans_stamp = None;
        loss.reduced = true;
        conn.cwr_pending = conn.ecn;
    }
    let view = conn.view(flight);
    conn.snd
        .cc
        .on_congestion(now, CongestionEvent::Timeout { repeated: !first }, &view);
}

/// Makes everything that is outstanding go out again with the next output, for a reason
/// that says nothing about congestion: a handshake whose other end has not seen this end's
/// part of it, or packets that were too large for the path. The window stays as it is.
pub(crate) fn send_again(conn: &mut Tcb, now: Instant) {
    let mut dropped = Vec::new();
    conn.snd.records.lose_on_timeout(None, now, &mut dropped);
    resend_without_reduction(conn);
}

/// Puts the connection into the repair of what its records count as lost, with nothing
/// said to the congestion control: until everything that is outstanding now is
/// acknowledged, what counts as lost goes again and starts no reduction.
fn resend_without_reduction(conn: &mut Tcb) {
    let (una, nxt) = (conn.snd.una, conn.snd.nxt);
    let records = &conn.snd.records;
    let unreported = (nxt - una).saturating_sub(records.sacked + records.lost);
    let loss = &mut conn.snd.loss;
    loss.phase = Phase::Loss;
    loss.high = nxt;
    loss.frto = false;
    loss.frto_new = false;
    loss.hold_lost = false;
    loss.by_mark = false;
    loss.probe_end = None;
    // Duplicate acknowledgments stand for packets beyond a gap: none of them is among what
    // counts as lost now.
    loss.reno_sacked = loss.reno_sacked.min(unreported);
    // Nothing was reduced for this, so there is nothing to take back either.
    loss.undo = None;
    loss.undo_retrans = None;
    loss.retrans_stamp = None;
}

/// What became of the probe for a larger path MTU, after an acknowledgment or a timer has
/// been handled (RFC 4821, section 7.6). Returns whether the probe was found to be lost and
/// nothing else was.
fn probe_fate(context: &Context<'_>, conn: &mut Tcb) -> bool {
    let Some((start, end, _)) = conn.search.as_ref().and_then(|search| search.probe) else {
        return false;
    };
    let now = context.now;
    let ceiling = conn.mtu_ceiling();
    if conn.snd.una >= end {
        // It arrived: packets of its size pass.
        let search = conn.search.as_mut().expect("the probe belongs to a search");
        let size = search.passed(now, ceiling);
        conn.pmtu = size;
        conn.pmtu_learned = size < ceiling;
        conn.update_mss();
        let remembered = &context.inner.path_mtus;
        if conn.pmtu_learned {
            remembered.set(conn.tuple.remote.ip(), size, now);
        } else {
            remembered.forget(conn.tuple.remote.ip());
            conn.search = None;
        }
        return false;
    }
    if !conn.snd.records.lost_at(start.max(conn.snd.una)) {
        return false;
    }
    conn.search
        .as_mut()
        .expect("the probe belongs to a search")
        .failed(now, ceiling);
    conn.snd.records.lost == end - start.max(conn.snd.una)
}

/// How long after sending the connection probes for the loss of the end of a flight (RFC
/// 8985, section 7.2), if it is to probe at all.
pub(crate) fn probe_after(conn: &Tcb) -> Option<Duration> {
    let loss = &conn.snd.loss;
    let fits = conn.sack
        && conn.is_synchronized()
        && loss.phase == Phase::Open
        && conn.snd.records.sacked == 0;
    if !fits || loss.probe_end.is_some() || loss.no_probe || conn.snd.backoff > 0 {
        return None;
    }
    Some(match conn.snd.rtt.smoothed() {
        Some(srtt) => {
            srtt * 2
                + if conn.in_flight() <= u64::from(conn.snd.mss) {
                    MAX_ACK_DELAY
                } else {
                    PROBE_SLACK
                }
        }
        None => FIRST_PROBE,
    })
}
