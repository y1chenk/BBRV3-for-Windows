//! What a connection does with a segment (RFC 9293, section 3.10.7).

use std::time::Duration;

use super::conn::{
    CHALLENGE_INTERVAL, DEFAULT_MSS_V4, DEFAULT_MSS_V6, DELAYED_ACK, LINGER, MIN_MSS, QUICK_ACKS,
    Tcb, Timestamps,
};
use super::pmtu::{self, Search, Signal};
use super::recv::{Chunks, Taken};
use super::seq::{before, widen};
use super::{State, Tuple, fastopen, output, recovery};
use crate::error::Error;
use crate::ip::{Context, Local};
use crate::stats::DropReason;
use crate::time::Instant;
use crate::wire::tcp::{Flags, Options};

/// How long a timestamp of the peer counts before one that looks older is believed again
/// (RFC 7323, section 5.5).
const TIMESTAMP_AGE: Duration = Duration::from_secs(24 * 24 * 3600);

/// A segment that has arrived: one packet, or several that follow one another merged into one.
#[derive(Debug)]
pub(crate) struct Segment {
    pub tuple: Tuple,
    pub seq: u32,
    pub ack: u32,
    pub flags: Flags,
    /// The window field, before scaling.
    pub window: u16,
    pub options: Options,
    pub payload: Chunks,
    /// How many bytes of payload there are.
    pub len: u64,
    /// How many packets the segment stands for.
    pub packets: u32,
    /// The type of service byte of its packet.
    pub tos: u8,
    /// The interface and the port it arrived on.
    pub interface: u32,
    pub port: usize,
    /// Why its packet counts as local.
    pub local: Local,
}

impl Segment {
    /// How much sequence space the segment takes.
    pub fn seq_len(&self) -> u64 {
        self.len
            + u64::from(self.flags.contains(Flags::SYN))
            + u64::from(self.flags.contains(Flags::FIN))
    }
}

/// Takes from the options of the peer's SYN what the two ends agree on.
pub(crate) fn negotiate(context: &Context<'_>, conn: &mut Tcb, options: &Options) {
    let default = if conn.tuple.remote.is_ipv4() {
        DEFAULT_MSS_V4
    } else {
        DEFAULT_MSS_V6
    };
    conn.peer_mss = options.mss.map_or(default, u32::from).max(MIN_MSS);
    match options.window_scale {
        Some(shift) => conn.snd.wscale = shift.min(14),
        None => {
            conn.snd.wscale = 0;
            conn.rcv.wscale = 0;
        }
    }
    conn.sack = options.sack_permitted;
    conn.ts = options.timestamp.map(|(value, _)| Timestamps {
        recent: value,
        recent_at: context.now,
    });
    conn.update_mss();
    conn.snd.cc = conn
        .options
        .congestion
        .build(conn.snd.mss, u64::from(conn.snd.iss));
    conn.rcv.reserve = 2 * u64::from(conn.snd.mss);
    // The window of a SYN is not scaled: what it told the peer is at most 65,535 bytes.
    conn.rcv.edge = conn.rcv.nxt + conn.rcv.window().min(65_535);
}

/// What an ICMP error that quotes a packet of the connection does to it (RFC 9293, section
/// 3.9.2.2; RFC 5927).
pub(crate) fn signal(context: &mut Context<'_>, conn: &mut Tcb, signal: Signal) {
    let handshake = matches!(conn.state, State::SynSent | State::SynReceived);
    match signal {
        // The connection goes on: the way may come back. The application can ask what was
        // said, and a connection that gives up in the end says so.
        Signal::Soft(error) => conn.soft_error = Some(error),
        Signal::HopsExceeded => conn.soft_error = Some(Error::HostUnreachable),
        // Nobody takes the connection there. One that is set up was taken once, and an
        // error that says otherwise is no more than a hint.
        Signal::Refused if handshake => conn.fail(context, Error::ConnectionRefused),
        Signal::Refused => conn.soft_error = Some(Error::PortUnreachable),
        Signal::TooBig { mtu, packet } => {
            let remote = conn.tuple.remote.ip();
            // A router that does not say what its link takes means the next size down.
            let mtu = if mtu == 0 { pmtu::plateau(packet) } else { mtu }.max(pmtu::floor(remote));
            if mtu >= conn.pmtu {
                return;
            }
            let ceiling = conn.path.as_ref().map_or(conn.pmtu, |(path, _)| path.mtu());
            conn.pmtu = mtu;
            conn.pmtu_learned = true;
            conn.update_mss();
            // Once what the router said is old, the connection looks whether it still holds.
            conn.search = Some(Search::new(mtu, ceiling, context.now + pmtu::KEPT));
            context.inner.path_mtus.lower(remote, mtu, context.now);
            // What is on its way in packets of the old size goes again in smaller ones. The
            // path is not congested for that: the window stays.
            recovery::send_again(conn, context.now);
        }
    }
}

/// Hands a segment to the connection it belongs to.
pub(crate) fn segment(context: &mut Context<'_>, conn: &mut Tcb, seg: Segment) {
    conn.last_received = context.now;
    conn.peer_tos = seg.tos;
    // Whatever arrives shows that the peer is there.
    conn.keepalives = 0;
    conn.unanswered = 0;
    match conn.state {
        State::Closed | State::TimeWait => {}
        // The application has not decided yet: a SYN that is sent again changes nothing.
        State::Pending => {
            if seg.flags.contains(Flags::RST) && seg.seq == conn.rcv.irs.wrapping_add(1) {
                conn.fail(context, Error::ConnectionReset);
            }
        }
        State::SynSent => syn_sent(context, conn, seg),
        _ => synchronized(context, conn, seg),
    }
}

/// A segment for a connection that has sent its SYN and seen none (RFC 9293, section
/// 3.10.7.3).
fn syn_sent(context: &mut Context<'_>, conn: &mut Tcb, seg: Segment) {
    let flags = seg.flags;
    let mut acked = None;
    if flags.contains(Flags::ACK) {
        let ack = widen(seg.ack, conn.seq(conn.snd.una), conn.snd.una);
        if ack <= conn.snd.una as i64 || ack > conn.snd.nxt as i64 {
            if !flags.contains(Flags::RST) {
                output::refuse(context, &seg);
            }
            return context.dropped(DropReason::State);
        }
        acked = Some(ack as u64);
    }
    if flags.contains(Flags::RST) {
        if acked.is_some() {
            conn.fail(context, Error::ConnectionRefused);
        }
        return;
    }
    if !flags.contains(Flags::SYN) {
        return context.dropped(DropReason::State);
    }
    conn.rcv.irs = seg.seq;
    negotiate(context, conn, &seg.options);
    // The peer agrees to congestion notification with one of the two flags that asked for
    // it (RFC 3168, section 6.1.1). A peer that opens at the same time asks for it with
    // both, as this end did: the two have agreed then.
    let agreed = if acked.is_some() {
        !flags.contains(Flags::CWR)
    } else {
        flags.contains(Flags::CWR)
    };
    conn.ecn = conn.ecn_request && flags.contains(Flags::ECE) && agreed;
    // The window of a SYN is not scaled.
    conn.snd.wnd = u64::from(seg.window);
    conn.snd.max_wnd = conn.snd.wnd;
    conn.snd.wl1 = 0;
    conn.snd.wl2 = conn.snd.una;
    if let Some(acked) = acked {
        recovery::on_ack(context, conn, acked, &seg, false, false);
        conn.snd.wl2 = conn.snd.una;
        fast_opened(context, conn, &seg);
        if conn.counted.timeouts > 0 {
            // A connection whose SYN was lost starts with a window of one packet (RFC 5681,
            // section 3.1).
            let view = conn.view((u64::from(conn.snd.cc.window()), 0));
            conn.snd.cc.on_handshake_repeated(context.now, &view);
        }
        established(context, conn);
        conn.ack.needed = true;
        text(context, conn, 1, seg);
    } else {
        // Both ends opened at once: this end answers the SYN and waits for its own to be
        // acknowledged.
        conn.state = State::SynReceived;
        recovery::send_again(conn, context.now);
    }
}

/// What the answer to a SYN says about Fast Open (RFC 7413, section 4.1.3): a cookie to keep
/// for the next connection to this server, and whether the data that went with the SYN was
/// taken.
fn fast_opened(context: &mut Context<'_>, conn: &mut Tcb, seg: &Segment) {
    let Some(tried) = conn.fast_open.take() else {
        return;
    };
    let peer = conn.tuple.remote.ip();
    let mut cache = context
        .inner
        .fast_open
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if conn.snd.una < conn.snd.nxt {
        // The server took the SYN and not its data: it does not know the cookie any more.
        // The data goes again at once.
        if matches!(tried, fastopen::Client::Cookie { .. }) {
            cache.refused(peer);
        }
        recovery::send_again(conn, context.now);
    }
    if let Some(cookie) = seg.options.fast_open.filter(|cookie| !cookie.is_request()) {
        let default = if peer.is_ipv4() {
            DEFAULT_MSS_V4
        } else {
            DEFAULT_MSS_V6
        };
        cache.learned(
            peer,
            cookie,
            seg.options
                .mss
                .map_or(default as u16, |mss| mss.max(MIN_MSS as u16)),
            context.now,
        );
    }
}

/// The handshake is done.
fn established(context: &mut Context<'_>, conn: &mut Tcb) {
    // An application that finished sending before the handshake was done has its FIN
    // waiting.
    conn.state = if conn.snd.fin.is_some() {
        State::FinWait1
    } else {
        State::Established
    };
    conn.snd.backoff = 0;
    conn.snd.retries = 0;
    if !conn.queued
        && let Some(listener) = conn.listener.clone()
    {
        if !listener.ready(conn.shard, conn.id, &mut context.wakers) {
            // The listener is gone: nobody will take the connection.
            conn.listener = None;
            output::reset(context, conn);
            conn.fail(context, Error::Closed);
            return;
        }
        conn.queued = true;
    }
    conn.wake_writer(&mut context.wakers);
}

/// Notes that the peer is owed a challenge acknowledgment, if none was sent lately (RFC 5961,
/// section 7).
fn challenge(conn: &mut Tcb, now: Instant) {
    if conn
        .challenged
        .is_none_or(|at| now.since(at) >= CHALLENGE_INTERVAL)
    {
        conn.challenged = Some(now);
        conn.ack.needed = true;
    }
}

/// Notes that the peer is owed an acknowledgment in answer to a segment that was turned
/// away (RFC 9293, section 3.10.7.4). A segment that takes sequence space is always
/// answered: the peer finds out what it has to send again from those answers. One that
/// takes none is answered like a challenge, if no such answer went out lately: two ends
/// that turn each other's acknowledgments away would otherwise answer each other without
/// end.
fn turned_away(conn: &mut Tcb, seg: &Segment, now: Instant) {
    if seg.seq_len() == 0 {
        challenge(conn, now);
    } else {
        conn.ack.needed = true;
    }
}

/// A segment for a connection that has seen the peer's SYN.
fn synchronized(context: &mut Context<'_>, conn: &mut Tcb, mut seg: Segment) {
    let now = context.now;
    let mut flags = seg.flags;
    // The window of a segment with a SYN is not scaled (RFC 7323, section 2.2).
    let mut window_shift = conn.snd.wscale;
    if flags.contains(Flags::SYN) {
        let again = conn.state == State::SynReceived && seg.seq == conn.rcv.irs;
        if again && flags.contains(Flags::ACK) && seg.ack == conn.seq(conn.snd.nxt) {
            // Both ends opened at once, and this is the peer's answer to this end's SYN: its
            // SYN is known already, its acknowledgment is what was waited for (RFC 9293,
            // figure 8).
            flags = flags.without(Flags::SYN);
            seg.flags = flags;
            seg.seq = seg.seq.wrapping_add(1);
            window_shift = 0;
        } else if again && !flags.contains(Flags::ACK) {
            // The peer has not seen the answer to its SYN: it goes out again.
            recovery::send_again(conn, now);
            return;
        } else {
            // A SYN on a connection that is open is answered with what the connection is at,
            // whatever its sequence number (RFC 5961, section 4).
            challenge(conn, now);
            return;
        }
    }
    // Where the segment lies in the peer's stream.
    let start = widen(seg.seq, conn.ack_number(), conn.rcv.nxt);
    let seq_len = seg.seq_len();
    let end = start + seq_len as i64;
    let rst = flags.contains(Flags::RST);
    let nxt = conn.rcv.nxt as i64;
    // Everything it takes of the sequence space has arrived before: the peer sent its data, or
    // its FIN, again.
    let again = seq_len > 0 && end <= nxt && !rst;

    // Once the two ends have agreed on timestamps, every segment but a reset carries one
    // (RFC 7323, section 3.2).
    if conn.ts.is_some() && seg.options.timestamp.is_none() && !rst {
        return context.dropped(DropReason::TransportHeader);
    }

    // A timestamp older than the latest one that was taken: a segment from before a wrap of
    // the sequence numbers, or one that arrives after segments the peer sent later (RFC 7323,
    // section 5.3). One that is older by a single tick is taken, as Linux takes it: a peer
    // may send its segments in another order than it stamped them, as Windows does.
    if let (Some(ts), Some((value, _)), false) = (conn.ts, seg.options.timestamp, rst)
        && before(value, ts.recent.wrapping_sub(1))
        && now.since(ts.recent_at) < TIMESTAMP_AGE
    {
        context.dropped(if again {
            DropReason::Duplicate
        } else {
            DropReason::OutOfWindow
        });
        turned_away(conn, &seg, now);
        return;
    }

    // Is any of it within the window? (RFC 9293, section 3.10.7.4, first check.) A segment
    // that starts exactly at what is expected is looked at even when the window is closed:
    // its acknowledgment counts, and its data is turned away further down. A reset is looked
    // at only within the window (RFC 5961, section 3.2).
    //
    // Any other segment without data says in its acknowledgment where the peer is, and is
    // taken up to the right edge of the window, as Linux and BSD take it: one that the peer
    // sent after data that fills the window may arrive before that data. It is taken from as
    // far back as the last acknowledgment sent, as Linux takes it: segments may overtake each
    // other on the way, as on a TUN device whose queues are read at once. It is taken from
    // less than a unit of the window field before RCV.NXT, one byte at the least, too: a
    // keepalive or a window probe lies one byte before what the peer has sent (RFC 9293,
    // section 3.8.4), and Linux, which bears a window that seems to shrink by less than a
    // unit (RFC 7323, section 2.4), puts the right edge it was told last in the segments
    // without data that follow data it sent up to an edge it was told before.
    let limit = conn.rcv.limit() as i64;
    let floor = (conn.ack.sent as i64).min(nxt - ((1i64 << conn.rcv.wscale) - 1).max(1));
    let acceptable = if seq_len > 0 {
        end > nxt && (start < limit || start == nxt)
    } else if rst {
        start == nxt || (start > nxt && start < limit)
    } else {
        start >= floor && start <= limit
    };
    if acceptable && seq_len == 0 && !rst && start < conn.ack.sent as i64 {
        // The peer may not have this end's last acknowledgment, or asks for one: it gets one,
        // no faster than challenges go.
        challenge(conn, now);
    }
    if again && end >= conn.ack.sent as i64 {
        // Sent before the peer had this end's last acknowledgment, a segment that brings
        // nothing new to the stream still says in its acknowledgment and window where the peer
        // is: a peer whose FIN is not acknowledged yet sends it again with every segment. Cut
        // down to what is new, it is a segment without data at RCV.NXT, whose acknowledgment
        // counts (RFC 9293, section 3.10.7.4), as BSD and Linux take it. Bounded by the last
        // acknowledgment sent, a blind guess of its sequence number is no easier than one of a
        // segment in the window. What it carries is reported as arrived before, at once.
        context.dropped(DropReason::Duplicate);
        if seg.len > 0 {
            let taken = conn.rcv.insert(
                &context.inner.memory,
                start,
                std::mem::take(&mut seg.payload),
            );
            debug_assert!(taken.duplicate);
            seg.len = 0;
        }
        conn.ack.needed = true;
        conn.ack.duplicates += seg.packets;
        flags = flags.without(Flags::FIN);
        seg.flags = flags;
    } else if !acceptable {
        context.dropped(if again {
            DropReason::Duplicate
        } else {
            DropReason::OutOfWindow
        });
        if !rst {
            if again && seg.len > 0 {
                // Data that has arrived before is reported as such.
                let taken = conn.rcv.insert(
                    &context.inner.memory,
                    start,
                    std::mem::take(&mut seg.payload),
                );
                debug_assert!(taken.duplicate);
            }
            turned_away(conn, &seg, now);
            if seq_len > 0 {
                conn.ack.duplicates += seg.packets;
            }
        }
        return;
    }

    if rst {
        // Only a reset at exactly the next expected sequence number is believed; one that
        // merely lies in the window is asked about (RFC 5961, section 3).
        if start == nxt {
            let error = if conn.state == State::SynReceived {
                Error::ConnectionRefused
            } else {
                Error::ConnectionReset
            };
            context
                .inner
                .stats
                .tcp
                .resets_received
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            conn.fail(context, error);
        } else {
            challenge(conn, now);
        }
        return;
    }

    if !flags.contains(Flags::ACK) {
        return context.dropped(DropReason::State);
    }
    let ack = widen(seg.ack, conn.seq(conn.snd.una), conn.snd.una);
    if conn.state == State::SynReceived {
        if ack > conn.snd.una as i64 && ack <= conn.snd.nxt as i64 {
            conn.snd.wnd = u64::from(seg.window) << window_shift;
            conn.snd.max_wnd = conn.snd.max_wnd.max(conn.snd.wnd);
            conn.snd.wl1 = start.max(0) as u64;
            conn.snd.wl2 = ack as u64;
            recovery::on_ack(context, conn, ack as u64, &seg, false, false);
            established(context, conn);
            // Nobody takes the connection: it was reset, and that is all the peer hears.
            if conn.state == State::Closed {
                return;
            }
        } else {
            output::refuse(context, &seg);
            return context.dropped(DropReason::State);
        }
    } else {
        if ack > conn.snd.nxt as i64 {
            // It acknowledges what was never sent.
            turned_away(conn, &seg, now);
            return context.dropped(DropReason::State);
        }
        if ack < conn.snd.una as i64 - conn.snd.max_wnd.max(1) as i64 {
            // Too old to be from this connection as it is (RFC 5961, section 5).
            challenge(conn, now);
            return context.dropped(DropReason::State);
        }
        // The window, from the segment that is latest in the peer's stream and acknowledges
        // the most.
        let (at, ack) = (start.max(0) as u64, ack.max(0) as u64);
        let mut window_changed = false;
        if conn.snd.wl1 < at || (conn.snd.wl1 == at && conn.snd.wl2 <= ack) {
            let window = u64::from(seg.window) << conn.snd.wscale;
            window_changed = window != conn.snd.wnd;
            conn.snd.wnd = window;
            conn.snd.max_wnd = conn.snd.max_wnd.max(conn.snd.wnd);
            conn.snd.wl1 = at;
            conn.snd.wl2 = ack;
            if conn.snd.wnd > 0 {
                conn.timers.persist = None;
                conn.snd.probes = 0;
                // The window has opened on data that waited for it: that wait is over.
                if conn.snd.records.is_empty() {
                    conn.snd.stalled_since = None;
                }
            }
        }
        recovery::on_ack(
            context,
            conn,
            ack,
            &seg,
            window_changed,
            conn.ecn && flags.contains(Flags::ECE),
        );
    }

    // The timestamp to echo: that of the segment that holds the last byte acknowledged
    // (RFC 7323, section 4.3). After a long silence the latest one is not known any more,
    // and whatever comes is taken (RFC 7323, section 5.5).
    if let (Some(ts), Some((value, _))) = (&mut conn.ts, seg.options.timestamp)
        && (!before(value, ts.recent) || now.since(ts.recent_at) >= TIMESTAMP_AGE)
        && start <= conn.ack.sent as i64
    {
        ts.recent = value;
        ts.recent_at = now;
    }

    // This end's FIN has been acknowledged.
    if conn.fin_acked() {
        match conn.state {
            State::FinWait1 => {
                conn.state = State::FinWait2;
                if conn.detached {
                    conn.timers.close = Some(now + LINGER);
                }
            }
            State::Closing => conn.state = State::TimeWait,
            State::LastAck => {
                conn.state = State::Closed;
                return;
            }
            _ => {}
        }
    }
    text(context, conn, start, seg);
}

/// Notes what the arrival of data means for acknowledgments (RFC 9293, section 3.8.6.3).
fn schedule_ack(conn: &mut Tcb, now: Instant, taken: &Taken, packets: u32) {
    let ack = &mut conn.ack;
    // The delay follows the time between segments, as Linux does: a sender that sends in
    // bursts with pauses is acknowledged within a pause.
    if let Some(last) = ack.last_data {
        let gap = now.since(last);
        if gap <= ack.ato / 2 {
            ack.ato = ack.ato / 2 + DELAYED_ACK.0 / 2;
        } else if gap < ack.ato {
            ack.ato = (ack.ato / 2 + gap).min(DELAYED_ACK.1);
        } else if gap > conn.snd.rtt.rto() {
            // The sender has been silent for long: it is likely restarting from a small window.
            ack.quick = QUICK_ACKS;
        }
    }
    ack.last_data = Some(now);
    ack.pending += packets;
    let filled_gap = taken.advanced > taken.new;
    if taken.out_of_order || taken.duplicate {
        ack.quick = QUICK_ACKS;
        ack.duplicates += packets;
    }
    let at_once = taken.out_of_order
        || taken.duplicate
        || filled_gap
        || conn.options.quick_ack
        || ack.quick > 0
        || ack.pending >= 2;
    ack.quick = ack.quick.saturating_sub(1);
    if at_once {
        ack.needed = true;
    } else if conn.timers.delayed_ack.is_none() {
        conn.timers.delayed_ack = Some(now + ack.ato.clamp(DELAYED_ACK.0, DELAYED_ACK.1));
    }
}

/// Takes the data and the FIN of a segment whose first byte of data lies at offset `start` of
/// the peer's stream.
fn text(context: &mut Context<'_>, conn: &mut Tcb, start: i64, seg: Segment) {
    let now = context.now;
    let fin = seg.flags.contains(Flags::FIN);
    let fin_at = start + seg.len as i64;
    if seg.len > 0 {
        match conn.state {
            State::Established | State::FinWait1 | State::FinWait2 => {
                if conn.detached {
                    // Nobody is there to read it: the peer is told so (RFC 9293, section
                    // 3.10.4; RFC 2525, section 2.17).
                    output::reset(context, conn);
                    conn.fail(context, Error::Closed);
                    return;
                }
                if conn.ecn {
                    // The peer says that it has slowed down: the marks seen so far are
                    // answered. A mark on this very segment starts the echo anew, and is
                    // told at once (RFC 3168, section 6.1.3).
                    if seg.flags.contains(Flags::CWR) {
                        conn.ecn_echo = false;
                    }
                    if seg.tos & output::ECN_BITS == output::ECN_MARKED {
                        conn.ecn_echo = true;
                        conn.ack.needed = true;
                    }
                }
                let mut payload = seg.payload;
                conn.rcv
                    .make_room(&context.inner.memory, &context.inner.pool, &mut payload);
                let taken = conn.rcv.insert(&context.inner.memory, start, payload);
                conn.counted.bytes_received += taken.advanced;
                match taken.dropped {
                    // What the buffer could not take is not acknowledged: the peer sends it
                    // again when there is room.
                    Some(reason @ (DropReason::ReceiveBuffer | DropReason::MemoryLimit)) => {
                        context.dropped(reason)
                    }
                    Some(reason) => {
                        context.dropped(reason);
                        conn.ack.needed = true;
                    }
                    None => schedule_ack(conn, now, &taken, seg.packets),
                }
                if taken.advanced > 0 {
                    let echo = seg
                        .options
                        .timestamp
                        .map(|(_, echo)| (echo, conn.timestamp(now).wrapping_sub(echo)))
                        .filter(|(echo, ago)| *echo != 0 && *ago < 1 << 31);
                    let echo =
                        echo.map(|(echo, ago)| (echo, Duration::from_millis(u64::from(ago))));
                    conn.rcv.measure(
                        now,
                        seg.len / u64::from(seg.packets.max(1)),
                        conn.ts.is_some(),
                        echo,
                    );
                    conn.wake_reader(&mut context.wakers);
                }
            }
            // The peer has said that it sends nothing more.
            _ => context.dropped(DropReason::State),
        }
    }
    if fin
        && fin_at >= conn.rcv.nxt as i64
        && fin_at < conn.rcv.limit().max(conn.rcv.nxt + 1) as i64
        && conn.rcv.fin.is_none()
    {
        conn.rcv.fin = Some(fin_at as u64);
    }
    if conn.rcv.fin == Some(conn.rcv.nxt) {
        // Everything before the FIN has arrived.
        conn.rcv.nxt += 1;
        conn.rcv.edge = conn.rcv.edge.max(conn.rcv.nxt);
        conn.ack.needed = true;
        conn.state = match conn.state {
            State::SynReceived | State::Established => State::CloseWait,
            State::FinWait1 => State::Closing,
            State::FinWait2 => State::TimeWait,
            other => other,
        };
        conn.wake_reader(&mut context.wakers);
        // An application that waits to write learns that the peer is gone when it reads.
    } else if fin {
        // A FIN behind a gap, or one that is sent again.
        conn.ack.needed = true;
    }
}
