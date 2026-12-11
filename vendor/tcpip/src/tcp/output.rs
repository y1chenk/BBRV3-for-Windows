//! What a connection sends, and when its timers run out (RFC 9293, sections 3.8 and 3.10).

use std::sync::PoisonError;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use smallvec::SmallVec;
use xtun_wire::{Checksum, Gso, GsoKind};

use super::congestion::initial_window;
use super::conn::{
    MAX_PROBE_INTERVAL, MAX_RETRIES, Probe, REROUTE_RETRIES, SYN_ACK_RETRIES, SYN_RETRIES, Tcb,
    headers_len, mss_for,
};
use super::input::Segment;
use super::pmtu::{self, BASE_MSS, Search};
use super::recovery::{self, Phase, Wait};
use super::rtt::MAX_RTO;
use super::seq::narrow;
use super::shard::ConnId;
use super::{State, Tuple, fastopen};
use crate::error::Error;
use crate::ip::{self, Context, Egress, Path};
use crate::port::Owner;
use crate::stats::DropReason;
use crate::time::Instant;
use crate::wire::protocol;
use crate::wire::tcp::{self, Flags, Options};

/// The bits of the type of service byte that carry explicit congestion notification.
pub(crate) const ECN_BITS: u8 = 0b11;
/// A packet whose sender takes congestion marks: ECT(0) (RFC 3168, section 5).
const ECN_CAPABLE: u8 = 0b10;
/// A packet that a congested router has marked.
pub(crate) const ECN_MARKED: u8 = 0b11;

/// How many pieces the payload of a packet may lie in. A device takes 1,024 pieces in one
/// write; the header of the packet is one, and xtun puts one of its own in front.
const MAX_PIECES: usize = 1022;
/// The most a connection may have waiting in the output queues, whatever its rate.
const MAX_QUEUED: u64 = 1 << 20;

/// How many resets a second the stack sends for segments that belong to no connection.
const RESET_RATE: u64 = 1000;
/// How many such resets it sends at once after a quiet time.
const RESET_BURST: u64 = 100;

/// Keeps the stack from answering a flood of stray segments with a flood of resets.
#[derive(Debug)]
pub(crate) struct ResetLimiter {
    /// How many resets may be sent now, in thousandths.
    tokens: u64,
    filled: Instant,
}

impl ResetLimiter {
    pub fn new(now: Instant) -> ResetLimiter {
        ResetLimiter {
            tokens: RESET_BURST * 1000,
            filled: now,
        }
    }

    fn allow(&mut self, now: Instant) -> bool {
        let passed = now.since(self.filled).as_micros() as u64;
        self.tokens = (self.tokens + passed * RESET_RATE / 1000).min(RESET_BURST * 1000);
        self.filled = now;
        if self.tokens < 1000 {
            return false;
        }
        self.tokens -= 1000;
        true
    }
}

/// The header of a segment to send.
struct Head {
    seq: u32,
    ack: u32,
    flags: Flags,
    window: u16,
    options: Options,
}

/// Writes a segment's header, with the sum of its pseudo header where the checksum goes, and
/// sends the segment along `path`.
fn emit(
    context: &mut Context<'_>,
    path: &Path,
    tuple: &Tuple,
    head: Head,
    body: SmallVec<[Bytes; 2]>,
    egress: Egress,
) -> crate::error::Result<()> {
    let options_len = head.options.len();
    let header_len = tcp::HEADER_LEN + options_len;
    let body_len: usize = body.iter().map(Bytes::len).sum();
    let mut egress = egress;
    egress.header.resize(header_len, 0);
    let pseudo = ip::pseudo(
        tuple.local.ip(),
        tuple.remote.ip(),
        protocol::TCP,
        header_len + body_len,
    )
    .fold();
    let header = tcp::Header {
        src_port: tuple.local.port(),
        dst_port: tuple.remote.port(),
        seq: head.seq,
        ack: head.ack,
        flags: head.flags,
        window: head.window,
        checksum: pseudo,
        urgent: 0,
        header_len,
    };
    header.emit(&mut egress.header);
    head.options.emit(&mut egress.header[tcp::HEADER_LEN..]);
    egress.body = body;
    egress.checksum = Checksum::Partial {
        start: 0,
        offset: 16,
    };
    egress.dont_fragment = true;
    egress.counted = true;
    context
        .inner
        .stats
        .tcp
        .segments_sent
        .fetch_add(1, Ordering::Relaxed);
    ip::send(context, path, egress)
}

/// Sends a reset for a segment that belongs to no connection, or that a connection cannot
/// have been sent (RFC 9293, section 3.10.7.1).
pub(crate) fn refuse(context: &mut Context<'_>, seg: &Segment) {
    if seg.flags.contains(Flags::RST) {
        return;
    }
    if !context
        .inner
        .resets
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .allow(context.now)
    {
        return;
    }
    let (seq, ack, flags) = if seg.flags.contains(Flags::ACK) {
        (seg.ack, 0, Flags::RST)
    } else {
        (
            0,
            seg.seq.wrapping_add(seg.seq_len() as u32),
            Flags::RST | Flags::ACK,
        )
    };
    bare(context, &seg.tuple, seq, ack, flags, Marks::plain(seg.port));
}

/// What the packets of a connection have in common besides their addresses.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Marks {
    /// The port of the interface they leave through.
    pub port: usize,
    pub tos: u8,
    pub hop_limit: Option<u8>,
    pub flow_label: u32,
}

impl Marks {
    /// The marks of a packet that belongs to no connection.
    pub fn plain(port: usize) -> Marks {
        Marks {
            port,
            tos: 0,
            hop_limit: None,
            flow_label: 0,
        }
    }

    /// The marks of the packets of a connection.
    pub fn of(conn: &Tcb) -> Marks {
        // The two lowest bits of the byte are for congestion notification, which is the
        // connection's to set.
        Marks {
            port: conn.port,
            tos: conn.options.tos & !ECN_BITS,
            hop_limit: conn.options.hop_limit,
            flow_label: conn.flow_label,
        }
    }

    /// A TCP payload for `tuple.remote` with these marks and nothing in it yet.
    fn egress(&self, tuple: &Tuple) -> Egress {
        let mut egress = Egress::new(tuple.remote.ip(), protocol::TCP);
        egress.port = self.port;
        egress.tos = self.tos;
        egress.hop_limit = self.hop_limit;
        egress.flow_label = self.flow_label;
        egress
    }
}

/// Sends a segment without options or data between the two ends of `tuple`.
pub(crate) fn bare(
    context: &mut Context<'_>,
    tuple: &Tuple,
    seq: u32,
    ack: u32,
    flags: Flags,
    marks: Marks,
) {
    bare_with(context, tuple, seq, ack, flags, marks, Options::default());
}

/// Sends a segment without data between the two ends of `tuple`, with `options`.
pub(crate) fn bare_with(
    context: &mut Context<'_>,
    tuple: &Tuple,
    seq: u32,
    ack: u32,
    flags: Flags,
    marks: Marks,
    options: Options,
) {
    let config = context.config.clone();
    let Ok(path) = ip::route(&config, tuple.remote.ip(), Some(tuple.local.ip()), None) else {
        return context.dropped(DropReason::NoRoute);
    };
    let head = Head {
        seq,
        ack,
        flags,
        window: 0,
        options,
    };
    if flags.contains(Flags::RST) {
        context
            .inner
            .stats
            .tcp
            .resets_sent
            .fetch_add(1, Ordering::Relaxed);
    }
    let _ = emit(
        context,
        &path,
        tuple,
        head,
        SmallVec::new(),
        marks.egress(tuple),
    );
}

/// Sends a reset from a connection: at the sequence number the peer expects next.
pub(crate) fn reset(context: &mut Context<'_>, conn: &mut Tcb) {
    let (seq, ack) = (conn.seq(conn.snd.nxt), conn.ack_number());
    let flags = if conn.state == State::SynSent {
        Flags::RST
    } else {
        Flags::RST | Flags::ACK
    };
    bare(
        context,
        &conn.tuple,
        seq,
        if conn.state == State::SynSent { 0 } else { ack },
        flags,
        Marks::of(conn),
    );
}

/// Makes sure the connection knows its way to the peer in the configuration of this call.
fn find_path(context: &mut Context<'_>, conn: &mut Tcb) -> Option<Path> {
    if let Some((path, version)) = &conn.path
        && *version == context.config.version
    {
        // The connection keeps what the interface knows of the next hop with its path.
        path.attach(context.now);
        return Some(path.clone());
    }
    let path = ip::route(
        &context.config,
        conn.tuple.remote.ip(),
        Some(conn.tuple.local.ip()),
        None,
    )
    .ok()?;
    path.attach(context.now);
    conn.path = Some((path.clone(), context.config.version));
    // The interface may be another one, or have another MTU than before.
    conn.follow_interface(path.mtu());
    Some(path)
}

/// The window field for a segment, and with it how far the peer may send. The edge up to which
/// data is taken never moves back, and moves on only by a segment or by half the buffer at a
/// time, whichever is less (RFC 9293, section 3.8.6.2.2).
fn select_window(context: &Context<'_>, conn: &mut Tcb) -> u16 {
    let rcv = &mut conn.rcv;
    let max = 65_535u64 << rcv.wscale;
    // Data that the buffer had room for is taken even beyond the edge the peer was told of.
    rcv.edge = rcv.edge.max(rcv.nxt);
    // What the buffer has room for, in whole units of the field: every edge the peer is told
    // of lies within the memory that was left when it was told.
    let offered = rcv.nxt + (rcv.window().min(max) >> rcv.wscale << rcv.wscale);
    let step = rcv.step(u64::from(conn.snd.mss));
    let pressed = context.inner.memory.pressure() != crate::buffer::Pressure::Low;
    if offered >= rcv.edge + step && !(pressed && rcv.edge > rcv.nxt) {
        rcv.edge = offered;
    }
    // Once data has moved RCV.NXT by less than a unit, the field says an edge up to a unit
    // before the one the peer was told of: the window seems to shrink a little, which a peer
    // has to bear, and what arrives up to the edge it was told of is taken all the same (RFC
    // 7323, section 2.4).
    ((rcv.edge - rcv.nxt) >> rcv.wscale).min(65_535) as u16
}

/// What a segment carries besides its header.
#[derive(Clone, Copy)]
struct Load {
    /// The offset of the first thing in the segment.
    start: u64,
    /// How many bytes of data it carries.
    len: u64,
    syn: bool,
    fin: bool,
    /// Whether this has been sent before.
    again: bool,
}

/// Sends a segment of the connection.
fn transmit(context: &mut Context<'_>, conn: &mut Tcb, path: &Path, mut load: Load) {
    let now = context.now;
    let mut options = Options::default();
    let mut flags = Flags::NONE;
    let acks = conn.state != State::SynSent;
    if load.syn {
        flags |= Flags::SYN;
        options.mss = Some(
            mss_for(path.mtu(), conn.tuple.remote.ip())
                .min(conn.options.max_segment.map_or(u32::MAX, u32::from))
                .min(65_535) as u16,
        );
        if acks {
            // The answer to a SYN offers what the SYN offered.
            options.window_scale =
                (conn.snd.wscale > 0 || conn.rcv.wscale > 0).then_some(conn.rcv.wscale);
            options.sack_permitted = conn.sack;
            options.timestamp = conn.ts.map(|ts| (conn.timestamp(now), ts.recent));
            options.fast_open = conn.cookie_to_give;
        } else {
            options.window_scale = Some(conn.rcv.wscale);
            options.sack_permitted = true;
            options.timestamp = Some((conn.timestamp(now), 0));
            options.fast_open = conn.fast_open.map(|fast_open| match fast_open {
                fastopen::Client::Request => tcp::Cookie::REQUEST,
                fastopen::Client::Cookie { cookie, .. } => cookie,
            });
        }
        conn.syn_deferred = false;
    } else if let Some(ts) = conn.ts {
        options.timestamp = Some((conn.timestamp(now), ts.recent));
    }
    if acks {
        flags |= Flags::ACK;
        if conn.sack && !load.syn {
            let room = if options.timestamp.is_some() { 3 } else { 4 };
            for (index, (left, right)) in conn.rcv.sack_blocks(room).into_iter().enumerate() {
                options.sack[index] = (narrow(conn.rcv.irs, left), narrow(conn.rcv.irs, right));
                options.sack_count = index as u8 + 1;
            }
            // SACK blocks take room that the MSS of the connection has not set aside: the
            // data gives way to them (RFC 9293, section 3.7.1), and the segment is one
            // packet, as every packet of a larger one would repeat the blocks.
            let blocks = options.len() - if options.timestamp.is_some() { 12 } else { 0 };
            let room = u64::from(conn.snd.mss).saturating_sub(blocks as u64);
            if options.sack_count > 0 && load.len > room {
                load.len = room;
                load.fin = false;
            }
        }
    }
    let mss = u64::from(conn.snd.mss);
    let mut body = SmallVec::new();
    if load.len > 0 {
        let data_start = load.start + u64::from(load.syn);
        let taken = conn
            .snd
            .queue
            .slice(data_start, load.len, MAX_PIECES, &mut body);
        if taken < load.len {
            // The data lies in more pieces than a packet can refer to: the segment ends with
            // the last whole packet that they hold.
            let kept = if taken > mss {
                taken - taken % mss
            } else {
                taken
            };
            let mut over = taken - kept;
            while over > 0 {
                let last = body.last_mut().expect("the pieces hold what is to be cut");
                let cut = over.min(last.len() as u64);
                last.truncate(last.len() - cut as usize);
                if last.is_empty() {
                    body.pop();
                }
                over -= cut;
            }
            load.len = kept;
            load.fin = false;
        }
        if data_start + load.len == conn.snd.queue.end() {
            flags |= Flags::PSH;
        }
    }
    if load.fin {
        flags |= Flags::FIN;
    }
    // Explicit congestion notification (RFC 3168, section 6.1). A SYN asks for it with both
    // flags, its answer agrees with one. After that, a segment echoes the marks that have
    // arrived, and the first new data after a reduction of the window says so.
    let mut slowed = false;
    if load.syn {
        if !acks && conn.ecn_request {
            flags |= Flags::ECE | Flags::CWR;
        } else if acks && conn.ecn {
            flags |= Flags::ECE;
        }
    } else if conn.ecn {
        if conn.ecn_echo {
            flags |= Flags::ECE;
        }
        if conn.cwr_pending && load.len > 0 && !load.again {
            flags |= Flags::CWR;
            conn.cwr_pending = false;
            slowed = true;
        }
    }
    let window = if load.syn {
        (conn.rcv.edge - conn.rcv.nxt).min(65_535) as u16
    } else {
        select_window(context, conn)
    };
    let head = Head {
        seq: conn.seq(load.start),
        ack: if acks { conn.ack_number() } else { 0 },
        flags,
        window,
        options,
    };
    let tuple = conn.tuple;
    let mut egress = Marks::of(conn).egress(&tuple);
    if conn.ecn && load.len > 0 && !load.again && !load.syn {
        // New data may be marked by a router in place of being dropped. What goes again
        // may not, nor may a segment without data (RFC 3168, sections 6.1.4 and 6.1.5).
        egress.tos |= ECN_CAPABLE;
    }
    // A probe for a larger path MTU is one packet that is longer than the others.
    let probe = conn
        .search
        .as_ref()
        .and_then(|search| search.probe)
        .is_some_and(|(start, end, _)| start == load.start && end == load.start + load.len);
    if load.len > mss && !probe {
        // More than a packet holds: the device cuts it into packets of the size the
        // connection sends, of which only the first says that the window was reduced.
        let kind = if tuple.remote.is_ipv4() {
            GsoKind::Tcp4 { ecn: slowed }
        } else {
            GsoKind::Tcp6 { ecn: slowed }
        };
        egress.gso = Some(Gso {
            kind,
            segment_size: conn.snd.mss as u16,
            header_len: 0,
        });
    }
    // A connection that has no place in a shard, such as the one that answers a SYN with a
    // cookie and is gone with that, holds nothing back: the output queue does.
    egress.owner = (conn.id != ConnId::NONE).then(|| Owner::Connection {
        flow: conn.flow.clone(),
        shard: conn.shard,
        id: conn.id,
    });
    let _ = emit(context, path, &tuple, head, body, egress);

    let seq_len = load.len + u64::from(load.syn) + u64::from(load.fin);
    if seq_len > 0 {
        let end = load.start + seq_len;
        let in_flight = conn.in_flight();
        if conn.snd.records.is_empty() {
            // The retransmission timer starts with the first thing that is outstanding
            // (RFC 6298, section 5.1).
            conn.snd.loss.timer_base = now;
        }
        if !load.again
            && in_flight == 0
            && let Some(last) = conn.snd.last_sent
            && now.since(last) > conn.snd.rtt.rto()
        {
            conn.snd.cc.on_idle(now, now.since(last));
        }
        let view = conn.view(conn.flight());
        conn.snd.cc.on_sent(now, seq_len as u32, &view);
        let mut stamp = conn.snd.rate.stamp(now, in_flight, in_flight + seq_len);
        let first = load.start + u64::from(load.syn);
        stamp.wire = super::send::Geometry {
            start: first,
            end: first + load.len,
            segment: if probe { load.len as u32 } else { conn.snd.mss },
        };
        stamp.flight_packets =
            conn.snd.records.flight_packets + stamp.wire.count(first, first + load.len);
        stamp.app_limited |= conn.snd.cc.forced_app_limited();
        if load.again {
            if load.start == conn.snd.una && conn.snd.loss.wait == Wait::Timeout {
                // The first outstanding data goes again: the timeout waits for this copy.
                conn.snd.loss.timer_base = now;
                conn.timers.retransmit = None;
            }
            conn.snd.records.resent(load.start, end, now, stamp);
            conn.counted.bytes_retransmitted += load.len;
            context
                .inner
                .stats
                .tcp
                .segments_sent_again
                .fetch_add(1, Ordering::Relaxed);
            let timestamp = conn.timestamp(now);
            let loss = &mut conn.snd.loss;
            if loss.undo.is_some() {
                loss.undo_retrans = Some(loss.undo_retrans.unwrap_or(0) + seq_len);
            }
            loss.retrans_stamp.get_or_insert(timestamp);
        } else {
            conn.snd.records.sent(load.start, end, now, stamp);
            conn.snd.nxt = end;
            conn.counted.bytes_sent += load.len;
            if recovery::probe_after(conn).is_some() {
                // The probe for the end of the flight is counted from the last new data
                // (RFC 8985, section 7.2).
                conn.timers.retransmit = None;
            }
        }
        conn.snd.last_sent = Some(now);
        if load.len > 0
            && let Some(rate) = conn.pacing_rate()
        {
            conn.snd.pace.sent(load.len, rate);
        }
    }
    if acks {
        acknowledged(conn);
    }
}

/// Notes that a segment with the latest acknowledgment has gone out.
fn acknowledged(conn: &mut Tcb) {
    conn.ack.needed = false;
    conn.ack.pending = 0;
    conn.ack.sent = conn.rcv.nxt;
    conn.timers.delayed_ack = None;
    conn.rcv.dsack = None;
}

/// What may hold new data back.
#[derive(Clone, Copy, Default)]
struct Urgency {
    /// Less than a full segment goes out at once.
    eager: bool,
    /// The congestion window does not count: a probe goes out beyond it.
    beyond_window: bool,
}

/// The most data a segment of the connection carries on `path`: what one packet holds, or as
/// many whole packets as a segment of 64 KiB holds where the device cuts segments itself.
fn segment_limit(conn: &Tcb, path: &Path) -> u64 {
    let mss = u64::from(conn.snd.mss);
    if !path.interface.offload.tcp_segments {
        return mss;
    }
    let headers = (headers_len(conn.tuple.remote.ip()) + tcp::MAX_OPTIONS_LEN) as u64;
    ((65_535 - headers) / mss).max(1) * mss
}

/// Whether the connection may put more into the output queues. A connection that has a
/// millisecond's worth of its rate waiting there, two segments at least, waits until the
/// device has taken half of it: the queue never fills with the data of one connection.
fn queue_room(conn: &Tcb, segment: u64) -> bool {
    let limit =
        (conn.send_rate().unwrap_or(0) / 1000).clamp(2 * segment, MAX_QUEUED.max(2 * segment));
    let flow = &conn.flow;
    if flow.queued.load(Ordering::Acquire) < limit {
        return true;
    }
    flow.resume_at.store(limit / 2, Ordering::Release);
    // The flag is set before the count is looked at again, in one order with the device,
    // which changes the count before it looks at the flag: one of the two sees the other.
    flow.waiting.store(true, Ordering::SeqCst);
    // The device may have taken the packets in between.
    if flow.queued.load(Ordering::SeqCst) <= limit / 2 {
        flow.waiting.store(false, Ordering::Release);
        return true;
    }
    false
}

/// Cuts a segment that is to go out down to `most` bytes of data, keeping whole packets
/// where it is longer than one.
fn shorten(load: &mut Load, most: u64, mss: u64) {
    let most = most.max(mss);
    if load.len > most {
        load.len = most - most % mss;
        load.fin = false;
    }
}

/// The next new thing to send, if anything may be sent now, and whether it was the
/// congestion window that held data back. A segment carries `most` bytes of data at most.
fn next_new(conn: &mut Tcb, urgency: Urgency, most: u64) -> (Option<Load>, bool) {
    match conn.state {
        State::SynSent | State::SynReceived if conn.snd.nxt == 0 => {
            // The SYN. One that brings the server its Fast Open cookie waits for the data
            // that goes with it, and carries as much of it as fits next to its options.
            let mut len = 0;
            if let (State::SynSent, Some(fastopen::Client::Cookie { mss, .. })) =
                (conn.state, conn.fast_open)
            {
                if conn.syn_deferred && conn.snd.queue.len() == 0 {
                    return (None, false);
                }
                len = conn.snd.queue.len().min(
                    u64::from(mss.min(conn.snd.mss as u16))
                        .saturating_sub(tcp::MAX_OPTIONS_LEN as u64),
                );
            }
            return (
                Some(Load {
                    start: 0,
                    len,
                    syn: true,
                    fin: false,
                    again: false,
                }),
                false,
            );
        }
        // Nothing but the SYN goes out before the handshake is done, unless the peer has
        // shown with its cookie that it is who it says.
        State::SynReceived if conn.early => {}
        State::SynSent | State::SynReceived => return (None, false),
        State::Established
        | State::CloseWait
        | State::FinWait1
        | State::Closing
        | State::LastAck => {}
        _ => return (None, false),
    }
    let in_flight = conn.in_flight();
    let snd = &mut conn.snd;
    let end = snd.queue.end();
    let fin_waits = snd.fin.is_some_and(|fin| snd.nxt <= fin);
    let available = end.saturating_sub(snd.nxt);
    if available == 0 && !fin_waits {
        return (None, false);
    }
    let window_room = (snd.una + snd.wnd).saturating_sub(snd.nxt);
    let congestion_room = if urgency.beyond_window {
        u64::MAX
    } else {
        u64::from(snd.cc.window()).saturating_sub(in_flight)
    };
    let mss = u64::from(snd.mss);
    let mut len = available.min(window_room).min(congestion_room).min(most);
    let limited = congestion_room <= available.min(window_room) && congestion_room < mss;
    if available > 0 {
        if len == 0 {
            return (None, limited);
        }
        if len > mss && len % mss != 0 {
            // Several packets and a part of one. The part goes with them only when it is the
            // end of what the application has written and nothing holds a small packet
            // back: the packets before it are on their way then, which is when Nagle's
            // algorithm waits.
            let tail = len == available
                && (fin_waits || urgency.eager || (conn.options.nodelay && !conn.options.cork));
            if !tail {
                len -= len % mss;
            }
        }
        if len < mss {
            // Whether no data is on its way; a SYN that waits for its acknowledgment is none.
            let idle = snd.nxt <= snd.una.max(1);
            if len < available {
                // Less than a segment because a window is nearly full. A sliver into the
                // peer's window is worth sending when it is half of the largest window the
                // peer has ever offered, or when nothing is on its way that would open the
                // window (RFC 9293, section 3.8.6.2.1); a sliver of the congestion window
                // waits for the window to open.
                if !(window_room <= congestion_room && (len >= snd.max_wnd / 2 || idle)) {
                    return (None, limited);
                }
            } else if !fin_waits && !urgency.eager {
                // The tail of what the application has written. Nagle's algorithm holds it
                // back while earlier data is unacknowledged, a cork holds it back in any case.
                if conn.options.cork || !(conn.options.nodelay || idle) {
                    return (None, false);
                }
            }
        }
    }
    // A FIN by itself takes a place in the peer's window as a byte would; the congestion
    // window does not hold it back, as Linux has it.
    if available == 0 && window_room == 0 && !urgency.beyond_window {
        return (None, false);
    }
    // The FIN rides on the segment that carries the last byte.
    let fin = fin_waits && len == available;
    (
        Some(Load {
            start: snd.nxt,
            len,
            syn: false,
            fin,
            again: false,
        }),
        false,
    )
}

/// Sends the probe for the loss of the end of a flight: new data if there is any and the
/// peer's window takes it, or else the last of what was sent (RFC 8985, section 7.3).
fn send_probe(context: &mut Context<'_>, conn: &mut Tcb, path: &Path) {
    let (new, _) = next_new(
        conn,
        Urgency {
            eager: true,
            beyond_window: true,
        },
        u64::from(conn.snd.mss),
    );
    let load = match new {
        Some(load) => load,
        None => {
            let Some(last) = conn.snd.records.last().filter(|last| !last.sacked) else {
                return;
            };
            let fin = conn.snd.fin.is_some_and(|fin| fin + 1 == last.end);
            let data_end = last.end - u64::from(fin);
            let start = last
                .start
                .max(data_end.saturating_sub(u64::from(conn.snd.mss)));
            Load {
                start,
                len: data_end - start,
                syn: false,
                fin,
                again: true,
            }
        }
    };
    transmit(context, conn, path, load);
    let nxt = conn.snd.nxt;
    let loss = &mut conn.snd.loss;
    loss.probe_end = Some(nxt);
    loss.probe_again = load.again;
    loss.rtt_since_probe = false;
}

/// How many packets' worth of window a connection has before it probes for a larger path
/// MTU: with fewer, a probe that is lost may not be told from the acknowledgments that
/// follow it, and costs a timeout (RFC 4821, section 7.5).
const PROBE_WINDOW: u64 = 11;

/// The probe for a larger path MTU, if the connection searches for one and this is the
/// moment for it: a segment of new data that fills a packet of the size to try. Returns the
/// size with it.
fn mtu_probe(conn: &mut Tcb, now: Instant) -> Option<(Load, usize)> {
    let ceiling = conn.mtu_ceiling();
    let search = conn.search.as_mut()?;
    search.high = search.high.min(ceiling);
    let quiet =
        conn.snd.loss.phase == Phase::Open && conn.snd.records.lost == 0 && !conn.rcv.has_gap();
    if search.probe.is_some()
        || now < search.next
        || !quiet
        || !matches!(conn.state, State::Established | State::CloseWait)
    {
        return None;
    }
    let size = search.size()?;
    let mss = u64::from(conn.snd.mss);
    let timestamps = if conn.ts.is_some() { 12 } else { 0 };
    let len = u64::from(mss_for(size, conn.tuple.remote.ip())).saturating_sub(timestamps);
    let (snd, window) = (&conn.snd, u64::from(conn.snd.cc.window()));
    let in_flight = conn.in_flight();
    let fits = len > mss
        && window >= PROBE_WINDOW * mss
        && in_flight + len <= window
        && snd.nxt + len <= snd.una + snd.wnd
        && snd.queue.end().saturating_sub(snd.nxt) >= len;
    fits.then_some((
        Load {
            start: snd.nxt,
            len,
            syn: false,
            fin: false,
            again: false,
        },
        size,
    ))
}

/// How many bytes the pace of the connection lets out now. If none, its timer is set for the
/// moment that it lets some out.
fn paced(conn: &mut Tcb, now: Instant) -> Option<u64> {
    let Some(rate) = conn.pacing_rate() else {
        return Some(u64::MAX);
    };
    let mss = u64::from(conn.snd.mss);
    // A connection that has nothing on its way may send its first window at once.
    let least = if conn.in_flight() == 0 {
        u64::from(initial_window(conn.snd.mss))
    } else {
        2 * mss
    };
    let allowance = if conn.snd.cc.per_segment_pacing() {
        conn.snd.pace.one_segment(now, conn.snd.mss)
    } else {
        conn.snd.pace.ready(now, rate, least)
    };
    match allowance {
        Ok(burst) => Some(burst),
        Err(at) => {
            conn.timers.pace = Some(at);
            None
        }
    }
}

/// Sends what the connection has to send now: data that is lost again, new data, a probe, or
/// at least the acknowledgment it owes.
pub(crate) fn run(context: &mut Context<'_>, conn: &mut Tcb) {
    if matches!(conn.state, State::Closed | State::TimeWait | State::Pending) && !conn.ack.needed {
        return;
    }
    let Some(path) = find_path(context, conn) else {
        // No way to the peer in this configuration: the timers go on, and a way that comes
        // back is used by whatever is sent next.
        arm(conn, context.now);
        return;
    };
    if !matches!(conn.state, State::Closed | State::TimeWait | State::Pending) {
        let now = context.now;
        let mss = u64::from(conn.snd.mss);
        let most = segment_limit(conn, &path);
        let mut sent = false;
        let mut limited = false;
        if std::mem::take(&mut conn.snd.loss.frto_new) {
            // The first acknowledgment after a timeout moved on: up to two packets of new
            // data go out, and what the peer makes of them tells whether the timeout was
            // needed (RFC 5682, section 3.1, step 2.b).
            for _ in 0..2 {
                let (Some(load), _) = next_new(
                    conn,
                    Urgency {
                        eager: true,
                        beyond_window: false,
                    },
                    mss,
                ) else {
                    break;
                };
                transmit(context, conn, &path, load);
            }
            if conn.snd.nxt > conn.snd.loss.high {
                conn.snd.loss.hold_lost = true;
                sent = true;
            } else {
                // Nothing new to send: the repair goes on as after any timeout.
                conn.snd.loss.frto = false;
            }
        }
        if std::mem::take(&mut conn.snd.loss.probe_due) && conn.is_synchronized() {
            send_probe(context, conn, &path);
        }
        if let Some((load, size)) = mtu_probe(conn, now) {
            // One packet that is longer than the path is known to take, to see whether it
            // arrives (RFC 4821).
            conn.search
                .as_mut()
                .expect("a probe belongs to a search")
                .probe = Some((load.start, load.start + load.len, size));
            transmit(context, conn, &path, load);
            sent = true;
        }
        conn.timers.pace = None;
        loop {
            let in_flight = conn.in_flight();
            let window = u64::from(conn.snd.cc.window());
            let lost = if conn.snd.loss.hold_lost {
                None
            } else {
                conn.snd.records.next_lost()
            };
            let mut load = if let Some((start, end)) = lost {
                if in_flight >= window {
                    limited = true;
                    break;
                }
                let (syn, fin) = (
                    start == 0,
                    conn.snd.fin.is_some_and(|fin| fin < end && fin >= start),
                );
                if !syn && !conn.is_synchronized() && !conn.early {
                    // Data that went with a SYN waits for the handshake before it goes again.
                    break;
                }
                // A SYN goes again by itself: whatever went with it follows the handshake
                // (RFC 7413, section 4.1.3).
                let end = if syn { 1 } else { end };
                let fin = fin && !syn;
                let data_end = end - u64::from(fin);
                let data_start = start + u64::from(syn);
                // As many whole packets as the window has room for, one at the least.
                let room = window - in_flight;
                let mut len = (data_end - data_start)
                    .min(most)
                    .min((room - room % mss).max(mss));
                // What goes again stays within the window the peer has left open (RFC 9293,
                // section 3.8.6.1). Only the oldest outstanding data goes beyond it, one
                // packet as a probe of a window that has closed on it.
                let room = (conn.snd.una + conn.snd.wnd).saturating_sub(data_start);
                if conn.is_synchronized() && len > room {
                    if room > 0 {
                        len = room;
                    } else if start == conn.snd.una {
                        len = len.min(mss);
                    } else {
                        break;
                    }
                }
                // The FIN goes again with the last of its data.
                let fin = fin && data_start + len == data_end;
                Load {
                    start,
                    len,
                    syn,
                    fin,
                    again: true,
                }
            } else {
                let (load, held_by_window) = next_new(conn, Urgency::default(), most);
                limited |= held_by_window;
                let Some(load) = load else { break };
                load
            };
            if load.len > 0 {
                if !queue_room(conn, most) {
                    break;
                }
                // No more at once than the pace lets out in one go.
                let Some(burst) = paced(conn, now) else { break };
                shorten(&mut load, burst, mss);
            }
            transmit(context, conn, &path, load);
            sent = true;
        }
        used(conn, sent, limited);
        if conn.probe.take().is_some() {
            // One byte before what the peer expects: it answers with what it is at.
            let head = Head {
                seq: conn.seq(conn.snd.una).wrapping_sub(1),
                ack: conn.ack_number(),
                flags: Flags::ACK,
                window: select_window(context, conn),
                options: Options {
                    timestamp: conn.ts.map(|ts| (conn.timestamp(context.now), ts.recent)),
                    ..Options::default()
                },
            };
            let tuple = conn.tuple;
            let _ = emit(
                context,
                &path,
                &tuple,
                head,
                SmallVec::new(),
                Marks::of(conn).egress(&tuple),
            );
            acknowledged(conn);
        }
    }
    if conn.ack.needed {
        // A peer that counts duplicate acknowledgments gets one for every packet that was out
        // of order, for as long as something is missing.
        let count = if conn.sack || !conn.rcv.has_gap() {
            1
        } else {
            conn.ack.duplicates.clamp(1, 8)
        };
        for _ in 0..count {
            let start = conn.snd.nxt;
            transmit(
                context,
                conn,
                &path,
                Load {
                    start,
                    len: 0,
                    syn: false,
                    fin: false,
                    again: false,
                },
            );
        }
    }
    conn.ack.duplicates = 0;
    debug_assert!(
        conn.state == State::Closed || conn.consistent(),
        "{:?}: {}..{} with {:?}",
        conn.state,
        conn.snd.una,
        conn.snd.nxt,
        conn.snd.records
    );
    arm(conn, context.now);
}

/// Notes how the connection has used its congestion window, after output has run: whether
/// the window held it back in the round trip that is under way, which is what lets the
/// window grow, and whether the application has run out of data, which is what the rate
/// samples of what is in flight are marked with.
fn used(conn: &mut Tcb, sent: bool, limited: bool) {
    let in_flight = conn.in_flight();
    let window = u64::from(conn.snd.cc.window());
    let snd = &mut conn.snd;
    if sent {
        let limited = limited || in_flight >= window;
        let outstanding = snd.nxt - snd.una;
        if snd.una >= snd.usage_end
            || limited
            || (!snd.window_limited && outstanding > snd.max_flight)
        {
            snd.window_limited = limited;
            snd.max_flight = outstanding;
            snd.usage_end = snd.nxt;
        }
    }
    let unsent = snd.queue.end().saturating_sub(snd.nxt);
    let all_sent_again = snd.records.lost == 0 || snd.records.next_lost().is_none();
    if !matches!(conn.state, State::SynSent | State::SynReceived)
        && unsent < u64::from(snd.mss)
        && in_flight < window
        && all_sent_again
    {
        snd.rate.limited_by_application(in_flight);
    }
}

/// Sets the timers for what the connection waits for now.
fn arm(conn: &mut Tcb, now: Instant) {
    if conn.snd.records.is_empty() {
        conn.timers.retransmit = None;
        conn.snd.loss.wait = Wait::Timeout;
    } else if conn.timers.retransmit.is_none() {
        let timeout = (conn.snd.loss.timer_base + conn.retransmit_after()).max(now);
        let (wait, at) = match recovery::probe_after(conn) {
            // A probe never comes later than the timeout would (RFC 8985, section 7.2).
            Some(after) => (Wait::Probe, (now + after).min(timeout)),
            None => (Wait::Timeout, timeout),
        };
        conn.snd.loss.wait = wait;
        conn.timers.retransmit = Some(at);
        conn.snd.stalled_since.get_or_insert(now);
    }
    // Something waits to be sent, nothing is on its way, and the peer's window has no room
    // for it: only a probe finds out when the window opens (RFC 9293, section 3.8.6.1).
    let waits = conn.is_synchronized() && conn.send_end() > conn.snd.nxt;
    let closed = (conn.snd.una + conn.snd.wnd).saturating_sub(conn.snd.nxt) == 0;
    if waits && closed && conn.snd.records.is_empty() {
        if conn.timers.persist.is_none() {
            let interval = conn
                .snd
                .rtt
                .rto()
                .saturating_mul(1 << conn.snd.probes.min(16))
                .min(MAX_PROBE_INTERVAL);
            conn.timers.persist = Some(now + interval);
            conn.snd.stalled_since.get_or_insert(now);
        }
    } else {
        conn.timers.persist = None;
    }
    match conn.options.keepalive {
        Some(keepalive) if conn.is_synchronized() && conn.state != State::TimeWait => {
            if conn.timers.keepalive.is_none() {
                conn.timers.keepalive = Some(conn.last_received + keepalive.idle);
            }
        }
        _ => conn.timers.keepalive = None,
    }
}

/// The retransmission timer has run out (RFC 6298, section 5).
fn timeout(context: &mut Context<'_>, conn: &mut Tcb) {
    let now = context.now;
    conn.timers.retransmit = None;
    if conn.snd.records.is_empty() {
        return;
    }
    match conn.snd.loss.wait {
        Wait::Probe => return recovery::probe_timeout(conn, context.now),
        Wait::Reorder => return recovery::reorder_timeout(context, conn),
        Wait::Timeout => {}
    }
    conn.counted.timeouts += 1;
    context
        .inner
        .stats
        .tcp
        .timeouts
        .fetch_add(1, Ordering::Relaxed);
    // A peer that has closed its window on data that was already sent, and still answers,
    // is not gone: the data goes again as a probe would, for as long as it takes (RFC 9293,
    // section 3.8.6.1).
    let held_back =
        conn.is_synchronized() && conn.snd.wnd == 0 && now.since(conn.last_received) < MAX_RTO;
    if !held_back {
        conn.snd.retries += 1;
    }
    let limit = match conn.state {
        State::SynSent => SYN_RETRIES,
        State::SynReceived => SYN_ACK_RETRIES,
        _ => MAX_RETRIES,
    };
    let stalled = conn
        .snd
        .stalled_since
        .map_or(Duration::ZERO, |since| now.since(since));
    if conn.snd.retries > limit
        || conn
            .options
            .user_timeout
            .is_some_and(|limit| stalled >= limit)
    {
        // A router that said why nothing gets through gave the better reason.
        let error = conn.soft_error.unwrap_or(Error::TimedOut);
        conn.fail(context, error);
        return;
    }
    if conn.snd.retries == REROUTE_RETRIES {
        // The way that was used may be the reason: the next segment looks for one anew.
        conn.path = None;
        if conn.is_synchronized() && conn.snd.mss > BASE_MSS {
            // Or the size of the packets is, on a path that drops what is too large for it
            // and says nothing. The connection goes on with small segments, and searches
            // upward from there by probing (RFC 4821, section 7.7).
            let remote = conn.tuple.remote.ip();
            let ceiling = conn.mtu_ceiling();
            let timestamps = if conn.ts.is_some() { 12 } else { 0 };
            conn.pmtu =
                (BASE_MSS as usize + timestamps + headers_len(remote)).max(pmtu::floor(remote));
            conn.pmtu_learned = true;
            conn.update_mss();
            conn.search = Some(Search::new(conn.pmtu, ceiling, now));
        }
    }
    if conn.state == State::SynSent {
        // Something on the way may drop SYNs that ask for congestion notification: the SYN
        // goes again without asking (RFC 3168, section 6.1.1.1).
        conn.ecn_request = false;
    }
    if conn.state == State::SynSent && conn.fast_open.take().is_some() {
        // A SYN that tried Fast Open went unanswered. Something on the way may drop such
        // SYNs: this one goes again without, and the server is left alone for a while.
        let mut cache = context
            .inner
            .fast_open
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        cache.unanswered(conn.tuple.remote.ip(), now);
    }
    // A timeout on data that a timeout has sent again already says nothing new about the
    // path: the threshold stays where the first one put it (RFC 5681, section 3.1).
    recovery::on_timeout(context, conn, conn.snd.backoff == 0);
    conn.snd.backoff += 1;
    conn.snd.dupacks = 0;
}

/// Does what has come due for the connection by now.
pub(crate) fn expired(context: &mut Context<'_>, conn: &mut Tcb) {
    let now = context.now;
    let due = |timer: Option<Instant>| timer.is_some_and(|at| at <= now);
    if due(conn.timers.delayed_ack) {
        conn.timers.delayed_ack = None;
        conn.ack.needed = true;
    }
    if due(conn.timers.pace) {
        // The output that follows sends what the pace lets out now.
        conn.timers.pace = None;
    }
    if due(conn.timers.retransmit) {
        timeout(context, conn);
    }
    if due(conn.timers.persist) {
        conn.timers.persist = None;
        conn.snd.probes += 1;
        conn.unanswered += 1;
        // A peer that answers its probes may keep its window closed for as long as it likes,
        // unless the application has said how long data may wait (RFC 5482), as Linux has
        // it; one that has stopped answering is given up like one that acknowledges nothing.
        let stalled = conn
            .snd
            .stalled_since
            .map_or(Duration::ZERO, |since| now.since(since));
        if conn.unanswered > MAX_RETRIES
            || conn
                .options
                .user_timeout
                .is_some_and(|limit| stalled >= limit)
        {
            conn.fail(context, Error::TimedOut);
        } else {
            conn.probe = Some(Probe::Window);
        }
    }
    if due(conn.timers.keepalive) {
        conn.timers.keepalive = None;
        if let Some(keepalive) = conn.options.keepalive {
            let idle = now.since(conn.last_received);
            if idle < keepalive.idle {
                // Something arrived in the meantime.
                conn.keepalives = 0;
                conn.timers.keepalive = Some(conn.last_received + keepalive.idle);
            } else if conn.keepalives >= keepalive.probes {
                reset(context, conn);
                conn.fail(context, Error::TimedOut);
            } else {
                conn.keepalives += 1;
                conn.probe = Some(Probe::Keepalive);
                conn.timers.keepalive = Some(now + keepalive.interval);
            }
        }
    }
    if due(conn.timers.close) {
        conn.timers.close = None;
        match conn.state {
            // The peer never sent its FIN.
            State::FinWait2 => conn.state = State::Closed,
            State::Closed | State::TimeWait => {}
            // The application has not decided about the SYN in time: it goes unanswered.
            State::Pending => conn.fail(context, Error::TimedOut),
            // The time a closed connection had to send what was left is over.
            _ => {
                reset(context, conn);
                conn.fail(context, Error::TimedOut);
            }
        }
    }
}
