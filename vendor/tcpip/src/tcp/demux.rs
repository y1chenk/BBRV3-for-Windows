//! From packets to connections: the segments of a batch are read and checked without any
//! lock, then handed to their connections shard by shard.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use smallvec::SmallVec;
use xtun_wire::checksum::Sum;

use super::conn::{
    DECISION, DEFAULT_MSS_V4, DEFAULT_MSS_V6, LINGER, Tcb, flow_label, initial_sequence,
    timestamp_offset,
};
use super::input::{self, Segment, negotiate};
use super::listen::Listener;
use super::pmtu::Signal;
use super::recv::Chunks;
use super::send::Stamp;
use super::seq::{before, widen};
use super::shard::{ConnId, Shard, Timer};
use super::{Handshake, State, Tuple, cookie, fastopen, output};
use crate::buffer::{Chunk, Packer, Pool};
use crate::error::Error;
use crate::ip::{self, Context, Local, Origin, Packet};
use crate::stats::DropReason;
use crate::wire::tcp::{self, Flags, Options};

/// The payload of a packet that is still where the packet lies.
struct Piece<'a> {
    /// The bytes, to be copied into blocks of the pool.
    lent: &'a [u8],
    /// The sum of the pseudo header and the TCP header, when the checksum is still to be
    /// checked: the payload is summed while it is copied.
    sum: Option<Sum>,
    /// How many packets the bytes stand for.
    packets: u32,
    /// What its packet says of the window and the flags: it holds once the checksum does.
    window: u16,
    flags: Flags,
}

/// A segment of a batch: one packet, or several of one connection that follow one another
/// and are joined.
struct Entry<'a> {
    segment: Segment,
    /// The options as they lie in the header of its packets.
    options: &'a [u8],
    /// The payload that is still to be copied, packet by packet.
    pieces: SmallVec<[Piece<'a>; 1]>,
    /// Whether a packet that follows may be joined to it: it carries data that the device
    /// has not joined itself, and nothing but an acknowledgment besides.
    open: bool,
    /// Whether its payload is memory that was handed over.
    handed: bool,
}

/// How long a joined segment may become.
const JOINED_LIMIT: u64 = 65_535;
/// How far back in a batch the segment of the same connection is looked for.
const JOIN_REACH: usize = 8;

/// The TCP segments of a batch of frames. Packets of one connection that follow one another
/// become one segment, as a device that joins them would hand them over: the sequence
/// numbers continue, the acknowledgment and the options are the same, and no flag but ACK
/// and PSH is set.
#[derive(Default)]
pub(crate) struct Batch<'a> {
    entries: Vec<Entry<'a>>,
    /// How many bytes of payload are to be copied.
    lent: usize,
}

/// A segment with the header of `segment` that starts `offset` bytes into it and has no
/// payload yet.
fn part_of(segment: &Segment, offset: u64, flags: Flags) -> Segment {
    Segment {
        tuple: segment.tuple,
        seq: segment.seq.wrapping_add(offset as u32),
        ack: segment.ack,
        flags,
        window: segment.window,
        options: segment.options,
        payload: Chunks::new(),
        len: 0,
        packets: 0,
        tos: segment.tos,
        interface: segment.interface,
        port: segment.port,
        local: segment.local,
    }
}

impl<'a> Batch<'a> {
    pub fn new() -> Batch<'a> {
        Batch {
            entries: Vec::new(),
            lent: 0,
        }
    }

    /// Takes the TCP segment of a packet for the stack.
    pub fn push(&mut self, context: &mut Context<'_>, packet: &Packet<'a>) {
        // TCP is between two hosts: a segment that went to many is nobody's (RFC 9293, section
        // 3.10.7), and so is one from no address.
        if !matches!(packet.local, Local::Unicast | Local::Any) || packet.src.is_multicast() {
            return context.dropped(DropReason::NotLocal);
        }
        if packet.src.is_unspecified() {
            return context.dropped(DropReason::IpSource);
        }
        let bytes = packet.payload();
        let Ok(header) = tcp::Header::parse(bytes) else {
            return context.dropped(DropReason::TransportHeader);
        };
        if header.src_port == 0 || header.dst_port == 0 {
            return context.dropped(DropReason::TransportHeader);
        }
        context
            .inner
            .stats
            .tcp
            .packets_received
            .fetch_add(1, Ordering::Relaxed);
        let data = &bytes[header.header_len..];
        let packets = match packet.gso {
            Some(gso) if gso.segment_size > 0 => {
                data.len().div_ceil(usize::from(gso.segment_size)).max(1) as u32
            }
            _ => 1,
        };
        let segment = Segment {
            tuple: Tuple {
                local: SocketAddr::new(packet.dst, header.dst_port),
                remote: SocketAddr::new(packet.src, header.src_port),
            },
            seq: header.seq,
            ack: header.ack,
            flags: header.flags,
            window: header.window,
            options: Options::parse(&bytes[tcp::HEADER_LEN..header.header_len]),
            payload: Chunks::new(),
            len: data.len() as u64,
            packets,
            tos: packet.tos,
            interface: packet.iface.id,
            port: packet.port,
            local: packet.local,
        };
        let options = &bytes[tcp::HEADER_LEN..header.header_len];
        let pseudo = || packet.pseudo(bytes.len());
        // Memory that was handed over is kept as it is, unless a copy would keep much less.
        let handed = match &packet.origin {
            Origin::Handed {
                bytes: owner,
                memory,
            } if !data.is_empty() && !Pool::worth_copying(packet.data.len(), *memory) => {
                if packet.unverified() && pseudo().bytes(bytes).fold() != 0xffff {
                    return context.dropped(DropReason::TransportChecksum);
                }
                Some(Chunk::share(owner.slice_ref(data), *memory, data.len()))
            }
            _ => None,
        };
        let sum = match handed {
            Some(_) => None,
            None => {
                let sum = packet
                    .unverified()
                    .then(|| pseudo().bytes(&bytes[..header.header_len]));
                if data.is_empty() && sum.is_some_and(|sum| sum.fold() != 0xffff) {
                    return context.dropped(DropReason::TransportChecksum);
                }
                sum.filter(|_| !data.is_empty())
            }
        };
        let only_data = header.flags.without(Flags::PSH) == Flags::ACK
            && !data.is_empty()
            && packet.gso.is_none();
        // The segment this one continues, if it does: the last one of its connection.
        let before = self
            .entries
            .iter()
            .enumerate()
            .rev()
            .take(JOIN_REACH)
            .find(|(_, entry)| entry.segment.tuple == segment.tuple)
            .filter(|(_, entry)| {
                let earlier = &entry.segment;
                only_data
                    && entry.open
                    && entry.handed == handed.is_some()
                    && earlier.seq.wrapping_add(earlier.len as u32) == segment.seq
                    && earlier.ack == segment.ack
                    && entry.options == options
                    && earlier.len + segment.len <= JOINED_LIMIT
                    && (earlier.tos, earlier.interface, earlier.port)
                        == (segment.tos, segment.interface, segment.port)
            });
        let index = match before.map(|(index, _)| index) {
            Some(index) => {
                let joined = &mut self.entries[index].segment;
                joined.len += segment.len;
                joined.packets += 1;
                // A packet whose checksum is right says what holds of the window and the
                // flags; that of one still to be checked comes with its piece.
                if handed.is_some() {
                    joined.flags = header.flags;
                    joined.window = header.window;
                }
                index
            }
            None => {
                self.entries.push(Entry {
                    segment,
                    options,
                    pieces: SmallVec::new(),
                    open: only_data,
                    handed: handed.is_some(),
                });
                self.entries.len() - 1
            }
        };
        let entry = &mut self.entries[index];
        // A segment that is pushed ends what is joined: the peer wants it handed on.
        entry.open &= !header.flags.contains(Flags::PSH);
        match handed {
            Some(chunk) => entry.segment.payload.push(chunk),
            None if data.is_empty() => {}
            None => {
                self.lent += data.len();
                entry.pieces.push(Piece {
                    lent: data,
                    sum,
                    packets,
                    window: header.window,
                    flags: header.flags,
                });
            }
        }
    }

    /// Copies what has to be copied, checks what is still to be checked, and hands the
    /// segments to their connections.
    pub fn run(self, context: &mut Context<'_>) {
        if self.entries.is_empty() {
            return;
        }
        let mut segments = Vec::with_capacity(self.entries.len());
        let mut packer = Packer::new(&context.inner.pool, self.lent);
        let mut packed = Vec::new();
        for piece in self.entries.iter().flat_map(|entry| &entry.pieces) {
            packed.push(packer.put(piece.lent));
        }
        let blocks = packer.finish();
        let mut packed = packed.into_iter();
        for entry in self.entries {
            if entry.pieces.is_empty() {
                segments.push(entry.segment);
                continue;
            }
            // The pieces become one segment, with the window and the flags of the last of
            // them. A piece whose checksum is wrong is left out, and what follows it is a
            // segment of its own.
            let whole = entry.segment;
            let mut offset = 0;
            let mut segment = part_of(&whole, 0, whole.flags);
            for piece in entry.pieces {
                let (place, sum) = packed.next().expect("every piece was copied");
                let len = piece.lent.len() as u64;
                if piece
                    .sum
                    .is_some_and(|header| header.combine(sum).fold() != 0xffff)
                {
                    context.dropped(DropReason::TransportChecksum);
                    if segment.len > 0 {
                        segments.push(segment);
                    }
                    segment = part_of(&whole, offset + len, whole.flags);
                } else {
                    blocks.take_into(place, &mut |chunk| segment.payload.push(chunk));
                    segment.len += len;
                    segment.packets += piece.packets;
                    segment.window = piece.window;
                    segment.flags = piece.flags;
                }
                offset += len;
            }
            if segment.len > 0 {
                segments.push(segment);
            }
        }
        context
            .inner
            .stats
            .tcp
            .segments_received
            .fetch_add(segments.len() as u64, Ordering::Relaxed);
        dispatch(context, segments);
    }
}

/// Hands segments to their connections: every shard is locked once, takes all its segments in
/// the order they came, and then lets every connection they touched send once.
fn dispatch(context: &mut Context<'_>, segments: Vec<Segment>) {
    let mut placed: Vec<(usize, Segment)> = segments
        .into_iter()
        .map(|segment| (context.inner.shard_of(&segment.tuple), segment))
        .collect();
    // Segments of one shard stay in the order they came in.
    placed.sort_by_key(|(shard, _)| *shard);
    let mut placed = placed.into_iter().peekable();
    while let Some((index, _)) = placed.peek() {
        let index = *index;
        let mut shard = context.shard(index);
        let mut touched: SmallVec<[ConnId; 8]> = SmallVec::new();
        while let Some((_, segment)) = placed.next_if(|(shard, _)| *shard == index) {
            deliver(context, &mut shard, index, segment, &mut touched);
        }
        for id in touched {
            if let Some(conn) = shard.take(id) {
                shard.settle(context, conn);
            }
        }
    }
}

/// Hands one segment to the connection it belongs to, or to whatever takes segments that
/// belong to none.
fn deliver(
    context: &mut Context<'_>,
    shard: &mut Shard,
    index: usize,
    segment: Segment,
    touched: &mut SmallVec<[ConnId; 8]>,
) {
    if let Some(id) = shard.table.get(&segment.tuple).copied() {
        let Some(mut conn) = shard.take(id) else {
            return;
        };
        input::segment(context, &mut conn, segment);
        shard.put(conn);
        if !touched.contains(&id) {
            touched.push(id);
        }
        return;
    }
    if shard.timewait.contains_key(&segment.tuple) && !lingering(context, shard, &segment) {
        return;
    }
    if let Some(id) = open(context, shard, index, segment) {
        touched.push(id);
    }
}

/// A segment for a connection that has closed and lingers (RFC 9293, section 3.10.7.4, the
/// TIME-WAIT state). Returns whether the segment is a SYN that opens a new connection in
/// place of the old one (RFC 6191).
fn lingering(context: &mut Context<'_>, shard: &mut Shard, segment: &Segment) -> bool {
    let record = shard
        .timewait
        .get_mut(&segment.tuple)
        .expect("the caller has found the record");
    let flags = segment.flags;
    if flags.contains(Flags::RST) {
        // A reset does not end the lingering (RFC 1337).
        return false;
    }
    // A SYN that a listener takes opens a new connection in place of the old one. Without
    // a listener there is nothing for it to open, and the record stays: otherwise a SYN
    // that guesses no more than half the sequence space would end it.
    if flags.contains(Flags::SYN)
        && !flags.contains(Flags::ACK)
        && context.inner.listeners.find(segment.tuple.local).is_some()
    {
        let newer_timestamp = match (record.timestamps, segment.options.timestamp) {
            (Some((_, recent)), Some((value, _))) => before(recent, value),
            _ => false,
        };
        if before(record.rcv_nxt, segment.seq) || newer_timestamp {
            shard.timewait.remove(&segment.tuple);
            return true;
        }
    }
    // The latest timestamp of the peer is the one to echo.
    if let (Some((_, recent)), Some((value, _))) =
        (&mut record.timestamps, segment.options.timestamp)
        && !before(value, *recent)
    {
        *recent = value;
    }
    // Anything else that takes sequence space is acknowledged, and a FIN that is sent again
    // starts the wait anew. The acknowledgment carries the timestamps the connection used.
    if segment.seq_len() > 0 || segment.seq != record.rcv_nxt {
        if flags.contains(Flags::FIN) {
            record.expires = context.now + LINGER;
        }
        let (seq, ack, marks) = (record.snd_nxt, record.rcv_nxt, record.marks);
        let clock = context.now.as_millis() as u32;
        let options = Options {
            timestamp: record
                .timestamps
                .map(|(offset, recent)| (clock.wrapping_add(offset), recent)),
            ..Options::default()
        };
        output::bare_with(
            context,
            &segment.tuple,
            seq,
            ack,
            Flags::ACK,
            marks,
            options,
        );
    }
    false
}

/// A segment that belongs to no connection: a SYN for a listener opens one, anything else is
/// answered with a reset (RFC 9293, section 3.10.7.1 and 3.10.7.2).
fn open(
    context: &mut Context<'_>,
    shard: &mut Shard,
    index: usize,
    segment: Segment,
) -> Option<ConnId> {
    let flags = segment.flags;
    if flags.contains(Flags::RST) {
        context.dropped(DropReason::NoConnection);
        return None;
    }
    // A SYN opens a connection; an acknowledgment may be the answer to a cookie.
    let opens = flags.contains(Flags::SYN) && !flags.contains(Flags::ACK);
    let answers = flags.contains(Flags::ACK) && !flags.contains(Flags::SYN);
    let listener = if opens || answers {
        context.inner.listeners.find(segment.tuple.local)
    } else {
        None
    };
    let known = listener.filter(|listener| {
        opens
            || (listener.options.handshake == Handshake::Immediate
                && listener.takes_cookies(context.now))
    });
    // An acknowledgment that answers a cookie echoes the timestamp the cookie went out with.
    let clock = (context.now.as_millis() as u32)
        .wrapping_add(timestamp_offset(&context.inner.keys, &segment.tuple));
    let echoed = segment
        .options
        .timestamp
        .is_none_or(|(_, echo)| cookie::echoed(clock, echo));
    let size = known.as_ref().filter(|_| answers && echoed).and_then(|_| {
        cookie::check(
            &context.inner.keys,
            &segment.tuple,
            segment.seq.wrapping_sub(1),
            segment.ack.wrapping_sub(1),
            context.now,
        )
    });
    let Some(listener) = known.filter(|_| opens || size.is_some()) else {
        context.dropped(DropReason::NoConnection);
        output::refuse(context, &segment);
        return None;
    };
    if context.inner.connections.load(Ordering::Relaxed) >= context.inner.limits.connections {
        context.dropped(DropReason::ConnectionLimit);
        return None;
    }
    let config = context.config.clone();
    let Ok(path) = ip::route(
        &config,
        segment.tuple.remote.ip(),
        Some(segment.tuple.local.ip()),
        None,
    ) else {
        context.dropped(DropReason::NoRoute);
        return None;
    };
    if let Some(size) = size {
        return from_cookie(context, shard, index, segment, listener, path, size);
    }
    if !listener.admit() {
        if listener.options.handshake == Handshake::Immediate {
            // No room to remember the handshake: the answer carries what is to be
            // remembered, and the peer brings it back.
            offer_cookie(context, &listener, &segment, path);
        } else {
            context.dropped(DropReason::Backlog);
        }
        return None;
    }
    context.inner.connections.fetch_add(1, Ordering::Relaxed);
    context
        .inner
        .stats
        .tcp
        .connections_accepted
        .fetch_add(1, Ordering::Relaxed);
    let keys = &context.inner.keys;
    let tuple = segment.tuple;
    let iss = initial_sequence(keys, &tuple, context.now);
    // A listener that answers at once does; one that asks the application first hands the
    // connection over as it is, and nothing is sent until the application has decided.
    let asks = listener.options.handshake == Handshake::OnAccept;
    let state = if asks {
        State::Pending
    } else {
        State::SynReceived
    };
    let mut conn = Box::new(Tcb::new(
        tuple,
        state,
        listener.options.connection.clone(),
        iss,
        path.mtu(),
        context.now,
    ));
    conn.ts_offset = timestamp_offset(keys, &tuple);
    conn.flow_label = flow_label(keys, &tuple);
    conn.port = segment.port;
    conn.path = Some((path, config.version));
    conn.peer_syn = Some(Box::new((segment.options, segment.interface)));
    conn.rcv.irs = segment.seq;
    conn.recall_path(context.inner, context.now);
    negotiate(context, &mut conn, &segment.options);
    conn.ecn = asks_for_ecn(flags) && conn.takes_ecn();
    // The window of a SYN is not scaled.
    conn.snd.wnd = u64::from(segment.window);
    conn.snd.max_wnd = conn.snd.wnd;
    if !asks
        && listener.options.connection.fast_open
        && let Some(brought) = segment.options.fast_open
    {
        // Fast Open (RFC 7413, section 4.1.2). A SYN that brings the cookie of its address
        // comes from where it says: its data is taken, and the application gets the
        // connection now. Any other gets a cookie for the next time, and so does one whose
        // cookie was made with the key before.
        let cookie = fastopen::cookie(keys, tuple.remote.ip(), context.now);
        if fastopen::check(keys, tuple.remote.ip(), brought, context.now) {
            conn.early = true;
            let taken = conn.rcv.insert(&context.inner.memory, 1, segment.payload);
            conn.counted.bytes_received += taken.advanced;
        }
        if brought != cookie {
            conn.cookie_to_give = Some(cookie);
        }
    }
    if !asks && !conn.early {
        conn.listener = Some(listener);
        return Some(shard.insert(index as u32, conn));
    }
    if asks {
        conn.timers.close = Some(context.now + DECISION);
    }
    let id = shard.insert(index as u32, conn);
    let mut conn = shard.take(id).expect("the connection was just put in");
    if listener.ready(index as u32, id, &mut context.wakers) {
        conn.listener = Some(listener);
        conn.queued = true;
    } else {
        // The listener closed in this very moment: nobody will take the connection.
        conn.fail(context, Error::Closed);
    }
    shard.put(conn);
    Some(id)
}

/// Hands what an ICMP error says to the connection whose packet it quotes: the one between
/// the two ends of `tuple` that has the sequence number `seq` on its way. An error that
/// quotes nothing a connection has outstanding is believed by none (RFC 5927, section 4).
/// Returns whether a connection took it.
pub(crate) fn error(context: &mut Context<'_>, tuple: Tuple, seq: u32, signal: Signal) -> bool {
    let mut shard = context.shard(context.inner.shard_of(&tuple));
    let Some(mut conn) = shard
        .table
        .get(&tuple)
        .copied()
        .and_then(|id| shard.take(id))
    else {
        return false;
    };
    let at = widen(seq, conn.seq(conn.snd.una), conn.snd.una);
    let outstanding = at >= conn.snd.una as i64 && at < conn.snd.nxt as i64;
    if !outstanding {
        shard.put(conn);
        return false;
    }
    input::signal(context, &mut conn, signal);
    shard.settle(context, conn);
    true
}

/// Whether a SYN asks for explicit congestion notification: with both of its flags (RFC
/// 3168, section 6.1.1).
fn asks_for_ecn(flags: Flags) -> bool {
    flags.contains(Flags::ECE) && flags.contains(Flags::CWR)
}

/// Answers a SYN that the listener has no room to remember with a SYN-ACK that carries a
/// cookie (RFC 4987, section 3.6). Nothing is kept of the handshake.
fn offer_cookie(context: &mut Context<'_>, listener: &Listener, segment: &Segment, path: ip::Path) {
    let now = context.now;
    let keys = &context.inner.keys;
    let tuple = segment.tuple;
    let default = if tuple.remote.is_ipv4() {
        DEFAULT_MSS_V4
    } else {
        DEFAULT_MSS_V6
    };
    let named = segment
        .options
        .mss
        .map_or(default, u32::from)
        .min(u32::from(u16::MAX)) as u16;
    let iss = cookie::make(keys, &tuple, segment.seq, named, now);
    // A connection as the SYN would have opened it, only to send its answer.
    let mut conn = Tcb::new(
        tuple,
        State::SynReceived,
        listener.options.connection.clone(),
        iss,
        path.mtu(),
        now,
    );
    conn.flow_label = flow_label(keys, &tuple);
    conn.port = segment.port;
    conn.path = Some((path, context.config.version));
    conn.rcv.irs = segment.seq;
    conn.recall_path(context.inner, now);
    negotiate(context, &mut conn, &segment.options);
    // Without a timestamp nothing remembers that the two ends agreed on congestion
    // notification: they do not.
    conn.ecn = asks_for_ecn(segment.flags) && conn.takes_ecn() && conn.ts.is_some();
    if conn.ts.is_some() {
        // The timestamp of the answer carries what the SYN offered besides.
        let offer = cookie::Offer {
            window_scale: segment.options.window_scale,
            sack: segment.options.sack_permitted,
            ecn: conn.ecn,
        };
        let clock = now.as_millis() as u32;
        let stamped = cookie::stamp(clock.wrapping_add(timestamp_offset(keys, &tuple)), offer);
        conn.ts_offset = stamped.wrapping_sub(clock);
    } else {
        // Nothing carries it: the connection will do without what cannot be remembered.
        conn.sack = false;
        conn.snd.wscale = 0;
        conn.rcv.wscale = 0;
    }
    output::run(context, &mut conn);
    listener.cookie_given(now);
    context
        .inner
        .stats
        .tcp
        .cookies_sent
        .fetch_add(1, Ordering::Relaxed);
}

/// Opens the connection that an acknowledgment with a valid cookie stands for: the handshake
/// that the listener did not remember is done.
fn from_cookie(
    context: &mut Context<'_>,
    shard: &mut Shard,
    index: usize,
    segment: Segment,
    listener: Arc<Listener>,
    path: ip::Path,
    size: u16,
) -> Option<ConnId> {
    if !listener.admit_ready() {
        // No room among those that wait for the application either. The peer sends again.
        context.dropped(DropReason::Backlog);
        return None;
    }
    let now = context.now;
    let keys = &context.inner.keys;
    let tuple = segment.tuple;
    // The SYN as the cookie and the timestamp remember it.
    let offer = segment
        .options
        .timestamp
        .map(|(_, echo)| cookie::offer(echo));
    let syn = Options {
        mss: Some(size),
        window_scale: offer.and_then(|offer| offer.window_scale),
        sack_permitted: offer.is_some_and(|offer| offer.sack),
        timestamp: segment.options.timestamp.map(|(value, _)| (value, 0)),
        ..Options::default()
    };
    let iss = segment.ack.wrapping_sub(1);
    let mut conn = Box::new(Tcb::new(
        tuple,
        State::SynReceived,
        listener.options.connection.clone(),
        iss,
        path.mtu(),
        now,
    ));
    conn.ts_offset = timestamp_offset(keys, &tuple);
    conn.flow_label = flow_label(keys, &tuple);
    conn.port = segment.port;
    conn.path = Some((path, context.config.version));
    conn.peer_syn = Some(Box::new((syn, segment.interface)));
    conn.listener = Some(listener);
    conn.rcv.irs = segment.seq.wrapping_sub(1);
    conn.recall_path(context.inner, now);
    negotiate(context, &mut conn, &syn);
    conn.ecn = offer.is_some_and(|offer| offer.ecn) && conn.takes_ecn();
    // The answer to the SYN went out when the cookie was made. When, nobody knows: it
    // counts as sent more than once, so that no round trip is measured by it.
    conn.snd.nxt = 1;
    conn.snd.records.sent(0, 1, now, Stamp::default());
    conn.snd.records.resent(0, 1, now, Stamp::default());
    // That answer acknowledged the SYN.
    conn.ack.sent = 1;
    context.inner.connections.fetch_add(1, Ordering::Relaxed);
    context
        .inner
        .stats
        .tcp
        .connections_accepted
        .fetch_add(1, Ordering::Relaxed);
    context
        .inner
        .stats
        .tcp
        .cookies_accepted
        .fetch_add(1, Ordering::Relaxed);
    let id = shard.insert(index as u32, conn);
    let mut conn = shard.take(id)?;
    input::segment(context, &mut conn, segment);
    shard.put(conn);
    Some(id)
}

/// Does what has come due in every shard by the moment of this call.
pub(crate) fn expire(context: &mut Context<'_>) {
    for index in 0..context.inner.shards.len() {
        if context.inner.shards[index]
            .next_timer()
            .is_none_or(|at| at > context.now)
        {
            continue;
        }
        let mut shard = context.shard(index);
        let now = context.now;
        for timer in shard.expire(now) {
            match timer {
                Timer::Conn(id, at) => {
                    let Some(mut conn) = shard.take(id) else {
                        continue;
                    };
                    let Some(place) = conn.wheel.iter().position(|waiting| *waiting == at) else {
                        shard.put(conn);
                        continue;
                    };
                    conn.wheel.remove(place);
                    output::expired(context, &mut conn);
                    shard.settle(context, conn);
                }
                Timer::TimeWait(tuple) => shard.linger(&tuple, now),
            }
        }
    }
}
