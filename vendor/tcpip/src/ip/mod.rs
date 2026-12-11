//! The IP layer: packets come in, are checked and sorted by where they go; packets go out
//! with the header and the route they need.

mod forward;
pub mod hook;
pub(crate) mod icmp;
pub(crate) mod reassembly;
pub mod route;

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock, PoisonError};
use std::task::Waker;

use bytes::{Buf, Bytes};
use smallvec::SmallVec;
use xtun_wire::checksum::Sum;
use xtun_wire::{Checksum, Gso};

use crate::address::{scope_v4, scope_v6, valid_source_v4, valid_source_v6};
use crate::buffer::{Pool, Pressure};
use crate::capture::Direction;
use crate::error::{Error, Result};
use crate::link::neighbor::{Neighbor, Sender};
use crate::link::{self};
use crate::port::{Data, Owner, Queued, Received};
use crate::socket::raw;
use crate::stack::{Config, Iface, Inner};
use crate::stats::DropReason;
use crate::tcp::demux::Batch;
use crate::tcp::shard::ShardGuard;
use crate::time::Instant;
use crate::udp;
use crate::wire::{self, ethernet, ipv4, ipv6, protocol};

/// How many packets that the stack itself answers with may wait in the output queue of a
/// port.
const QUEUE_LIMIT: usize = 4096;

/// One call into the stack: the configuration it works with from beginning to end, the moment
/// it happens at, and what it leaves to be done once every lock is released.
pub(crate) struct Context<'s> {
    pub inner: &'s Inner,
    pub config: Arc<Config>,
    pub now: Instant,
    /// Packets from the stack to itself, which enter again before the call returns.
    looped: VecDeque<Looped>,
    /// Who is to be woken.
    pub wakers: Vec<Waker>,
}

/// A packet from the stack to itself.
struct Looped {
    bytes: Bytes,
    memory: usize,
    checksum: Checksum,
    gso: Option<Gso>,
}

impl<'s> Context<'s> {
    /// The context of a call at the moment `now`.
    pub fn new(inner: &'s Inner, now: Instant) -> Context<'s> {
        Context {
            inner,
            config: inner.config(),
            now: inner.see(now),
            looped: VecDeque::new(),
            wakers: Vec::new(),
        }
    }

    /// Locks a shard for this call. Time does not go back for a shard: a call that comes to
    /// it after another, which may have read the clock later, goes on from the latest moment
    /// that any call has named. A connection is therefore never worked on at a moment before
    /// one it was worked on already, and the timestamps it sends never fall.
    pub fn shard(&mut self, index: usize) -> ShardGuard<'s> {
        let shard = self.inner.shards[index].lock();
        self.now = self.inner.see(self.now);
        shard
    }

    /// Counts a packet dropped for `reason`.
    pub fn dropped(&self, reason: DropReason) {
        self.inner.stats.drop(reason);
    }

    /// Ends the call: packets to the stack itself come in, then everyone who waits for
    /// something the call brought is woken.
    pub fn finish(mut self) {
        while let Some(packet) = self.looped.pop_front() {
            let loopback = self.config.loopback().clone();
            let origin = Origin::Handed {
                bytes: &packet.bytes,
                memory: packet.memory,
            };
            let arrival = Arrival {
                iface: &loopback,
                port: 0,
                origin,
                checksum: packet.checksum,
                gso: packet.gso,
                link_src: None,
                hooked: 0,
            };
            let mut batch = Batch::new();
            input_packet(&mut self, arrival, &packet.bytes, &mut batch);
            batch.run(&mut self);
        }
        for waker in self.wakers.drain(..) {
            waker.wake();
        }
    }
}

/// Where the bytes of an incoming packet live.
#[derive(Clone, Copy)]
pub(crate) enum Origin<'a> {
    /// In memory that is lent for the call.
    Lent,
    /// In memory that was handed over: `memory` bytes stay allocated for as long as a slice of
    /// `bytes` lives.
    Handed { bytes: &'a Bytes, memory: usize },
}

/// Why a packet counts as local.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Local {
    /// It goes to an address of the stack.
    Unicast,
    /// It goes to a broadcast address.
    Broadcast,
    /// It goes to a group the stack listens to.
    Multicast,
    /// It arrived on an interface that takes packets to every address.
    Any,
}

/// A packet on its way in, with its IP header read and checked.
#[derive(Clone, Copy)]
pub(crate) struct Packet<'a> {
    pub iface: &'a Arc<Iface>,
    pub port: usize,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: u8,
    pub tos: u8,
    pub hop_limit: u8,
    /// The whole packet, from its IP header on.
    pub data: &'a [u8],
    /// Where the transport header starts.
    pub offset: usize,
    pub origin: Origin<'a>,
    /// How far the transport checksum is done; a partial one counts from the start of `data`.
    pub checksum: Checksum,
    pub gso: Option<Gso>,
    pub local: Local,
    /// The hardware address the frame came from, on an Ethernet interface.
    pub link_src: Option<ethernet::Address>,
    /// How many of the points on the way in the hooks have seen the packet at.
    hooked: u8,
}

impl<'a> Packet<'a> {
    /// What follows the IP header and its extensions.
    pub fn payload(&self) -> &'a [u8] {
        &self.data[self.offset..]
    }

    /// Whether the transport checksum still has to be checked.
    pub fn unverified(&self) -> bool {
        self.checksum == Checksum::Unverified
    }

    /// The sum of the pseudo header for a transport payload of `len` bytes.
    pub fn pseudo(&self, len: usize) -> Sum {
        pseudo(self.src, self.dst, self.protocol, len)
    }

    /// The bytes of `part`, a part of `data`, to keep: a slice of the memory that was handed
    /// over, or a copy.
    pub fn keep(&self, inner: &Inner, part: &'a [u8]) -> SmallVec<[Bytes; 2]> {
        match self.origin {
            Origin::Handed { bytes, .. } => SmallVec::from_iter([bytes.slice_ref(part)]),
            Origin::Lent => inner
                .pool
                .copy(part)
                .into_iter()
                .map(|chunk| chunk.bytes)
                .collect(),
        }
    }

    /// The bytes of `part`, a part of `data`, to keep in one piece, and how much memory is
    /// counted for them: a slice of the memory that was handed over, or a copy where that
    /// memory is only lent or much larger than the part.
    pub fn keep_whole(&self, inner: &Inner, part: &'a [u8]) -> (Bytes, usize) {
        match self.origin {
            Origin::Handed { bytes, memory } if !Pool::worth_copying(part.len(), memory) => {
                (bytes.slice_ref(part), memory)
            }
            _ => {
                let mut block = inner.pool.whole(part.len());
                block.put(part);
                block.freeze()
            }
        }
    }
}

/// The sum of the pseudo header of a transport payload of `len` bytes between two addresses of
/// one family.
pub(crate) fn pseudo(src: IpAddr, dst: IpAddr, protocol: u8, len: usize) -> Sum {
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            xtun_wire::checksum::pseudo_v4(&src.octets(), &dst.octets(), protocol, len as u16)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            xtun_wire::checksum::pseudo_v6(&src.octets(), &dst.octets(), protocol, len as u32)
        }
        _ => unreachable!("a packet has addresses of one family"),
    }
}

/// Takes a frame from a device.
pub(crate) fn input_frame<'f>(
    context: &mut Context<'_>,
    iface: &'f Arc<Iface>,
    port: usize,
    frame: &'f Received<'_>,
    batch: &mut Batch<'f>,
) {
    let (data, origin) = match &frame.data {
        Data::Borrowed(data) => (*data, Origin::Lent),
        Data::Owned { bytes, memory } => (
            &bytes[..],
            Origin::Handed {
                bytes,
                memory: *memory,
            },
        ),
    };
    iface.state.counters.received(data.len());
    context.inner.stats.total.received(data.len());
    if iface.state.taps.active() {
        iface.state.taps.see(
            &context.inner.memory,
            context.now,
            Direction::In,
            &[data],
            &mut context.wakers,
        );
    }
    let arrival = Arrival {
        iface,
        port,
        origin,
        checksum: frame.checksum,
        gso: frame.gso,
        link_src: None,
        hooked: 0,
    };
    if iface.link_address().is_none() {
        return input_packet(context, arrival, data, batch);
    }
    // An Ethernet frame: what it holds for the link layer stays there.
    if let Some((packet, link_src, checksum, gso)) =
        link::input(context, iface, port, data, frame.checksum, frame.gso)
    {
        input_packet(
            context,
            Arrival {
                checksum,
                gso,
                link_src: Some(link_src),
                ..arrival
            },
            packet,
            batch,
        );
    }
}

/// How a packet arrived.
#[derive(Clone, Copy)]
struct Arrival<'f> {
    iface: &'f Arc<Iface>,
    port: usize,
    origin: Origin<'f>,
    checksum: Checksum,
    gso: Option<Gso>,
    link_src: Option<ethernet::Address>,
    /// How many of the points on the way in the hooks have seen the packet at: a packet
    /// that a hook has changed comes in anew, and is not shown to the same hooks again.
    hooked: u8,
}

/// A packet that a hook has changed comes in anew, in memory of its own.
fn come_in_again(context: &mut Context<'_>, arrival: Arrival<'_>, hooked: u8, whole: Vec<u8>) {
    let bytes = Bytes::from(whole);
    let origin = Origin::Handed {
        bytes: &bytes,
        memory: bytes.len(),
    };
    let mut batch = Batch::new();
    input_packet(
        context,
        Arrival {
            origin,
            hooked,
            ..arrival
        },
        &bytes,
        &mut batch,
    );
    batch.run(context);
}

/// Shows a packet that has arrived to the hooks at `point`, unless they have seen it there.
/// Returns whether the packet goes on as it is: one that a hook dropped, took or changed
/// does not.
fn hooks_in(
    context: &mut Context<'_>,
    arrival: Arrival<'_>,
    point: hook::Point,
    data: &[u8],
) -> bool {
    let seen = match point {
        hook::Point::Prerouting => 1,
        _ => 2,
    };
    if context.config.hooks.is_empty() || arrival.hooked >= seen {
        return true;
    }
    match forward::hooks_in(
        context,
        &[point],
        data,
        arrival.checksum,
        arrival.iface.id,
        None,
        false,
    ) {
        forward::Hooked::Accept => true,
        forward::Hooked::Gone => false,
        forward::Hooked::Changed(whole) => {
            come_in_again(context, arrival, seen, whole);
            false
        }
    }
}

/// Takes an IP packet. What it holds for TCP goes into `batch`.
fn input_packet<'f>(
    context: &mut Context<'_>,
    arrival: Arrival<'f>,
    data: &'f [u8],
    batch: &mut Batch<'f>,
) {
    match data.first().map(|byte| byte >> 4) {
        Some(4) => input_v4(context, arrival, data, batch),
        Some(6) => input_v6(context, arrival, data, batch),
        _ => context.dropped(DropReason::IpHeader),
    }
}

fn header_error(error: wire::Error) -> DropReason {
    match error {
        wire::Error::Checksum => DropReason::IpChecksum,
        wire::Error::Truncated | wire::Error::Malformed => DropReason::IpHeader,
    }
}

/// Whether a checksum that the device left to be finished lies behind the IP header and
/// within the packet, whose length may be less than that of the frame.
fn partial_fits(checksum: Checksum, header_len: usize, total_len: usize) -> bool {
    match checksum {
        Checksum::Partial { start, offset } => {
            usize::from(start) >= header_len
                && usize::from(start) + usize::from(offset) + 2 <= total_len
        }
        _ => true,
    }
}

fn input_v4<'f>(
    context: &mut Context<'_>,
    arrival: Arrival<'f>,
    data: &'f [u8],
    batch: &mut Batch<'f>,
) {
    let Arrival {
        iface,
        port,
        origin,
        checksum,
        gso,
        link_src,
        hooked,
    } = arrival;
    // Packets of the stack to itself were never on a wire.
    let header = match ipv4::Header::parse(data, !iface.is_loopback()) {
        Ok(header) => header,
        Err(error) => return context.dropped(header_error(error)),
    };
    if !valid_source_v4(header.src, iface.is_loopback()) || context.config.is_broadcast(header.src)
    {
        return context.dropped(DropReason::IpSource);
    }
    if header.source_route {
        return context.dropped(DropReason::SourceRoute);
    }
    if !partial_fits(checksum, header.header_len, header.total_len) {
        return context.dropped(DropReason::TransportHeader);
    }
    // A packet that was put together from fragments, or that a hook changed, has been
    // counted when it arrived.
    if hooked == 0 {
        context
            .inner
            .stats
            .ip
            .received
            .fetch_add(1, Ordering::Relaxed);
    }
    if !hooks_in(
        context,
        arrival,
        hook::Point::Prerouting,
        &data[..header.total_len],
    ) {
        return;
    }
    let Some(local) = classify(&context.config, iface, IpAddr::V4(header.dst)) else {
        return forward::forward(context, arrival, &data[..header.total_len]);
    };
    let packet = Packet {
        iface,
        port,
        src: IpAddr::V4(header.src),
        dst: IpAddr::V4(header.dst),
        protocol: header.protocol,
        tos: header.tos,
        hop_limit: header.ttl,
        data: &data[..header.total_len],
        offset: header.header_len,
        origin,
        checksum,
        gso,
        local,
        link_src,
        hooked,
    };
    if header.is_fragment() {
        let payload = packet.payload();
        // Every fragment but the last carries whole units of eight bytes (RFC 791, section 3.2).
        if header.more_fragments && !payload.len().is_multiple_of(8) {
            return context.dropped(DropReason::Reassembly);
        }
        let key = reassembly::Key {
            src: packet.src,
            dst: packet.dst,
            protocol: header.protocol,
            id: u32::from(header.id),
        };
        let fragment = reassembly::Fragment {
            offset: header.fragment_offset,
            more: header.more_fragments,
            head: &packet.data[..header.header_len],
            payload,
            named_at: 0,
            next: 0,
            packet: packet.data,
            arrived: (iface.id, port),
            answerable: header.fragment_offset == 0
                && icmp::answers(&packet, icmp::Problem::Reassembly),
        };
        return fragment_in(context, &packet, key, fragment);
    }
    deliver(context, &packet, batch);
}

/// Takes a fragment of a packet for the stack. When it is the last one that was missing, the
/// whole packet comes in.
fn fragment_in(
    context: &mut Context<'_>,
    packet: &Packet<'_>,
    key: reassembly::Key,
    fragment: reassembly::Fragment<'_>,
) {
    let inner = context.inner;
    inner
        .stats
        .ip
        .fragments_received
        .fetch_add(1, Ordering::Relaxed);
    if inner.memory.pressure() == Pressure::Full {
        return context.dropped(DropReason::MemoryLimit);
    }
    let (outcome, sooner) = {
        let mut waiting = inner
            .reassembly
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let outcome = waiting.add(&inner.memory, context.now, key, fragment);
        (outcome, inner.note_reassembly(waiting.next_deadline()))
    };
    // A fragment that the application sent to the stack itself arrives with no task
    // awake to see the new deadline.
    if sooner {
        inner.ring_alarm();
    }
    match outcome {
        reassembly::Outcome::Kept => {}
        reassembly::Outcome::Dropped(reason) => context.dropped(reason),
        reassembly::Outcome::Whole(whole) => {
            inner.stats.ip.reassembled.fetch_add(1, Ordering::Relaxed);
            // The packet in memory of its own, with checksums that nobody has checked: the
            // device checked those of the fragments at most.
            let bytes = Bytes::from(whole);
            let origin = Origin::Handed {
                bytes: &bytes,
                memory: bytes.len(),
            };
            // The hooks before the routing decision have seen its fragments.
            let arrival = Arrival {
                iface: packet.iface,
                port: packet.port,
                origin,
                checksum: Checksum::Unverified,
                gso: None,
                link_src: packet.link_src,
                hooked: 1,
            };
            let mut batch = Batch::new();
            input_packet(context, arrival, &bytes, &mut batch);
            batch.run(context);
        }
    }
}

/// Gives up the packets whose fragments did not all arrive by now, and tells their senders
/// (RFC 792; RFC 4443, section 3.3).
pub(crate) fn expire_fragments(context: &mut Context<'_>) {
    let inner = context.inner;
    if inner
        .reassembly_deadline()
        .is_none_or(|deadline| deadline > context.now)
    {
        return;
    }
    let mut expired = Vec::new();
    {
        let mut waiting = inner
            .reassembly
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let given_up = waiting.expire(&inner.memory, context.now, &mut expired);
        // What is left runs out later than what was given up: nobody is woken for it.
        inner.note_reassembly(waiting.next_deadline());
        for _ in 0..given_up {
            context.dropped(DropReason::Reassembly);
        }
    }
    for packet in expired {
        icmp::error_quoted(
            context,
            packet.src,
            packet.dst,
            packet.arrived.1,
            &packet.quote,
            icmp::Problem::Reassembly,
        );
    }
}

fn input_v6<'f>(
    context: &mut Context<'_>,
    arrival: Arrival<'f>,
    data: &'f [u8],
    batch: &mut Batch<'f>,
) {
    let Arrival {
        iface,
        port,
        origin,
        checksum,
        gso,
        link_src,
        hooked,
    } = arrival;
    let header = match ipv6::Header::parse(data) {
        Ok(header) => header,
        Err(error) => return context.dropped(header_error(error)),
    };
    if !valid_source_v6(header.src, iface.is_loopback()) {
        return context.dropped(DropReason::IpSource);
    }
    if !partial_fits(checksum, ipv6::HEADER_LEN, header.total_len()) {
        return context.dropped(DropReason::TransportHeader);
    }
    let data = &data[..header.total_len()];
    if hooked == 0 {
        context
            .inner
            .stats
            .ip
            .received
            .fetch_add(1, Ordering::Relaxed);
    }
    if !hooks_in(context, arrival, hook::Point::Prerouting, data) {
        return;
    }
    let Some(local) = classify(&context.config, iface, IpAddr::V6(header.dst)) else {
        return forward::forward(context, arrival, data);
    };
    let mut packet = Packet {
        iface,
        port,
        src: IpAddr::V6(header.src),
        dst: IpAddr::V6(header.dst),
        protocol: header.next_header,
        tos: header.traffic_class,
        hop_limit: header.hop_limit,
        data,
        offset: ipv6::HEADER_LEN,
        origin,
        checksum,
        gso,
        local,
        link_src,
        hooked,
    };
    let upper = match ipv6::walk(data, &header) {
        Ok(upper) => upper,
        Err(ipv6::Refused::Dropped) => return context.dropped(DropReason::ExtensionHeader),
        Err(ipv6::Refused::Problem {
            code,
            pointer,
            even_multicast,
        }) => {
            context.dropped(DropReason::ExtensionHeader);
            if even_multicast || !header.dst.is_multicast() {
                icmp::error(context, &packet, icmp::Problem::Parameter { code, pointer });
            }
            return;
        }
    };
    packet.protocol = upper.protocol;
    packet.offset = upper.offset;
    if let Some(fragment) = upper.fragment {
        let payload = packet.payload();
        let header_at = upper.offset - ipv6::FRAGMENT_LEN;
        // Every fragment but the last carries whole units of eight bytes; the sender of one
        // that does not is told that its length is wrong (RFC 8200, section 4.5).
        if fragment.more && !payload.len().is_multiple_of(8) {
            context.dropped(DropReason::Reassembly);
            return icmp::error(
                context,
                &packet,
                icmp::Problem::Parameter {
                    code: ipv6::PROBLEM_FIELD,
                    pointer: 4,
                },
            );
        }
        // So is the sender of one that would make the packet longer than a packet can be.
        if header_at - ipv6::HEADER_LEN + fragment.offset + payload.len() > 65_535 {
            context.dropped(DropReason::Reassembly);
            return icmp::error(
                context,
                &packet,
                icmp::Problem::Parameter {
                    code: ipv6::PROBLEM_FIELD,
                    pointer: header_at as u32 + 2,
                },
            );
        }
        let key = reassembly::Key {
            src: packet.src,
            dst: packet.dst,
            protocol: 0,
            id: fragment.id,
        };
        let fragment = reassembly::Fragment {
            offset: fragment.offset,
            more: fragment.more,
            head: &data[..header_at],
            payload,
            named_at: upper.fragment_named_at,
            next: fragment.next_header,
            packet: data,
            arrived: (iface.id, port),
            answerable: fragment.offset == 0 && icmp::answers(&packet, icmp::Problem::Reassembly),
        };
        return fragment_in(context, &packet, key, fragment);
    }
    deliver(context, &packet, batch);
}

/// Whether a packet to `dst` that arrived on `iface` is for the stack, and why.
fn classify(config: &Config, iface: &Iface, dst: IpAddr) -> Option<Local> {
    if config.local_interface(dst).is_some() {
        return Some(Local::Unicast);
    }
    match dst {
        IpAddr::V4(v4) if config.is_broadcast(v4) => return Some(Local::Broadcast),
        IpAddr::V4(v4) if v4 == wire::igmp::ALL_HOSTS => return Some(Local::Multicast),
        IpAddr::V6(v6) if v6 == wire::mld::ALL_NODES || iface.solicited(v6) => {
            return Some(Local::Multicast);
        }
        // An interface that advertises itself as a router listens where routers are asked.
        IpAddr::V6(v6) if v6 == wire::mld::ALL_ROUTERS && iface.advertise.is_some() => {
            return Some(Local::Multicast);
        }
        group if group.is_multicast() && iface.groups.contains(&group) => {
            return Some(Local::Multicast);
        }
        _ => {}
    }
    if iface.any_address && !dst.is_multicast() {
        Some(Local::Any)
    } else {
        None
    }
}

/// Hands a packet for the stack to what takes its protocol.
fn deliver<'f>(context: &mut Context<'_>, packet: &Packet<'f>, batch: &mut Batch<'f>) {
    if !context.config.hooks.is_empty() {
        let arrival = Arrival {
            iface: packet.iface,
            port: packet.port,
            origin: packet.origin,
            checksum: packet.checksum,
            gso: packet.gso,
            link_src: packet.link_src,
            hooked: packet.hooked,
        };
        if !hooks_in(context, arrival, hook::Point::Input, packet.data) {
            return;
        }
    }
    context
        .inner
        .stats
        .ip
        .delivered
        .fetch_add(1, Ordering::Relaxed);
    // Raw sockets get a copy of whatever arrives with their protocol.
    let taken = raw::input(context, packet);
    match (packet.protocol, packet.dst) {
        (protocol::TCP, _) => batch.push(context, packet),
        (protocol::UDP, _) => udp::input(context, packet),
        (protocol::ICMP, IpAddr::V4(_)) => icmp::input_v4(context, packet),
        (protocol::ICMPV6, IpAddr::V6(_)) => icmp::input_v6(context, packet),
        (protocol::IGMP, IpAddr::V4(_)) => link::group::igmp_input(context, packet),
        (protocol::NO_NEXT, IpAddr::V6(_)) => {}
        _ if taken => {}
        _ => {
            context.dropped(DropReason::Protocol);
            icmp::error(context, packet, icmp::Problem::Protocol);
        }
    }
}

/// Where a packet goes.
#[derive(Clone, Debug)]
pub(crate) struct Path {
    /// The interface it leaves through; the loopback interface when it goes to the stack
    /// itself.
    pub interface: Arc<Iface>,
    /// Whom it is handed to on the link: the destination or a router.
    pub next_hop: IpAddr,
    /// The address it comes from.
    pub src: IpAddr,
    /// What an Ethernet interface knows of the next hop, from the first packet that goes
    /// this way on: whoever keeps the path keeps the neighbor with it.
    pub neighbor: OnceLock<Arc<Neighbor>>,
}

impl Path {
    /// The way out through `interface` to `next_hop` on its link, from `src`.
    pub fn on(interface: Arc<Iface>, next_hop: IpAddr, src: IpAddr) -> Path {
        Path {
            interface,
            next_hop,
            src,
            neighbor: OnceLock::new(),
        }
    }

    /// The largest packet the interface carries along this path: for IPv6 what the routers on
    /// the link have advertised, where they have.
    pub fn mtu(&self) -> usize {
        match (self.src, self.interface.mtu6) {
            (IpAddr::V6(_), Some(mtu)) => mtu.min(self.interface.mtu),
            _ => self.interface.mtu,
        }
    }

    /// How many hops a packet on this path may travel when its sender names no number: for
    /// IPv6 what the routers on the link have advertised, where they have.
    pub fn hop_limit(&self) -> u8 {
        match (self.src, self.interface.hop_limit6) {
            (IpAddr::V6(_), Some(hops)) => hops,
            _ => 64,
        }
    }

    /// Looks up what an Ethernet interface knows of the next hop, for whoever keeps the path
    /// and sends along it again and again.
    pub fn attach(&self, now: Instant) {
        if self.neighbor.get().is_none()
            && let Some(link) = self.interface.state.link.as_ref()
            && link::neighbor::fixed(&self.interface, self.next_hop).is_none()
            && let Some(neighbor) = link.neighbors.entry(self.next_hop, now)
        {
            let _ = self.neighbor.set(neighbor);
        }
    }

    /// Notes that the next hop is reachable: something it passed on has been answered.
    pub fn confirm(&self, now: Instant) {
        if let Some(neighbor) = self.neighbor.get() {
            neighbor.confirm(now);
        }
    }
}

/// How many leading bits two addresses of one family share.
fn common_bits(a: IpAddr, b: IpAddr) -> u32 {
    (crate::address::bits(a) ^ crate::address::bits(b)).leading_zeros()
}

fn scope(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(addr) => scope_v4(addr),
        IpAddr::V6(addr) => scope_v6(addr),
    }
}

/// The address of `iface`, or failing that of any interface, that packets to `dst` come from
/// (RFC 6724, section 5): the destination itself if it is one of them, then one of the
/// smallest scope that reaches the destination, then one that is still used for new
/// connections, then one that is made to change after a while, then the one that shares the
/// most leading bits with the destination.
pub(crate) fn select_source(config: &Config, iface: &Iface, dst: IpAddr) -> Option<IpAddr> {
    let wanted = scope(dst);
    let rank = |iface: &Iface, addr: IpAddr| {
        let own = scope(addr);
        // Scopes that reach the destination come first, the smallest of them first of all;
        // then those that fall short, the largest first.
        let reach = if own >= wanted {
            (1, u8::MAX - own)
        } else {
            (0, own)
        };
        (
            addr == dst,
            reach,
            !iface.deprecated.contains(&addr),
            iface.temporary.contains(&addr),
            common_bits(addr, dst),
        )
    };
    let of = |iface: &Iface| {
        iface
            .addresses
            .iter()
            .map(|prefix| prefix.addr())
            .filter(|addr| addr.is_ipv4() == dst.is_ipv4())
            .map(|addr| (rank(iface, addr), addr))
            .max_by_key(|(rank, _)| *rank)
    };
    let best = of(iface).or_else(|| {
        config
            .interfaces
            .iter()
            .flatten()
            .filter(|other| !other.is_loopback())
            .filter_map(|other| of(other))
            .max_by_key(|(rank, _)| *rank)
    });
    best.map(|(_, addr)| addr)
}

/// Finds the way to `dst`: from `src` when the sender has an address already, out through the
/// interface `via` when the sender insists on one.
pub(crate) fn route(
    config: &Config,
    dst: IpAddr,
    src: Option<IpAddr>,
    via: Option<u32>,
) -> Result<Path> {
    if config.local_interface(dst).is_some() {
        return Ok(Path::on(config.loopback().clone(), dst, src.unwrap_or(dst)));
    }
    let (interface, next_hop) = match via {
        Some(id) => (config.interface(id).ok_or(Error::NetworkUnreachable)?, dst),
        None => {
            let hop = config.routes.lookup(dst).ok_or(Error::NetworkUnreachable)?;
            (
                config
                    .interface(hop.interface)
                    .ok_or(Error::NetworkUnreachable)?,
                hop.gateway.unwrap_or(dst),
            )
        }
    };
    let src = match src {
        Some(src) => src,
        None => select_source(config, interface, dst).ok_or(Error::AddressNotAvailable)?,
    };
    Ok(Path::on(interface.clone(), next_hop, src))
}

/// A transport payload to send.
pub(crate) struct Egress {
    pub dst: IpAddr,
    pub protocol: u8,
    pub tos: u8,
    /// How many hops the packet may travel; where the sender names no number, as many as
    /// packets on its path are given.
    pub hop_limit: Option<u8>,
    /// Whether routers on the way may cut an IPv4 packet into fragments.
    pub dont_fragment: bool,
    /// Whether the stack cuts the payload into fragments when it is longer than the path
    /// takes.
    pub may_fragment: bool,
    /// The largest packet the path is known to take, if that is less than the interface
    /// takes; zero if nothing is known.
    pub mtu: usize,
    /// The label of the flow, for IPv6.
    pub flow_label: u32,
    /// The transport header, and for small messages what follows it.
    pub header: SmallVec<[u8; 64]>,
    /// The payload behind the header.
    pub body: SmallVec<[Bytes; 2]>,
    /// How far the transport checksum is done; a partial one counts from the start of
    /// `header`.
    pub checksum: Checksum,
    /// Set for a segment that the device is to cut; its header length is filled in here.
    pub gso: Option<Gso>,
    /// The port of the interface the packet leaves through.
    pub port: usize,
    /// Whether the memory of `body` is counted by whoever sends it. The body of a packet that
    /// nobody counts is counted while it waits in the output queue.
    pub counted: bool,
    /// The connection the packet belongs to, if it counts what it has waiting in the output
    /// queues.
    pub owner: Option<Owner>,
    /// The hardware address the frame goes to on an Ethernet interface, where the sender
    /// knows it: nobody is asked for it.
    pub link_dst: Option<ethernet::Address>,
    /// Whether an IPv4 packet carries the option that has routers on its way look into it
    /// (RFC 2113). Such a packet is small and never cut into fragments.
    pub router_alert: bool,
}

impl Egress {
    /// A payload of `protocol` for `dst` with nothing in it yet, to leave through the first
    /// port of its interface.
    pub fn new(dst: IpAddr, protocol: u8) -> Egress {
        Egress {
            dst,
            protocol,
            tos: 0,
            hop_limit: None,
            dont_fragment: false,
            may_fragment: false,
            mtu: 0,
            flow_label: 0,
            header: SmallVec::new(),
            body: SmallVec::new(),
            checksum: Checksum::Valid,
            gso: None,
            port: 0,
            counted: false,
            owner: None,
            link_dst: None,
            router_alert: false,
        }
    }

    fn body_len(&self) -> usize {
        self.body.iter().map(Bytes::len).sum()
    }
}

/// Writes the IP header of a payload of `payload_len` bytes on `path` into `out`.
fn emit_header(inner: &Inner, path: &Path, egress: &Egress, payload_len: usize, out: &mut [u8]) {
    match (path.src, egress.dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let mut header = ipv4::Header::new(src, dst, egress.protocol, payload_len);
            header.tos = egress.tos;
            header.ttl = egress.hop_limit.unwrap_or_else(|| path.hop_limit());
            header.dont_fragment = egress.dont_fragment;
            // A packet that is never fragmented needs no identification (RFC 6864).
            header.id = if egress.dont_fragment {
                0
            } else {
                inner.fragment_id(path.src, egress.dst) as u16
            };
            if egress.router_alert {
                header.header_len += ipv4::ROUTER_ALERT.len();
                header.total_len += ipv4::ROUTER_ALERT.len();
                header.emit(&ipv4::ROUTER_ALERT, out);
            } else {
                header.emit(&[], out);
            }
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let mut header = ipv6::Header::new(src, dst, egress.protocol, payload_len);
            header.traffic_class = egress.tos;
            header.hop_limit = egress.hop_limit.unwrap_or_else(|| path.hop_limit());
            header.flow_label = egress.flow_label;
            header.emit(out);
        }
        _ => unreachable!("a path has addresses of one family"),
    }
}

fn header_len(dst: IpAddr) -> usize {
    if dst.is_ipv4() {
        ipv4::HEADER_LEN
    } else {
        ipv6::HEADER_LEN
    }
}

/// Finishes a partial checksum of a packet in pieces: `start` and `offset` count from the
/// start of `head`.
fn complete_checksum(head: &mut [u8], body: &[Bytes], start: usize, offset: usize) {
    let mut sum = Sum::ZERO.bytes(&head[start..]);
    for piece in body {
        sum = sum.bytes(piece);
    }
    let at = start + offset;
    head[at..at + 2].copy_from_slice(&sum.checksum().to_be_bytes());
}

/// Shows a packet the stack is about to send to the hooks. Returns nothing for a packet that
/// a hook dropped or took, and the path with another source address where a hook changed
/// that. What a hook changed otherwise is in `egress`.
fn hooks_out(context: &mut Context<'_>, path: &Path, egress: &mut Egress) -> Option<Option<Path>> {
    let ip_len = header_len(egress.dst)
        + if egress.router_alert && egress.dst.is_ipv4() {
            ipv4::ROUTER_ALERT.len()
        } else {
            0
        };
    let total = ip_len + egress.header.len() + egress.body_len();
    let mut head: SmallVec<[u8; 128]> = SmallVec::from_elem(0, ip_len);
    emit_header(
        context.inner,
        path,
        egress,
        egress.header.len() + egress.body_len(),
        &mut head,
    );
    head.extend_from_slice(&egress.header);
    // Where the transport header starts and what it is: behind the extension headers that
    // an IPv6 packet carries in front of it, as one of MLD does.
    let (transport, protocol) = match (path.src, egress.dst) {
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let held = ipv6::Header::new(src, dst, egress.protocol, head.len() - ipv6::HEADER_LEN);
            ipv6::walk(&head, &held).map_or((ip_len, egress.protocol), |upper| {
                (upper.offset, upper.protocol)
            })
        }
        _ => (ip_len, egress.protocol),
    };
    // The hooks see the ports and the checksum of the transport header, which a raw socket
    // has at the start of its payload.
    let needed = match protocol {
        protocol::TCP => wire::tcp::HEADER_LEN,
        protocol::UDP => wire::udp::HEADER_LEN,
        _ => 4,
    };
    let mut rest = egress.body.clone();
    while head.len() < (transport + needed).min(total) {
        let piece = &mut rest[0];
        let moved = ((transport + needed).min(total) - head.len()).min(piece.len());
        head.extend_from_slice(&piece[..moved]);
        piece.advance(moved);
        if piece.is_empty() {
            rest.remove(0);
        }
    }
    let pieces: SmallVec<[&[u8]; 4]> = rest.iter().map(|piece| &piece[..]).collect();
    let points = [hook::Point::Output, hook::Point::Postrouting];
    let (goes, changed) = forward::run(
        context,
        &points,
        &mut head,
        &pieces,
        (transport, protocol, true),
        egress.checksum,
        None,
        Some(path.interface.id),
    );
    drop(pieces);
    if !goes {
        return None;
    }
    if !changed {
        return Some(None);
    }
    egress.body = rest;
    // What the hooks wrote into the headers is what goes out.
    let (src, dst, tos, hops): (IpAddr, IpAddr, u8, u8) = if head[0] >> 4 == 6 {
        let address = |at: usize| {
            IpAddr::from(<[u8; 16]>::try_from(&head[at..at + 16]).expect("sixteen bytes"))
        };
        (
            address(8),
            address(24),
            (head[0] << 4) | (head[1] >> 4),
            head[7],
        )
    } else {
        let address =
            |at: usize| IpAddr::from(<[u8; 4]>::try_from(&head[at..at + 4]).expect("four bytes"));
        (address(12), address(16), head[1], head[8])
    };
    egress.dst = dst;
    egress.tos = tos;
    egress.hop_limit = Some(hops);
    egress.header = SmallVec::from_slice(&head[ip_len..]);
    Some(Some(Path {
        src,
        ..path.clone()
    }))
}

/// Sends a transport payload on its way along `path`.
pub(crate) fn send(context: &mut Context<'_>, path: &Path, mut egress: Egress) -> Result<()> {
    // An IPv4 header that has routers look into the packet carries an option for that.
    let ip_len = header_len(egress.dst)
        + if egress.router_alert && egress.dst.is_ipv4() {
            ipv4::ROUTER_ALERT.len()
        } else {
            0
        };
    let (transport_len, body_len) = (egress.header.len(), egress.body_len());
    // The length of an IPv4 packet counts its header; that of an IPv6 packet what follows
    // the fixed header.
    let length = transport_len + body_len + if egress.dst.is_ipv4() { ip_len } else { 0 };
    if length > 65_535 {
        return Err(Error::MessageTooLong);
    }
    // The hooks see the packet first; where one has changed its source, the packet goes
    // the same way from that address.
    let rewritten;
    let path = if context.config.hooks.is_empty() {
        path
    } else {
        match hooks_out(context, path, &mut egress) {
            None => return Ok(()),
            Some(None) => path,
            Some(Some(other)) => {
                rewritten = other;
                &rewritten
            }
        }
    };
    context.inner.stats.ip.sent.fetch_add(1, Ordering::Relaxed);
    let iface = &path.interface;
    let total = ip_len + transport_len + body_len;
    if iface.is_loopback() {
        // The packet in one piece, in memory of exactly its size: whoever keeps its payload
        // is counted for what it holds and no more.
        let mut packet = Vec::with_capacity(total);
        packet.resize(ip_len, 0);
        emit_header(
            context.inner,
            path,
            &egress,
            transport_len + body_len,
            &mut packet,
        );
        packet.extend_from_slice(&egress.header);
        for piece in &egress.body {
            packet.extend_from_slice(piece);
        }
        let (bytes, memory) = (Bytes::from(packet), total);
        let checksum = match egress.checksum {
            Checksum::Partial { start, offset } => Checksum::Partial {
                start: start + ip_len as u16,
                offset,
            },
            other => other,
        };
        let gso = egress.gso.map(|gso| Gso {
            header_len: (ip_len + transport_len) as u16,
            ..gso
        });
        context.looped.push_back(Looped {
            bytes,
            memory,
            checksum,
            gso,
        });
        return Ok(());
    }
    let limit = if egress.mtu == 0 {
        path.mtu()
    } else {
        egress.mtu.min(path.mtu())
    };
    if egress.gso.is_none() && total > limit {
        if !egress.may_fragment {
            context.dropped(DropReason::TooBig);
            return Err(Error::MessageTooLong);
        }
        return send_fragments(context, path, egress, limit);
    }
    let link = iface.link_len();
    let mut head: SmallVec<[u8; 128]> = SmallVec::from_elem(0, link + ip_len);
    emit_header(
        context.inner,
        path,
        &egress,
        transport_len + body_len,
        &mut head[link..],
    );
    head.extend_from_slice(&egress.header);
    let transport = link + ip_len;
    let checksum = match egress.checksum {
        Checksum::Partial { start, offset } if iface.offload.checksum => Checksum::Partial {
            start: start + transport as u16,
            offset,
        },
        Checksum::Partial { start, offset } => {
            complete_checksum(
                &mut head,
                &egress.body,
                transport + usize::from(start),
                usize::from(offset),
            );
            Checksum::Valid
        }
        other => other,
    };
    let gso = egress.gso.map(|gso| Gso {
        header_len: (transport + transport_len) as u16,
        ..gso
    });
    let packet = Queued {
        head,
        body: std::mem::take(&mut egress.body),
        checksum,
        gso,
        charge: 0,
        owner: egress.owner.take(),
    };
    enqueue(
        context,
        path,
        egress.port,
        egress.counted,
        Sender::Stack,
        egress.link_dst,
        packet,
    );
    Ok(())
}

/// Sends a packet with its IP header on its way along `path`: into the output queue of the
/// port, or on an Ethernet interface to the link layer, which puts the hardware addresses in
/// front and may have to ask for that of the next hop first.
fn enqueue(
    context: &mut Context<'_>,
    path: &Path,
    port: usize,
    counted: bool,
    sender: Sender,
    link_dst: Option<ethernet::Address>,
    packet: Queued,
) {
    if path.interface.link_address().is_some() {
        return link::neighbor::transmit(context, path, port, counted, sender, link_dst, packet);
    }
    push(context, &path.interface, port, counted, packet);
}

/// Puts a packet into the output queue of a port of `iface`. `counted` says whether whoever
/// sends the packet counts the memory of its body.
pub(crate) fn push(
    context: &mut Context<'_>,
    iface: &Iface,
    port: usize,
    counted: bool,
    mut packet: Queued,
) {
    let port = &iface.state.ports[port % iface.state.ports.len()];
    let lane = crate::port::lane(&packet.head[iface.link_len()..], &packet.body);
    // What nobody holds back at its source is held back here: the packets that the stack
    // answers with, whether their memory is counted by whoever sends them or not.
    if packet.owner.is_none() && port.len() >= QUEUE_LIMIT {
        return context.dropped(DropReason::QueueFull);
    }
    let len = packet.len();
    packet.charge = if counted { packet.head.len() } else { len } as u32;
    if context.inner.memory.would_exceed(u64::from(packet.charge)) {
        return context.dropped(DropReason::MemoryLimit);
    }
    context.inner.memory.charge(u64::from(packet.charge));
    if let Some(owner) = &packet.owner {
        owner.queued(len as u64);
    }
    match port.push(lane, packet) {
        Ok(Some(waker)) => context.wakers.push(waker),
        Ok(None) => {}
        // The interface was removed after the path through it was found.
        Err(packet) => {
            context.inner.memory.release(u64::from(packet.charge));
            if let Some(owner) = &packet.owner {
                owner.unqueued(len as u64);
            }
            context.dropped(DropReason::InterfaceRemoved);
        }
    }
}

/// Sends a transport payload that is longer than the path takes in fragments of `limit`
/// bytes at most (RFC 791, section 3.2; RFC 8200, section 4.5).
fn send_fragments(
    context: &mut Context<'_>,
    path: &Path,
    mut egress: Egress,
    limit: usize,
) -> Result<()> {
    let iface = &path.interface;
    let v6 = egress.dst.is_ipv6();
    let headers = header_len(egress.dst) + if v6 { ipv6::FRAGMENT_LEN } else { 0 };
    // Every fragment but the last carries whole units of eight bytes.
    let room = limit.saturating_sub(headers) & !7;
    if room == 0 {
        context.dropped(DropReason::TooBig);
        return Err(Error::MessageTooLong);
    }
    // The checksum covers the whole payload: it is finished before the payload is cut.
    if let Checksum::Partial { start, offset } = egress.checksum {
        complete_checksum(
            &mut egress.header,
            &egress.body,
            usize::from(start),
            usize::from(offset),
        );
    }
    let transport_len = egress.header.len();
    let total = transport_len + egress.body_len();
    let id = context.inner.fragment_id(path.src, egress.dst);
    let link = iface.link_len();
    // Where the next fragment starts: in the whole payload, and in the pieces of the body.
    let (mut at, mut piece, mut within) = (0, 0, 0);
    while at < total {
        let len = room.min(total - at);
        let more = at + len < total;
        let mut head: SmallVec<[u8; 128]> = SmallVec::from_elem(0, link + headers);
        match (path.src, egress.dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let mut header = ipv4::Header::new(src, dst, egress.protocol, len);
                header.tos = egress.tos;
                header.ttl = egress.hop_limit.unwrap_or_else(|| path.hop_limit());
                header.id = id as u16;
                header.more_fragments = more;
                header.fragment_offset = at;
                header.emit(&[], &mut head[link..]);
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let mut header =
                    ipv6::Header::new(src, dst, protocol::FRAGMENT, ipv6::FRAGMENT_LEN + len);
                header.traffic_class = egress.tos;
                header.hop_limit = egress.hop_limit.unwrap_or_else(|| path.hop_limit());
                header.flow_label = egress.flow_label;
                header.emit(&mut head[link..]);
                ipv6::Fragment {
                    next_header: egress.protocol,
                    offset: at,
                    more,
                    id,
                }
                .emit(&mut head[link + ipv6::HEADER_LEN..]);
            }
            _ => unreachable!("a path has addresses of one family"),
        }
        let mut left = len;
        if at < transport_len {
            let part = left.min(transport_len - at);
            head.extend_from_slice(&egress.header[at..at + part]);
            left -= part;
        }
        let mut body: SmallVec<[Bytes; 2]> = SmallVec::new();
        while left > 0 {
            let bytes = &egress.body[piece];
            let part = left.min(bytes.len() - within);
            if part > 0 {
                body.push(bytes.slice(within..within + part));
            }
            within += part;
            left -= part;
            if within == bytes.len() {
                piece += 1;
                within = 0;
            }
        }
        let packet = Queued {
            head,
            body,
            checksum: Checksum::Valid,
            gso: None,
            charge: 0,
            owner: egress.owner.clone(),
        };
        context
            .inner
            .stats
            .ip
            .fragments_sent
            .fetch_add(1, Ordering::Relaxed);
        enqueue(
            context,
            path,
            egress.port,
            egress.counted,
            Sender::Stack,
            egress.link_dst,
            packet,
        );
        at += len;
    }
    Ok(())
}

/// Sends a packet that came with its IP header, `header_len` bytes long, along `path`. The
/// checksum of an IPv4 header is written; nothing else is changed.
pub(crate) fn send_whole(
    context: &mut Context<'_>,
    path: &Path,
    packet: Bytes,
    header_len: usize,
    owner: Owner,
) -> Result<()> {
    let iface = &path.interface;
    // The checksum of an IPv4 header is the stack's to write, before the hooks see the
    // header and change it along with what they change.
    let checksummed = |header: &mut [u8]| {
        header[10..12].copy_from_slice(&[0, 0]);
        let checksum = Sum::ZERO.bytes(header).checksum();
        header[10..12].copy_from_slice(&checksum.to_be_bytes());
    };
    let v4 = packet[0] >> 4 == 4;
    let mut packet = packet;
    let hooked = !context.config.hooks.is_empty();
    if v4 && (hooked || iface.is_loopback()) {
        let mut whole = packet.to_vec();
        checksummed(&mut whole[..header_len]);
        packet = Bytes::from(whole);
    }
    // The hooks see what a socket of the stack sends, and may change its headers.
    if hooked && let Some(layout) = hook::layout(&packet) {
        let cut = hook::head_len(layout.0, packet.len());
        let mut head: SmallVec<[u8; 128]> = SmallVec::from_slice(&packet[..cut]);
        let rest = [&packet[cut..]];
        let points = [hook::Point::Output, hook::Point::Postrouting];
        let (goes, changed) = forward::run(
            context,
            &points,
            &mut head,
            &rest,
            layout,
            Checksum::Valid,
            None,
            Some(iface.id),
        );
        if !goes {
            return Ok(());
        }
        if changed {
            packet = Bytes::from([&head[..], &packet[cut..]].concat());
        }
    }
    if iface.is_loopback() {
        let memory = packet.len();
        context.looped.push_back(Looped {
            bytes: packet,
            memory,
            checksum: Checksum::Unverified,
            gso: None,
        });
        return Ok(());
    }
    if packet.len() > path.mtu() {
        context.dropped(DropReason::TooBig);
        return Err(Error::MessageTooLong);
    }
    let link = iface.link_len();
    let mut head: SmallVec<[u8; 128]> = SmallVec::from_elem(0, link);
    head.extend_from_slice(&packet[..header_len]);
    if v4 {
        checksummed(&mut head[link..]);
    }
    let body = SmallVec::from_iter([packet.slice(header_len..)]);
    let queued = Queued {
        head,
        body,
        checksum: Checksum::Valid,
        gso: None,
        charge: 0,
        owner: Some(owner),
    };
    context.inner.stats.ip.sent.fetch_add(1, Ordering::Relaxed);
    enqueue(context, path, 0, false, Sender::Stack, None, queued);
    Ok(())
}

/// Routes a transport payload from `src`, or from the address its route gives it, and sends it.
pub(crate) fn output(context: &mut Context<'_>, src: Option<IpAddr>, egress: Egress) -> Result<()> {
    let config = context.config.clone();
    let path = route(&config, egress.dst, src, None)?;
    send(context, &path, egress)
}
