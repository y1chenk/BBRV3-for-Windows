//! Neighbors: which hardware address the hosts on a link have. ARP (RFC 826) and neighbor
//! discovery (RFC 4861) find them out, and share what is kept about each and how it ages.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use hashbrown::HashMap;
use smallvec::SmallVec;
use xtun_wire::Checksum;

use super::{Event, schedule};
use crate::ip::icmp;
use crate::ip::{self, Context, Egress, Packet};
use crate::port::Queued;
use crate::random::Key;
use crate::stack::Iface;
use crate::stats::DropReason;
use crate::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use crate::sync::{Mutex, MutexGuard, RwLock};
use crate::time::Instant;
use crate::wire::ethernet::{self, Address, ethertype};
use crate::wire::{arp, ndp, protocol};

/// How many neighbors an interface remembers.
const LIMIT: usize = 4096;
/// How many packets wait for the address of one neighbor.
const PARKED: usize = 16;
/// How often a neighbor is asked before it is given up.
const SOLICITS: u8 = 3;
/// How long an answer is waited for (RFC 4861, section 10: RETRANS_TIMER).
const RETRANS: Duration = Duration::from_secs(1);
/// How long a neighbor counts as reachable after it has shown that it is (RFC 4861, section
/// 10: REACHABLE_TIME).
pub(crate) const REACHABLE: Duration = Duration::from_secs(30);
/// How long a neighbor that has not shown itself for a while is given to do so before it is
/// asked (RFC 4861, section 10: DELAY_FIRST_PROBE_TIME).
const DELAY: Duration = Duration::from_secs(5);

/// The bit above a hardware address that says the address is known.
const KNOWN: u64 = 1 << 48;

/// What an entry is doing about its neighbor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Nothing: the address is known, or nobody has asked for it.
    Idle,
    /// It asks everyone on the link for the address.
    Incomplete,
    /// The address has not been confirmed for a while and is in use: something that is sent
    /// there may confirm it before the neighbor is asked.
    Delay,
    /// It asks the neighbor itself whether it is still there.
    Probe,
}

/// Whose packet is on its way out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sender {
    /// A connection or socket of the stack.
    Stack,
    /// Another host, whose packet the stack passes on; `told` says whether that host may be
    /// sent an error about the packet.
    Other { told: bool },
}

/// A packet that waits for the address of its neighbor.
struct Parked {
    packet: Queued,
    port: usize,
    counted: bool,
    sender: Sender,
    /// The memory counted for it while it waits.
    charge: usize,
}

struct State {
    phase: Phase,
    /// How often the neighbor was asked in this phase.
    solicits: u8,
    /// When the entry has something to do next.
    due: Option<Instant>,
    parked: VecDeque<Parked>,
    /// Whether the neighbor says it is a router (RFC 4861, section 7.2.5).
    router: bool,
}

/// What an interface knows about one neighbor.
pub(crate) struct Neighbor {
    pub addr: IpAddr,
    /// The hardware address, with [`KNOWN`] set once there is one.
    link: AtomicU64,
    /// When the neighbor last showed that it is reachable, in nanoseconds and one more; zero
    /// while it never has.
    confirmed: AtomicU64,
    /// When a packet was last sent to it, in nanoseconds.
    used: AtomicU64,
    /// Set when the entry has been taken out of the cache: whoever still holds it looks the
    /// neighbor up again.
    gone: AtomicBool,
    state: Mutex<State>,
}

impl std::fmt::Debug for Neighbor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Neighbor")
            .field("addr", &self.addr)
            .field("link", &self.link())
            .finish()
    }
}

fn pack(address: Address) -> u64 {
    let mut bytes = [0u8; 8];
    bytes[2..].copy_from_slice(&address.0);
    u64::from_be_bytes(bytes) | KNOWN
}

impl Neighbor {
    fn new(addr: IpAddr, now: Instant) -> Neighbor {
        Neighbor {
            addr,
            link: AtomicU64::new(0),
            confirmed: AtomicU64::new(0),
            used: AtomicU64::new(now.as_nanos()),
            gone: AtomicBool::new(false),
            state: Mutex::new(State {
                phase: Phase::Idle,
                solicits: 0,
                due: None,
                parked: VecDeque::new(),
                router: false,
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The hardware address of the neighbor, if it is known.
    pub fn link(&self) -> Option<Address> {
        let packed = self.link.load(Ordering::Acquire);
        (packed & KNOWN != 0).then(|| {
            let bytes = packed.to_be_bytes();
            Address([bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]])
        })
    }

    /// Whether the neighbor has shown within the last [`REACHABLE`] that it is reachable.
    fn fresh(&self, now: Instant) -> bool {
        match self.confirmed.load(Ordering::Acquire) {
            0 => false,
            nanos => now.as_nanos().saturating_sub(nanos - 1) < REACHABLE.as_nanos() as u64,
        }
    }

    /// Notes that the neighbor is reachable at `now`: it has answered, or a connection has
    /// made progress through it (RFC 4861, section 7.3.1).
    pub fn confirm(&self, now: Instant) {
        self.confirmed.store(now.as_nanos() + 1, Ordering::Release);
    }

    /// Whether the entry is no longer the one its interface keeps for the neighbor.
    pub fn is_gone(&self) -> bool {
        self.gone.load(Ordering::Acquire)
    }
}

/// The neighbors of an interface, until when there is no room for more of them, and whether
/// the interface was removed.
struct Entries {
    neighbors: HashMap<IpAddr, Arc<Neighbor>, Key>,
    full_until: Instant,
    removed: bool,
}

/// The neighbors of an interface.
pub(crate) struct Cache {
    entries: RwLock<Entries>,
}

impl Cache {
    pub fn new(key: Key) -> Cache {
        Cache {
            entries: RwLock::new(Entries {
                neighbors: HashMap::with_hasher(key),
                full_until: Instant::ZERO,
                removed: false,
            }),
        }
    }

    /// The entry of a neighbor, if there is one.
    pub fn get(&self, addr: IpAddr) -> Option<Arc<Neighbor>> {
        self.entries
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .neighbors
            .get(&addr)
            .cloned()
    }

    /// The entry of a neighbor; a new one if there was none. At the limit, an eighth of the
    /// entries that have nothing waiting make room, those used least lately: what it takes
    /// to find them is spread over the entries that come after. Where every entry has packets
    /// waiting for its neighbor to answer, as when the hosts of a large prefix are tried one
    /// after another, no entry is made for a while (RFC 6583, section 7.1). The cache of a
    /// removed interface makes none.
    pub fn entry(&self, addr: IpAddr, now: Instant) -> Option<Arc<Neighbor>> {
        if let Some(neighbor) = self.get(addr) {
            return Some(neighbor);
        }
        let mut entries = self.entries.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(neighbor) = entries.neighbors.get(&addr) {
            return Some(neighbor.clone());
        }
        if entries.removed {
            return None;
        }
        if entries.neighbors.len() >= LIMIT {
            if entries.full_until > now {
                return None;
            }
            let mut idle: Vec<(u64, IpAddr)> = entries
                .neighbors
                .values()
                .filter(|neighbor| neighbor.state().parked.is_empty())
                .map(|neighbor| (neighbor.used.load(Ordering::Relaxed), neighbor.addr))
                .collect();
            if idle.is_empty() {
                entries.full_until = now + RETRANS;
                return None;
            }
            let count = idle.len().min(LIMIT / 8);
            if count < idle.len() {
                idle.select_nth_unstable(count);
            }
            for (_, oldest) in &idle[..count] {
                if let Some(removed) = entries.neighbors.remove(oldest) {
                    removed.gone.store(true, Ordering::Release);
                }
            }
        }
        let neighbor = Arc::new(Neighbor::new(addr, now));
        entries.neighbors.insert(addr, neighbor.clone());
        Some(neighbor)
    }

    /// Takes the entry of a neighbor that never answered out: it holds nothing worth the
    /// room.
    fn remove(&self, neighbor: &Arc<Neighbor>) {
        let mut entries = self.entries.write().unwrap_or_else(PoisonError::into_inner);
        if entries
            .neighbors
            .get(&neighbor.addr)
            .is_some_and(|known| Arc::ptr_eq(known, neighbor))
        {
            entries.neighbors.remove(&neighbor.addr);
            neighbor.gone.store(true, Ordering::Release);
        }
    }

    /// How many neighbors are remembered.
    pub fn len(&self) -> usize {
        self.entries
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .neighbors
            .len()
    }

    /// Whether the interface was removed.
    fn is_removed(&self) -> bool {
        self.entries
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .removed
    }

    /// Takes every entry out, for an interface that is removed, and makes no more of them.
    fn clear(&self) -> Vec<Arc<Neighbor>> {
        let mut entries = self.entries.write().unwrap_or_else(PoisonError::into_inner);
        entries.removed = true;
        entries
            .neighbors
            .drain()
            .map(|(_, neighbor)| neighbor)
            .collect()
    }
}

/// Forgets the neighbors of an interface that is removed: what waits for them is dropped.
pub(crate) fn remove(context: &mut Context<'_>, link: &super::Link) {
    for neighbor in link.neighbors.clear() {
        let mut state = neighbor.state();
        // Under the lock that a packet parks under: whoever still holds the entry finds it
        // gone, and parks nothing more.
        neighbor.gone.store(true, Ordering::Release);
        let parked = std::mem::take(&mut state.parked);
        drop(state);
        for waiting in parked {
            context.inner.memory.release(waiting.charge as u64);
            context.dropped(DropReason::InterfaceRemoved);
        }
    }
}

/// Where a frame for the IP address `next_hop` goes without asking anyone: everyone, or the
/// group that the address names.
pub(crate) fn fixed(iface: &Iface, next_hop: IpAddr) -> Option<Address> {
    match next_hop {
        IpAddr::V4(addr)
            if addr.is_broadcast()
                || iface
                    .addresses
                    .iter()
                    .any(|prefix| prefix.broadcast() == Some(addr)) =>
        {
            Some(Address::BROADCAST)
        }
        IpAddr::V4(addr) if addr.is_multicast() => Some(Address::of_ipv4_group(addr)),
        IpAddr::V6(addr) if addr.is_multicast() => Some(Address::of_ipv6_group(addr)),
        _ => None,
    }
}

/// Writes the Ethernet header of a packet whose head has room for it, and hands the packet to
/// the port.
fn frame(
    context: &mut Context<'_>,
    iface: &Iface,
    port: usize,
    counted: bool,
    dst: Address,
    mut packet: Queued,
) {
    let src = iface
        .link_address()
        .expect("an Ethernet interface has a hardware address");
    let kind = if packet.head[ethernet::HEADER_LEN] >> 4 == 4 {
        ethertype::IPV4
    } else {
        ethertype::IPV6
    };
    ethernet::Header {
        dst,
        src,
        ethertype: kind,
    }
    .emit(&mut packet.head);
    ip::push(context, iface, port, counted, packet);
}

/// Sends an IP packet to its next hop on an Ethernet interface: at once if the hardware
/// address of the next hop is known or `link_dst` names one, and once the neighbor has
/// answered otherwise.
pub(crate) fn transmit(
    context: &mut Context<'_>,
    path: &ip::Path,
    port: usize,
    counted: bool,
    sender: Sender,
    link_dst: Option<Address>,
    packet: Queued,
) {
    let iface = &path.interface;
    if let Some(dst) = link_dst.or_else(|| fixed(iface, path.next_hop)) {
        return frame(context, iface, port, counted, dst, packet);
    }
    let link = iface
        .state
        .link
        .as_ref()
        .expect("an Ethernet interface has a link");
    let now = context.now;
    // The entry that whoever sends keeps with its path, unless the interface has let it go.
    let fresh;
    let neighbor = match path.neighbor.get() {
        Some(neighbor) if !neighbor.is_gone() => neighbor,
        kept => {
            let Some(found) = link.neighbors.entry(path.next_hop, now) else {
                // No room to remember another neighbor, or the interface was removed after
                // the path through it was found.
                return context.dropped(if link.neighbors.is_removed() {
                    DropReason::InterfaceRemoved
                } else {
                    DropReason::Neighbor
                });
            };
            if kept.is_none() {
                let _ = path.neighbor.set(found.clone());
            }
            fresh = found;
            &fresh
        }
    };
    neighbor.used.store(now.as_nanos(), Ordering::Relaxed);
    if let Some(dst) = neighbor.link() {
        if !neighbor.fresh(now) {
            // It has not shown itself for a while: it is asked, unless something shows
            // within a few seconds that it is still there.
            let mut state = neighbor.state();
            if state.phase == Phase::Idle {
                state.phase = Phase::Delay;
                state.due = Some(now + DELAY);
                schedule(
                    context.inner,
                    now + DELAY,
                    Event::Neighbor {
                        iface: iface.id,
                        addr: neighbor.addr,
                    },
                );
            }
        }
        return frame(context, iface, port, counted, dst, packet);
    }
    // The packet waits; the first one that does makes the interface ask.
    let charge = packet.len();
    let mut state = neighbor.state();
    // An entry that was taken out after it was found here has nobody to send what waits
    // for it.
    if neighbor.is_gone() {
        drop(state);
        return context.dropped(if link.neighbors.is_removed() {
            DropReason::InterfaceRemoved
        } else {
            DropReason::Neighbor
        });
    }
    if state.parked.len() >= PARKED
        && let Some(oldest) = state.parked.pop_front()
    {
        context.inner.memory.release(oldest.charge as u64);
        context.dropped(DropReason::Neighbor);
    }
    context.inner.memory.charge(charge as u64);
    state.parked.push_back(Parked {
        packet,
        port,
        counted,
        sender,
        charge,
    });
    if state.phase != Phase::Incomplete {
        state.phase = Phase::Incomplete;
        state.solicits = 1;
        state.due = Some(now + RETRANS);
        drop(state);
        schedule(
            context.inner,
            now + RETRANS,
            Event::Neighbor {
                iface: iface.id,
                addr: neighbor.addr,
            },
        );
        solicit(context, iface, neighbor.addr, None);
    }
}

/// Asks for the hardware address of `target`: everyone on the link, or the neighbor itself
/// at `known` to see whether it is still there.
fn solicit(context: &mut Context<'_>, iface: &Arc<Iface>, target: IpAddr, known: Option<Address>) {
    match target {
        IpAddr::V4(target) => {
            let Some(IpAddr::V4(sender)) =
                ip::select_source(&context.config, iface, IpAddr::V4(target))
                    .filter(|_| iface.addresses.iter().any(|prefix| prefix.is_ipv4()))
            else {
                return;
            };
            let request = arp::Packet {
                operation: arp::Operation::Request,
                sender_hardware: iface
                    .link_address()
                    .expect("an Ethernet interface has a hardware address"),
                sender_protocol: sender,
                target_hardware: Address::default(),
                target_protocol: target,
            };
            send_arp(
                context,
                iface,
                0,
                known.unwrap_or(Address::BROADCAST),
                &request,
            );
        }
        IpAddr::V6(target) => {
            // From an address of the interface, the one on the link first.
            let own = |wanted: bool| {
                iface
                    .addresses
                    .iter()
                    .filter_map(|prefix| match prefix.addr() {
                        IpAddr::V6(addr) if crate::address::is_link_local_v6(addr) == wanted => {
                            Some(addr)
                        }
                        _ => None,
                    })
                    .next()
            };
            let Some(src) = own(true).or_else(|| own(false)) else {
                return;
            };
            let options = ndp::Options {
                source_link: iface.link_address(),
                ..ndp::Options::default()
            };
            let message = ndp::Message::NeighborSolicit { target, options };
            let dst = if known.is_some() {
                target
            } else {
                ndp::solicited_node(target)
            };
            send_ndp(context, iface, src, dst, known, &message);
        }
    }
}

/// Sends an ARP packet to the hardware address `dst`.
pub(crate) fn send_arp(
    context: &mut Context<'_>,
    iface: &Iface,
    port: usize,
    dst: Address,
    packet: &arp::Packet,
) {
    let mut head: SmallVec<[u8; 128]> = SmallVec::from_elem(0, ethernet::HEADER_LEN + arp::LEN);
    let src = iface
        .link_address()
        .expect("an Ethernet interface has a hardware address");
    ethernet::Header {
        dst,
        src,
        ethertype: ethertype::ARP,
    }
    .emit(&mut head);
    packet.emit(&mut head[ethernet::HEADER_LEN..]);
    let queued = Queued {
        head,
        body: SmallVec::new(),
        checksum: Checksum::Valid,
        gso: None,
        charge: 0,
        owner: None,
    };
    ip::push(context, iface, port, false, queued);
}

/// Sends a message of neighbor discovery from `src` to `dst` through `iface`; to the
/// hardware address `link_dst` where one is given.
pub(crate) fn send_ndp(
    context: &mut Context<'_>,
    iface: &Arc<Iface>,
    src: Ipv6Addr,
    dst: Ipv6Addr,
    link_dst: Option<Address>,
    message: &ndp::Message,
) {
    let mut body = Vec::new();
    message.emit(&mut body);
    let checksum = ip::pseudo(
        IpAddr::V6(src),
        IpAddr::V6(dst),
        protocol::ICMPV6,
        body.len(),
    )
    .bytes(&body)
    .checksum();
    body[2..4].copy_from_slice(&checksum.to_be_bytes());
    let mut egress = Egress::new(IpAddr::V6(dst), protocol::ICMPV6);
    // Whoever receives it sees by the hop limit that no router has passed it on (RFC 4861,
    // section 7.1).
    egress.hop_limit = Some(255);
    egress.header = SmallVec::from_vec(body);
    egress.checksum = Checksum::Valid;
    egress.link_dst = link_dst;
    let path = ip::Path::on(iface.clone(), IpAddr::V6(dst), IpAddr::V6(src));
    if ip::send(context, &path, egress).is_err() {
        context.dropped(DropReason::NoRoute);
    }
}

/// Notes what a packet from a neighbor says about its hardware address. `solicited` says
/// whether it answers a question of this interface, which shows that the neighbor is
/// reachable; `overriding` whether it may replace an address that is known. An entry is
/// made only where `create` allows it. What waited for the address is sent.
fn learn(
    context: &mut Context<'_>,
    iface: &Arc<Iface>,
    addr: IpAddr,
    link: Address,
    solicited: bool,
    overriding: bool,
    create: bool,
) {
    let cache = &iface
        .state
        .link
        .as_ref()
        .expect("an Ethernet interface has a link")
        .neighbors;
    let now = context.now;
    let found = match cache.get(addr) {
        Some(neighbor) => Some(neighbor),
        None if create => cache.entry(addr, now),
        None => None,
    };
    let Some(neighbor) = found else { return };
    let known = neighbor.link();
    if known.is_some_and(|known| known != link) && !overriding {
        return;
    }
    let changed = known != Some(link);
    neighbor.link.store(pack(link), Ordering::Release);
    if solicited {
        neighbor.confirm(now);
    } else if changed {
        // Another address than the one that was confirmed: this one is not confirmed.
        neighbor.confirmed.store(0, Ordering::Release);
    }
    let mut state = neighbor.state();
    if state.phase == Phase::Incomplete || solicited {
        state.phase = Phase::Idle;
        state.due = None;
        state.solicits = 0;
    }
    let parked: Vec<Parked> = state.parked.drain(..).collect();
    drop(state);
    for waiting in parked {
        context.inner.memory.release(waiting.charge as u64);
        frame(
            context,
            iface,
            waiting.port,
            waiting.counted,
            link,
            waiting.packet,
        );
    }
}

/// Does what is due for the neighbor `addr` of `iface`: asks again, or gives up.
pub(crate) fn expire(context: &mut Context<'_>, iface: &Arc<Iface>, addr: IpAddr) {
    let Some(link) = iface.state.link.as_ref() else {
        return;
    };
    let Some(neighbor) = link.neighbors.get(addr) else {
        return;
    };
    let now = context.now;
    let mut state = neighbor.state();
    if state.due.is_none_or(|due| due > now) {
        return;
    }
    let event = Event::Neighbor {
        iface: iface.id,
        addr,
    };
    match state.phase {
        Phase::Idle => state.due = None,
        Phase::Incomplete | Phase::Probe if neighbor.fresh(now) && neighbor.link().is_some() => {
            state.phase = Phase::Idle;
            state.due = None;
        }
        Phase::Incomplete | Phase::Probe if state.solicits < SOLICITS => {
            state.solicits += 1;
            state.due = Some(now + RETRANS);
            let known = if state.phase == Phase::Probe {
                neighbor.link()
            } else {
                None
            };
            drop(state);
            schedule(context.inner, now + RETRANS, event);
            solicit(context, iface, addr, known);
        }
        Phase::Incomplete | Phase::Probe => {
            // Nobody answers: the neighbor is forgotten, and whoever sent what waited for it
            // is told that the host cannot be reached.
            state.phase = Phase::Idle;
            state.due = None;
            state.solicits = 0;
            let parked: Vec<Parked> = state.parked.drain(..).collect();
            drop(state);
            neighbor.link.store(0, Ordering::Release);
            neighbor.confirmed.store(0, Ordering::Release);
            link.neighbors.remove(&neighbor);
            for waiting in parked {
                context.inner.memory.release(waiting.charge as u64);
                context.dropped(DropReason::Neighbor);
                let mut quote = waiting.packet.head[ethernet::HEADER_LEN..].to_vec();
                for piece in &waiting.packet.body {
                    quote.extend_from_slice(piece);
                }
                icmp::undeliverable(context, waiting.port, &quote, waiting.sender);
            }
        }
        Phase::Delay if neighbor.fresh(now) => {
            state.phase = Phase::Idle;
            state.due = None;
        }
        Phase::Delay => {
            state.phase = Phase::Probe;
            state.solicits = 1;
            state.due = Some(now + RETRANS);
            let known = neighbor.link();
            drop(state);
            schedule(context.inner, now + RETRANS, event);
            solicit(context, iface, addr, known);
        }
    }
}

/// Whether the interface answers for `target`: one of its addresses, or on an interface that
/// takes packets to every address one of the prefixes it stands in for. A question that
/// comes from the address it asks about is a host looking whether its address is free, which
/// only the owner of the address answers.
fn answers_for(iface: &Iface, target: IpAddr, asker: Option<IpAddr>) -> bool {
    if iface.addresses.iter().any(|prefix| prefix.addr() == target) {
        return true;
    }
    iface.any_address
        && asker.is_some_and(|asker| asker != target)
        && iface.proxy.iter().any(|prefix| prefix.contains(target))
}

/// Takes an ARP packet that arrived on an Ethernet interface (RFC 826).
pub(crate) fn arp_input(context: &mut Context<'_>, iface: &Arc<Iface>, port: usize, data: &[u8]) {
    let Ok(packet) = arp::Packet::parse(data) else {
        return context.dropped(DropReason::LinkHeader);
    };
    let own = iface
        .link_address()
        .expect("an Ethernet interface has a hardware address");
    if packet.sender_hardware == own || !packet.sender_hardware.is_unicast() {
        return context.dropped(DropReason::LinkAddress);
    }
    if super::address::arp_seen(context, iface, &packet) {
        return;
    }
    // A sender of no address asks whether one is free; one of many, or of the loopback
    // network, is no neighbor to remember.
    let address = packet.sender_protocol;
    if !address.is_unspecified()
        && (!crate::address::valid_source_v4(address, false)
            || context.config.is_broadcast(address))
    {
        return context.dropped(DropReason::IpSource);
    }
    let sender = (!address.is_unspecified()).then_some(IpAddr::V4(address));
    let for_us = answers_for(iface, IpAddr::V4(packet.target_protocol), sender);
    if let Some(sender) = sender {
        // What is known about the sender is brought up to date; it becomes known if it
        // talks to this interface. An answer to a question of this interface shows that
        // the sender is reachable.
        let solicited = packet.operation == arp::Operation::Reply && packet.target_hardware == own;
        learn(
            context,
            iface,
            sender,
            packet.sender_hardware,
            solicited,
            true,
            for_us,
        );
    }
    if for_us && packet.operation == arp::Operation::Request {
        let reply = arp::Packet {
            operation: arp::Operation::Reply,
            sender_hardware: own,
            sender_protocol: packet.target_protocol,
            target_hardware: packet.sender_hardware,
            target_protocol: packet.sender_protocol,
        };
        send_arp(context, iface, port, packet.sender_hardware, &reply);
    }
}

/// Takes a neighbor solicitation or advertisement (RFC 4861, sections 7.1 and 7.2).
pub(crate) fn ndp_input(context: &mut Context<'_>, packet: &Packet<'_>, message: &ndp::Message) {
    let iface = packet.iface;
    let (IpAddr::V6(src), IpAddr::V6(dst)) = (packet.src, packet.dst) else {
        return;
    };
    let own = iface
        .link_address()
        .expect("an Ethernet interface has a hardware address");
    // A frame of this interface that the link brought back, as a bridge may: what it asks is
    // this interface's own question. And no hardware address that a message names is that
    // of a group, nor this interface's own.
    let options = match message {
        ndp::Message::NeighborSolicit { options, .. }
        | ndp::Message::NeighborAdvert { options, .. } => options,
        ndp::Message::RouterSolicit { options } | ndp::Message::RouterAdvert { options, .. } => {
            options
        }
    };
    let mut named = [options.source_link, options.target_link]
        .into_iter()
        .flatten();
    if packet.link_src == Some(own) || named.any(|link| !link.is_unicast() || link == own) {
        return context.dropped(DropReason::LinkAddress);
    }
    match message {
        ndp::Message::NeighborSolicit { target, options } => {
            // One from the unspecified address is a host looking whether the address is
            // free: it carries no hardware address and goes to the group of the address.
            if src.is_unspecified()
                && (options.source_link.is_some() || dst != ndp::solicited_node(*target))
            {
                return context.dropped(DropReason::TransportHeader);
            }
            super::address::solicit_seen(context, iface, *target, src.is_unspecified());
            let asker = (!src.is_unspecified()).then_some(IpAddr::V6(src));
            if !answers_for(iface, IpAddr::V6(*target), asker) {
                return;
            }
            if let (Some(asker), Some(link)) = (asker, options.source_link) {
                learn(context, iface, asker, link, false, true, true);
            }
            // The answer goes to whoever asked, or to everyone if the asker has no address
            // yet.
            let options = ndp::Options {
                target_link: Some(own),
                ..ndp::Options::default()
            };
            let router = iface.forwarding;
            let advert = ndp::Message::NeighborAdvert {
                router,
                solicited: !src.is_unspecified(),
                overriding: true,
                target: *target,
                options,
            };
            let to = if src.is_unspecified() {
                crate::wire::mld::ALL_NODES
            } else {
                src
            };
            let link_dst = if src.is_unspecified() {
                None
            } else {
                packet.link_src
            };
            send_ndp(context, iface, *target, to, link_dst, &advert);
        }
        ndp::Message::NeighborAdvert {
            router,
            solicited,
            overriding,
            target,
            options,
        } => {
            // An answer to a question cannot have gone to a group.
            if *solicited && dst.is_multicast() {
                return context.dropped(DropReason::TransportHeader);
            }
            super::address::advert_seen(context, iface, *target);
            let cache = &iface
                .state
                .link
                .as_ref()
                .expect("an Ethernet interface has a link")
                .neighbors;
            let Some(neighbor) = cache.get(IpAddr::V6(*target)) else {
                return;
            };
            // One that names no hardware address speaks of the one that is known; for a
            // neighbor whose address is not known yet it says nothing (RFC 4861, section
            // 7.2.5).
            let Some(link) = options.target_link.or_else(|| neighbor.link()) else {
                return;
            };
            // An advertisement that may not replace the address that is known says at most
            // that this address is in doubt (RFC 4861, section 7.2.5).
            let known = neighbor.link();
            if known.is_some_and(|known| known != link) && !*overriding {
                neighbor.confirmed.store(0, Ordering::Release);
                return;
            }
            let was_router = std::mem::replace(&mut neighbor.state().router, *router);
            learn(
                context,
                iface,
                IpAddr::V6(*target),
                link,
                *solicited,
                true,
                false,
            );
            // A neighbor that has stopped being a router is no way out any more.
            if was_router && !*router {
                super::router::not_a_router(context, iface, *target);
            }
        }
        ndp::Message::RouterSolicit { options } | ndp::Message::RouterAdvert { options, .. } => {
            // A router advertises from its address on the link; an advertisement from
            // elsewhere is no advertisement, and teaches nothing (RFC 4861, section 6.1.2).
            if matches!(message, ndp::Message::RouterAdvert { .. })
                && !crate::address::is_link_local_v6(src)
            {
                return context.dropped(DropReason::IpSource);
            }
            // Whoever says what its hardware address is, is remembered by it.
            if let (false, Some(link)) = (src.is_unspecified(), options.source_link) {
                learn(context, iface, IpAddr::V6(src), link, false, true, true);
            }
            if matches!(message, ndp::Message::RouterAdvert { .. })
                && let Some(neighbor) = iface
                    .state
                    .link
                    .as_ref()
                    .and_then(|link| link.neighbors.get(IpAddr::V6(src)))
            {
                neighbor.state().router = true;
            }
            super::router::input(context, packet, message);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::random::Keys;

    fn host(index: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + index))
    }

    fn park(neighbor: &Neighbor) {
        let packet = Queued {
            head: SmallVec::new(),
            body: SmallVec::new(),
            checksum: Checksum::Valid,
            gso: None,
            charge: 0,
            owner: None,
        };
        neighbor.state().parked.push_back(Parked {
            packet,
            port: 0,
            counted: false,
            sender: Sender::Stack,
            charge: 0,
        });
    }

    #[test]
    fn at_the_limit_the_neighbors_used_least_lately_make_room_an_eighth_at_a_time() {
        let cache = Cache::new(Keys::new([2; 32]).tables);
        let now = Instant::from_secs(10);
        for index in 0..LIMIT as u32 {
            cache
                .entry(host(index), now)
                .unwrap()
                .used
                .store(u64::from(index), Ordering::Relaxed);
        }
        // The one used least lately has a packet waiting for it.
        park(&cache.get(host(0)).unwrap());
        let evicted = cache.get(host(1)).unwrap();
        assert!(cache.entry(host(5000), now).is_some());
        assert_eq!(cache.len(), LIMIT - LIMIT / 8 + 1);
        assert!(
            cache.get(host(0)).is_some(),
            "what has a packet waiting stays"
        );
        assert!(cache.get(host(1)).is_none() && cache.get(host(LIMIT as u32 / 8)).is_none());
        assert!(cache.get(host(LIMIT as u32 / 8 + 1)).is_some());
        assert!(evicted.is_gone(), "whoever holds it looks again");
    }

    #[test]
    fn neighbors_that_all_have_packets_waiting_leave_no_room_for_a_while() {
        let cache = Cache::new(Keys::new([2; 32]).tables);
        let now = Instant::from_secs(10);
        for index in 0..LIMIT as u32 {
            park(&cache.entry(host(index), now).unwrap());
        }
        assert!(cache.entry(host(5000), now).is_none());
        assert_eq!(cache.len(), LIMIT);
        // One has nothing waiting any more: it makes room, once a while has passed.
        let idle = cache.get(host(7)).unwrap();
        idle.state().parked.clear();
        assert!(cache.entry(host(5000), now + RETRANS / 2).is_none());
        assert!(cache.entry(host(5000), now + RETRANS).is_some());
        assert_eq!((cache.len(), idle.is_gone()), (LIMIT, true));
        // One that is given up leaves room at once.
        let given_up = cache.get(host(8)).unwrap();
        cache.remove(&given_up);
        assert_eq!((cache.len(), given_up.is_gone()), (LIMIT - 1, true));
        assert!(cache.entry(host(5001), now + RETRANS).is_some());
    }
}
