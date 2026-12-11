//! The link layer of Ethernet interfaces: frames in and out, the neighbors on the link, the
//! addresses the interface is taking into use, and the timers of all of that.

pub(crate) mod address;
pub(crate) mod group;
pub(crate) mod neighbor;
pub(crate) mod router;

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, PoisonError};

use xtun_wire::{Checksum, Gso};

use crate::ip::Context;
use crate::random::Key;
use crate::stack::{Iface, Inner};
use crate::stats::DropReason;
use crate::sync::Mutex;
use crate::sync::atomic::{AtomicU64, Ordering};
use crate::time::Instant;
use crate::wire::ethernet::{self, Address, ethertype};

/// What an Ethernet interface keeps for as long as it lives.
pub(crate) struct Link {
    pub neighbors: neighbor::Cache,
    pub probing: address::Probing,
}

impl Link {
    pub fn new(key: Key) -> Link {
        Link {
            neighbors: neighbor::Cache::new(key),
            probing: address::Probing::default(),
        }
    }
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Link")
            .field("neighbors", &self.neighbors.len())
            .finish()
    }
}

/// Something the link layer has to do at a later moment. An event that has lost its reason by
/// then finds that out when it comes due. Whatever sets one notes its moment where the event
/// looks when it comes: of each event, only the one that was set last waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Event {
    /// The entry of a neighbor asks again, or gives up.
    Neighbor { iface: u32, addr: IpAddr },
    /// An address that is being taken into use is probed or announced once more.
    Address { iface: u32, addr: IpAddr },
    /// A report about a group is due.
    Group { iface: u32, group: IpAddr },
    /// The answer to a query about all groups of one family is due.
    Groups { iface: u32, v6: bool },
    /// A router advertisement of the interface is due.
    Advertise { iface: u32 },
    /// The interface asks for routers once more.
    Solicit { iface: u32 },
    /// Something the interface learned from router advertisements runs out.
    Learned { iface: u32 },
}

impl Event {
    /// The interface the event is for.
    fn iface(&self) -> u32 {
        match *self {
            Event::Neighbor { iface, .. }
            | Event::Address { iface, .. }
            | Event::Group { iface, .. }
            | Event::Groups { iface, .. }
            | Event::Advertise { iface }
            | Event::Solicit { iface }
            | Event::Learned { iface } => iface,
        }
    }
}

/// The events that wait: by when they are due, and each with its moment.
#[derive(Default)]
struct Queue {
    by_time: BTreeMap<(Instant, u64), Event>,
    by_event: HashMap<Event, (Instant, u64)>,
}

impl Queue {
    /// When the first event is due, in nanoseconds; the largest number while there is none.
    fn first(&self) -> u64 {
        self.by_time
            .keys()
            .next()
            .map_or(u64::MAX, |(at, _)| at.as_nanos())
    }
}

/// The events of the link layer of a stack, by when they are due.
pub(crate) struct Timers {
    queue: Mutex<Queue>,
    /// Counts the events, to tell those of one moment apart.
    count: AtomicU64,
    /// When the first event is due, in nanoseconds; the largest number while there is none.
    next: AtomicU64,
}

impl Timers {
    pub fn new() -> Timers {
        Timers {
            queue: Mutex::new(Queue::default()),
            count: AtomicU64::new(0),
            next: AtomicU64::new(u64::MAX),
        }
    }

    /// When the first event is due.
    pub fn next(&self) -> Option<Instant> {
        match self.next.load(Ordering::Acquire) {
            u64::MAX => None,
            nanos => Some(Instant::from_nanos(nanos)),
        }
    }
}

/// Has `event` happen at `at`, in place of the moment it was set for before. Whoever sleeps
/// until the next timer of the stack is woken if this one comes before it.
pub(crate) fn schedule(inner: &Inner, at: Instant, event: Event) {
    let timers = &inner.link_timers;
    let mut queue = timers.queue.lock().unwrap_or_else(PoisonError::into_inner);
    let before = queue.first();
    let key = (at, timers.count.fetch_add(1, Ordering::Relaxed));
    if let Some(earlier) = queue.by_event.insert(event, key) {
        queue.by_time.remove(&earlier);
    }
    queue.by_time.insert(key, event);
    let first = queue.first();
    timers.next.store(first, Ordering::Release);
    drop(queue);
    if first < before {
        inner.ring_alarm();
    }
}

/// Forgets what the link layer of an interface that is removed had to do later.
pub(crate) fn remove(context: &mut Context<'_>, iface: &Iface) {
    let timers = &context.inner.link_timers;
    let mut queue = timers.queue.lock().unwrap_or_else(PoisonError::into_inner);
    queue.by_time.retain(|_, event| event.iface() != iface.id);
    queue.by_event.retain(|event, _| event.iface() != iface.id);
    timers.next.store(queue.first(), Ordering::Release);
    drop(queue);
    if let Some(link) = iface.state.link.as_ref() {
        neighbor::remove(context, link);
    }
}

/// Does what the link layer has due by now.
pub(crate) fn expire(context: &mut Context<'_>) {
    let inner = context.inner;
    let timers = &inner.link_timers;
    loop {
        if timers.next().is_none_or(|next| next > context.now) {
            return;
        }
        let event = {
            let mut queue = timers.queue.lock().unwrap_or_else(PoisonError::into_inner);
            let due = queue
                .by_time
                .first_key_value()
                .filter(|((at, _), _)| *at <= context.now)
                .map(|(key, event)| (*key, *event));
            if let Some((key, event)) = due {
                queue.by_time.remove(&key);
                queue.by_event.remove(&event);
            }
            timers.next.store(queue.first(), Ordering::Release);
            due.map(|(_, event)| event)
        };
        let Some(event) = event else { return };
        // The interface as it is now: an event may have changed it for the next one.
        let config = inner.config();
        match event {
            Event::Neighbor { iface, addr } => {
                if let Some(iface) = config.interface(iface) {
                    neighbor::expire(context, iface, addr);
                }
            }
            Event::Address { iface, addr } => {
                if let Some(iface) = config.interface(iface) {
                    address::expire(context, iface, addr);
                }
            }
            Event::Group { iface, group } => {
                if let Some(iface) = config.interface(iface) {
                    group::expire(context, iface, group);
                }
            }
            Event::Groups { iface, v6 } => {
                if let Some(iface) = config.interface(iface) {
                    group::expire_all(context, iface, v6);
                }
            }
            Event::Advertise { iface } => {
                if let Some(iface) = config.interface(iface) {
                    router::advertise(context, iface);
                }
            }
            Event::Solicit { iface } => {
                if let Some(iface) = config.interface(iface) {
                    router::solicit(context, iface);
                }
            }
            Event::Learned { iface } => {
                if let Some(iface) = config.interface(iface) {
                    router::expire(context, iface);
                }
            }
        }
    }
}

/// What a frame holds for the IP layer: the packet, the hardware address it came from, and
/// how far its checksum is done and how it is to be cut, counted from the packet's start.
pub(crate) type Inbound<'a> = (&'a [u8], Address, Checksum, Option<Gso>);

/// Takes a frame that arrived on an Ethernet interface. What it holds for the link layer is
/// handled here; an IP packet is handed back.
pub(crate) fn input<'f>(
    context: &mut Context<'_>,
    iface: &Arc<Iface>,
    port: usize,
    frame: &'f [u8],
    checksum: Checksum,
    gso: Option<Gso>,
) -> Option<Inbound<'f>> {
    let Ok(header) = ethernet::Header::parse(frame) else {
        context.dropped(DropReason::LinkHeader);
        return None;
    };
    let own = iface
        .link_address()
        .expect("an Ethernet interface has a hardware address");
    if header.dst != own && !header.dst.is_multicast() {
        context.dropped(DropReason::LinkAddress);
        return None;
    }
    let payload = &frame[ethernet::HEADER_LEN..];
    match header.ethertype {
        ethertype::ARP => {
            neighbor::arp_input(context, iface, port, payload);
            None
        }
        ethertype::IPV4 | ethertype::IPV6 => {
            // What the device counted from the start of the frame counts from the start of
            // the packet from here on.
            let link = ethernet::HEADER_LEN as u16;
            let checksum = match checksum {
                Checksum::Partial { start, offset } if start >= link => Checksum::Partial {
                    start: start - link,
                    offset,
                },
                Checksum::Partial { .. } => {
                    context.dropped(DropReason::LinkHeader);
                    return None;
                }
                other => other,
            };
            let gso = gso.map(|gso| Gso {
                header_len: gso.header_len.saturating_sub(link),
                ..gso
            });
            Some((payload, header.src, checksum, gso))
        }
        _ => {
            context.dropped(DropReason::LinkProtocol);
            None
        }
    }
}
