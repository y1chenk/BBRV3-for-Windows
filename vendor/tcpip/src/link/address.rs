//! Taking an address into use on an Ethernet interface: the interface first looks whether
//! another host on the link has the address, then says that it has it, and defends it
//! afterwards (RFC 5227 for IPv4; RFC 4862, section 5.4, for IPv6).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use super::neighbor::{send_arp, send_ndp};
use super::{Event, Link, schedule};
use crate::address::Prefix;
use crate::ip::Context;
use crate::random::Key;
use crate::stack::{Iface, Inner};
use crate::sync::{Mutex, MutexGuard};
use crate::time::Instant;
use crate::wire::ethernet::Address;
use crate::wire::{arp, ndp};

/// The longest wait before the first probe (RFC 5227, section 1.1: PROBE_WAIT; RFC 4861,
/// section 10: MAX_RTR_SOLICITATION_DELAY).
const PROBE_WAIT: Duration = Duration::from_secs(1);
/// How many probes ask for an IPv4 address (PROBE_NUM).
const PROBES_V4: u8 = 3;
/// The shortest and the longest time between two of them (PROBE_MIN, PROBE_MAX).
const PROBE_MIN: Duration = Duration::from_secs(1);
const PROBE_MAX: Duration = Duration::from_secs(2);
/// How long after the last probe the address is the interface's (ANNOUNCE_WAIT).
const ANNOUNCE_WAIT: Duration = Duration::from_secs(2);
/// How often the interface says that it has an IPv4 address (ANNOUNCE_NUM).
const ANNOUNCEMENTS: u8 = 2;
/// The time between two announcements (ANNOUNCE_INTERVAL).
const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(2);
/// How long the interface waits before it defends an address again (DEFEND_INTERVAL).
const DEFEND_INTERVAL: Duration = Duration::from_secs(10);
/// How many solicitations ask for an IPv6 address (RFC 4862, section 5.1:
/// DupAddrDetectTransmits).
const PROBES_V6: u8 = 1;
/// How long an answer to one of them is waited for (RFC 4861, section 10: RETRANS_TIMER).
const RETRANS: Duration = Duration::from_secs(1);

/// How far an address of an interface is in use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressStatus {
    /// The interface is looking whether another host on the link has the address. Until it
    /// knows, it neither sends from the address nor takes what arrives for it.
    Tentative,
    /// The address is the interface's.
    Assigned,
    /// Another host on the link has the address: the interface does not use it.
    Duplicate,
}

/// What the interface does next about an address it is taking into use.
#[derive(Clone, Copy, Debug)]
enum Step {
    /// It asks whether anyone has the address; so many times it has asked.
    Probe(u8),
    /// It says that the address is its own; so many times it has said so.
    Announce(u8),
}

#[derive(Clone, Copy, Debug)]
struct Taking {
    step: Step,
    due: Instant,
}

/// The addresses an interface is taking into use, and when it last defended those it has.
#[derive(Default)]
pub(crate) struct Probing {
    taking: Mutex<HashMap<IpAddr, Taking>>,
    defended: Mutex<HashMap<IpAddr, Instant>>,
}

impl Probing {
    fn taking(&self) -> MutexGuard<'_, HashMap<IpAddr, Taking>> {
        self.taking.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the interface is still asking for `addr`.
    fn asks_for(&self, addr: IpAddr) -> bool {
        self.taking()
            .get(&addr)
            .is_some_and(|taking| matches!(taking.step, Step::Probe(_)))
    }

    /// Stops everything about `addr`.
    pub fn forget(&self, addr: IpAddr) {
        self.taking().remove(&addr);
        self.defended
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&addr);
    }
}

/// The interface identifier of an address in `prefix` that is the same every time and tells
/// nobody the hardware address (RFC 7217): a hash of the prefix, the hardware address and
/// how many addresses were given up as duplicates before, under a key of the stack.
pub(crate) fn stable_id(key: &Key, prefix: Ipv6Addr, link: Address, attempt: u8) -> u64 {
    key.hash_parts(&[&prefix.octets()[..8], &link.0, &[attempt]])
}

/// The address in the `/64` of `prefix` with the interface identifier `id`.
pub(crate) fn with_id(prefix: Ipv6Addr, id: u64) -> Ipv6Addr {
    let mut octets = prefix.octets();
    octets[8..].copy_from_slice(&id.to_be_bytes());
    Ipv6Addr::from(octets)
}

/// Starts taking `addr` into use at `now`. An interface that looks for conflicts probes
/// first; one that does not says at once that an IPv4 address is its own.
pub(crate) fn begin(
    inner: &Inner,
    iface: &Arc<Iface>,
    link: &Link,
    addr: IpAddr,
    probe: bool,
    now: Instant,
) {
    let step = if probe {
        Step::Probe(0)
    } else {
        Step::Announce(0)
    };
    if !probe && addr.is_ipv6() {
        // It is the interface's as it is.
        return super::router::address_ready(inner, iface, addr, now);
    }
    let iface = iface.id;
    // Hosts that start together do not all ask in the same instant.
    let wait = if probe {
        Duration::from_millis(inner.random_below(PROBE_WAIT.as_millis() as u64 + 1))
    } else {
        Duration::ZERO
    };
    link.probing.taking().insert(
        addr,
        Taking {
            step,
            due: now + wait,
        },
    );
    schedule(inner, now + wait, Event::Address { iface, addr });
}

/// The ARP packet that asks for `addr` without claiming it, or claims it.
fn arp_for(iface: &Iface, addr: Ipv4Addr, claim: bool) -> arp::Packet {
    arp::Packet {
        operation: arp::Operation::Request,
        sender_hardware: iface
            .link_address()
            .expect("an Ethernet interface has a hardware address"),
        sender_protocol: if claim { addr } else { Ipv4Addr::UNSPECIFIED },
        target_hardware: Address::default(),
        target_protocol: addr,
    }
}

/// Does the next step about an address the interface is taking into use.
pub(crate) fn expire(context: &mut Context<'_>, iface: &Arc<Iface>, addr: IpAddr) {
    let Some(link) = iface.state.link.as_ref() else {
        return;
    };
    let now = context.now;
    let mut taking = link.probing.taking();
    let Some(entry) = taking.get_mut(&addr) else {
        return;
    };
    if entry.due > now {
        return;
    }
    let event = Event::Address {
        iface: iface.id,
        addr,
    };
    let inner = context.inner;
    let again = |entry: &mut Taking, step: Step, wait: Duration| {
        *entry = Taking {
            step,
            due: now + wait,
        };
        schedule(inner, now + wait, event);
    };
    match (addr, entry.step) {
        (IpAddr::V4(v4), Step::Probe(sent)) if sent < PROBES_V4 => {
            let last = sent + 1 == PROBES_V4;
            let wait = if last {
                ANNOUNCE_WAIT
            } else {
                PROBE_MIN
                    + Duration::from_millis(
                        context
                            .inner
                            .random_below((PROBE_MAX - PROBE_MIN).as_millis() as u64 + 1),
                    )
            };
            again(entry, Step::Probe(sent + 1), wait);
            drop(taking);
            send_arp(
                context,
                iface,
                0,
                Address::BROADCAST,
                &arp_for(iface, v4, false),
            );
        }
        (IpAddr::V4(v4), Step::Probe(_)) => {
            // Nobody has claimed it: it is the interface's, which says so.
            again(entry, Step::Announce(1), ANNOUNCE_INTERVAL);
            drop(taking);
            context
                .inner
                .settle_address(iface.id, addr, AddressStatus::Assigned);
            send_arp(
                context,
                iface,
                0,
                Address::BROADCAST,
                &arp_for(iface, v4, true),
            );
        }
        (IpAddr::V4(v4), Step::Announce(sent)) => {
            if sent + 1 < ANNOUNCEMENTS {
                again(entry, Step::Announce(sent + 1), ANNOUNCE_INTERVAL);
            } else {
                taking.remove(&addr);
            }
            drop(taking);
            send_arp(
                context,
                iface,
                0,
                Address::BROADCAST,
                &arp_for(iface, v4, true),
            );
        }
        (IpAddr::V6(v6), Step::Probe(sent)) if sent < PROBES_V6 => {
            again(entry, Step::Probe(sent + 1), RETRANS);
            drop(taking);
            // From no address, to the group of the address: whoever has it answers.
            let message = ndp::Message::NeighborSolicit {
                target: v6,
                options: ndp::Options::default(),
            };
            send_ndp(
                context,
                iface,
                Ipv6Addr::UNSPECIFIED,
                ndp::solicited_node(v6),
                None,
                &message,
            );
        }
        (IpAddr::V6(_), _) => {
            taking.remove(&addr);
            drop(taking);
            context
                .inner
                .settle_address(iface.id, addr, AddressStatus::Assigned);
            super::router::address_ready(context.inner, iface, addr, now);
        }
    }
}

/// Gives up an address that another host turned out to have.
fn duplicate(context: &mut Context<'_>, iface: &Arc<Iface>, link: &Link, addr: IpAddr) {
    link.probing.forget(addr);
    context
        .inner
        .settle_address(iface.id, addr, AddressStatus::Duplicate);
    super::router::address_failed(context, iface, addr);
}

/// Looks at an ARP packet of another host for what it says about the addresses of the
/// interface (RFC 5227, sections 2.1.1 and 2.4). Returns whether the packet claims one of
/// them: such a packet is answered here and tells nothing else.
pub(crate) fn arp_seen(
    context: &mut Context<'_>,
    iface: &Arc<Iface>,
    packet: &arp::Packet,
) -> bool {
    let Some(link) = iface.state.link.as_ref() else {
        return false;
    };
    let (sender, target) = (
        IpAddr::V4(packet.sender_protocol),
        IpAddr::V4(packet.target_protocol),
    );
    // Someone uses an address the interface is asking for, or asks for it too.
    if link.probing.asks_for(sender) {
        duplicate(context, iface, link, sender);
        return true;
    }
    if packet.sender_protocol.is_unspecified() && link.probing.asks_for(target) {
        duplicate(context, iface, link, target);
        return true;
    }
    // Someone uses an address the interface has: it says once more that the address is
    // taken, no more often than every ten seconds, and keeps it.
    if !iface.addresses.iter().any(|prefix| prefix.addr() == sender) {
        return false;
    }
    let now = context.now;
    let mut defended = link
        .probing
        .defended
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if defended
        .get(&sender)
        .is_none_or(|last| now.since(*last) >= DEFEND_INTERVAL)
    {
        defended.insert(sender, now);
        drop(defended);
        send_arp(
            context,
            iface,
            0,
            Address::BROADCAST,
            &arp_for(iface, packet.sender_protocol, true),
        );
    }
    true
}

/// Looks at a neighbor solicitation for `target`: one that comes from no address is another
/// host asking for an address this interface is asking for too (RFC 4862, section 5.4.3).
pub(crate) fn solicit_seen(
    context: &mut Context<'_>,
    iface: &Arc<Iface>,
    target: Ipv6Addr,
    from_nobody: bool,
) {
    let Some(link) = iface.state.link.as_ref() else {
        return;
    };
    if from_nobody && link.probing.asks_for(IpAddr::V6(target)) {
        duplicate(context, iface, link, IpAddr::V6(target));
    }
}

/// Looks at a neighbor advertisement for `target`: someone has an address this interface is
/// asking for (RFC 4862, section 5.4.4).
pub(crate) fn advert_seen(context: &mut Context<'_>, iface: &Arc<Iface>, target: Ipv6Addr) {
    let Some(link) = iface.state.link.as_ref() else {
        return;
    };
    if link.probing.asks_for(IpAddr::V6(target)) {
        duplicate(context, iface, link, IpAddr::V6(target));
    }
}

/// An address that waits to be the interface's, or was given up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Pending {
    pub prefix: Prefix,
    pub status: AddressStatus,
}
