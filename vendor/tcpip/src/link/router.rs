//! Router advertisements (RFC 4861, section 6), from both sides. An interface that
//! advertises tells the hosts on its link which prefixes to make addresses from, which MTU
//! the link has and which DNS servers to ask (RFC 8106), and that it is their way out. An
//! interface that accepts advertisements learns the same from the routers on its link: it
//! makes addresses from the prefixes (RFC 4862), stable ones that do not give its hardware
//! address away (RFC 7217) and temporary ones that change (RFC 8981).

use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use super::address::{stable_id, with_id};
use super::neighbor::send_ndp;
use super::{Event, schedule};
use crate::address::{Prefix, is_link_local_v6};
use crate::ip::route::Hop;
use crate::ip::{Context, Packet};
use crate::stack::{Iface, Inner};
use crate::time::Instant;
use crate::wire::{mld, ndp};

/// The longest and the shortest time between two advertisements that nobody asked for (RFC
/// 4861, section 6.2.1: MaxRtrAdvInterval, MinRtrAdvInterval).
const MAX_INTERVAL: Duration = Duration::from_secs(600);
const MIN_INTERVAL: Duration = Duration::from_secs(200);
/// The first advertisements come sooner: so many of them, no further apart than this (RFC
/// 4861, section 10: MAX_INITIAL_RTR_ADVERTISEMENTS, MAX_INITIAL_RTR_ADVERT_INTERVAL).
const INITIAL: u8 = 3;
const INITIAL_INTERVAL: Duration = Duration::from_secs(16);
/// How long an answer to a solicitation may be held back, and how close two advertisements
/// to all hosts may follow one another (MAX_RA_DELAY_TIME, MIN_DELAY_BETWEEN_RAS).
const ANSWER_DELAY: Duration = Duration::from_millis(500);
const BETWEEN: Duration = Duration::from_secs(3);
/// How often a host asks for routers, how far apart, and how long it waits before the first
/// time (MAX_RTR_SOLICITATIONS, RTR_SOLICITATION_INTERVAL, MAX_RTR_SOLICITATION_DELAY).
const SOLICITS: u8 = 3;
const SOLICIT_INTERVAL: Duration = Duration::from_secs(4);
const SOLICIT_DELAY: Duration = Duration::from_secs(1);
/// What a prefix lifetime of all ones means: for ever.
const FOREVER: u32 = u32::MAX;
/// The lifetime below which an advertisement cannot shorten that of an address, so that one
/// forged advertisement does not take the addresses of a link away (RFC 4862, section
/// 5.5.3).
const TWO_HOURS: Duration = Duration::from_secs(7200);
/// How long a temporary address is used for new connections at most, and how long it is
/// kept (RFC 8981, section 3.8: TEMP_PREFERRED_LIFETIME, TEMP_VALID_LIFETIME).
const TEMP_PREFERRED: Duration = Duration::from_secs(86_400);
const TEMP_VALID: Duration = Duration::from_secs(172_800);
/// How long before a temporary address stops being used for new connections its successor
/// is made (RFC 8981, section 3.8: REGEN_ADVANCE).
const REGEN_ADVANCE: Duration = Duration::from_secs(5);
/// By how much hosts differ in when they change their temporary addresses at most (RFC
/// 8981, section 3.8: MAX_DESYNC_FACTOR, a tenth of the preferred lifetime).
const DESYNC: Duration = Duration::from_secs(8640);
/// How often another interface identifier is tried for an address that turned out to be
/// taken (RFC 7217, section 6: IDGEN_RETRIES; RFC 8981: TEMP_IDGEN_RETRIES).
const RETRIES: u8 = 3;
/// How many routers, prefixes on the link, DNS servers and addresses made from prefixes an
/// interface learns at most: what the routers on a link tell is little, and a host that
/// advertises without end makes it learn no more than this. Addresses are as many as Linux
/// makes (`max_addresses`).
const MAX_ROUTERS: usize = 8;
const MAX_PREFIXES: usize = 16;
const MAX_DNS: usize = 8;
const MAX_ADDRESSES: usize = 16;

/// What an interface tells the hosts on its link in its router advertisements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouterAdvertisements {
    /// The prefixes that are on the link and that hosts make their addresses from; each is 64
    /// bits long.
    pub prefixes: Vec<Prefix>,
    /// The MTU of the link, if hosts are to be told.
    pub mtu: Option<u32>,
    /// The DNS servers hosts are to ask.
    pub dns: Vec<Ipv6Addr>,
    /// For how long hosts take the interface as their way out after an advertisement; zero if
    /// they are not to. Half an hour unless set.
    pub lifetime: Duration,
    /// For how long the addresses that hosts make from the prefixes stay theirs. Thirty days
    /// unless set.
    pub valid_lifetime: Duration,
    /// For how long hosts use those addresses for new connections. Seven days unless set.
    pub preferred_lifetime: Duration,
    /// The hop limit hosts are to send with; zero leaves it to them.
    pub hop_limit: u8,
    /// Whether hosts are to ask a DHCPv6 server for addresses.
    pub managed: bool,
    /// Whether hosts are to ask a DHCPv6 server for anything else.
    pub other: bool,
}

impl Default for RouterAdvertisements {
    fn default() -> RouterAdvertisements {
        RouterAdvertisements {
            prefixes: Vec::new(),
            mtu: None,
            dns: Vec::new(),
            lifetime: Duration::from_secs(1800),
            valid_lifetime: Duration::from_secs(2_592_000),
            preferred_lifetime: Duration::from_secs(604_800),
            hop_limit: 64,
            managed: false,
            other: false,
        }
    }
}

/// An address the interface made from an advertised prefix.
#[derive(Clone, Copy, Debug)]
struct Made {
    addr: Ipv6Addr,
    prefix: Ipv6Addr,
    temporary: bool,
    /// When it was made.
    since: Instant,
    /// Until when it is used for new connections, and until when it is the interface's.
    preferred: Instant,
    valid: Instant,
    /// How many identifiers were tried before this one.
    attempt: u8,
    /// Whether its successor has been made already.
    replaced: bool,
}

/// What an interface does about router advertisements, its own and those of others.
#[derive(Default)]
pub(crate) struct Routers {
    /// When this interface last advertised to all hosts, when it does next, and how many of
    /// its first advertisements are still to come.
    last: Option<Instant>,
    next: Option<Instant>,
    initial: u8,
    /// Whether it has joined the group that routers are asked in.
    listens: bool,
    /// How often this interface has asked for routers, and whether one has answered.
    solicits: u8,
    heard: bool,
    /// The routers that are a way out, and until when.
    routers: Vec<(Ipv6Addr, Instant)>,
    /// The prefixes that are on the link, and until when.
    on_link: Vec<(Prefix, Instant)>,
    /// The DNS servers that were advertised, and until when.
    dns: Vec<(Ipv6Addr, Instant)>,
    made: Vec<Made>,
    /// By how much this interface changes its temporary addresses early.
    desync: Option<Duration>,
    /// When the first of all these times is up.
    due: Option<Instant>,
    /// The earliest moment an event is set for that looks at these times.
    scheduled: Option<Instant>,
}

fn after(now: Instant, seconds: u32) -> Instant {
    if seconds == FOREVER {
        Instant::FAR
    } else {
        now + Duration::from_secs(u64::from(seconds))
    }
}

/// The address of the interface on its link, which its messages of neighbor discovery come
/// from.
fn on_link_address(iface: &Iface) -> Option<Ipv6Addr> {
    iface
        .addresses
        .iter()
        .find_map(|prefix| match prefix.addr() {
            IpAddr::V6(addr) if is_link_local_v6(addr) => Some(addr),
            _ => None,
        })
}

// The router's side.

/// Sends an advertisement of what `advertised` says to `dst`.
fn advertise_to(
    context: &mut Context<'_>,
    iface: &Arc<Iface>,
    advertised: &RouterAdvertisements,
    dst: Ipv6Addr,
    lifetime: Duration,
) {
    let Some(src) = on_link_address(iface) else {
        return;
    };
    let seconds = |duration: Duration| u32::try_from(duration.as_secs()).unwrap_or(FOREVER);
    let prefixes = advertised
        .prefixes
        .iter()
        .filter_map(|prefix| match prefix.network().addr() {
            IpAddr::V6(network) => Some(ndp::PrefixInformation {
                prefix: network,
                prefix_len: prefix.len(),
                on_link: true,
                autonomous: prefix.len() == 64,
                valid_lifetime: seconds(advertised.valid_lifetime),
                preferred_lifetime: seconds(
                    advertised.preferred_lifetime.min(advertised.valid_lifetime),
                ),
            }),
            IpAddr::V4(_) => None,
        });
    // The servers, for three times as long as the longest wait for the next advertisement
    // (RFC 8106, section 5.1).
    let dns = advertised.dns.chunks(127).map(|servers| ndp::DnsServers {
        lifetime: (3 * MAX_INTERVAL).as_secs() as u32,
        servers: servers.iter().copied().collect(),
    });
    let options = ndp::Options {
        source_link: iface.link_address(),
        target_link: None,
        mtu: advertised.mtu,
        prefixes: prefixes.collect(),
        dns: dns.collect(),
    };
    let message = ndp::Message::RouterAdvert {
        hop_limit: advertised.hop_limit,
        managed: advertised.managed,
        other: advertised.other,
        lifetime: lifetime.as_secs().min(9000) as u16,
        reachable_time: 0,
        retransmit_time: 0,
        options,
    };
    send_ndp(context, iface, src, dst, None, &message);
}

/// Has the interface begin to advertise at `now`, or advertise anew what has changed. An
/// interface that begins tells the routers of groups that it listens where routers are
/// asked.
pub(crate) fn begin(inner: &Inner, iface: &Arc<Iface>, now: Instant) {
    let mut routers = iface
        .state
        .routers
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let listens = std::mem::replace(&mut routers.listens, true);
    routers.initial = INITIAL;
    let first =
        now + Duration::from_millis(inner.random_below(ANSWER_DELAY.as_millis() as u64 + 1));
    routers.next = Some(first);
    drop(routers);
    schedule(inner, first, Event::Advertise { iface: iface.id });
    if !listens {
        let mut context = Context::new(inner, now);
        super::group::join(&mut context, iface, IpAddr::V6(mld::ALL_ROUTERS));
        context.finish();
    }
}

/// Tells the hosts on the link that the interface is no longer their way out (RFC 4861,
/// section 6.2.5).
pub(crate) fn end(
    context: &mut Context<'_>,
    iface: &Arc<Iface>,
    advertised: &RouterAdvertisements,
) {
    let mut routers = iface
        .state
        .routers
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    routers.next = None;
    routers.initial = 0;
    let listened = std::mem::replace(&mut routers.listens, false);
    drop(routers);
    advertise_to(context, iface, advertised, mld::ALL_NODES, Duration::ZERO);
    if listened {
        super::group::leave(context, iface, IpAddr::V6(mld::ALL_ROUTERS));
    }
}

/// Sends the advertisement to all hosts that is due, and sets the time of the next one.
pub(crate) fn advertise(context: &mut Context<'_>, iface: &Arc<Iface>) {
    let Some(advertised) = iface.advertise.clone() else {
        return;
    };
    let now = context.now;
    let mut routers = iface
        .state
        .routers
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if routers.next.is_none_or(|next| next > now) {
        return;
    }
    // The interface speaks from its address on the link: until it has one, it waits.
    if on_link_address(iface).is_none() {
        let later = now + Duration::from_secs(1);
        routers.next = Some(later);
        drop(routers);
        return schedule(context.inner, later, Event::Advertise { iface: iface.id });
    }
    let span = (MAX_INTERVAL - MIN_INTERVAL).as_millis() as u64;
    let mut wait = MIN_INTERVAL + Duration::from_millis(context.inner.random_below(span + 1));
    if routers.initial > 0 {
        routers.initial -= 1;
        if routers.initial > 0 {
            wait = wait.min(INITIAL_INTERVAL);
        }
    }
    routers.last = Some(now);
    routers.next = Some(now + wait);
    drop(routers);
    schedule(
        context.inner,
        now + wait,
        Event::Advertise { iface: iface.id },
    );
    advertise_to(
        context,
        iface,
        &advertised,
        mld::ALL_NODES,
        advertised.lifetime,
    );
}

/// Takes a router solicitation: an interface that advertises answers all hosts a little
/// later, no sooner than three seconds after it last did (RFC 4861, section 6.2.6).
fn solicited(context: &mut Context<'_>, packet: &Packet<'_>, options: &ndp::Options) {
    let iface = packet.iface;
    let IpAddr::V6(src) = packet.src else { return };
    // A host without an address cannot say what its hardware address is.
    if src.is_unspecified() && options.source_link.is_some() {
        return;
    }
    if iface.advertise.is_none() {
        return;
    }
    let now = context.now;
    let mut routers = iface
        .state
        .routers
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let mut at = now
        + Duration::from_millis(
            context
                .inner
                .random_below(ANSWER_DELAY.as_millis() as u64 + 1),
        );
    if let Some(last) = routers.last {
        at = at.max(last + BETWEEN);
    }
    if routers.next.is_none_or(|next| at < next) {
        routers.next = Some(at);
        drop(routers);
        schedule(context.inner, at, Event::Advertise { iface: iface.id });
    }
}

// The host's side.

/// The interface has an address on its link now: one that accepts advertisements asks for
/// routers, and one that advertises starts to.
pub(crate) fn address_ready(inner: &Inner, iface: &Arc<Iface>, addr: IpAddr, now: Instant) {
    let IpAddr::V6(v6) = addr else { return };
    if !is_link_local_v6(v6) {
        return;
    }
    if iface.advertise.is_some() {
        begin(inner, iface, now);
    }
    if iface.accept_advertisements {
        let first =
            now + Duration::from_millis(inner.random_below(SOLICIT_DELAY.as_millis() as u64 + 1));
        schedule(inner, first, Event::Solicit { iface: iface.id });
    }
}

/// Asks for routers once more, unless one has answered or the interface has asked often
/// enough (RFC 4861, section 6.3.7).
pub(crate) fn solicit(context: &mut Context<'_>, iface: &Arc<Iface>) {
    let Some(src) = on_link_address(iface) else {
        return;
    };
    let mut routers = iface
        .state
        .routers
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if routers.heard || routers.solicits >= SOLICITS || !iface.accept_advertisements {
        return;
    }
    routers.solicits += 1;
    drop(routers);
    schedule(
        context.inner,
        context.now + SOLICIT_INTERVAL,
        Event::Solicit { iface: iface.id },
    );
    let options = ndp::Options {
        source_link: iface.link_address(),
        ..ndp::Options::default()
    };
    send_ndp(
        context,
        iface,
        src,
        mld::ALL_ROUTERS,
        None,
        &ndp::Message::RouterSolicit { options },
    );
}

/// The interface identifier of a new temporary address: random bits, with the bit cleared
/// that would say the identifier is unique in the world (RFC 8981, section 3.3.1).
fn temporary_id(inner: &Inner) -> u64 {
    inner.random_below(u64::MAX) & !(1 << 57)
}

/// Makes an address in `prefix` and starts taking it into use. Returns it unless the
/// interface has it already.
fn make(
    context: &mut Context<'_>,
    iface: &Arc<Iface>,
    prefix: Ipv6Addr,
    temporary: bool,
    attempt: u8,
) -> Option<Ipv6Addr> {
    let inner = context.inner;
    let id = if temporary {
        temporary_id(inner)
    } else {
        stable_id(
            &inner.keys.interface,
            prefix,
            iface.link_address()?,
            attempt,
        )
    };
    let addr = with_id(prefix, id);
    let address = Prefix::new(IpAddr::V6(addr), 64).expect("sixty-four bits fit");
    crate::stack::add_address(inner, iface.id, address, temporary).ok()?;
    Some(addr)
}

/// Takes a router advertisement on an interface that accepts them (RFC 4861, section 6.3.4;
/// RFC 4862, section 5.5.3).
#[allow(clippy::too_many_arguments)]
fn advertised(
    context: &mut Context<'_>,
    packet: &Packet<'_>,
    hop_limit: u8,
    lifetime: u16,
    options: &ndp::Options,
) {
    let iface = packet.iface;
    let IpAddr::V6(router) = packet.src else {
        return;
    };
    // Routers advertise from their address on the link.
    if !iface.accept_advertisements || !is_link_local_v6(router) {
        return;
    }
    let (now, inner) = (context.now, context.inner);
    let mut routers = iface
        .state
        .routers
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    routers.heard = true;
    // Whether the router is a way out, and for how long.
    routers.routers.retain(|(known, _)| *known != router);
    if lifetime > 0 && routers.routers.len() < MAX_ROUTERS {
        routers
            .routers
            .push((router, now + Duration::from_secs(u64::from(lifetime))));
    }
    // Each option says for how long its own servers may be used.
    for announced in &options.dns {
        for server in &announced.servers {
            routers.dns.retain(|(known, _)| known != server);
            if announced.lifetime > 0 && routers.dns.len() < MAX_DNS {
                routers.dns.push((*server, after(now, announced.lifetime)));
            }
        }
    }
    let mut to_make = Vec::new();
    for information in &options.prefixes {
        let Ok(prefix) = Prefix::new(IpAddr::V6(information.prefix), information.prefix_len) else {
            continue;
        };
        let prefix = prefix.network();
        if is_link_local_v6(information.prefix)
            || information.preferred_lifetime > information.valid_lifetime
        {
            continue;
        }
        if information.on_link {
            routers.on_link.retain(|(known, _)| *known != prefix);
            if information.valid_lifetime > 0 && routers.on_link.len() < MAX_PREFIXES {
                routers
                    .on_link
                    .push((prefix, after(now, information.valid_lifetime)));
            }
        }
        if !information.autonomous || information.prefix_len != 64 {
            continue;
        }
        let IpAddr::V6(network) = prefix.addr() else {
            continue;
        };
        let (valid, preferred) = (
            after(now, information.valid_lifetime),
            after(now, information.preferred_lifetime),
        );
        let desync = *routers.desync.get_or_insert_with(|| {
            Duration::from_millis(inner.random_below(DESYNC.as_millis() as u64 + 1))
        });
        let mut has = [false, false];
        for made in routers
            .made
            .iter_mut()
            .filter(|made| made.prefix == network)
        {
            // An advertisement lengthens the life of an address as it likes, and shortens
            // it to no less than two hours unless what is left is less already.
            let left = made.valid.since(now);
            if valid > made.valid || valid.since(now) > TWO_HOURS {
                made.valid = valid;
            } else if left > TWO_HOURS {
                made.valid = now + TWO_HOURS;
            }
            made.preferred = preferred.min(made.valid);
            if made.temporary {
                // A temporary address lives no longer than its kind may, whatever is
                // advertised.
                made.valid = made.valid.min(made.since + TEMP_VALID);
                made.preferred = made.preferred.min(made.since + (TEMP_PREFERRED - desync));
            }
            has[usize::from(made.temporary)] |= !made.replaced || !made.temporary;
        }
        if !has[1] {
            // A temporary address that got no successor when its time was nearly up is used
            // on, now that it has more time.
            let again = routers
                .made
                .iter_mut()
                .filter(|made| {
                    made.prefix == network
                        && made.temporary
                        && made.preferred.since(now) > REGEN_ADVANCE
                })
                .max_by_key(|made| made.since);
            if let Some(made) = again {
                made.replaced = false;
                has[1] = true;
            }
        }
        if information.valid_lifetime == 0 {
            continue;
        }
        for temporary in [false, true] {
            // A temporary address is made only while it would be of use for a while.
            let worth =
                !temporary || information.preferred_lifetime as u64 > REGEN_ADVANCE.as_secs();
            let room = routers.made.len() + to_make.len() < MAX_ADDRESSES;
            if !has[usize::from(temporary)] && worth && room {
                to_make.push((network, temporary, valid, preferred, desync));
            }
        }
    }
    drop(routers);
    for (network, temporary, valid, preferred, desync) in to_make {
        let Some(addr) = make(context, iface, network, temporary, 0) else {
            continue;
        };
        let (valid, preferred) = if temporary {
            (
                valid.min(now + TEMP_VALID),
                preferred.min(now + (TEMP_PREFERRED - desync)),
            )
        } else {
            (valid, preferred)
        };
        let made = Made {
            addr,
            prefix: network,
            temporary,
            since: now,
            preferred,
            valid,
            attempt: 0,
            replaced: false,
        };
        iface
            .state
            .routers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .made
            .push(made);
    }
    // What the advertisement says about the link as a whole.
    let mtu = options
        .mtu
        .map(|mtu| mtu as usize)
        .filter(|mtu| (crate::wire::ipv6::MIN_MTU..=iface.mtu).contains(mtu));
    let hop_limit = (hop_limit != 0).then_some(hop_limit);
    apply(
        context,
        iface,
        mtu.or(iface.mtu6),
        hop_limit.or(iface.hop_limit6),
    );
}

/// Brings the configuration in line with what the interface has learned: the routes through
/// its routers and to the prefixes on its link, the addresses that are no longer used for new
/// connections, and the DNS servers. Sets the timer for when the first of them runs out.
fn apply(
    context: &mut Context<'_>,
    iface: &Arc<Iface>,
    mtu6: Option<usize>,
    hop_limit6: Option<u8>,
) {
    let now = context.now;
    let mut routers = iface
        .state
        .routers
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let mut routes: Vec<(Prefix, Hop)> = routers
        .on_link
        .iter()
        .map(|(prefix, _)| {
            (
                *prefix,
                Hop {
                    interface: iface.id,
                    gateway: None,
                },
            )
        })
        .collect();
    // The router that was heard of last is the way out.
    if let Some((router, _)) = routers.routers.last() {
        let everything = Prefix::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).expect("no bits fit");
        routes.push((
            everything,
            Hop {
                interface: iface.id,
                gateway: Some(IpAddr::V6(*router)),
            },
        ));
    }
    let deprecated: Vec<IpAddr> = routers
        .made
        .iter()
        .filter(|made| made.preferred <= now)
        .map(|made| IpAddr::V6(made.addr))
        .collect();
    let dns: Vec<Ipv6Addr> = routers.dns.iter().map(|(server, _)| *server).collect();
    // The next moment something changes: a time that runs out, or a temporary address that
    // wants its successor made.
    let mut due = routers
        .routers
        .iter()
        .map(|(_, until)| *until)
        .chain(routers.on_link.iter().map(|(_, until)| *until))
        .chain(routers.dns.iter().map(|(_, until)| *until))
        .min();
    for made in &routers.made {
        let regenerate = (made.temporary && !made.replaced && made.preferred > now)
            .then(|| made.preferred.before(REGEN_ADVANCE).max(now));
        let preferred = (made.preferred > now).then_some(made.preferred);
        for moment in [Some(made.valid), preferred, regenerate]
            .into_iter()
            .flatten()
        {
            due = Some(due.map_or(moment, |due| due.min(moment)));
        }
    }
    let due = due.filter(|due| *due != Instant::FAR);
    routers.due = due;
    // An event that is set for an earlier moment looks again when it comes.
    let unset = due.filter(|due| routers.scheduled.is_none_or(|scheduled| *due < scheduled));
    if unset.is_some() {
        routers.scheduled = unset;
    }
    drop(routers);
    if let Some(due) = unset {
        schedule(context.inner, due, Event::Learned { iface: iface.id });
    }
    context
        .inner
        .learned(iface.id, routes, deprecated, dns, mtu6, hop_limit6);
}

/// Does what the lifetimes the interface has learned ask for at this moment: addresses,
/// routers, prefixes and DNS servers whose time is up go, and temporary addresses that will
/// soon no longer be used get a successor.
pub(crate) fn expire(context: &mut Context<'_>, iface: &Arc<Iface>) {
    let now = context.now;
    let mut routers = iface
        .state
        .routers
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if routers.scheduled.is_some_and(|scheduled| scheduled <= now) {
        routers.scheduled = None;
    }
    match routers.due {
        Some(due) if due <= now => {}
        // The times have moved on since the event was set: it is set anew.
        Some(due) if routers.scheduled.is_none() => {
            routers.scheduled = Some(due);
            drop(routers);
            return schedule(context.inner, due, Event::Learned { iface: iface.id });
        }
        _ => return,
    }
    routers.due = None;
    routers.routers.retain(|(_, until)| *until > now);
    routers.on_link.retain(|(_, until)| *until > now);
    routers.dns.retain(|(_, until)| *until > now);
    let gone: Vec<Ipv6Addr> = routers
        .made
        .iter()
        .filter(|made| made.valid <= now)
        .map(|made| made.addr)
        .collect();
    routers.made.retain(|made| made.valid > now);
    // A temporary address that is about to stop being used gets its successor, for as long
    // as the address that stays is used itself.
    let mut successors = Vec::new();
    let stable: Vec<Made> = routers
        .made
        .iter()
        .filter(|made| !made.temporary)
        .copied()
        .collect();
    let desync = routers.desync.unwrap_or_default();
    for made in routers
        .made
        .iter_mut()
        .filter(|made| made.temporary && !made.replaced)
    {
        if made.preferred.before(REGEN_ADVANCE) > now {
            continue;
        }
        made.replaced = true;
        if let Some(stays) = stable
            .iter()
            .find(|stays| stays.prefix == made.prefix && stays.preferred.since(now) > REGEN_ADVANCE)
        {
            successors.push((made.prefix, stays.valid, stays.preferred));
        }
    }
    successors.truncate(MAX_ADDRESSES.saturating_sub(routers.made.len()));
    drop(routers);
    for addr in gone {
        let _ = crate::stack::remove_address(context.inner, iface.id, IpAddr::V6(addr));
    }
    for (prefix, valid, preferred) in successors {
        let Some(addr) = make(context, iface, prefix, true, 0) else {
            continue;
        };
        let made = Made {
            addr,
            prefix,
            temporary: true,
            since: now,
            preferred: preferred.min(now + (TEMP_PREFERRED - desync)),
            valid: valid.min(now + TEMP_VALID),
            attempt: 0,
            replaced: false,
        };
        iface
            .state
            .routers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .made
            .push(made);
    }
    apply(context, iface, iface.mtu6, iface.hop_limit6);
}

/// A neighbor says that it is no router any more: it is no way out from now on (RFC 4861,
/// section 7.2.5).
pub(crate) fn not_a_router(context: &mut Context<'_>, iface: &Arc<Iface>, addr: Ipv6Addr) {
    let mut routers = iface
        .state
        .routers
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let before = routers.routers.len();
    routers.routers.retain(|(known, _)| *known != addr);
    let changed = routers.routers.len() != before;
    drop(routers);
    if changed {
        apply(context, iface, iface.mtu6, iface.hop_limit6);
    }
}

/// An address turned out to be another host's. One that the interface made from a prefix is
/// made again with another interface identifier, a few times at most (RFC 7217, section 6;
/// RFC 8981, section 3.4).
pub(crate) fn address_failed(context: &mut Context<'_>, iface: &Arc<Iface>, addr: IpAddr) {
    let IpAddr::V6(v6) = addr else { return };
    let mut routers = iface
        .state
        .routers
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let Some(at) = routers.made.iter().position(|made| made.addr == v6) else {
        return;
    };
    let failed = routers.made.remove(at);
    drop(routers);
    let _ = crate::stack::remove_address(context.inner, iface.id, addr);
    if failed.attempt >= RETRIES {
        return;
    }
    if let Some(addr) = make(
        context,
        iface,
        failed.prefix,
        failed.temporary,
        failed.attempt + 1,
    ) {
        let made = Made {
            addr,
            attempt: failed.attempt + 1,
            ..failed
        };
        iface
            .state
            .routers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .made
            .push(made);
    }
}

/// Takes a router solicitation or advertisement.
pub(crate) fn input(context: &mut Context<'_>, packet: &Packet<'_>, message: &ndp::Message) {
    match message {
        ndp::Message::RouterSolicit { options } => solicited(context, packet, options),
        ndp::Message::RouterAdvert {
            hop_limit,
            lifetime,
            options,
            ..
        } => advertised(context, packet, *hop_limit, *lifetime, options),
        _ => {}
    }
}
