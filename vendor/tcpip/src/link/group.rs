//! Groups: which multicast groups an interface listens to, and how it tells the routers on
//! its link about them, as a host does: IGMP versions 2 and 3 (RFC 2236, RFC 3376) and MLD
//! versions 1 and 2 (RFC 2710, RFC 3810).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use smallvec::SmallVec;
use xtun_wire::Checksum;

use super::{Event, schedule};
use crate::address::is_link_local_v6;
use crate::ip::{self, Context, Egress, Packet};
use crate::stack::{Iface, Inner};
use crate::stats::DropReason;
use crate::time::Instant;
use crate::wire::{igmp, mld, protocol};

/// How often a change is told, so that the loss of one report does not matter (RFC 3376,
/// section 8.1: the robustness variable).
const ROBUSTNESS: u8 = 2;
/// The longest time between two reports of a change in the current versions (RFC 3376,
/// section 8.11; RFC 3810, section 9.11).
const CHANGE_INTERVAL: Duration = Duration::from_secs(1);
/// The same in the older versions (RFC 2236, section 8.10; RFC 2710, section 7.10).
const CHANGE_INTERVAL_OLD: Duration = Duration::from_secs(10);
/// For how long after a query of an older version the routers on the link are taken to
/// speak that version (RFC 3376, section 8.12: two query intervals of 125 seconds and one
/// response interval of ten).
const OLDER_QUERIER: Duration = Duration::from_secs(260);

/// What an interface does about one group.
#[derive(Clone, Copy, Debug)]
struct Member {
    /// How many listen: the application, and the addresses of the interface whose
    /// solicitations go to the group.
    users: usize,
    /// How many reports of a change are still to be sent: that the interface listens, or
    /// that it has stopped.
    changes: u8,
    /// Whether a query about the group waits for its answer.
    asked: bool,
    /// When the next report about the group is due.
    due: Option<Instant>,
}

/// The groups of an interface.
#[derive(Default)]
pub(crate) struct Groups {
    members: HashMap<IpAddr, Member>,
    /// Until when the routers are taken to speak the older version, for IPv4 and IPv6; for
    /// IPv4 also whether that version is the first.
    older: [Option<(Instant, bool)>; 2],
    /// When the answer to a query about all groups is due, for IPv4 and IPv6.
    general: [Option<Instant>; 2],
}

/// Whether routers are told about a group: not about the groups that every host listens
/// to, nor about those that do not reach beyond the host (RFC 3376, section 5; RFC 3810,
/// section 6).
fn reported(group: IpAddr) -> bool {
    match group {
        IpAddr::V4(group) => group.is_multicast() && group != igmp::ALL_HOSTS,
        IpAddr::V6(group) => {
            group.is_multicast() && group != mld::ALL_NODES && group.octets()[1] & 0x0f >= 2
        }
    }
}

impl Groups {
    /// Whether the routers on the link speak the older version at `now`, and for IPv4
    /// whether it is the first.
    fn older(&mut self, v6: bool, now: Instant) -> Option<bool> {
        let slot = &mut self.older[usize::from(v6)];
        match *slot {
            Some((until, first)) if now < until => Some(first),
            _ => {
                *slot = None;
                None
            }
        }
    }
}

/// A report that is due.
enum Report {
    /// The interface listens to the group.
    Listens(IpAddr),
    /// The interface has stopped listening to the group.
    Left(IpAddr),
    /// The groups the interface listens to, in answer to a query about all of them.
    All(Vec<IpAddr>),
}

/// Sends an IGMP message to `dst`.
fn send_igmp(
    context: &mut Context<'_>,
    iface: &Arc<Iface>,
    dst: Ipv4Addr,
    message: &igmp::Message,
) {
    let mut body = Vec::new();
    message.emit(&mut body);
    let mut egress = Egress::new(IpAddr::V4(dst), protocol::IGMP);
    // Routers look into the packet though it is not addressed to them; it stays on the link
    // (RFC 3376, section 4).
    egress.hop_limit = Some(1);
    egress.tos = 0xc0;
    egress.router_alert = true;
    egress.header = SmallVec::from_vec(body);
    egress.checksum = Checksum::Valid;
    let src = ip::select_source(&context.config, iface, IpAddr::V4(dst))
        .filter(|src| src.is_ipv4() && iface.addresses.iter().any(|prefix| prefix.addr() == *src));
    let path = ip::Path::on(
        iface.clone(),
        IpAddr::V4(dst),
        src.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
    );
    if ip::send(context, &path, egress).is_err() {
        context.dropped(DropReason::NoRoute);
    }
}

/// Sends an MLD message to `dst`.
fn send_mld(context: &mut Context<'_>, iface: &Arc<Iface>, dst: Ipv6Addr, message: &mld::Message) {
    // From the address on the link, or from no address while the interface has none yet
    // (RFC 3810, section 5.2.13).
    let src = iface
        .addresses
        .iter()
        .find_map(|prefix| match prefix.addr() {
            IpAddr::V6(addr) if is_link_local_v6(addr) => Some(addr),
            _ => None,
        });
    let src = src.unwrap_or(Ipv6Addr::UNSPECIFIED);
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
    // Behind a hop-by-hop header that has routers look into the packet (RFC 2711).
    let mut egress = Egress::new(IpAddr::V6(dst), protocol::HOP_BY_HOP);
    egress.hop_limit = Some(1);
    egress.header = SmallVec::from_slice(&mld::ROUTER_ALERT);
    egress.header.extend_from_slice(&body);
    egress.checksum = Checksum::Valid;
    let path = ip::Path::on(iface.clone(), IpAddr::V6(dst), IpAddr::V6(src));
    if ip::send(context, &path, egress).is_err() {
        context.dropped(DropReason::NoRoute);
    }
}

/// Sends a report in the version the routers on the link speak.
fn send(context: &mut Context<'_>, iface: &Arc<Iface>, older: Option<bool>, report: Report) {
    match (report, older) {
        // The current versions: every report goes to the routers that speak them.
        (Report::Listens(IpAddr::V4(group)), None) => {
            let records = vec![igmp::Record {
                kind: igmp::CHANGE_TO_EXCLUDE,
                group,
                sources: Vec::new(),
            }];
            send_igmp(
                context,
                iface,
                igmp::ALL_V3_ROUTERS,
                &igmp::Message::Report3 { records },
            );
        }
        (Report::Left(IpAddr::V4(group)), None) => {
            let records = vec![igmp::Record {
                kind: igmp::CHANGE_TO_INCLUDE,
                group,
                sources: Vec::new(),
            }];
            send_igmp(
                context,
                iface,
                igmp::ALL_V3_ROUTERS,
                &igmp::Message::Report3 { records },
            );
        }
        (Report::Listens(IpAddr::V6(group)), None) => {
            let records = vec![mld::Record {
                kind: mld::CHANGE_TO_EXCLUDE,
                group,
                sources: Vec::new(),
            }];
            send_mld(
                context,
                iface,
                mld::ALL_V2_ROUTERS,
                &mld::Message::Report2 { records },
            );
        }
        (Report::Left(IpAddr::V6(group)), None) => {
            let records = vec![mld::Record {
                kind: mld::CHANGE_TO_INCLUDE,
                group,
                sources: Vec::new(),
            }];
            send_mld(
                context,
                iface,
                mld::ALL_V2_ROUTERS,
                &mld::Message::Report2 { records },
            );
        }
        (Report::All(groups), None) => {
            let v4: Vec<igmp::Record> = groups
                .iter()
                .filter_map(|group| match group {
                    IpAddr::V4(group) => Some(igmp::Record {
                        kind: igmp::MODE_IS_EXCLUDE,
                        group: *group,
                        sources: Vec::new(),
                    }),
                    IpAddr::V6(_) => None,
                })
                .collect();
            let v6: Vec<mld::Record> = groups
                .iter()
                .filter_map(|group| match group {
                    IpAddr::V6(group) => Some(mld::Record {
                        kind: mld::MODE_IS_EXCLUDE,
                        group: *group,
                        sources: Vec::new(),
                    }),
                    IpAddr::V4(_) => None,
                })
                .collect();
            // As many records as a packet of the smallest size every link carries holds.
            for records in v4.chunks(64) {
                send_igmp(
                    context,
                    iface,
                    igmp::ALL_V3_ROUTERS,
                    &igmp::Message::Report3 {
                        records: records.to_vec(),
                    },
                );
            }
            for records in v6.chunks(32) {
                send_mld(
                    context,
                    iface,
                    mld::ALL_V2_ROUTERS,
                    &mld::Message::Report2 {
                        records: records.to_vec(),
                    },
                );
            }
        }
        // The older versions: a report goes to the group itself, where the other listeners
        // hear it; that the interface has left goes to the routers.
        (Report::Listens(IpAddr::V4(group)), Some(first)) => {
            let version = if first {
                igmp::Version::V1
            } else {
                igmp::Version::V2
            };
            send_igmp(
                context,
                iface,
                group,
                &igmp::Message::Report { version, group },
            );
        }
        // The first version has no word for it.
        (Report::Left(IpAddr::V4(_)), Some(true)) => {}
        (Report::Left(IpAddr::V4(group)), Some(false)) => send_igmp(
            context,
            iface,
            igmp::ALL_ROUTERS,
            &igmp::Message::Leave { group },
        ),
        (Report::Listens(IpAddr::V6(group)), Some(_)) => {
            send_mld(context, iface, group, &mld::Message::Report { group })
        }
        (Report::Left(IpAddr::V6(group)), Some(_)) => send_mld(
            context,
            iface,
            mld::ALL_ROUTERS,
            &mld::Message::Done { group },
        ),
        (Report::All(groups), Some(_)) => {
            for group in groups {
                send(context, iface, older, Report::Listens(group));
            }
        }
    }
}

/// A moment within `within` from `now`, chosen at random: hosts do not all report at once.
fn some_time(inner: &Inner, now: Instant, within: Duration) -> Instant {
    now + Duration::from_millis(inner.random_below(within.as_millis() as u64 + 1))
}

/// Has the interface listen to `group` for one more user. The first one makes it tell the
/// routers.
pub(crate) fn join(context: &mut Context<'_>, iface: &Arc<Iface>, group: IpAddr) {
    let now = context.now;
    let mut groups = iface
        .state
        .groups
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let older = groups.older(group.is_ipv6(), now);
    let member = groups.members.entry(group).or_insert(Member {
        users: 0,
        changes: 0,
        asked: false,
        due: None,
    });
    member.users += 1;
    if member.users > 1 || !reported(group) {
        return;
    }
    // The first report at once, the others a little later.
    member.changes = ROBUSTNESS - 1;
    member.asked = false;
    let next = some_time(
        context.inner,
        now,
        if older.is_some() {
            CHANGE_INTERVAL_OLD
        } else {
            CHANGE_INTERVAL
        },
    );
    member.due = Some(next);
    drop(groups);
    schedule(
        context.inner,
        next,
        Event::Group {
            iface: iface.id,
            group,
        },
    );
    send(context, iface, older, Report::Listens(group));
}

/// Has one user of `group` go. With the last one the interface stops listening and tells the
/// routers.
pub(crate) fn leave(context: &mut Context<'_>, iface: &Arc<Iface>, group: IpAddr) {
    let now = context.now;
    let mut groups = iface
        .state
        .groups
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let older = groups.older(group.is_ipv6(), now);
    let Some(member) = groups.members.get_mut(&group) else {
        return;
    };
    member.users = member.users.saturating_sub(1);
    if member.users > 0 {
        return;
    }
    if !reported(group) || older.is_some() {
        // The older versions say it once.
        groups.members.remove(&group);
        drop(groups);
        if reported(group) {
            send(context, iface, older, Report::Left(group));
        }
        return;
    }
    member.changes = ROBUSTNESS - 1;
    member.asked = false;
    let next = some_time(context.inner, now, CHANGE_INTERVAL);
    member.due = Some(next);
    drop(groups);
    schedule(
        context.inner,
        next,
        Event::Group {
            iface: iface.id,
            group,
        },
    );
    send(context, iface, None, Report::Left(group));
}

/// Sends the report about `group` that is due.
pub(crate) fn expire(context: &mut Context<'_>, iface: &Arc<Iface>, group: IpAddr) {
    let now = context.now;
    let mut groups = iface
        .state
        .groups
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let older = groups.older(group.is_ipv6(), now);
    let Some(member) = groups.members.get_mut(&group) else {
        return;
    };
    if member.due.is_none_or(|due| due > now) {
        return;
    }
    member.due = None;
    let listens = member.users > 0;
    let change = member.changes > 0;
    if change {
        member.changes -= 1;
        if member.changes > 0 {
            let next = some_time(
                context.inner,
                now,
                if older.is_some() {
                    CHANGE_INTERVAL_OLD
                } else {
                    CHANGE_INTERVAL
                },
            );
            member.due = Some(next);
            schedule(
                context.inner,
                next,
                Event::Group {
                    iface: iface.id,
                    group,
                },
            );
        }
    } else if !member.asked {
        return;
    }
    // A report of a change answers a query as well.
    member.asked = false;
    if !listens && member.changes == 0 {
        groups.members.remove(&group);
    }
    drop(groups);
    // In answer to a query the current versions say what is, where a change says what
    // became.
    let report = match (listens, change) {
        (true, true) => Report::Listens(group),
        (true, false) => Report::All(vec![group]),
        (false, _) => Report::Left(group),
    };
    send(context, iface, older, report);
}

/// Sends the answer to a query about all groups that is due.
pub(crate) fn expire_all(context: &mut Context<'_>, iface: &Arc<Iface>, v6: bool) {
    let now = context.now;
    let mut groups = iface
        .state
        .groups
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if groups.general[usize::from(v6)].is_none_or(|due| due > now) {
        return;
    }
    groups.general[usize::from(v6)] = None;
    let older = groups.older(v6, now);
    let mut all: Vec<IpAddr> = groups
        .members
        .iter()
        .filter(|(group, member)| group.is_ipv6() == v6 && member.users > 0 && reported(**group))
        .map(|(group, _)| *group)
        .collect();
    all.sort_unstable();
    drop(groups);
    if !all.is_empty() {
        send(context, iface, older, Report::All(all));
    }
}

/// What a query asks: about one group or all of one family, to be answered within
/// `max_response`, in the older version or the current one.
fn asked(
    context: &mut Context<'_>,
    iface: &Arc<Iface>,
    v6: bool,
    group: Option<IpAddr>,
    max_response: Duration,
    old: Option<bool>,
) {
    let now = context.now;
    let inner = context.inner;
    let mut groups = iface
        .state
        .groups
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(first) = old {
        groups.older[usize::from(v6)] = Some((now + OLDER_QUERIER, first));
    }
    let older = groups.older(v6, now);
    let due = some_time(inner, now, max_response);
    if group.is_none() && older.is_none() {
        // One report for all groups, unless one is due sooner.
        if groups.general[usize::from(v6)].is_none_or(|pending| due < pending) {
            groups.general[usize::from(v6)] = Some(due);
            schedule(
                inner,
                due,
                Event::Groups {
                    iface: iface.id,
                    v6,
                },
            );
        }
        return;
    }
    // A report for each group that is asked about, unless one is due sooner.
    for (member_group, member) in groups.members.iter_mut() {
        let matches =
            member_group.is_ipv6() == v6 && group.is_none_or(|group| group == *member_group);
        if !matches || member.users == 0 || !reported(*member_group) {
            continue;
        }
        member.asked = true;
        if member.due.is_none_or(|pending| due < pending) {
            member.due = Some(due);
            schedule(
                inner,
                due,
                Event::Group {
                    iface: iface.id,
                    group: *member_group,
                },
            );
        }
    }
}

/// Another host has reported a group in an older version: the routers know of it, and the
/// answer of this interface is not needed (RFC 2236, section 3).
fn heard(iface: &Iface, group: IpAddr) {
    let mut groups = iface
        .state
        .groups
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(member) = groups.members.get_mut(&group)
        && member.asked
    {
        member.asked = false;
        if member.changes == 0 {
            member.due = None;
        }
    }
}

/// Takes an IGMP message. It counts only if it has never left its link: every IGMP message
/// is sent with one hop to go (RFC 2236, section 2; RFC 3376, section 4).
pub(crate) fn igmp_input(context: &mut Context<'_>, packet: &Packet<'_>) {
    if packet.hop_limit != 1 {
        return context.dropped(DropReason::IcmpIgnored);
    }
    let message = match igmp::Message::parse(packet.payload()) {
        Ok(Some(message)) => message,
        Ok(None) => return context.dropped(DropReason::IcmpIgnored),
        Err(crate::wire::Error::Checksum) => return context.dropped(DropReason::TransportChecksum),
        Err(_) => return context.dropped(DropReason::TransportHeader),
    };
    match message {
        igmp::Message::Query {
            version,
            max_response,
            group,
        } => {
            let old = match version {
                igmp::Version::V1 => Some(true),
                igmp::Version::V2 => Some(false),
                igmp::Version::V3 => None,
            };
            let group = (!group.is_unspecified()).then_some(IpAddr::V4(group));
            asked(context, packet.iface, false, group, max_response, old);
        }
        igmp::Message::Report { group, .. } => heard(packet.iface, IpAddr::V4(group)),
        // What other hosts tell the routers in the current version is not for hosts.
        igmp::Message::Leave { .. } | igmp::Message::Report3 { .. } => {}
    }
}

/// Takes an MLD message. It counts only if it has never left its link: it comes with one hop
/// to go, from an address on the link, or from none for a report of a host that has none yet
/// (RFC 2710, section 3; RFC 3810, sections 5.1.14 and 5.2.13).
pub(crate) fn mld_input(context: &mut Context<'_>, packet: &Packet<'_>) {
    let IpAddr::V6(src) = packet.src else { return };
    let message = match mld::Message::parse(packet.payload()) {
        Ok(Some(message)) => message,
        Ok(None) => return context.dropped(DropReason::IcmpIgnored),
        Err(_) => return context.dropped(DropReason::TransportHeader),
    };
    let query = matches!(message, mld::Message::Query { .. });
    if packet.hop_limit != 1 || !(is_link_local_v6(src) || (src.is_unspecified() && !query)) {
        return context.dropped(DropReason::IcmpIgnored);
    }
    match message {
        mld::Message::Query {
            version2,
            max_response,
            group,
        } => {
            let group = (!group.is_unspecified()).then_some(IpAddr::V6(group));
            asked(
                context,
                packet.iface,
                true,
                group,
                max_response,
                (!version2).then_some(false),
            );
        }
        mld::Message::Report { group } => heard(packet.iface, IpAddr::V6(group)),
        mld::Message::Done { .. } | mld::Message::Report2 { .. } => {}
    }
}
