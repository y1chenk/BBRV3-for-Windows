//! ICMP as the IP layer needs it: echo requests are answered, and what cannot be delivered is
//! reported to its sender, no faster than a limit allows (RFC 792, RFC 4443, RFC 1812).

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use hashbrown::HashMap;
use smallvec::SmallVec;
use xtun_wire::Checksum;
use xtun_wire::checksum::Sum;

use super::{Context, Egress, Local, Packet, hook, route, send};
use crate::error::{Error, Result};
use crate::link::neighbor::Sender;
use crate::port::Owner;
use crate::stats::DropReason;
use crate::tcp::pmtu::Signal;
use crate::tcp::{Tuple, demux};
use crate::time::Instant;
use crate::udp;
use crate::wire::{icmpv4, icmpv6, ipv4, ipv6, ndp, protocol, tcp};

/// How many errors a second the stack sends.
const RATE: u64 = 1000;
/// How many errors the stack sends at once after a quiet time.
const BURST: u64 = 50;
/// How long the stack waits between two errors to one address.
const PER_DESTINATION: Duration = Duration::from_secs(1);
/// How many addresses the stack remembers having sent errors to.
const DESTINATIONS: usize = 1024;
/// How long an IPv4 error message is at most, IP header included (RFC 1812, section 4.3.2.3).
const QUOTE_V4: usize = 576;
/// The type of an ICMP echo request over IPv4 (RFC 792).
const ECHO_REQUEST_V4: u8 = 8;

/// Keeps the stack from sending errors faster than it should.
#[derive(Debug)]
pub(crate) struct Limiter {
    /// How many errors may be sent now, in thousandths.
    tokens: u64,
    /// When `tokens` was last brought up to date.
    filled: Instant,
    /// When the last error went to each address.
    last: HashMap<IpAddr, Instant>,
}

impl Limiter {
    pub fn new(now: Instant) -> Limiter {
        Limiter {
            tokens: BURST * 1000,
            filled: now,
            last: HashMap::new(),
        }
    }

    /// Whether an error may go to `dst` now; if so it counts as sent.
    pub fn allow(&mut self, now: Instant, dst: IpAddr) -> bool {
        let passed = now.since(self.filled).as_micros() as u64;
        // A token every millisecond, counted in thousandths of tokens: one a microsecond.
        self.tokens = (self.tokens + passed * RATE / 1000).min(BURST * 1000);
        self.filled = now;
        if self.tokens < 1000 {
            return false;
        }
        if self
            .last
            .get(&dst)
            .is_some_and(|last| now.since(*last) < PER_DESTINATION)
        {
            return false;
        }
        if self.last.len() >= DESTINATIONS {
            self.last
                .retain(|_, last| now.since(*last) < PER_DESTINATION);
            if self.last.len() >= DESTINATIONS {
                return false;
            }
        }
        self.last.insert(dst, now);
        self.tokens -= 1000;
        true
    }
}

/// What is wrong with a packet that its sender is told about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Problem {
    /// No route leads to its destination.
    Network,
    /// Its destination does not answer on the link.
    Host,
    /// Nothing takes its protocol.
    Protocol,
    /// Nothing listens on its port.
    Port,
    /// A filter refused it.
    Prohibited,
    /// It is larger than the next link takes, whose MTU this is.
    TooBig(u32),
    /// It ran out of hops.
    Hops,
    /// Its fragments did not all arrive in time.
    Reassembly,
    /// Its header is wrong: an ICMPv6 code and the byte that is wrong.
    Parameter { code: u8, pointer: u32 },
}

/// Whether an address is one that errors can be sent to.
fn answerable(packet: &Packet<'_>) -> bool {
    match packet.src {
        IpAddr::V4(src) => {
            !(src.is_unspecified()
                || src.is_multicast()
                || src.is_broadcast()
                || packet
                    .iface
                    .addresses
                    .iter()
                    .any(|prefix| prefix.broadcast() == Some(src)))
        }
        IpAddr::V6(src) => !(src.is_unspecified() || src.is_multicast()),
    }
}

/// Whether a packet is itself an ICMP error, which no error is sent about. A fragment that
/// is not the first carries no ICMP header to tell.
fn is_error(packet: &Packet<'_>) -> bool {
    let payload = packet.payload();
    match (packet.protocol, packet.dst) {
        _ if !first_fragment(packet) => false,
        (protocol::ICMP, IpAddr::V4(_)) => {
            icmpv4::Message::parse(payload, false).is_ok_and(|message| message.is_error())
        }
        (protocol::ICMPV6, IpAddr::V6(_)) => {
            icmpv6::Message::parse(payload).is_ok_and(|message| message.is_error())
        }
        _ => false,
    }
}

/// Whether a packet is whole, or the first of its fragments.
fn first_fragment(packet: &Packet<'_>) -> bool {
    hook::layout(packet.data).is_none_or(|(_, _, first)| first)
}

/// Tells the sender of `packet` what is wrong with it, unless the rules for errors forbid it
/// (RFC 1122, section 3.2.2; RFC 4443, section 2.4).
pub(crate) fn error(context: &mut Context<'_>, packet: &Packet<'_>, problem: Problem) {
    if !answers(packet, problem) {
        return;
    }
    let about = About {
        src: packet.src,
        dst: packet.dst,
        port: packet.port,
        data: packet.data,
        protocol_at: next_header_at(packet),
    };
    report(context, &about, problem);
}

/// Whether the sender of `packet` may be told of `problem` with it.
pub(crate) fn answers(packet: &Packet<'_>, problem: Problem) -> bool {
    // A packet that went to many is not answered by all of them, except where the answer is
    // what makes path MTU discovery and option processing work for groups.
    let to_many =
        matches!(packet.local, Local::Broadcast | Local::Multicast) || packet.dst.is_multicast();
    let excepted = packet.dst.is_ipv6()
        && matches!(
            problem,
            Problem::TooBig(_)
                | Problem::Parameter {
                    code: ipv6::PROBLEM_OPTION,
                    ..
                }
        );
    // Nor is a fragment of IPv4 that is not the first (RFC 1122, section 3.2.2).
    let later_fragment = packet.dst.is_ipv4() && !first_fragment(packet);
    !(to_many && !excepted) && !later_fragment && answerable(packet) && !is_error(packet)
}

/// Tells `src` of `problem` with a packet it sent to `dst`, which arrived on the port `port`
/// of its interface and of which `quote` is the beginning. The packet itself is gone: whoever
/// kept its beginning has asked [`answers`] while it was there.
pub(crate) fn error_quoted(
    context: &mut Context<'_>,
    src: IpAddr,
    dst: IpAddr,
    port: usize,
    quote: &[u8],
    problem: Problem,
) {
    let about = About {
        src,
        dst,
        port,
        data: quote,
        protocol_at: 6,
    };
    report(context, &about, problem);
}

/// The packet an error is about, as far as the error needs it.
struct About<'a> {
    src: IpAddr,
    dst: IpAddr,
    /// The port of the interface the packet arrived on.
    port: usize,
    /// The packet from its IP header on; the error quotes its beginning.
    data: &'a [u8],
    /// Where in an IPv6 packet the byte lies that names its transport protocol.
    protocol_at: u32,
}

/// Tells the peer of a connection that the SYN it sent from `remote` to `local` with the
/// sequence number `seq` was turned away for `problem`. The SYN itself is gone by now: the
/// error quotes its IP header and the first eight bytes behind it as they must have been,
/// which is what a host looks at to find the connection the error is about.
pub(crate) fn error_for_syn(
    context: &mut Context<'_>,
    local: SocketAddr,
    remote: SocketAddr,
    seq: u32,
    port: usize,
    problem: Problem,
) {
    let mut data = [0u8; ipv6::HEADER_LEN + 8];
    let ip_len = match (remote.ip(), local.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let header = ipv4::Header {
                header_len: ipv4::HEADER_LEN,
                total_len: ipv4::HEADER_LEN + tcp::HEADER_LEN,
                tos: 0,
                id: 0,
                dont_fragment: true,
                more_fragments: false,
                fragment_offset: 0,
                ttl: 64,
                protocol: protocol::TCP,
                src,
                dst,
                source_route: false,
            };
            header.emit(&[], &mut data);
            ipv4::HEADER_LEN
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            ipv6::Header::new(src, dst, protocol::TCP, tcp::HEADER_LEN).emit(&mut data);
            ipv6::HEADER_LEN
        }
        _ => return,
    };
    data[ip_len..ip_len + 2].copy_from_slice(&remote.port().to_be_bytes());
    data[ip_len + 2..ip_len + 4].copy_from_slice(&local.port().to_be_bytes());
    data[ip_len + 4..ip_len + 8].copy_from_slice(&seq.to_be_bytes());
    let about = About {
        src: remote.ip(),
        dst: local.ip(),
        port,
        data: &data[..ip_len + 8],
        protocol_at: 6,
    };
    report(context, &about, problem);
}

/// Sends the error about a packet, if the limits on errors allow one now.
fn report(context: &mut Context<'_>, packet: &About<'_>, problem: Problem) {
    if !context
        .inner
        .icmp
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .allow(context.now, packet.src)
    {
        return context.dropped(DropReason::IcmpRateLimit);
    }
    // The error comes from the address the packet went to when that is one of the stack's.
    let own = context.config.local_interface(packet.dst).is_some();
    let config = context.config.clone();
    let Ok(path) = route(&config, packet.src, own.then_some(packet.dst), None) else {
        return context.dropped(DropReason::NoRoute);
    };
    let mut egress = Egress::new(
        packet.src,
        if packet.dst.is_ipv4() {
            protocol::ICMP
        } else {
            protocol::ICMPV6
        },
    );
    egress.port = packet.port;
    let mut header = [0u8; 8];
    match (path.src, packet.src) {
        (IpAddr::V4(_), IpAddr::V4(_)) => {
            use icmpv4::{Message, time_exceeded, unreachable};
            let message = match problem {
                Problem::Network => Message::DestinationUnreachable {
                    code: unreachable::NETWORK,
                    mtu: 0,
                },
                Problem::Host => Message::DestinationUnreachable {
                    code: unreachable::HOST,
                    mtu: 0,
                },
                Problem::Protocol => Message::DestinationUnreachable {
                    code: unreachable::PROTOCOL,
                    mtu: 0,
                },
                Problem::Port => Message::DestinationUnreachable {
                    code: unreachable::PORT,
                    mtu: 0,
                },
                Problem::Prohibited => Message::DestinationUnreachable {
                    code: unreachable::ADMINISTRATIVELY_PROHIBITED,
                    mtu: 0,
                },
                Problem::TooBig(mtu) => Message::DestinationUnreachable {
                    code: unreachable::FRAGMENTATION_NEEDED,
                    mtu: mtu.min(0xffff) as u16,
                },
                Problem::Hops => Message::TimeExceeded {
                    code: time_exceeded::HOPS,
                },
                Problem::Reassembly => Message::TimeExceeded {
                    code: time_exceeded::REASSEMBLY,
                },
                Problem::Parameter { pointer, .. } => Message::ParameterProblem {
                    code: 0,
                    pointer: pointer.min(0xff) as u8,
                },
            };
            let quote = &packet.data[..packet
                .data
                .len()
                .min(QUOTE_V4 - crate::wire::ipv4::HEADER_LEN - icmpv4::HEADER_LEN)];
            message.emit(Sum::ZERO.bytes(quote), &mut header);
            egress.header.extend_from_slice(&header);
            egress.header.extend_from_slice(quote);
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            use icmpv6::{Message, time_exceeded, unreachable};
            let message = match problem {
                Problem::Network => Message::DestinationUnreachable {
                    code: unreachable::NO_ROUTE,
                },
                Problem::Host => Message::DestinationUnreachable {
                    code: unreachable::ADDRESS,
                },
                Problem::Port => Message::DestinationUnreachable {
                    code: unreachable::PORT,
                },
                Problem::Prohibited => Message::DestinationUnreachable {
                    code: unreachable::ADMINISTRATIVELY_PROHIBITED,
                },
                Problem::TooBig(mtu) => Message::PacketTooBig { mtu },
                Problem::Hops => Message::TimeExceeded {
                    code: time_exceeded::HOPS,
                },
                Problem::Reassembly => Message::TimeExceeded {
                    code: time_exceeded::REASSEMBLY,
                },
                // Nothing takes the protocol: the next header that names it is the problem.
                Problem::Protocol => Message::ParameterProblem {
                    code: ipv6::PROBLEM_NEXT_HEADER,
                    pointer: packet.protocol_at,
                },
                Problem::Parameter { code, pointer } => Message::ParameterProblem { code, pointer },
            };
            let quote = &packet.data[..packet
                .data
                .len()
                .min(ipv6::MIN_MTU - ipv6::HEADER_LEN - icmpv6::HEADER_LEN)];
            message.emit(src, dst, Sum::ZERO.bytes(quote), quote.len(), &mut header);
            egress.header.extend_from_slice(&header);
            egress.header.extend_from_slice(quote);
        }
        _ => return,
    }
    context
        .inner
        .stats
        .icmp
        .errors_sent
        .fetch_add(1, Ordering::Relaxed);
    if send(context, &path, egress).is_err() {
        context.dropped(DropReason::NoRoute);
    }
}

/// Where the byte lies that names the transport protocol of an IPv6 packet: in the fixed
/// header, or in the last extension header.
fn next_header_at(packet: &Packet<'_>) -> u32 {
    let data = packet.data;
    let (mut at, mut next, mut named_at) = (ipv6::HEADER_LEN, data[6], 6);
    while at < packet.offset && at + 2 <= data.len() {
        let len = if next == protocol::FRAGMENT {
            ipv6::FRAGMENT_LEN
        } else {
            (usize::from(data[at + 1]) + 1) * 8
        };
        next = data[at];
        named_at = at;
        at += len;
    }
    named_at as u32
}

/// Whether the checksum of an ICMP message is to be taken as right, and whether it is.
fn checksum_ok(packet: &Packet<'_>, sum: impl FnOnce() -> bool) -> bool {
    !packet.unverified() || sum()
}

/// The answer to an echo request: the same data back to where it came from.
fn echo_reply(context: &mut Context<'_>, packet: &Packet<'_>, id: u16, seq: u16) {
    // A request from no address, or from many, has nobody to be answered.
    if !answerable(packet) {
        return context.dropped(DropReason::IpSource);
    }
    let data = &packet.payload()[8..];
    let src = match packet.local {
        Local::Unicast => Some(packet.dst),
        _ => None,
    };
    let mut egress = Egress::new(packet.src, packet.protocol);
    egress.port = packet.port;
    // A request that arrived in fragments is answered in fragments.
    egress.may_fragment = true;
    egress.mtu = context
        .inner
        .path_mtus
        .get(packet.src, context.now)
        .unwrap_or(0);
    egress.body = packet.keep(context.inner, data);
    let config = context.config.clone();
    // An answer to a link-local address leaves through the interface the request came in on.
    let via = match packet.src {
        IpAddr::V6(v6) if crate::address::is_link_local_v6(v6) && !packet.iface.is_loopback() => {
            Some(packet.iface.id)
        }
        _ => None,
    };
    let Ok(path) = route(&config, packet.src, src, via) else {
        return context.dropped(DropReason::NoRoute);
    };
    let mut header = [0u8; 8];
    match (path.src, packet.src) {
        (IpAddr::V4(_), IpAddr::V4(_)) => {
            icmpv4::Message::EchoReply { id, seq }.emit(Sum::ZERO.bytes(data), &mut header)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => icmpv6::Message::EchoReply { id, seq }.emit(
            src,
            dst,
            Sum::ZERO.bytes(data),
            data.len(),
            &mut header,
        ),
        _ => return,
    }
    egress.header = SmallVec::from_slice(&header);
    egress.checksum = Checksum::Valid;
    context
        .inner
        .stats
        .icmp
        .echoes_answered
        .fetch_add(1, Ordering::Relaxed);
    if send(context, &path, egress).is_err() {
        context.dropped(DropReason::NoRoute);
    }
}

/// An echo request or reply to send.
pub(crate) struct Echo {
    /// Where it comes from; the address that the route gives where none is named.
    pub src: Option<IpAddr>,
    pub dst: IpAddr,
    /// The interface it leaves through, where the routes are not to decide.
    pub via: Option<u32>,
    /// Whether it is a reply.
    pub reply: bool,
    pub id: u16,
    pub seq: u16,
    pub payload: Bytes,
    pub tos: u8,
    pub hop_limit: u8,
    /// The socket that counts it while it waits for its device.
    pub owner: Option<Owner>,
}

/// Sends an echo request or reply.
pub(crate) fn send_echo(context: &mut Context<'_>, echo: Echo) -> Result<()> {
    if echo
        .src
        .is_some_and(|src| src.is_ipv4() != echo.dst.is_ipv4())
        || echo.dst.is_unspecified()
    {
        return Err(Error::InvalidInput);
    }
    let config = context.config.clone();
    let path = route(&config, echo.dst, echo.src, echo.via)?;
    let mut egress = Egress::new(
        echo.dst,
        if echo.dst.is_ipv4() {
            protocol::ICMP
        } else {
            protocol::ICMPV6
        },
    );
    egress.tos = echo.tos;
    egress.hop_limit = Some(echo.hop_limit);
    egress.may_fragment = true;
    egress.mtu = context
        .inner
        .path_mtus
        .get(echo.dst, context.now)
        .unwrap_or(0);
    egress.owner = echo.owner.filter(|_| !path.interface.is_loopback());
    let (id, seq, data) = (echo.id, echo.seq, &echo.payload);
    let mut header = [0u8; 8];
    match (path.src, echo.dst) {
        (IpAddr::V4(_), IpAddr::V4(_)) => {
            let message = if echo.reply {
                icmpv4::Message::EchoReply { id, seq }
            } else {
                icmpv4::Message::EchoRequest { id, seq }
            };
            message.emit(Sum::ZERO.bytes(data), &mut header);
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let message = if echo.reply {
                icmpv6::Message::EchoReply { id, seq }
            } else {
                icmpv6::Message::EchoRequest { id, seq }
            };
            message.emit(src, dst, Sum::ZERO.bytes(data), data.len(), &mut header);
        }
        _ => return Err(Error::InvalidInput),
    }
    egress.header = SmallVec::from_slice(&header);
    egress.body = SmallVec::from_iter([echo.payload]);
    egress.checksum = Checksum::Valid;
    send(context, &path, egress)
}

/// Where the packet that an error quotes came from and where it went.
fn ends(quote: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match quote.first()? >> 4 {
        4 if quote.len() >= ipv4::HEADER_LEN => {
            let address = |at: usize| {
                IpAddr::from(<[u8; 4]>::try_from(&quote[at..at + 4]).expect("four bytes"))
            };
            Some((address(12), address(16)))
        }
        6 if quote.len() >= ipv6::HEADER_LEN => {
            let address = |at: usize| {
                IpAddr::from(<[u8; 16]>::try_from(&quote[at..at + 16]).expect("sixteen bytes"))
            };
            Some((address(8), address(24)))
        }
        _ => None,
    }
}

/// The packet an error quotes, as far as it tells whose it was: its protocol, where it came
/// from and where it went, what follows its IP header and extension headers, and how long it
/// was. A fragment that is not the first has no transport header to tell its sender by.
fn quoted(quote: &[u8]) -> Option<(u8, IpAddr, IpAddr, &[u8], usize)> {
    let (src, dst) = ends(quote)?;
    let length = |at: usize| usize::from(u16::from_be_bytes([quote[at], quote[at + 1]]));
    match (src, dst) {
        (IpAddr::V4(_), _) => {
            let header = usize::from(quote[0] & 0x0f) * 4;
            if header < ipv4::HEADER_LEN
                || quote.len() < header
                || u16::from_be_bytes([quote[6], quote[7]]) & 0x1fff != 0
            {
                return None;
            }
            Some((quote[9], src, dst, &quote[header..], length(2)))
        }
        (IpAddr::V6(v6_src), IpAddr::V6(v6_dst)) => {
            // The extension headers, as far as the quote holds them.
            let held = ipv6::Header::new(v6_src, v6_dst, quote[6], quote.len() - ipv6::HEADER_LEN);
            let upper = ipv6::walk(quote, &held)
                .ok()
                .filter(|upper| upper.fragment.is_none_or(|fragment| fragment.offset == 0))?;
            Some((
                upper.protocol,
                src,
                dst,
                &quote[upper.offset..],
                ipv6::HEADER_LEN + length(4),
            ))
        }
        _ => None,
    }
}

/// Hands what an error says to whoever sent the packet it quotes: a connection, a socket
/// that sends datagrams, or a socket that sends echo requests. `quote` is what follows the
/// header of the error: the packet from its IP header on, as much of it as the router sent
/// back.
fn to_transport(context: &mut Context<'_>, error: &Packet<'_>, quote: &[u8], signal: Signal) {
    if signalled(context, (error.src, error.hop_limit), quote, signal) {
        context
            .inner
            .stats
            .icmp
            .errors_received
            .fetch_add(1, Ordering::Relaxed);
    } else {
        context.dropped(DropReason::IcmpUnmatched);
    }
}

/// Tells whoever sent the packet that begins with `quote` that it could not be handed to
/// its next hop on the link: nobody there answers for the address. A packet of the stack
/// itself is reported to the connection or socket that sent it; one that was passed on for
/// another host, to that host if it may be told, through the port `port`.
pub(crate) fn undeliverable(context: &mut Context<'_>, port: usize, quote: &[u8], sender: Sender) {
    let Some((src, dst)) = ends(quote) else {
        return;
    };
    match sender {
        Sender::Stack => {
            signalled(
                context,
                (src, 64),
                quote,
                Signal::Soft(Error::HostUnreachable),
            );
        }
        Sender::Other { told: true } => error_quoted(context, src, dst, port, quote, Problem::Host),
        Sender::Other { told: false } => {}
    }
}

/// Hands `signal` about the packet that begins with `quote` to whoever sent it, as it came
/// from the address `from.0` with `from.1` hops left. Returns whether there is such a sender.
fn signalled(context: &mut Context<'_>, from: (IpAddr, u8), quote: &[u8], signal: Signal) -> bool {
    quoted(quote).is_some_and(|(protocol, src, dst, transport, total)| {
        if transport.len() < 8 {
            return false;
        }
        let word = |at: usize| u16::from_be_bytes([transport[at], transport[at + 1]]);
        let signal = match signal {
            Signal::TooBig { mtu, .. } => Signal::TooBig { mtu, packet: total },
            other => other,
        };
        let (local, remote) = (SocketAddr::new(src, word(0)), SocketAddr::new(dst, word(2)));
        match (protocol, src) {
            (protocol::TCP, _) => {
                let seq =
                    u32::from_be_bytes([transport[4], transport[5], transport[6], transport[7]]);
                demux::error(context, Tuple { local, remote }, seq, signal)
            }
            (protocol::UDP, _) => udp::error(context, local, remote, signal),
            // An echo request: its identifier and sequence number follow its checksum.
            (protocol::ICMP, IpAddr::V4(_)) if transport[0] == ECHO_REQUEST_V4 => context
                .inner
                .echoes
                .error(context, from, src, word(4), word(6), signal),
            (protocol::ICMPV6, IpAddr::V6(_)) if transport[0] == icmpv6::kind::ECHO_REQUEST => {
                context
                    .inner
                    .echoes
                    .error(context, from, src, word(4), word(6), signal)
            }
            _ => false,
        }
    })
}

/// Takes an ICMP message that arrived in an IPv4 packet for the stack.
pub(crate) fn input_v4(context: &mut Context<'_>, packet: &Packet<'_>) {
    let message = match icmpv4::Message::parse(packet.payload(), packet.unverified()) {
        Ok(message) => message,
        Err(crate::wire::Error::Checksum) => return context.dropped(DropReason::TransportChecksum),
        Err(_) => return context.dropped(DropReason::TransportHeader),
    };
    context
        .inner
        .stats
        .icmp
        .received
        .fetch_add(1, Ordering::Relaxed);
    let echoes = &context.inner.echoes;
    match message {
        icmpv4::Message::EchoRequest { id, seq } if packet.local == Local::Unicast => {
            echo_reply(context, packet, id, seq)
        }
        // One for another host is the application's to answer.
        icmpv4::Message::EchoRequest { id, seq }
            if packet.local == Local::Any && echoes.request(context, packet, id, seq) => {}
        icmpv4::Message::EchoReply { id, seq } if echoes.reply(context, packet, id, seq) => {}
        // An echo request that went to many is left unanswered, as hosts commonly do.
        icmpv4::Message::EchoRequest { .. } | icmpv4::Message::EchoReply { .. } => {
            context.dropped(DropReason::NoSocket)
        }
        icmpv4::Message::DestinationUnreachable { code, mtu } => {
            use icmpv4::unreachable;
            let signal = match code {
                unreachable::FRAGMENTATION_NEEDED => Signal::TooBig {
                    mtu: usize::from(mtu),
                    packet: 0,
                },
                unreachable::PROTOCOL | unreachable::PORT => Signal::Refused,
                // The network cannot be reached, is unknown, or is closed to this host.
                unreachable::NETWORK | 6 | 9 | 11 => Signal::Soft(Error::NetworkUnreachable),
                _ => Signal::Soft(Error::HostUnreachable),
            };
            to_transport(
                context,
                packet,
                &packet.payload()[icmpv4::HEADER_LEN..],
                signal,
            );
        }
        icmpv4::Message::TimeExceeded {
            code: icmpv4::time_exceeded::HOPS,
        } => to_transport(
            context,
            packet,
            &packet.payload()[icmpv4::HEADER_LEN..],
            Signal::HopsExceeded,
        ),
        icmpv4::Message::TimeExceeded { .. } | icmpv4::Message::ParameterProblem { .. } => {
            to_transport(
                context,
                packet,
                &packet.payload()[icmpv4::HEADER_LEN..],
                Signal::Soft(Error::HostUnreachable),
            );
        }
        // Source quench is among these: it is passed over without a word (RFC 6633).
        icmpv4::Message::Redirect { .. } | icmpv4::Message::Other { .. } => {
            context.dropped(DropReason::IcmpIgnored)
        }
    }
}

/// Takes a message of neighbor discovery (RFC 4861). It counts only on a link where
/// neighbors are to be found, and only if no router has passed it on: it arrives with all
/// its hops left.
fn neighbor_discovery(context: &mut Context<'_>, packet: &Packet<'_>) {
    if packet.iface.link_address().is_none() || packet.hop_limit != 255 {
        return context.dropped(DropReason::IcmpIgnored);
    }
    match ndp::Message::parse(packet.payload()) {
        Ok(Some(message)) => crate::link::neighbor::ndp_input(context, packet, &message),
        // A redirect: the stack keeps to its routes.
        Ok(None) => context.dropped(DropReason::IcmpIgnored),
        Err(_) => context.dropped(DropReason::TransportHeader),
    }
}

/// Takes an ICMPv6 message that arrived for the stack.
pub(crate) fn input_v6(context: &mut Context<'_>, packet: &Packet<'_>) {
    let (IpAddr::V6(src), IpAddr::V6(dst)) = (packet.src, packet.dst) else {
        return;
    };
    let payload = packet.payload();
    let message = match icmpv6::Message::parse(payload) {
        Ok(message) => message,
        Err(_) => return context.dropped(DropReason::TransportHeader),
    };
    if !checksum_ok(packet, || icmpv6::verify(src, dst, payload)) {
        return context.dropped(DropReason::TransportChecksum);
    }
    context
        .inner
        .stats
        .icmp
        .received
        .fetch_add(1, Ordering::Relaxed);
    if (icmpv6::kind::ROUTER_SOLICIT..=icmpv6::kind::REDIRECT).contains(&payload[0]) {
        return neighbor_discovery(context, packet);
    }
    if matches!(
        payload[0],
        icmpv6::kind::MLD_QUERY
            | icmpv6::kind::MLD_REPORT
            | icmpv6::kind::MLD_DONE
            | icmpv6::kind::MLD2_REPORT
    ) {
        return crate::link::group::mld_input(context, packet);
    }
    let echoes = &context.inner.echoes;
    match message {
        icmpv6::Message::EchoRequest { id, seq } if packet.local != Local::Any => {
            echo_reply(context, packet, id, seq)
        }
        // One for another host is the application's to answer.
        icmpv6::Message::EchoRequest { id, seq } if echoes.request(context, packet, id, seq) => {}
        icmpv6::Message::EchoReply { id, seq } if echoes.reply(context, packet, id, seq) => {}
        icmpv6::Message::EchoRequest { .. } | icmpv6::Message::EchoReply { .. } => {
            context.dropped(DropReason::NoSocket)
        }
        icmpv6::Message::DestinationUnreachable { code } => {
            let signal = match code {
                icmpv6::unreachable::PORT => Signal::Refused,
                icmpv6::unreachable::NO_ROUTE => Signal::Soft(Error::NetworkUnreachable),
                _ => Signal::Soft(Error::HostUnreachable),
            };
            to_transport(context, packet, &payload[icmpv6::HEADER_LEN..], signal);
        }
        icmpv6::Message::PacketTooBig { mtu } => to_transport(
            context,
            packet,
            &payload[icmpv6::HEADER_LEN..],
            Signal::TooBig {
                mtu: mtu as usize,
                packet: 0,
            },
        ),
        icmpv6::Message::TimeExceeded {
            code: icmpv6::time_exceeded::HOPS,
        } => to_transport(
            context,
            packet,
            &payload[icmpv6::HEADER_LEN..],
            Signal::HopsExceeded,
        ),
        icmpv6::Message::TimeExceeded { .. } | icmpv6::Message::ParameterProblem { .. } => {
            to_transport(
                context,
                packet,
                &payload[icmpv6::HEADER_LEN..],
                Signal::Soft(Error::HostUnreachable),
            );
        }
        icmpv6::Message::Other { .. } => context.dropped(DropReason::IcmpIgnored),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_are_sent_no_faster_than_the_limit() {
        let start = Instant::from_secs(10);
        let mut limiter = Limiter::new(start);
        let addr = |index: u32| IpAddr::from(index.to_be_bytes());
        let sent = (0..200)
            .filter(|index| limiter.allow(start, addr(*index)))
            .count();
        assert_eq!(
            sent, BURST as usize,
            "a burst, then nothing more at the same moment"
        );
        // Ten milliseconds bring ten more.
        let later = start + Duration::from_millis(10);
        let sent = (200..400)
            .filter(|index| limiter.allow(later, addr(*index)))
            .count();
        assert_eq!(sent, 10);
        // A long quiet time brings no more than a burst.
        let much_later = later + Duration::from_secs(60);
        let sent = (400..600)
            .filter(|index| limiter.allow(much_later, addr(*index)))
            .count();
        assert_eq!(sent, BURST as usize);
    }

    #[test]
    fn one_address_gets_one_error_a_second() {
        let start = Instant::from_secs(10);
        let mut limiter = Limiter::new(start);
        let dst = IpAddr::from([10, 0, 0, 1]);
        assert!(limiter.allow(start, dst));
        assert!(!limiter.allow(start + Duration::from_millis(999), dst));
        assert!(limiter.allow(start + Duration::from_millis(1000), dst));
        assert!(limiter.allow(
            start + Duration::from_millis(1000),
            IpAddr::from([10, 0, 0, 2])
        ));
    }

    #[test]
    fn the_addresses_it_remembers_are_bounded() {
        let start = Instant::from_secs(10);
        let mut limiter = Limiter::new(start);
        let mut now = start;
        for index in 0..(DESTINATIONS as u32 * 3) {
            now += Duration::from_millis(2);
            assert!(
                limiter.allow(now, IpAddr::from(index.to_be_bytes())),
                "address {index}"
            );
            assert!(limiter.last.len() <= DESTINATIONS);
        }
    }
}
