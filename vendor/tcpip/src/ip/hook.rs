//! Hooks: code of the application that looks at every packet at five points of its way
//! through the stack, the same five that netfilter has, and may change its headers, drop it
//! or take it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use smallvec::SmallVec;
use xtun_wire::Checksum;
use xtun_wire::checksum::Sum;

use crate::wire::{ipv4, ipv6, protocol};

/// What a hook decides about a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The packet goes on.
    Accept,
    /// The packet is dropped.
    Drop,
    /// The hook has taken the packet: the stack does nothing more with it.
    Taken,
}

/// Code that looks at the packets of a stack. Each method is one point on the way of a
/// packet; a hook that has nothing to say at a point leaves the method as it is.
///
/// A hook is called without any lock of the stack held, from whatever thread handles the
/// packet. It may read the headers and change them; the checksums follow.
pub trait Hook: Send + Sync {
    /// A packet has arrived and its IP header was found to be right: before the stack
    /// decides whether it is for the stack or for another host.
    fn prerouting(&self, packet: &mut Packet<'_>) -> Verdict {
        let _ = packet;
        Verdict::Accept
    }

    /// A packet is for the stack itself: before it is handed to what takes its protocol.
    fn input(&self, packet: &mut Packet<'_>) -> Verdict {
        let _ = packet;
        Verdict::Accept
    }

    /// A packet is passed on for another host: after the stack has found its way out.
    fn forward(&self, packet: &mut Packet<'_>) -> Verdict {
        let _ = packet;
        Verdict::Accept
    }

    /// A connection or socket of the stack sends a packet: after the stack has found its
    /// way out. A change of the addresses does not change that way.
    fn output(&self, packet: &mut Packet<'_>) -> Verdict {
        let _ = packet;
        Verdict::Accept
    }

    /// A packet is about to leave through an interface, one of the stack's own or one that
    /// is passed on: before it is cut into fragments if it has to be.
    fn postrouting(&self, packet: &mut Packet<'_>) -> Verdict {
        let _ = packet;
        Verdict::Accept
    }
}

/// The points at which hooks are called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Point {
    Prerouting,
    Input,
    Forward,
    Output,
    Postrouting,
}

/// A packet as a hook sees it: its headers, which the hook may change, and where it came
/// from and goes.
pub struct Packet<'a> {
    /// The IP header, the extension headers of an IPv6 packet, and the beginning of what
    /// follows: enough to hold the ports and the checksum of a TCP or UDP header.
    head: &'a mut SmallVec<[u8; 128]>,
    /// What lies behind `head`, in the pieces the stack holds it in.
    rest: &'a [&'a [u8]],
    /// Where the transport header starts in `head`.
    transport: usize,
    protocol: u8,
    /// Whether what follows the IP header is the beginning of a transport header: not so in
    /// a fragment that is not the first.
    first: bool,
    checksum: Checksum,
    arrived: Option<u32>,
    leaves: Option<u32>,
    changed: bool,
}

impl std::fmt::Debug for Packet<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Packet")
            .field("src", &self.src())
            .field("dst", &self.dst())
            .field("protocol", &self.protocol)
            .field("len", &self.len())
            .finish()
    }
}

/// What kind of field a hook changes, by the checksums that cover it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    /// A field of the IP header that no transport checksum covers.
    Header,
    /// An address: the checksum of an IPv4 header covers it, and so does that of the
    /// transport header.
    Address,
    /// A port: only the checksum of the transport header covers it.
    Port,
}

/// How many bytes of a packet a hook may change: the IP header and extension headers, and
/// behind them a TCP header without options.
pub(crate) fn head_len(transport: usize, total: usize) -> usize {
    (transport + 20).min(total)
}

impl<'a> Packet<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        head: &'a mut SmallVec<[u8; 128]>,
        rest: &'a [&'a [u8]],
        transport: usize,
        protocol: u8,
        first: bool,
        checksum: Checksum,
        arrived: Option<u32>,
        leaves: Option<u32>,
    ) -> Packet<'a> {
        Packet {
            head,
            rest,
            transport,
            protocol,
            first,
            checksum,
            arrived,
            leaves,
            changed: false,
        }
    }

    /// Whether a hook has changed the packet.
    pub(crate) fn changed(&self) -> bool {
        self.changed
    }

    fn v6(&self) -> bool {
        self.head[0] >> 4 == 6
    }

    /// Where the packet comes from.
    pub fn src(&self) -> IpAddr {
        if self.v6() {
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&self.head[8..24]).expect("sixteen bytes"),
            ))
        } else {
            IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(&self.head[12..16]).expect("four bytes"),
            ))
        }
    }

    /// Where the packet goes.
    pub fn dst(&self) -> IpAddr {
        if self.v6() {
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&self.head[24..40]).expect("sixteen bytes"),
            ))
        } else {
            IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(&self.head[16..20]).expect("four bytes"),
            ))
        }
    }

    /// The protocol of what the packet carries behind its IP header and extension headers.
    pub fn protocol(&self) -> u8 {
        self.protocol
    }

    /// The type of service or traffic class.
    pub fn tos(&self) -> u8 {
        if self.v6() {
            (self.head[0] << 4) | (self.head[1] >> 4)
        } else {
            self.head[1]
        }
    }

    /// How many hops the packet has left.
    pub fn hop_limit(&self) -> u8 {
        if self.v6() {
            self.head[7]
        } else {
            self.head[8]
        }
    }

    /// How long the packet is, from its IP header on.
    pub fn len(&self) -> usize {
        self.head.len() + self.rest.iter().map(|piece| piece.len()).sum::<usize>()
    }

    /// Whether the packet has no bytes; it never has none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The interface the packet arrived on; none for a packet of the stack itself.
    pub fn arrived_on(&self) -> Option<u32> {
        self.arrived
    }

    /// The interface the packet leaves through, once the stack has found its way out.
    pub fn leaves_through(&self) -> Option<u32> {
        self.leaves
    }

    /// Whether the packet carries the ports of a TCP or UDP header.
    fn has_ports(&self) -> bool {
        self.first
            && matches!(self.protocol, protocol::TCP | protocol::UDP)
            && self.head.len() >= self.transport + 4
    }

    /// The port the packet comes from, if it carries TCP or UDP and is no later fragment.
    pub fn src_port(&self) -> Option<u16> {
        self.has_ports()
            .then(|| u16::from_be_bytes([self.head[self.transport], self.head[self.transport + 1]]))
    }

    /// The port the packet goes to, if it carries TCP or UDP and is no later fragment.
    pub fn dst_port(&self) -> Option<u16> {
        self.has_ports().then(|| {
            u16::from_be_bytes([self.head[self.transport + 2], self.head[self.transport + 3]])
        })
    }

    /// The whole packet in one piece, from its IP header on.
    pub fn to_vec(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.len());
        bytes.extend_from_slice(self.head);
        for piece in self.rest {
            bytes.extend_from_slice(piece);
        }
        bytes
    }

    /// Where the checksum of the transport header lies in `head`, if the packet has one
    /// that covers its addresses and that is there to be changed.
    fn checksum_at(&self) -> Option<usize> {
        let at = self.transport
            + match self.protocol {
                protocol::TCP => 16,
                protocol::UDP => 6,
                protocol::ICMPV6 if self.v6() => 2,
                _ => return None,
            };
        if !self.first || self.head.len() < at + 2 {
            return None;
        }
        // A datagram over IPv4 that has no checksum stays without one.
        let none = self.protocol == protocol::UDP
            && !self.v6()
            && self.head[at..at + 2] == [0, 0]
            && !matches!(self.checksum, Checksum::Partial { .. });
        (!none).then_some(at)
    }

    /// Brings a checksum at `at` up to date after the bytes `old`, which it covers, became
    /// `new` (RFC 1624). A checksum that is finished holds the complement of the sum, one
    /// that the device is to finish the sum itself.
    fn adjust(&mut self, at: usize, old: &[u8], new: &[u8], finished: bool) {
        let field = u16::from_be_bytes([self.head[at], self.head[at + 1]]);
        let sum = if finished { !field } else { field };
        let mut inverted: SmallVec<[u8; 16]> = SmallVec::from_slice(old);
        for byte in &mut inverted {
            *byte = !*byte;
        }
        let sum = Sum::ZERO.word(sum).bytes(&inverted).bytes(new).fold();
        let field = if finished { !sum } else { sum };
        // A finished UDP checksum of zero is written as all ones.
        let field = if finished && field == 0 && self.protocol == protocol::UDP && at != 10 {
            0xffff
        } else {
            field
        };
        self.head[at..at + 2].copy_from_slice(&field.to_be_bytes());
    }

    /// Writes `new` over the bytes at `at`, and brings the checksums that cover them up to
    /// date.
    fn write(&mut self, at: usize, new: &[u8], field: Field) {
        let old: SmallVec<[u8; 16]> = SmallVec::from_slice(&self.head[at..at + new.len()]);
        if old[..] == *new {
            return;
        }
        self.head[at..at + new.len()].copy_from_slice(new);
        self.changed = true;
        if field != Field::Port && !self.v6() {
            self.adjust(10, &old, new, true);
        }
        let finished = !matches!(self.checksum, Checksum::Partial { .. });
        // A checksum that the device finishes holds the sum of the addresses so far: the
        // device adds the ports with everything else.
        let covered = match field {
            Field::Header => false,
            Field::Address => true,
            Field::Port => finished,
        };
        if covered && let Some(checksum_at) = self.checksum_at() {
            self.adjust(checksum_at, &old, new, finished);
        }
    }

    /// Changes where the packet comes from, to an address of the same family.
    ///
    /// # Panics
    ///
    /// When `src` is of the other family.
    pub fn set_src(&mut self, src: IpAddr) {
        match src {
            IpAddr::V4(src) if !self.v6() => self.write(12, &src.octets(), Field::Address),
            IpAddr::V6(src) if self.v6() => self.write(8, &src.octets(), Field::Address),
            _ => panic!("a packet has addresses of one family"),
        }
    }

    /// Changes where the packet goes, to an address of the same family.
    ///
    /// # Panics
    ///
    /// When `dst` is of the other family.
    pub fn set_dst(&mut self, dst: IpAddr) {
        match dst {
            IpAddr::V4(dst) if !self.v6() => self.write(16, &dst.octets(), Field::Address),
            IpAddr::V6(dst) if self.v6() => self.write(24, &dst.octets(), Field::Address),
            _ => panic!("a packet has addresses of one family"),
        }
    }

    /// Changes the port the packet comes from. Returns whether the packet has one.
    pub fn set_src_port(&mut self, port: u16) -> bool {
        let has = self.has_ports();
        if has {
            self.write(self.transport, &port.to_be_bytes(), Field::Port);
        }
        has
    }

    /// Changes the port the packet goes to. Returns whether the packet has one.
    pub fn set_dst_port(&mut self, port: u16) -> bool {
        let has = self.has_ports();
        if has {
            self.write(self.transport + 2, &port.to_be_bytes(), Field::Port);
        }
        has
    }

    /// Changes the type of service or traffic class.
    pub fn set_tos(&mut self, tos: u8) {
        if self.v6() {
            let bytes = [
                (self.head[0] & 0xf0) | (tos >> 4),
                (self.head[1] & 0x0f) | (tos << 4),
            ];
            self.write(0, &bytes, Field::Header);
        } else {
            // With its neighbour in the header, so that the checksum sees a whole word.
            let bytes = [self.head[0], tos];
            self.write(0, &bytes, Field::Header);
        }
    }

    /// Changes how many hops the packet has left.
    pub fn set_hop_limit(&mut self, hops: u8) {
        if self.v6() {
            self.write(7, &[hops], Field::Header);
        } else {
            let bytes = [hops, self.head[9]];
            self.write(8, &bytes, Field::Header);
        }
    }
}

/// Where the transport header of the packet in `data` starts, what protocol it is, and
/// whether the packet is no later fragment; `None` for a packet whose headers cannot be
/// walked.
pub(crate) fn layout(data: &[u8]) -> Option<(usize, u8, bool)> {
    match data.first()? >> 4 {
        4 => {
            let header = ipv4::Header::parse(data, false).ok()?;
            Some((
                header.header_len,
                header.protocol,
                header.fragment_offset == 0,
            ))
        }
        6 => {
            let header = ipv6::Header::parse(data).ok()?;
            let upper = ipv6::walk(data, &header).ok()?;
            Some((
                upper.offset,
                upper.protocol,
                upper.fragment.is_none_or(|fragment| fragment.offset == 0),
            ))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::udp;

    /// A UDP datagram over IPv4 or IPv6 with all its checksums right.
    fn datagram(v6: bool, payload: &[u8]) -> Vec<u8> {
        let len = udp::HEADER_LEN + payload.len();
        let mut transport = vec![0u8; udp::HEADER_LEN];
        udp::Header {
            src_port: 1000,
            dst_port: 53,
            len,
            checksum: 0,
        }
        .emit(&mut transport);
        transport.extend_from_slice(payload);
        let (mut packet, pseudo) = if v6 {
            let (src, dst): (Ipv6Addr, Ipv6Addr) =
                ("fd00::2".parse().unwrap(), "fd00::1".parse().unwrap());
            let mut packet = vec![0u8; ipv6::HEADER_LEN];
            ipv6::Header::new(src, dst, protocol::UDP, len).emit(&mut packet);
            (
                packet,
                xtun_wire::checksum::pseudo_v6(
                    &src.octets(),
                    &dst.octets(),
                    protocol::UDP,
                    len as u32,
                ),
            )
        } else {
            let (src, dst): (Ipv4Addr, Ipv4Addr) =
                ("10.0.0.2".parse().unwrap(), "10.0.0.1".parse().unwrap());
            let mut packet = vec![0u8; ipv4::HEADER_LEN];
            ipv4::Header::new(src, dst, protocol::UDP, len).emit(&[], &mut packet);
            (
                packet,
                xtun_wire::checksum::pseudo_v4(
                    &src.octets(),
                    &dst.octets(),
                    protocol::UDP,
                    len as u16,
                ),
            )
        };
        let checksum = pseudo.bytes(&transport).checksum();
        transport[6..8].copy_from_slice(&checksum.to_be_bytes());
        packet.extend_from_slice(&transport);
        packet
    }

    /// Whether the checksums of a UDP datagram are right.
    fn sums_right(packet: &[u8]) -> bool {
        let (transport, _, _) = layout(packet).unwrap();
        let len = packet.len() - transport;
        if packet[0] >> 4 == 4 {
            let header = ipv4::Header::parse(packet, true).unwrap();
            xtun_wire::checksum::pseudo_v4(
                &header.src.octets(),
                &header.dst.octets(),
                protocol::UDP,
                len as u16,
            )
            .bytes(&packet[transport..])
            .fold()
                == 0xffff
        } else {
            let header = ipv6::Header::parse(packet).unwrap();
            xtun_wire::checksum::pseudo_v6(
                &header.src.octets(),
                &header.dst.octets(),
                protocol::UDP,
                len as u32,
            )
            .bytes(&packet[transport..])
            .fold()
                == 0xffff
        }
    }

    #[test]
    fn what_a_hook_changes_keeps_the_checksums_right() {
        for v6 in [false, true] {
            let whole = datagram(v6, b"a payload of some length");
            assert!(sums_right(&whole));
            let (transport, protocol, first) = layout(&whole).unwrap();
            let cut = head_len(transport, whole.len());
            let mut head: SmallVec<[u8; 128]> = SmallVec::from_slice(&whole[..cut]);
            let rest = [&whole[cut..]];
            let mut packet = Packet::new(
                &mut head,
                &rest,
                transport,
                protocol,
                first,
                Checksum::Valid,
                Some(1),
                None,
            );
            assert_eq!(
                (
                    packet.src_port(),
                    packet.dst_port(),
                    packet.protocol(),
                    packet.len()
                ),
                (Some(1000), Some(53), protocol::UDP, whole.len())
            );
            assert_eq!(packet.to_vec(), whole);
            assert!(!packet.changed());
            // The same values change nothing.
            packet.set_dst_port(53);
            assert!(!packet.changed());
            if v6 {
                packet.set_src("2001:db8::99".parse().unwrap());
                packet.set_dst("2001:db8::1".parse().unwrap());
            } else {
                packet.set_src("192.0.2.99".parse().unwrap());
                packet.set_dst("192.0.2.1".parse().unwrap());
            }
            assert!(packet.set_src_port(40_000) && packet.set_dst_port(5353));
            packet.set_tos(0xb8);
            packet.set_hop_limit(7);
            assert!(packet.changed());
            assert_eq!(
                (
                    packet.src_port(),
                    packet.dst_port(),
                    packet.tos(),
                    packet.hop_limit()
                ),
                (Some(40_000), Some(5353), 0xb8, 7)
            );
            let changed = packet.to_vec();
            assert!(sums_right(&changed), "over IPv6: {v6}");
            assert_eq!(changed[cut..], whole[cut..]);
        }
    }

    #[test]
    fn a_checksum_that_is_left_to_the_device_stays_the_sum_of_the_pseudo_header() {
        // What the stack hands a device that finishes checksums: the sum of the pseudo
        // header where the checksum goes.
        let whole = datagram(false, b"payload");
        let (transport, protocol, first) = layout(&whole).unwrap();
        let len = whole.len() - transport;
        let pseudo = |src: &str, dst: &str| {
            xtun_wire::checksum::pseudo_v4(
                &src.parse::<Ipv4Addr>().unwrap().octets(),
                &dst.parse::<Ipv4Addr>().unwrap().octets(),
                protocol::UDP,
                len as u16,
            )
            .fold()
        };
        let mut head: SmallVec<[u8; 128]> = SmallVec::from_slice(&whole);
        head[transport + 6..transport + 8]
            .copy_from_slice(&pseudo("10.0.0.2", "10.0.0.1").to_be_bytes());
        let mut packet = Packet::new(
            &mut head,
            &[],
            transport,
            protocol,
            first,
            Checksum::Partial {
                start: 0,
                offset: 6,
            },
            None,
            Some(1),
        );
        packet.set_src("192.0.2.99".parse().unwrap());
        // The ports are no part of the pseudo header: the device adds them with the rest of
        // the datagram, and the sum so far stays as it is for them.
        packet.set_src_port(2000);
        let field = u16::from_be_bytes([head[transport + 6], head[transport + 7]]);
        assert_eq!(field, pseudo("192.0.2.99", "10.0.0.1"));
        assert_eq!(head[transport..transport + 2], 2000u16.to_be_bytes());
    }

    #[test]
    fn a_later_fragment_and_other_protocols_have_no_ports() {
        let mut whole = datagram(false, b"payload");
        // A fragment that is not the first: what follows its header is no UDP header.
        whole[6..8].copy_from_slice(&[0x00, 0x10]);
        whole[10..12].copy_from_slice(&[0, 0]);
        let checksum = Sum::ZERO.bytes(&whole[..20]).checksum();
        whole[10..12].copy_from_slice(&checksum.to_be_bytes());
        let (transport, protocol, first) = layout(&whole).unwrap();
        assert!(!first);
        let mut head: SmallVec<[u8; 128]> = SmallVec::from_slice(&whole);
        let mut packet = Packet::new(
            &mut head,
            &[],
            transport,
            protocol,
            first,
            Checksum::Valid,
            None,
            None,
        );
        assert_eq!((packet.src_port(), packet.set_dst_port(9)), (None, false));
        // Its addresses change without a transport checksum to follow.
        let before = packet.to_vec();
        packet.set_dst("10.0.0.9".parse().unwrap());
        let after = packet.to_vec();
        assert_eq!(before[20..], after[20..]);
        assert!(ipv4::Header::parse(&after, true).is_ok());
    }
}
