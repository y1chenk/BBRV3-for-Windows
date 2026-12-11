//! IPv6 headers and the extension headers behind them (RFC 8200).

use std::net::Ipv6Addr;

use super::{Error, Result, get_v6, get16, get32, need, protocol, put16, put32};

/// How long the fixed header is.
pub const HEADER_LEN: usize = 40;
/// How long a fragment header is.
pub const FRAGMENT_LEN: usize = 8;
/// The smallest MTU a link that carries IPv6 has.
pub const MIN_MTU: usize = 1280;

/// The fixed header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The service class in its upper six bits, ECN in the lower two.
    pub traffic_class: u8,
    /// The label of the flow, twenty bits.
    pub flow_label: u32,
    /// How many bytes follow the fixed header.
    pub payload_len: usize,
    /// What follows the fixed header.
    pub next_header: u8,
    /// How many more hops the packet may take.
    pub hop_limit: u8,
    /// Where the packet comes from.
    pub src: Ipv6Addr,
    /// Where the packet goes.
    pub dst: Ipv6Addr,
}

impl Header {
    /// A header for a payload of `payload_len` bytes.
    pub fn new(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, payload_len: usize) -> Header {
        Header {
            traffic_class: 0,
            flow_label: 0,
            payload_len,
            next_header,
            hop_limit: 64,
            src,
            dst,
        }
    }

    /// Reads the fixed header at the start of `data`, which may have bytes behind the packet.
    /// What follows it is `data[HEADER_LEN..HEADER_LEN + header.payload_len]`.
    pub fn parse(data: &[u8]) -> Result<Header> {
        need(data, HEADER_LEN)?;
        if data[0] >> 4 != 6 {
            return Err(Error::Malformed);
        }
        let payload_len = usize::from(get16(data, 4));
        need(data, HEADER_LEN + payload_len)?;
        let first = get32(data, 0);
        Ok(Header {
            traffic_class: (first >> 20) as u8,
            flow_label: first & 0x000f_ffff,
            payload_len,
            next_header: data[6],
            hop_limit: data[7],
            src: get_v6(data, 8),
            dst: get_v6(data, 24),
        })
    }

    /// How long the packet is, fixed header included.
    pub fn total_len(&self) -> usize {
        HEADER_LEN + self.payload_len
    }

    /// Writes the header into the first [`HEADER_LEN`] bytes of `out`.
    pub fn emit(&self, out: &mut [u8]) {
        assert!(self.payload_len <= 0xffff && self.flow_label <= 0x000f_ffff);
        put32(
            out,
            0,
            6 << 28 | u32::from(self.traffic_class) << 20 | self.flow_label,
        );
        put16(out, 4, self.payload_len as u16);
        out[6] = self.next_header;
        out[7] = self.hop_limit;
        out[8..24].copy_from_slice(&self.src.octets());
        out[24..40].copy_from_slice(&self.dst.octets());
    }
}

/// What a fragment header says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fragment {
    /// What the reassembled payload starts with.
    pub next_header: u8,
    /// Where in the packet the payload of this fragment belongs, in bytes.
    pub offset: usize,
    /// More fragments of the packet follow.
    pub more: bool,
    /// What the fragments of one packet have in common.
    pub id: u32,
}

impl Fragment {
    /// Writes the header into the first [`FRAGMENT_LEN`] bytes of `out`.
    pub fn emit(&self, out: &mut [u8]) {
        assert!(
            self.offset.is_multiple_of(8) && self.offset <= 0xfff8,
            "a fragment at byte {}",
            self.offset
        );
        out[0] = self.next_header;
        out[1] = 0;
        put16(out, 2, self.offset as u16 | u16::from(self.more));
        put32(out, 4, self.id);
    }
}

/// Where the extension headers of a packet end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Upper {
    /// What lies at `offset`: the transport protocol, or for a fragment whatever its fragment
    /// header says follows.
    pub protocol: u8,
    /// Where the headers end, from the start of the packet.
    pub offset: usize,
    /// The fragment header of a packet that is one of several fragments. `offset` is then
    /// behind that header, where the payload of the fragment starts.
    pub fragment: Option<Fragment>,
    /// Where the byte lies that names the fragment header, from the start of the packet. In the
    /// reassembled packet it names what the fragment header named.
    pub fragment_named_at: usize,
}

/// A packet that cannot be delivered because of its extension headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The headers are cut short or contradict themselves; the packet is dropped.
    Dropped,
    /// The packet is dropped and its sender is told with an ICMPv6 parameter problem of this
    /// code, pointing at this byte of the packet. `even_multicast` says whether that also
    /// holds when the packet went to a group.
    Problem {
        /// The code of the parameter problem.
        code: u8,
        /// The byte the message points at.
        pointer: u32,
        /// Whether the sender of a packet to a group is told too.
        even_multicast: bool,
    },
}

/// Parameter problem: a field with a wrong value.
pub const PROBLEM_FIELD: u8 = 0;
/// Parameter problem: a next header the receiver does not know.
pub const PROBLEM_NEXT_HEADER: u8 = 1;
/// Parameter problem: an option the receiver does not know.
pub const PROBLEM_OPTION: u8 = 2;
/// Parameter problem: the first fragment does not hold all the headers (RFC 7112).
pub const PROBLEM_FIRST_FRAGMENT: u8 = 3;

/// Walks the options of a hop-by-hop or destination options header that starts at `start` and
/// is `len` bytes long (RFC 8200, section 4.2).
fn options(packet: &[u8], start: usize, len: usize) -> std::result::Result<(), Refused> {
    let (mut at, end) = (start + 2, start + len);
    while at < end {
        let kind = packet[at];
        if kind == 0 {
            at += 1;
            continue;
        }
        if at + 2 > end {
            return Err(Refused::Dropped);
        }
        let size = usize::from(packet[at + 1]);
        if at + 2 + size > end {
            return Err(Refused::Dropped);
        }
        // Pad1 is 0 and PadN is 1; the stack knows no other option.
        if kind != 1 {
            match kind >> 6 {
                0 => {}
                1 => return Err(Refused::Dropped),
                2 => {
                    return Err(Refused::Problem {
                        code: PROBLEM_OPTION,
                        pointer: at as u32,
                        even_multicast: true,
                    });
                }
                _ => {
                    return Err(Refused::Problem {
                        code: PROBLEM_OPTION,
                        pointer: at as u32,
                        even_multicast: false,
                    });
                }
            }
        }
        at += 2 + size;
    }
    Ok(())
}

/// Walks the extension headers of the packet whose fixed header is `header`. `packet` starts
/// with that fixed header and is at least as long as it says.
pub fn walk(packet: &[u8], header: &Header) -> std::result::Result<Upper, Refused> {
    let end = header.total_len();
    let mut next = header.next_header;
    // Where the byte lies that says what `next` is.
    let mut named_at = 6;
    let mut at = HEADER_LEN;
    // Set once the first fragment's header has been passed: what follows must all be here.
    let mut first: Option<(Upper, bool)> = None;
    let cut = |first: &Option<(Upper, bool)>| match first {
        Some(_) => Refused::Problem {
            code: PROBLEM_FIRST_FRAGMENT,
            pointer: 0,
            even_multicast: false,
        },
        None => Refused::Dropped,
    };
    loop {
        match next {
            protocol::HOP_BY_HOP | protocol::DESTINATION | protocol::ROUTING => {
                if next == protocol::HOP_BY_HOP && at != HEADER_LEN {
                    // Hop-by-hop options come first or not at all.
                    return Err(Refused::Problem {
                        code: PROBLEM_NEXT_HEADER,
                        pointer: named_at as u32,
                        even_multicast: false,
                    });
                }
                if at + 8 > end {
                    return Err(cut(&first));
                }
                let len = (usize::from(packet[at + 1]) + 1) * 8;
                if at + len > end {
                    return Err(cut(&first));
                }
                if next == protocol::ROUTING {
                    // No routing type is processed here: one with segments left cannot be
                    // delivered, one without is passed over (RFC 8200, section 4.4; RFC 5095).
                    if packet[at + 3] != 0 {
                        return Err(Refused::Problem {
                            code: PROBLEM_FIELD,
                            pointer: at as u32 + 2,
                            even_multicast: false,
                        });
                    }
                } else {
                    options(packet, at, len)?;
                }
                next = packet[at];
                named_at = at;
                at += len;
            }
            protocol::FRAGMENT => {
                if at + FRAGMENT_LEN > end {
                    return Err(cut(&first));
                }
                if first.is_some() {
                    // A fragment header inside a fragment.
                    return Err(Refused::Dropped);
                }
                let field = get16(packet, at + 2);
                let fragment = Fragment {
                    next_header: packet[at],
                    offset: usize::from(field & 0xfff8),
                    more: field & 1 != 0,
                    id: get32(packet, at + 4),
                };
                let upper = Upper {
                    protocol: fragment.next_header,
                    offset: at + FRAGMENT_LEN,
                    fragment: Some(fragment),
                    fragment_named_at: named_at,
                };
                if fragment.offset != 0 {
                    return Ok(upper);
                }
                // The first fragment, or with no more to follow a whole packet (RFC 6946): the
                // rest of the headers must be in it (RFC 7112).
                first = Some((upper, fragment.more));
                next = fragment.next_header;
                named_at = at;
                at += FRAGMENT_LEN;
            }
            _ => {
                return Ok(match first {
                    Some((upper, true)) => upper,
                    _ => Upper {
                        protocol: next,
                        offset: at,
                        fragment: None,
                        fragment_named_at: 0,
                    },
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn packet(next_header: u8, rest: &[u8]) -> (Vec<u8>, Header) {
        let header = Header::new(
            "fe80::1".parse().unwrap(),
            "ff02::1".parse().unwrap(),
            next_header,
            rest.len(),
        );
        let mut packet = vec![0u8; HEADER_LEN];
        header.emit(&mut packet);
        packet.extend_from_slice(rest);
        (packet, header)
    }

    #[test]
    fn a_header_reads_field_by_field() {
        let mut bytes = vec![0x6a, 0xbc, 0xde, 0xf0, 0x00, 0x04, 17, 3];
        bytes.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        bytes.extend_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
        bytes.extend_from_slice(&[1, 2, 3, 4, 0xee]);
        let header = Header::parse(&bytes).unwrap();
        assert_eq!((header.traffic_class, header.flow_label), (0xab, 0xcdef0));
        assert_eq!(
            (
                header.payload_len,
                header.next_header,
                header.hop_limit,
                header.total_len()
            ),
            (4, 17, 3, 44)
        );
        assert_eq!(header.src.to_string(), "2001:db8::1");
        let mut out = [0u8; HEADER_LEN];
        header.emit(&mut out);
        assert_eq!(out, bytes[..HEADER_LEN]);
        assert_eq!(Header::parse(&bytes[..43]), Err(Error::Truncated));
        assert_eq!(Header::parse(&bytes[..39]), Err(Error::Truncated));
        bytes[0] = 0x4a;
        assert_eq!(Header::parse(&bytes), Err(Error::Malformed));
    }

    #[test]
    fn a_packet_without_extensions_ends_at_its_fixed_header() {
        let (packet, header) = packet(protocol::TCP, &[0; 20]);
        assert_eq!(
            walk(&packet, &header),
            Ok(Upper {
                protocol: protocol::TCP,
                offset: 40,
                fragment: None,
                fragment_named_at: 0
            })
        );
    }

    #[test]
    fn options_and_routing_without_segments_are_passed_over() {
        // Hop-by-hop with PadN, routing type 2 with nothing left, destination options with
        // Pad1s and an option of a kind that is skipped when unknown, then UDP.
        let mut rest = vec![protocol::ROUTING, 0, 1, 4, 0, 0, 0, 0];
        rest.extend_from_slice(&[
            protocol::DESTINATION,
            2,
            2,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]);
        rest.extend_from_slice(&[protocol::UDP, 0, 0, 0, 0x1e, 2, 9, 9]);
        rest.extend_from_slice(&[0; 8]);
        let (packet, header) = packet(protocol::HOP_BY_HOP, &rest);
        assert_eq!(
            walk(&packet, &header),
            Ok(Upper {
                protocol: protocol::UDP,
                offset: 80,
                fragment: None,
                fragment_named_at: 0
            })
        );
    }

    #[test]
    fn unknown_options_are_treated_by_their_upper_bits() {
        let with = |kind: u8| {
            packet(
                protocol::DESTINATION,
                &[protocol::UDP, 0, kind, 4, 0, 0, 0, 0],
            )
        };
        let (bytes, header) = with(0x3e);
        assert_eq!(walk(&bytes, &header).unwrap().protocol, protocol::UDP);
        let (bytes, header) = with(0x7e);
        assert_eq!(walk(&bytes, &header), Err(Refused::Dropped));
        let (bytes, header) = with(0xbe);
        assert_eq!(
            walk(&bytes, &header),
            Err(Refused::Problem {
                code: PROBLEM_OPTION,
                pointer: 42,
                even_multicast: true
            })
        );
        let (bytes, header) = with(0xfe);
        assert_eq!(
            walk(&bytes, &header),
            Err(Refused::Problem {
                code: PROBLEM_OPTION,
                pointer: 42,
                even_multicast: false
            })
        );
        let (bytes, header) = packet(
            protocol::DESTINATION,
            &[protocol::UDP, 0, 0x3e, 5, 0, 0, 0, 0],
        );
        assert_eq!(
            walk(&bytes, &header),
            Err(Refused::Dropped),
            "an option longer than its header"
        );
        let (bytes, header) = packet(
            protocol::DESTINATION,
            &[protocol::UDP, 0, 0, 0, 0, 0, 0, 0x3e],
        );
        assert_eq!(
            walk(&bytes, &header),
            Err(Refused::Dropped),
            "an option cut off by the end of its header"
        );
    }

    #[test]
    fn headers_out_of_place_and_routes_to_follow_are_refused() {
        let (bytes, header) = packet(
            protocol::DESTINATION,
            &[
                protocol::HOP_BY_HOP,
                0,
                1,
                4,
                0,
                0,
                0,
                0,
                protocol::UDP,
                0,
                1,
                4,
                0,
                0,
                0,
                0,
            ],
        );
        assert_eq!(
            walk(&bytes, &header),
            Err(Refused::Problem {
                code: PROBLEM_NEXT_HEADER,
                pointer: 40,
                even_multicast: false
            })
        );
        let (bytes, header) = packet(protocol::ROUTING, &[protocol::UDP, 0, 0, 1, 0, 0, 0, 0]);
        assert_eq!(
            walk(&bytes, &header),
            Err(Refused::Problem {
                code: PROBLEM_FIELD,
                pointer: 42,
                even_multicast: false
            })
        );
        let (bytes, header) = packet(protocol::ROUTING, &[protocol::UDP, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            walk(&bytes, &header),
            Err(Refused::Dropped),
            "a header longer than the packet"
        );
        let (bytes, header) = packet(protocol::HOP_BY_HOP, &[protocol::UDP, 0, 1]);
        assert_eq!(walk(&bytes, &header), Err(Refused::Dropped));
    }

    #[test]
    fn fragments_end_at_their_fragment_header() {
        let mut later = [0u8; 8];
        Fragment {
            next_header: protocol::UDP,
            offset: 1448,
            more: true,
            id: 0x0102_0304,
        }
        .emit(&mut later);
        assert_eq!(later, [protocol::UDP, 0, 0x05, 0xa9, 1, 2, 3, 4]);
        let mut rest = vec![protocol::FRAGMENT, 0, 1, 4, 0, 0, 0, 0];
        rest.extend_from_slice(&later);
        rest.extend_from_slice(&[7; 16]);
        let (bytes, header) = packet(protocol::HOP_BY_HOP, &rest);
        let upper = walk(&bytes, &header).unwrap();
        assert_eq!(
            (upper.protocol, upper.offset, upper.fragment_named_at),
            (protocol::UDP, 56, 40)
        );
        assert_eq!(
            upper.fragment,
            Some(Fragment {
                next_header: protocol::UDP,
                offset: 1448,
                more: true,
                id: 0x0102_0304
            })
        );
    }

    #[test]
    fn a_first_fragment_must_hold_all_headers() {
        let mut first = [0u8; 8];
        Fragment {
            next_header: protocol::DESTINATION,
            offset: 0,
            more: true,
            id: 9,
        }
        .emit(&mut first);
        let mut rest = first.to_vec();
        rest.extend_from_slice(&[protocol::TCP, 0, 1, 4, 0, 0, 0, 0]);
        rest.extend_from_slice(&[0; 20]);
        let (bytes, header) = packet(protocol::FRAGMENT, &rest);
        let upper = walk(&bytes, &header).unwrap();
        assert_eq!(
            (upper.protocol, upper.offset, upper.fragment_named_at),
            (protocol::DESTINATION, 48, 6)
        );
        assert!(upper.fragment.is_some());
        let (bytes, header) = packet(protocol::FRAGMENT, &rest[..12]);
        assert_eq!(
            walk(&bytes, &header),
            Err(Refused::Problem {
                code: PROBLEM_FIRST_FRAGMENT,
                pointer: 0,
                even_multicast: false
            })
        );
        let mut nested = first.to_vec();
        nested[0] = protocol::FRAGMENT;
        nested.extend_from_slice(&first);
        let (bytes, header) = packet(protocol::FRAGMENT, &nested);
        assert_eq!(walk(&bytes, &header), Err(Refused::Dropped));
    }

    #[test]
    fn a_fragment_that_is_the_whole_packet_is_read_through() {
        let mut atomic = [0u8; 8];
        Fragment {
            next_header: protocol::UDP,
            offset: 0,
            more: false,
            id: 9,
        }
        .emit(&mut atomic);
        let mut rest = atomic.to_vec();
        rest.extend_from_slice(&[0; 8]);
        let (bytes, header) = packet(protocol::FRAGMENT, &rest);
        assert_eq!(
            walk(&bytes, &header),
            Ok(Upper {
                protocol: protocol::UDP,
                offset: 48,
                fragment: None,
                fragment_named_at: 0
            })
        );
    }

    proptest! {
        #[test]
        fn a_header_reads_as_it_was_written(class in any::<u8>(), label in 0u32..0x10_0000, next in any::<u8>(), hops in any::<u8>(), src in any::<u128>(), dst in any::<u128>(), payload in 0usize..64) {
            let header = Header { traffic_class: class, flow_label: label, payload_len: payload, next_header: next, hop_limit: hops, src: Ipv6Addr::from(src), dst: Ipv6Addr::from(dst) };
            let mut out = vec![0u8; HEADER_LEN + payload];
            header.emit(&mut out);
            prop_assert_eq!(Header::parse(&out), Ok(header));
        }

        #[test]
        fn any_chain_is_walked_without_a_panic(next in prop::sample::select(vec![0u8, 6, 17, 43, 44, 58, 59, 60]), rest in prop::collection::vec(any::<u8>(), 0..96)) {
            let (bytes, header) = packet(next, &rest);
            if let Ok(upper) = walk(&bytes, &header) {
                prop_assert!(upper.offset <= bytes.len());
                prop_assert!(upper.offset >= HEADER_LEN);
            }
        }

        #[test]
        fn chains_of_small_headers_are_walked_without_a_panic(chain in prop::collection::vec((prop::sample::select(vec![0u8, 6, 43, 44, 60]), any::<[u8; 6]>()), 0..6)) {
            let mut rest = Vec::new();
            for (index, (_, body)) in chain.iter().enumerate() {
                let next = chain.get(index + 1).map_or(protocol::UDP, |(kind, _)| *kind);
                rest.push(next);
                rest.push(0);
                rest.extend_from_slice(body);
            }
            let (bytes, header) = packet(chain.first().map_or(protocol::UDP, |(kind, _)| *kind), &rest);
            if let Ok(upper) = walk(&bytes, &header) {
                prop_assert!(upper.offset <= bytes.len());
            }
        }
    }
}
