//! IPv4 headers (RFC 791).

use std::net::Ipv4Addr;

use xtun_wire::checksum::Sum;

use super::{Error, Result, get_v4, get16, need, put16};

/// How long a header without options is.
pub const HEADER_LEN: usize = 20;
/// How long a header with all the options it can hold is.
pub const MAX_HEADER_LEN: usize = 60;
/// The Router Alert option (RFC 2113), which IGMP messages carry.
pub const ROUTER_ALERT: [u8; 4] = [0x94, 0x04, 0x00, 0x00];

/// An IPv4 header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// How long the header is with its options.
    pub header_len: usize,
    /// How long the packet is, header included.
    pub total_len: usize,
    /// The type of service byte: the service class in its upper six bits, ECN in the lower two.
    pub tos: u8,
    /// What the fragments of one packet have in common.
    pub id: u16,
    /// The packet must not be fragmented on its way.
    pub dont_fragment: bool,
    /// More fragments of the packet follow.
    pub more_fragments: bool,
    /// Where in the packet the payload of this fragment belongs, in bytes.
    pub fragment_offset: usize,
    /// How many more hops the packet may take.
    pub ttl: u8,
    /// What the payload is.
    pub protocol: u8,
    /// Where the packet comes from.
    pub src: Ipv4Addr,
    /// Where the packet goes.
    pub dst: Ipv4Addr,
    /// The options hold a source route.
    pub source_route: bool,
}

impl Header {
    /// A header without options for a packet that is not a fragment.
    pub fn new(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, payload_len: usize) -> Header {
        Header {
            header_len: HEADER_LEN,
            total_len: HEADER_LEN + payload_len,
            tos: 0,
            id: 0,
            dont_fragment: false,
            more_fragments: false,
            fragment_offset: 0,
            ttl: 64,
            protocol,
            src,
            dst,
            source_route: false,
        }
    }

    /// Reads the header at the start of `data`, which may have bytes behind the packet. The
    /// payload is `data[header.header_len..header.total_len]`.
    pub fn parse(data: &[u8], verify: bool) -> Result<Header> {
        need(data, HEADER_LEN)?;
        if data[0] >> 4 != 4 {
            return Err(Error::Malformed);
        }
        let header_len = usize::from(data[0] & 0x0f) * 4;
        let total_len = usize::from(get16(data, 2));
        if header_len < HEADER_LEN || total_len < header_len {
            return Err(Error::Malformed);
        }
        need(data, total_len)?;
        if verify && Sum::ZERO.bytes(&data[..header_len]).fold() != 0xffff {
            return Err(Error::Checksum);
        }
        let fragment = get16(data, 6);
        Ok(Header {
            header_len,
            total_len,
            tos: data[1],
            id: get16(data, 4),
            dont_fragment: fragment & 0x4000 != 0,
            more_fragments: fragment & 0x2000 != 0,
            fragment_offset: usize::from(fragment & 0x1fff) * 8,
            ttl: data[8],
            protocol: data[9],
            src: get_v4(data, 12),
            dst: get_v4(data, 16),
            source_route: source_route(&data[HEADER_LEN..header_len])?,
        })
    }

    /// Whether the packet is one of several fragments.
    pub fn is_fragment(&self) -> bool {
        self.more_fragments || self.fragment_offset != 0
    }

    /// How long the payload is.
    pub fn payload_len(&self) -> usize {
        self.total_len - self.header_len
    }

    /// Writes the header and its checksum into the first `header_len` bytes of `out`.
    /// `options` fill the header beyond its first twenty bytes.
    pub fn emit(&self, options: &[u8], out: &mut [u8]) {
        assert_eq!(
            HEADER_LEN + options.len(),
            self.header_len,
            "the options do not fill the header"
        );
        assert!(
            self.header_len.is_multiple_of(4) && self.header_len <= MAX_HEADER_LEN,
            "a header of {} bytes",
            self.header_len
        );
        assert!(
            self.total_len <= 0xffff
                && self.fragment_offset.is_multiple_of(8)
                && self.fragment_offset / 8 <= 0x1fff
        );
        out[0] = 0x40 | (self.header_len / 4) as u8;
        out[1] = self.tos;
        put16(out, 2, self.total_len as u16);
        put16(out, 4, self.id);
        let flags = u16::from(self.dont_fragment) << 14 | u16::from(self.more_fragments) << 13;
        put16(out, 6, flags | (self.fragment_offset / 8) as u16);
        out[8] = self.ttl;
        out[9] = self.protocol;
        put16(out, 10, 0);
        out[12..16].copy_from_slice(&self.src.octets());
        out[16..20].copy_from_slice(&self.dst.octets());
        out[HEADER_LEN..self.header_len].copy_from_slice(options);
        let checksum = Sum::ZERO.bytes(&out[..self.header_len]).checksum();
        put16(out, 10, checksum);
    }
}

/// Walks the options and says whether one of them is a source route (RFC 791, section 3.1).
fn source_route(mut options: &[u8]) -> Result<bool> {
    let mut found = false;
    while let Some(&kind) = options.first() {
        match kind {
            0 => break,
            1 => options = &options[1..],
            _ => {
                let len = usize::from(*options.get(1).ok_or(Error::Malformed)?);
                if len < 2 || len > options.len() {
                    return Err(Error::Malformed);
                }
                found |= kind == 131 || kind == 137;
                options = &options[len..];
            }
        }
    }
    Ok(found)
}

/// Takes one hop off the time to live of the header at the start of `packet` and updates the
/// checksum for it (RFC 1624). The caller has checked that the time to live is not zero.
pub fn decrement_ttl(packet: &mut [u8]) {
    let before = get16(packet, 8);
    packet[8] -= 1;
    let after = get16(packet, 8);
    let checksum = get16(packet, 10);
    // HC' = ~(~HC + ~m + m')
    let updated = !Sum::ZERO.word(!checksum).word(!before).word(after).fold();
    put16(packet, 10, updated);
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// The header of RFC 1071's kind of example, as captured from a real ping.
    const PING: [u8; 20] = [
        0x45, 0x00, 0x00, 0x54, 0xa6, 0xf2, 0x40, 0x00, 0x40, 0x01, 0x7f, 0xb4, 0x0a, 0x00, 0x00,
        0x02, 0x0a, 0x00, 0x00, 0x01,
    ];

    fn ping() -> Vec<u8> {
        let mut packet = PING.to_vec();
        packet.resize(0x54, 0);
        packet
    }

    #[test]
    fn a_captured_header_reads_field_by_field() {
        let header = Header::parse(&ping(), true).unwrap();
        assert_eq!(header.header_len, 20);
        assert_eq!(header.total_len, 84);
        assert_eq!((header.id, header.ttl, header.protocol), (0xa6f2, 64, 1));
        assert!(header.dont_fragment && !header.more_fragments && !header.is_fragment());
        assert_eq!(
            (header.src, header.dst),
            (Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1))
        );
        assert_eq!(header.payload_len(), 64);
        let mut out = [0u8; 20];
        header.emit(&[], &mut out);
        assert_eq!(out, PING);
    }

    #[test]
    fn wrong_headers_are_refused() {
        let packet = ping();
        assert_eq!(Header::parse(&packet[..19], true), Err(Error::Truncated));
        assert_eq!(
            Header::parse(&packet[..83], true),
            Err(Error::Truncated),
            "shorter than its total length"
        );
        let mut wrong = packet.clone();
        wrong[0] = 0x65;
        assert_eq!(
            Header::parse(&wrong, true),
            Err(Error::Malformed),
            "version"
        );
        wrong[0] = 0x44;
        assert_eq!(
            Header::parse(&wrong, true),
            Err(Error::Malformed),
            "header length"
        );
        let mut wrong = packet.clone();
        wrong[3] = 19;
        wrong[2] = 0;
        assert_eq!(
            Header::parse(&wrong, true),
            Err(Error::Malformed),
            "total length below the header length"
        );
        let mut wrong = packet.clone();
        wrong[8] = 63;
        assert_eq!(Header::parse(&wrong, true), Err(Error::Checksum));
        assert!(Header::parse(&wrong, false).is_ok());
    }

    #[test]
    fn bytes_behind_the_packet_are_left_alone() {
        let mut packet = ping();
        packet.extend_from_slice(&[0xee; 10]);
        assert_eq!(Header::parse(&packet, true).unwrap().total_len, 84);
    }

    #[test]
    fn options_are_walked_and_a_source_route_is_found() {
        let mut header = Header::new(Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8), 17, 0);
        header.header_len = 32;
        header.total_len = 32;
        let mut out = [0u8; 32];
        // A no-operation, a loose source route of one address, a router alert, the end.
        let options = [1, 131, 7, 4, 9, 9, 9, 9, 0x94, 4, 0, 0];
        header.emit(&options, &mut out);
        let read = Header::parse(&out, true).unwrap();
        assert!(read.source_route);
        assert_eq!(read.header_len, 32);
        let plain = [0x94, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        header.emit(&plain, &mut out);
        assert!(!Header::parse(&out, true).unwrap().source_route);
        for wrong in [
            [7u8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [7, 13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 7],
        ] {
            header.emit(&wrong, &mut out);
            assert_eq!(
                Header::parse(&out, true),
                Err(Error::Malformed),
                "{wrong:?}"
            );
        }
    }

    #[test]
    fn fragments_carry_their_offset() {
        let mut header = Header::new(Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8), 17, 8);
        header.more_fragments = true;
        header.fragment_offset = 1480;
        let mut out = [0u8; 28];
        header.emit(&[], &mut out);
        assert_eq!(&out[6..8], &[0x20, 185]);
        let read = Header::parse(&out, true).unwrap();
        assert!(read.is_fragment() && read.more_fragments);
        assert_eq!(read.fragment_offset, 1480);
    }

    proptest! {
        #[test]
        fn a_header_reads_as_it_was_written(
            tos in any::<u8>(), id in any::<u16>(), dont in any::<bool>(), more in any::<bool>(), offset in 0usize..0x2000,
            ttl in any::<u8>(), protocol in any::<u8>(), src in any::<u32>(), dst in any::<u32>(), payload in 0usize..100,
        ) {
            let header = Header {
                header_len: HEADER_LEN, total_len: HEADER_LEN + payload, tos, id, dont_fragment: dont, more_fragments: more,
                fragment_offset: offset * 8, ttl, protocol, src: Ipv4Addr::from(src), dst: Ipv4Addr::from(dst), source_route: false,
            };
            let mut out = vec![0u8; HEADER_LEN + payload];
            header.emit(&[], &mut out);
            prop_assert_eq!(Header::parse(&out, true), Ok(header));
        }

        #[test]
        fn one_hop_less_keeps_the_checksum_right(ttl in 1u8..=255, protocol in any::<u8>(), src in any::<u32>(), dst in any::<u32>(), id in any::<u16>()) {
            let mut header = Header::new(Ipv4Addr::from(src), Ipv4Addr::from(dst), protocol, 0);
            header.ttl = ttl;
            header.id = id;
            let mut out = [0u8; HEADER_LEN];
            header.emit(&[], &mut out);
            decrement_ttl(&mut out);
            let read = Header::parse(&out, true).unwrap();
            prop_assert_eq!(read.ttl, ttl - 1);
        }

        #[test]
        fn any_bytes_are_read_without_a_panic(data in prop::collection::vec(any::<u8>(), 0..80), verify in any::<bool>()) {
            if let Ok(header) = Header::parse(&data, verify) {
                prop_assert!(header.header_len <= header.total_len && header.total_len <= data.len());
            }
        }
    }
}
