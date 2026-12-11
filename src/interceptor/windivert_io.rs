use etherparse::{
    IpHeaders, Ipv4HeaderSlice, Ipv6HeaderSlice, PacketBuilder, PacketBuilderStep, TcpHeaderSlice,
};
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

/// The Windows kernel evaluates the directional peer predicate before capture.
#[must_use]
pub fn filter_for(targets: &BTreeSet<IpAddr>) -> String {
    if targets.is_empty() {
        return "false".into();
    }
    let terms: Vec<_> = targets
        .iter()
        .map(|peer| {
            let family = ip_field(*peer);
            format!("((outbound and {family}.DstAddr == {peer}) or (inbound and {family}.SrcAddr == {peer}))")
        })
        .collect();
    format!(
        "(ip or ipv6) and tcp and !loopback and ({})",
        terms.join(" or ")
    )
}

pub(crate) const fn ip_field(ip: IpAddr) -> &'static str {
    if ip.is_ipv4() { "ip" } else { "ipv6" }
}

#[must_use]
pub fn ip_builder(src: IpAddr, dst: IpAddr) -> Option<PacketBuilderStep<IpHeaders>> {
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            Some(PacketBuilder::ipv4(src.octets(), dst.octets(), 64))
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            Some(PacketBuilder::ipv6(src.octets(), dst.octets(), 64))
        }
        _ => None,
    }
}

pub struct Segment<'a> {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub(crate) ipv4: Option<Ipv4HeaderSlice<'a>>,
    pub tcp: TcpHeaderSlice<'a>,
    pub payload: &'a [u8],
}

#[must_use]
pub fn parse(packet: &[u8]) -> Option<Segment<'_>> {
    let (src, dst, ipv4, segment) = match packet.first()? >> 4 {
        4 => {
            let ip = Ipv4HeaderSlice::from_slice(packet).ok()?;
            if ip.protocol() != etherparse::IpNumber::TCP || ip.is_fragmenting_payload() {
                return None;
            }
            let tcp = packet.get(ip.slice().len()..usize::from(ip.total_len()))?;
            (
                IpAddr::V4(ip.source_addr()),
                IpAddr::V4(ip.destination_addr()),
                Some(ip),
                tcp,
            )
        }
        6 => {
            let ip = Ipv6HeaderSlice::from_slice(packet).ok()?;
            // Preserve IPv6 extension headers and fragmented traffic on the native path.
            if ip.next_header() != etherparse::IpNumber::TCP {
                return None;
            }
            let tcp = packet.get(40..40 + usize::from(ip.payload_length()))?;
            (
                IpAddr::V6(ip.source_addr()),
                IpAddr::V6(ip.destination_addr()),
                None,
                tcp,
            )
        }
        _ => return None,
    };
    let tcp = TcpHeaderSlice::from_slice(segment).ok()?;
    Some(Segment {
        src: SocketAddr::new(src, tcp.source_port()),
        dst: SocketAddr::new(dst, tcp.destination_port()),
        payload: &segment[tcp.slice().len()..],
        ipv4,
        tcp,
    })
}

/// Only admit ordinary active opens. TCP authentication, MPTCP, Fast Open,
/// IP options and unknown extensions retain their native end-to-end semantics.
#[must_use]
pub fn candidate(seg: &Segment<'_>) -> bool {
    if !seg.tcp.syn()
        || seg.tcp.ack()
        || seg.tcp.fin()
        || seg.tcp.rst()
        || seg.tcp.urg()
        || !seg.payload.is_empty()
        || seg.ipv4.as_ref().is_some_and(|ip| ip.slice().len() != 20)
    {
        return false;
    }
    let mut options = &seg.tcp.slice()[20..];
    while let Some((&kind, rest)) = options.split_first() {
        match kind {
            0 => return true,
            1 => options = rest,
            2 | 3 | 4 | 8 => {
                let expected: u8 = match kind {
                    2 => 4,
                    3 => 3,
                    4 => 2,
                    _ => 10,
                };
                let expected_len = usize::from(expected);
                if rest.first() != Some(&expected) || options.len() < expected_len {
                    return false;
                }
                options = &options[expected_len..];
            }
            _ => return false,
        }
    }
    true
}

#[must_use]
pub fn valid_checksums(seg: &Segment<'_>) -> bool {
    seg.ipv4
        .as_ref()
        .is_none_or(|ip| ip.header_checksum() == ip.to_header().calc_header_checksum())
        && super::checksum::tcp(seg) == Some(seg.tcp.checksum())
}

/// Rebuild both checksums, including IPv4/TCP options, the pseudo-header
/// and an odd payload tail. Padding beyond the IPv4 total length is excluded.
pub fn checksums(packet: &mut [u8]) -> bool {
    let Some(seg) = parse(packet) else {
        return false;
    };
    let offset = seg.ipv4.as_ref().map_or(40, |ip| ip.slice().len()) + 16;
    let Some(tcp) = super::checksum::tcp(&seg) else {
        return false;
    };
    let ip = seg.ipv4.map(|ip| ip.to_header().calc_header_checksum());
    if let Some(ip) = ip {
        packet[10..12].copy_from_slice(&ip.to_be_bytes());
    }
    packet[offset..offset + 2].copy_from_slice(&tcp.to_be_bytes());
    true
}

#[cfg(windows)]
pub mod driver;

#[cfg(test)]
mod tests {
    use super::*;
    fn valid(data: &[u8]) -> bool {
        let sum: u32 = data
            .chunks(2)
            .map(|w| u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)])))
            .sum();
        let folded = (sum & 0xffff) + (sum >> 16);
        (folded & 0xffff) + (folded >> 16) == 0xffff
    }
    #[test]
    fn options_odd_length_and_ip_padding_have_independent_valid_checksums() {
        let mut b = vec![0u8; 60];
        b[0] = 0x46;
        b[2..4].copy_from_slice(&51u16.to_be_bytes());
        b[8] = 64;
        b[9] = 6;
        b[12..20].copy_from_slice(&[192, 0, 2, 1, 198, 51, 100, 2]);
        b[20..24].copy_from_slice(&[1, 1, 1, 0]);
        b[36] = 0x60;
        b[37] = 0x10;
        b[44..48].copy_from_slice(&[1, 1, 1, 0]);
        b[48..51].copy_from_slice(b"abc");
        b[51] = 0xfd;
        assert!(checksums(&mut b));
        assert!(valid(&b[..24]));
        let mut pseudo = b[12..20].to_vec();
        pseudo.extend_from_slice(&[0, 6, 0, 27]);
        pseudo.extend_from_slice(&b[24..51]);
        assert!(valid(&pseudo));
        assert_eq!(parse(&b).unwrap().payload, b"abc");
        let saved = b.clone();
        assert!(checksums(&mut b));
        assert_eq!(b, saved);
        for n in 0..51 {
            assert!(parse(&b[..n]).is_none());
        }
        b[6] = 0x20;
        assert!(!checksums(&mut b));
    }
    #[test]
    fn no_targets_and_directional_peer_match() {
        assert_eq!(filter_for(&BTreeSet::new()), "false");
        let f = filter_for(&["192.0.2.6".parse().unwrap()].into());
        assert!(f.contains("outbound and ip.DstAddr == 192.0.2.6"));
        assert!(f.contains("inbound and ip.SrcAddr == 192.0.2.6"));
    }

    #[test]
    fn ipv6_filter_and_checksum_match_reference() {
        let src: IpAddr = "2001:db8::1".parse().unwrap();
        let dst: IpAddr = "2001:db8::2".parse().unwrap();
        let filter = filter_for(&[dst].into());
        assert!(filter.contains("outbound and ipv6.DstAddr == 2001:db8::2"));
        let mut packet = Vec::new();
        ip_builder(src, dst)
            .unwrap()
            .tcp(45000, 443, 23, 3000)
            .ack(24)
            .write(&mut packet, b"abc")
            .unwrap();
        let expected = packet.clone();
        assert!(valid_checksums(&parse(&packet).unwrap()));
        packet[56..58].fill(0);
        assert!(checksums(&mut packet));
        assert_eq!(packet, expected);
        assert!(parse(&packet[..packet.len() - 1]).is_none());
        packet[6] = 44;
        assert!(parse(&packet).is_none());
    }
    #[test]
    fn authenticated_multipath_and_fast_open_syns_stay_native() {
        let mut syn = vec![0; 44];
        syn[0] = 0x45;
        syn[2..4].copy_from_slice(&44u16.to_be_bytes());
        syn[8] = 64;
        syn[9] = 6;
        syn[32] = 0x60;
        syn[33] = 2;
        syn[40..44].copy_from_slice(&[2, 4, 5, 180]);
        assert!(candidate(&parse(&syn).unwrap()));
        for kind in [19, 29, 30, 34, 253] {
            syn[40] = kind;
            assert!(!candidate(&parse(&syn).unwrap()));
        }
        syn[40..44].copy_from_slice(&[2, 3, 5, 180]);
        assert!(!candidate(&parse(&syn).unwrap()));
        syn[40..44].copy_from_slice(&[2, 4, 5, 180]);
        syn.push(7);
        syn[2..4].copy_from_slice(&45u16.to_be_bytes());
        assert!(!candidate(&parse(&syn).unwrap()));
    }
}
