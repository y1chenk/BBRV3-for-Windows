//! L2 Ethernet, IEEE 802.1Q/802.1ad VLAN, Route & Neighbor Resolution (ARP + IPv6 NDP),
//! direct-to-UMEM `tcpip::Transmit` frame assembly, and L2 transparent bridge MAC learning.
//!
//! Shared cleanly between Local-Host Hybrid Native XDP (`WanPlane`) and Standalone Gateway
//! (`L3Router` + `L2Bridge`) without duplicating any framing or checksum logic.
use super::{
    windivert_io,
    xdp_io::{FrameChecksumExtension, FrameLayoutExtension, program::IpPrefix},
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};

pub const ETH_HDR_LEN: usize = 14;
pub const VLAN_TAG_LEN: usize = 4;
pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_VLAN_8021Q: u16 = 0x8100;
pub const ETHERTYPE_VLAN_8021AD: u16 = 0x88A8;
pub const ETHERTYPE_IPV6: u16 = 0x86DD;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParsedL2 {
    pub dst_mac: [u8; 6],
    pub src_mac: [u8; 6],
    pub vlan_id: Option<u16>,
    pub ethertype: u16,
    pub l3_offset: usize,
}

/// Zero-copy, in-place Ethernet + optional 802.1Q / 802.1ad VLAN header parser.
#[inline]
#[must_use]
pub fn parse_l2(frame: &[u8]) -> Option<ParsedL2> {
    if frame.len() < ETH_HDR_LEN {
        return None;
    }
    let mut dst_mac = [0u8; 6];
    let mut src_mac = [0u8; 6];
    dst_mac.copy_from_slice(&frame[0..6]);
    src_mac.copy_from_slice(&frame[6..12]);
    let mut offset = 12;
    let mut ethertype = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
    offset += 2;
    let mut vlan_id = None;
    let mut tags = 0;
    while matches!(ethertype, ETHERTYPE_VLAN_8021Q | ETHERTYPE_VLAN_8021AD) && tags < 2 {
        if frame.len() < offset + VLAN_TAG_LEN {
            return None;
        }
        let tci = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
        if vlan_id.is_none() {
            vlan_id = Some(tci & 0x0fff);
        }
        ethertype = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
        offset += VLAN_TAG_LEN;
        tags += 1;
    }
    Some(ParsedL2 {
        dst_mac,
        src_mac,
        vlan_id,
        ethertype,
        l3_offset: offset,
    })
}

/// Write an Ethernet II header (plus optional 802.1Q VLAN tag) directly into `dst`.
/// Returns number of L2 bytes written (`14` or `18`).
#[inline]
pub fn write_l2_header(
    dst: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    vlan_id: Option<u16>,
    ethertype: u16,
) -> Option<usize> {
    let l2_len = if vlan_id.is_some() {
        ETH_HDR_LEN + VLAN_TAG_LEN
    } else {
        ETH_HDR_LEN
    };
    if dst.len() < l2_len {
        return None;
    }
    dst[0..6].copy_from_slice(&dst_mac);
    dst[6..12].copy_from_slice(&src_mac);
    if let Some(vid) = vlan_id {
        dst[12..14].copy_from_slice(&ETHERTYPE_VLAN_8021Q.to_be_bytes());
        dst[14..16].copy_from_slice(&(vid & 0x0fff).to_be_bytes());
        dst[16..18].copy_from_slice(&ethertype.to_be_bytes());
    } else {
        dst[12..14].copy_from_slice(&ethertype.to_be_bytes());
    }
    Some(l2_len)
}

/// Assemble an L2 Ethernet (+ optional 802.1Q VLAN) frame into a pre-allocated UMEM TX slot.
///
/// Reads directly from `tcpip::Transmit<'_>` (`head` + scatter-gather `body` slices) with zero
/// intermediary `Vec<u8>` serialization.
///
/// When `hw_tx_checksum` is true, returns `(total_len, Some((layout_ext, csum_ext)))` so the
/// caller writes hardware checksum offload metadata into the XSK TX descriptor extension;
/// otherwise completes IPv4 + TCP checksums in-place via SIMD (`checksum::complete_ip_tcp`).
///
/// # Errors
/// The Ethernet header, transmit description or output capacity is invalid.
pub fn assemble_l2_transmit(
    umem_slot: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    vlan_id: Option<u16>,
    transmit: &tcpip::Transmit<'_>,
    hw_tx_checksum: bool,
) -> io::Result<(
    usize,
    Option<(FrameLayoutExtension, FrameChecksumExtension)>,
)> {
    if transmit.head.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty IP header in Transmit",
        ));
    }
    let version = transmit.head[0] >> 4;
    let (ethertype, ipv6) = match version {
        4 => (ETHERTYPE_IPV4, false),
        6 => (ETHERTYPE_IPV6, true),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "non-IPv4/IPv6 packet in Transmit",
            ));
        }
    };
    let l2_len = write_l2_header(umem_slot, dst_mac, src_mac, vlan_id, ethertype)
        .ok_or_else(|| io::Error::new(io::ErrorKind::WriteZero, "UMEM TX slot too small for L2"))?;

    let body_len = transmit
        .body
        .iter()
        .try_fold(0usize, |sum, piece| sum.checked_add(piece.len()))
        .ok_or_else(|| io::Error::other("TCP transmit body overflow"))?;
    let l3_total = transmit
        .head
        .len()
        .checked_add(body_len)
        .ok_or_else(|| io::Error::other("TCP transmit length overflow"))?;
    let total = l2_len
        .checked_add(l3_total)
        .ok_or_else(|| io::Error::other("Ethernet transmit length overflow"))?;
    if total > umem_slot.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "UMEM TX slot smaller than L2 + Transmit frame",
        ));
    }

    let mut pos = l2_len;
    umem_slot[pos..pos + transmit.head.len()].copy_from_slice(transmit.head);
    pos += transmit.head.len();
    for piece in transmit.body {
        umem_slot[pos..pos + piece.len()].copy_from_slice(piece);
        pos += piece.len();
    }

    let l3_slice = &mut umem_slot[l2_len..total];
    let (l3_hdr_len, tcp_hdr_len) = if ipv6 {
        let tcp_off = 40usize;
        let tcp_len = l3_slice.get(tcp_off + 12).map_or(20, |b| (b >> 4) * 4);
        (40u16, tcp_len)
    } else {
        let ihl = usize::from(l3_slice[0] & 0x0f) * 4;
        let tcp_len = l3_slice.get(ihl + 12).map_or(20, |b| (b >> 4) * 4);
        (u16::try_from(ihl).map_err(io::Error::other)?, tcp_len)
    };

    if hw_tx_checksum {
        if !ipv6 && let Some(ip_csum) = l3_slice.get_mut(10..12) {
            // Windows NDIS IPv4 TX checksum offload requires the IPv4 header
            // checksum field to be 0x0000 on input; vendor/tcpip pre-fills the
            // software header checksum, which would invert to 0x0000 on wire.
            ip_csum.fill(0);
        }
        let layout = FrameLayoutExtension::ethernet_ip_tcp(
            u8::try_from(l2_len).map_err(io::Error::other)?,
            ipv6,
            l3_hdr_len,
            tcp_hdr_len,
        );
        let csum = FrameChecksumExtension::tx_require(!ipv6, true);
        Ok((total, Some((layout, csum))))
    } else {
        if !windivert_io::checksums(l3_slice) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "failed to compute IP/TCP checksum on TX frame",
            ));
        }
        Ok((total, None))
    }
}

/// Resolved L2/L3 egress forwarding decision for a destination IP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResolvedEgress {
    pub interface_index: u32,
    pub src_ip: IpAddr,
    pub next_hop: IpAddr,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub vlan_id: Option<u16>,
    pub mtu: u32,
}

/// Validated unicast IP header for the gateway bypass path.
#[derive(Clone, Copy, Debug)]
pub struct RoutedIp {
    pub source: IpAddr,
    pub destination: IpAddr,
    len: usize,
    hop_offset: usize,
    ipv4_header_len: Option<usize>,
}

impl RoutedIp {
    #[must_use]
    pub fn parse(packet: &[u8]) -> Option<Self> {
        match packet.first()? >> 4 {
            4 => {
                let header_len = usize::from(packet.first()? & 15) * 4;
                let len = usize::from(u16::from_be_bytes(packet.get(2..4)?.try_into().ok()?));
                if header_len < 20 || len < header_len || len > packet.len() {
                    return None;
                }
                let address: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
                if xtun_wire::checksum::Sum::ZERO
                    .bytes(packet.get(..header_len)?)
                    .checksum()
                    != 0
                {
                    return None;
                }
                let source: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
                Some(Self {
                    source: Ipv4Addr::from(source).into(),
                    destination: Ipv4Addr::from(address).into(),
                    len,
                    hop_offset: 8,
                    ipv4_header_len: Some(header_len),
                })
            }
            6 => {
                let len = 40 + usize::from(u16::from_be_bytes(packet.get(4..6)?.try_into().ok()?));
                if len > packet.len() {
                    return None;
                }
                let address: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
                let source: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
                Some(Self {
                    source: Ipv6Addr::from(source).into(),
                    destination: Ipv6Addr::from(address).into(),
                    len,
                    hop_offset: 7,
                    ipv4_header_len: None,
                })
            }
            _ => None,
        }
    }

    #[must_use]
    pub fn rejection(self, packet: &[u8], mtu: u32) -> Option<RouteRejection> {
        if packet.get(self.hop_offset).is_some_and(|hop| *hop <= 1) {
            Some(RouteRejection::HopLimit)
        } else if self.len > mtu as usize {
            Some(RouteRejection::Mtu(mtu))
        } else {
            None
        }
    }

    /// Build an independently owned routed Ethernet frame with the original IP payload.
    ///
    /// # Errors
    /// The packet cannot be forwarded because of TTL, MTU, or invalid bounds.
    pub fn forward(self, packet: &[u8], egress: &ResolvedEgress) -> io::Result<Vec<u8>> {
        if self.len > egress.mtu as usize {
            return Err(io::Error::other("gateway route MTU exceeded"));
        }
        let ethertype = if self.ipv4_header_len.is_some() {
            ETHERTYPE_IPV4
        } else {
            ETHERTYPE_IPV6
        };
        let raw = packet
            .get(..self.len)
            .ok_or_else(|| io::Error::other("truncated IP packet"))?;
        let mut frame = wrap_ethernet(raw, ethertype, egress)
            .ok_or_else(|| io::Error::other("invalid Ethernet header"))?;
        let offset = ETH_HDR_LEN + egress.vlan_id.map_or(0, |_| VLAN_TAG_LEN);
        let l3 = frame
            .get_mut(offset..)
            .ok_or_else(|| io::Error::other("missing routed IP data"))?;
        let hop = l3
            .get_mut(self.hop_offset)
            .ok_or_else(|| io::Error::other("missing hop limit"))?;
        *hop = hop
            .checked_sub(1)
            .filter(|h| *h != 0)
            .ok_or_else(|| io::Error::other("gateway hop limit exceeded"))?;
        if let Some(header_len) = self.ipv4_header_len {
            let header = l3
                .get_mut(..header_len)
                .ok_or_else(|| io::Error::other("truncated IPv4 header"))?;
            header
                .get_mut(10..12)
                .ok_or_else(|| io::Error::other("missing IPv4 checksum"))?
                .fill(0);
            let sum = xtun_wire::checksum::Sum::ZERO.bytes(header).checksum();
            header
                .get_mut(10..12)
                .ok_or_else(|| io::Error::other("missing IPv4 checksum"))?
                .copy_from_slice(&sum.to_be_bytes());
        }
        Ok(frame)
    }
}

/// The forwarding failure that requires a control-plane reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteRejection {
    HopLimit,
    Mtu(u32),
}

impl RoutedIp {
    /// Construct an ICMPv4/v6 time-exceeded or packet-too-big reply.
    /// Suppress errors to non-unicast sources, ICMP messages and non-initial IPv4 fragments.
    #[must_use]
    pub fn error_reply(
        self,
        packet: &[u8],
        reason: RouteRejection,
        reverse: &ResolvedEgress,
    ) -> Option<Vec<u8>> {
        if self.source.is_unspecified()
            || self.source.is_multicast()
            || self.destination.is_multicast()
            || reverse.src_ip.is_unspecified()
        {
            return None;
        }
        let raw = packet.get(..self.len)?;
        match (self.source, reverse.src_ip) {
            (IpAddr::V4(dst), IpAddr::V4(src)) if !dst.is_broadcast() && !src.is_broadcast() => {
                let fragment = u16::from_be_bytes(raw.get(6..8)?.try_into().ok()?);
                if fragment & 0x1fff != 0
                    || *raw.get(9)? == 1
                    || matches!(reason, RouteRejection::Mtu(_)) && fragment & 0x4000 == 0
                {
                    return None;
                }
                icmp_v4_reply(raw, reason, src, dst, reverse)
            }
            (IpAddr::V6(dst), IpAddr::V6(src)) if *raw.get(6)? == 6 => {
                icmp_v6_reply(raw, reason, src, dst, reverse)
            }
            _ => None,
        }
    }
}

fn wrap_ethernet(ip: &[u8], ethertype: u16, egress: &ResolvedEgress) -> Option<Vec<u8>> {
    let header_len = ETH_HDR_LEN + egress.vlan_id.map_or(0, |_| VLAN_TAG_LEN);
    let mut frame = Vec::with_capacity(header_len.checked_add(ip.len())?);
    frame.resize(header_len, 0);
    write_l2_header(
        &mut frame,
        egress.dst_mac,
        egress.src_mac,
        egress.vlan_id,
        ethertype,
    )?;
    frame.extend_from_slice(ip);
    Some(frame)
}

fn icmp_v4_reply(
    raw: &[u8],
    reason: RouteRejection,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    egress: &ResolvedEgress,
) -> Option<Vec<u8>> {
    let quote = raw.get(
        ..raw
            .len()
            .min(548)
            .min((egress.mtu as usize).checked_sub(28)?),
    )?;
    let length = u16::try_from(28 + quote.len()).ok()?;
    let mut ip = vec![0; 28];
    *ip.first_mut()? = 0x45;
    ip.get_mut(2..4)?.copy_from_slice(&length.to_be_bytes());
    *ip.get_mut(8)? = 64;
    *ip.get_mut(9)? = 1;
    ip.get_mut(12..16)?.copy_from_slice(&src.octets());
    ip.get_mut(16..20)?.copy_from_slice(&dst.octets());
    let checksum = xtun_wire::checksum::Sum::ZERO
        .bytes(ip.get(..20)?)
        .checksum();
    ip.get_mut(10..12)?.copy_from_slice(&checksum.to_be_bytes());
    match reason {
        RouteRejection::HopLimit => *ip.get_mut(20)? = 11,
        RouteRejection::Mtu(mtu) => {
            ip.get_mut(20..22)?.copy_from_slice(&[3, 4]);
            ip.get_mut(26..28)?
                .copy_from_slice(&u16::try_from(mtu).ok()?.to_be_bytes());
        }
    }
    ip.extend_from_slice(quote);
    let checksum = xtun_wire::checksum::Sum::ZERO
        .bytes(ip.get(20..)?)
        .checksum();
    ip.get_mut(22..24)?.copy_from_slice(&checksum.to_be_bytes());
    wrap_ethernet(&ip, ETHERTYPE_IPV4, egress)
}

fn icmp_v6_reply(
    raw: &[u8],
    reason: RouteRejection,
    src: Ipv6Addr,
    dst: Ipv6Addr,
    egress: &ResolvedEgress,
) -> Option<Vec<u8>> {
    let quote = raw.get(
        ..raw
            .len()
            .min(1232)
            .min((egress.mtu as usize).checked_sub(48)?),
    )?;
    let length = u16::try_from(8 + quote.len()).ok()?;
    let mut ip = vec![0; 48];
    *ip.first_mut()? = 0x60;
    ip.get_mut(4..6)?.copy_from_slice(&length.to_be_bytes());
    *ip.get_mut(6)? = 58;
    *ip.get_mut(7)? = 64;
    ip.get_mut(8..24)?.copy_from_slice(&src.octets());
    ip.get_mut(24..40)?.copy_from_slice(&dst.octets());
    match reason {
        RouteRejection::HopLimit => *ip.get_mut(40)? = 3,
        RouteRejection::Mtu(mtu) => {
            *ip.get_mut(40)? = 2;
            ip.get_mut(44..48)?.copy_from_slice(&mtu.to_be_bytes());
        }
    }
    ip.extend_from_slice(quote);
    let checksum = xtun_wire::checksum::Sum::ZERO
        .bytes(&src.octets())
        .bytes(&dst.octets())
        .word(length)
        .word(58)
        .bytes(ip.get(40..)?)
        .checksum();
    ip.get_mut(42..44)?.copy_from_slice(&checksum.to_be_bytes());
    wrap_ethernet(&ip, ETHERTYPE_IPV6, egress)
}

#[derive(Clone, Debug)]
pub struct StaticGatewayRoute {
    pub prefix: IpPrefix,
    pub egress_if_index: u32,
    pub next_hop: Option<IpAddr>,
    pub vlan_id: Option<u16>,
}

/// Per-worker lock-free Route & Neighbor (ARP / IPv6 NDP) resolution cache.
///
/// Populated via Windows IP Helper (`GetBestRoute2` + `GetIpNetEntry2`/`ResolveIpNetEntry2`)
/// or static Gateway routes + learned L2 peer MACs.
pub struct RouteNeighborCache {
    entries: HashMap<IpAddr, (Instant, ResolvedEgress)>,
    static_routes: Vec<StaticGatewayRoute>,
    nic_macs: HashMap<u32, ([u8; 6], u32, Vec<IpAddr>)>,
    ttl: Duration,
    capacity: usize,
}

impl RouteNeighborCache {
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            static_routes: Vec::new(),
            nic_macs: HashMap::new(),
            ttl,
            capacity: usize::MAX,
        }
    }

    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
        if self.entries.len() > capacity {
            self.entries.clear();
        }
    }

    pub fn expire(&mut self, now: Instant) {
        self.entries.retain(|_, (expiry, _)| *expiry > now);
    }

    pub fn register_nic(
        &mut self,
        if_index: u32,
        mac: [u8; 6],
        mtu: u32,
        unicast_ips: Vec<IpAddr>,
    ) {
        self.nic_macs.insert(if_index, (mac, mtu, unicast_ips));
    }

    #[must_use]
    pub fn interface_mtu(&self, interface: u32) -> Option<u32> {
        self.nic_macs.get(&interface).map(|(_, mtu, _)| *mtu)
    }

    pub fn add_static_route(&mut self, route: StaticGatewayRoute) {
        self.static_routes.push(route);
    }

    pub fn insert_learned(&mut self, dst: IpAddr, egress: ResolvedEgress, now: Instant) {
        if self.entries.len() < self.capacity || self.entries.contains_key(&dst) {
            self.entries.insert(dst, (now + self.ttl, egress));
        }
    }

    pub fn invalidate_all(&mut self) {
        self.entries.clear();
    }

    ///
    /// # Errors
    /// There is no usable route, interface or next-hop neighbor.
    pub fn resolve(&mut self, dst: IpAddr, now: Instant) -> io::Result<ResolvedEgress> {
        if let Some(&(expires, cached)) = self.entries.get(&dst)
            && expires > now
        {
            return Ok(cached);
        }

        // 1. Check explicit static gateway routes first.
        if let Some(route) = self
            .static_routes
            .iter()
            .filter(|r| r.prefix.contains(dst))
            .max_by_key(|r| match &r.prefix {
                IpPrefix::V4 { mask, .. } => u32::from(*mask).count_ones(),
                IpPrefix::V6 { mask, .. } => u128::from(*mask).count_ones(),
            })
        {
            let next_hop = route.next_hop.unwrap_or(dst);
            let (src_mac, mtu, ips) = self
                .nic_macs
                .get(&route.egress_if_index)
                .ok_or_else(|| io::Error::other("static route egress interface not registered"))?;
            let src_ip = ips
                .iter()
                .copied()
                .find(|ip| ip.is_ipv6() == dst.is_ipv6())
                .unwrap_or(match dst {
                    IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                });
            let dst_mac = resolve_neighbor_mac(route.egress_if_index, next_hop)?;
            let resolved = ResolvedEgress {
                interface_index: route.egress_if_index,
                src_ip,
                next_hop,
                src_mac: *src_mac,
                dst_mac,
                vlan_id: route.vlan_id,
                mtu: *mtu,
            };
            self.insert_learned(dst, resolved, now);
            return Ok(resolved);
        }

        // 2. Query Windows OS routing table + ARP/NDP neighbor cache.
        let (if_index, src_ip, next_hop) = resolve_os_route(dst)?;
        let dst_mac = resolve_neighbor_mac(if_index, next_hop)?;
        let (src_mac, mtu, _) = self
            .nic_macs
            .get(&if_index)
            .ok_or_else(|| io::Error::other("OS route egress interface not registered"))?;
        let resolved = ResolvedEgress {
            interface_index: if_index,
            src_ip,
            next_hop,
            src_mac: *src_mac,
            dst_mac,
            vlan_id: None,
            mtu: *mtu,
        };
        self.insert_learned(dst, resolved, now);
        Ok(resolved)
    }
}

/// Transparent L2 Bridge MAC-learning FDB (`(vlan_id, mac) -> (if_index, last_seen)`).
///
/// Used in Gateway `L2Bridge` mode for both unselected L2 traffic forwarding and
/// preserving exact wire MACs across paired LAN/WAN interfaces.
type BridgeMacKey = (u32, Option<u16>, [u8; 6]);

pub struct L2BridgeTable {
    fdb: HashMap<BridgeMacKey, (u32, Instant)>,
    pairs: HashMap<u32, u32>,
    aging: Duration,
    capacity: usize,
}

impl L2BridgeTable {
    #[must_use]
    pub fn new(aging: Duration) -> Self {
        Self {
            fdb: HashMap::new(),
            pairs: HashMap::new(),
            aging,
            capacity: usize::MAX,
        }
    }

    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
        if self.fdb.len() > capacity {
            self.fdb.clear();
        }
    }

    pub fn bind_pair(&mut self, lan_if: u32, wan_if: u32) {
        self.pairs.insert(lan_if, wan_if);
        self.pairs.insert(wan_if, lan_if);
    }

    #[must_use]
    pub fn peer_interface(&self, ingress_if: u32) -> Option<u32> {
        self.pairs.get(&ingress_if).copied()
    }

    pub fn learn(&mut self, vlan_id: Option<u16>, src_mac: [u8; 6], ingress_if: u32, now: Instant) {
        // Never learn broadcast or multicast source MACs (RFC / IEEE 802.1D).
        if src_mac[0] & 1 != 0 {
            return;
        }
        let Some(peer) = self.peer_interface(ingress_if) else {
            return;
        };
        let key = (ingress_if.min(peer), vlan_id, src_mac);
        if self.fdb.len() < self.capacity || self.fdb.contains_key(&key) {
            self.fdb.insert(key, (ingress_if, now));
        }
    }

    #[must_use]
    pub fn lookup_egress(
        &self,
        vlan_id: Option<u16>,
        dst_mac: [u8; 6],
        ingress_if: u32,
        now: Instant,
    ) -> Option<u32> {
        let peer = self.peer_interface(ingress_if)?;
        if dst_mac[0] & 1 == 0
            && let Some(&(egress_if, seen)) =
                self.fdb.get(&(ingress_if.min(peer), vlan_id, dst_mac))
            && now.saturating_duration_since(seen) <= self.aging
        {
            return (egress_if == peer).then_some(peer);
        }
        Some(peer)
    }

    pub fn expire(&mut self, now: Instant) {
        self.fdb
            .retain(|_, &mut (_, seen)| now.saturating_duration_since(seen) <= self.aging);
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
const fn to_sockaddr_inet(ip: IpAddr) -> windows_sys::Win32::Networking::WinSock::SOCKADDR_INET {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET};
    let mut sa: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match ip {
        IpAddr::V4(v4) => {
            sa.si_family = AF_INET;
            sa.Ipv4.sin_family = AF_INET;
            sa.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            sa.si_family = AF_INET6;
            sa.Ipv6.sin6_family = AF_INET6;
            sa.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    sa
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn from_sockaddr_inet(
    sa: &windows_sys::Win32::Networking::WinSock::SOCKADDR_INET,
) -> Option<IpAddr> {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    let fam = unsafe { sa.si_family };
    if fam == AF_INET {
        let octets = unsafe { sa.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes();
        Some(IpAddr::V4(Ipv4Addr::from(octets)))
    } else if fam == AF_INET6 {
        let octets = unsafe { sa.Ipv6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(octets)))
    } else {
        None
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
///
/// # Errors
/// Windows route discovery fails or returns an unsupported family.
pub fn resolve_os_route(dst: IpAddr) -> io::Result<(u32, IpAddr, IpAddr)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2};
    let dst_sa = to_sockaddr_inet(dst);
    let mut route: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    let mut best_src: windows_sys::Win32::Networking::WinSock::SOCKADDR_INET =
        unsafe { std::mem::zeroed() };
    // SAFETY: All output pointers are valid stack allocations matching Win32 GetBestRoute2 ABI.
    let status = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            0,
            std::ptr::null(),
            &raw const dst_sa,
            0,
            &raw mut route,
            &raw mut best_src,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(i32::from_ne_bytes(
            status.to_ne_bytes(),
        )));
    }
    let src_ip = from_sockaddr_inet(&best_src)
        .ok_or_else(|| io::Error::other("GetBestRoute2 returned invalid source IP"))?;
    let next_hop = from_sockaddr_inet(&route.NextHop)
        .filter(|ip| !ip.is_unspecified())
        .unwrap_or(dst);
    Ok((route.InterfaceIndex, src_ip, next_hop))
}

#[cfg(windows)]
#[allow(unsafe_code)]
///
/// # Errors
/// Windows neighbor lookup fails or returns no usable MAC.
pub fn resolve_neighbor_mac(if_index: u32, next_hop: IpAddr) -> io::Result<[u8; 6]> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetIpNetEntry2, MIB_IPNET_ROW2, ResolveIpNetEntry2,
    };
    let mut row: MIB_IPNET_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceIndex = if_index;
    row.Address = to_sockaddr_inet(next_hop);
    // SAFETY: `row` is zero-initialized with `InterfaceIndex` and `Address` populated.
    let mut status = unsafe { GetIpNetEntry2(&raw mut row) };
    if status != 0 || row.PhysicalAddressLength < 6 {
        status = unsafe { ResolveIpNetEntry2(&raw mut row, std::ptr::null()) };
    }
    if status != 0 {
        return Err(io::Error::from_raw_os_error(i32::from_ne_bytes(
            status.to_ne_bytes(),
        )));
    }
    if row.PhysicalAddressLength < 6 {
        return Err(io::Error::other("neighbor MAC address unavailable"));
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&row.PhysicalAddress[..6]);
    Ok(mac)
}

#[cfg(not(windows))]
pub fn resolve_os_route(_dst: IpAddr) -> io::Result<(u32, IpAddr, IpAddr)> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "Windows only"))
}

#[cfg(not(windows))]
pub fn resolve_neighbor_mac(_if_index: u32, _next_hop: IpAddr) -> io::Result<[u8; 6]> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "Windows only"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_egress(ip: IpAddr, mtu: u32) -> ResolvedEgress {
        ResolvedEgress {
            interface_index: 20,
            src_ip: ip,
            next_hop: ip,
            src_mac: [2, 0, 0, 0, 0, 1],
            dst_mac: [2, 0, 0, 0, 0, 2],
            vlan_id: Some(200),
            mtu,
        }
    }

    #[test]
    fn routed_ipv4_preserves_transport_and_builds_valid_icmp() -> io::Result<()> {
        let src = Ipv4Addr::new(192, 0, 2, 1);
        let dst = Ipv4Addr::new(198, 51, 100, 1);
        let gateway = Ipv4Addr::new(192, 0, 2, 254);
        let mut raw = Vec::new();
        etherparse::PacketBuilder::ipv4(src.octets(), dst.octets(), 7)
            .tcp(50000, 443, 1, 65535)
            .syn()
            .write(&mut raw, &[42; 80])
            .map_err(io::Error::other)?;
        // Force DF and recompute checksum.
        raw.get_mut(6..8)
            .ok_or_else(invalid_test)?
            .copy_from_slice(&0x4000u16.to_be_bytes());
        raw.get_mut(10..12).ok_or_else(invalid_test)?.fill(0);
        let checksum = xtun_wire::checksum::Sum::ZERO
            .bytes(raw.get(..20).ok_or_else(invalid_test)?)
            .checksum();
        raw.get_mut(10..12)
            .ok_or_else(invalid_test)?
            .copy_from_slice(&checksum.to_be_bytes());
        let ip = RoutedIp::parse(&raw).ok_or_else(invalid_test)?;
        let egress = test_egress(gateway.into(), 1500);
        let frame = ip.forward(&raw, &egress)?;
        let l2 = parse_l2(&frame).ok_or_else(invalid_test)?;
        assert_eq!(l2.vlan_id, Some(200));
        let forwarded = frame.get(l2.l3_offset..).ok_or_else(invalid_test)?;
        assert_eq!(forwarded.get(8), Some(&6));
        assert_eq!(forwarded.get(20..), raw.get(20..));
        assert!(RoutedIp::parse(forwarded).is_some());
        assert_eq!(ip.rejection(&raw, 68), Some(RouteRejection::Mtu(68)));
        let reply = ip
            .error_reply(&raw, RouteRejection::Mtu(68), &egress)
            .ok_or_else(invalid_test)?;
        let reply_ip = reply.get(18..).ok_or_else(invalid_test)?;
        assert_eq!(reply_ip.get(20..22), Some([3, 4].as_slice()));
        assert_eq!(reply_ip.get(26..28), Some(68u16.to_be_bytes().as_slice()));
        assert_eq!(
            xtun_wire::checksum::Sum::ZERO
                .bytes(reply_ip.get(20..).ok_or_else(invalid_test)?)
                .checksum(),
            0
        );
        assert_eq!(
            RoutedIp::parse(reply_ip)
                .ok_or_else(invalid_test)?
                .destination,
            IpAddr::V4(src)
        );
        Ok(())
    }

    fn invalid_test() -> io::Error {
        io::Error::other("invalid deterministic test packet")
    }

    #[test]
    fn routed_ipv6_hop_limit_and_packet_too_big_checksum() -> io::Result<()> {
        let src = Ipv6Addr::LOCALHOST;
        let dst = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 2);
        let gateway = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1);
        let mut raw = Vec::new();
        etherparse::PacketBuilder::ipv6(src.octets(), dst.octets(), 1)
            .tcp(50000, 443, 1, 65535)
            .syn()
            .write(&mut raw, &[])
            .map_err(io::Error::other)?;
        let ip = RoutedIp::parse(&raw).ok_or_else(invalid_test)?;
        let egress = test_egress(gateway.into(), 1500);
        assert_eq!(ip.rejection(&raw, 1500), Some(RouteRejection::HopLimit));
        assert!(ip.forward(&raw, &egress).is_err());
        let reply = ip
            .error_reply(&raw, RouteRejection::HopLimit, &egress)
            .ok_or_else(invalid_test)?;
        let reply_ip = reply.get(18..).ok_or_else(invalid_test)?;
        assert_eq!(reply_ip.get(40), Some(&3));
        let payload = reply_ip.get(40..).ok_or_else(invalid_test)?;
        let len = u16::try_from(payload.len()).map_err(io::Error::other)?;
        assert_eq!(
            xtun_wire::checksum::Sum::ZERO
                .bytes(&gateway.octets())
                .bytes(&src.octets())
                .word(len)
                .word(58)
                .bytes(payload)
                .checksum(),
            0
        );
        let reply = ip
            .error_reply(&raw, RouteRejection::Mtu(1280), &egress)
            .ok_or_else(invalid_test)?;
        assert_eq!(reply.get(58), Some(&2));
        assert_eq!(reply.get(62..66), Some(1280u32.to_be_bytes().as_slice()));
        Ok(())
    }

    #[test]
    fn bridge_mac_learning_is_isolated_by_pair_and_vlan() {
        let now = Instant::now();
        let mut bridge = L2BridgeTable::new(Duration::from_secs(60));
        bridge.bind_pair(10, 20);
        bridge.bind_pair(30, 40);
        let mac = [2, 1, 2, 3, 4, 5];
        bridge.learn(Some(100), mac, 10, now);
        bridge.learn(Some(100), mac, 40, now);
        assert_eq!(bridge.lookup_egress(Some(100), mac, 20, now), Some(10));
        assert_eq!(bridge.lookup_egress(Some(100), mac, 30, now), Some(40));
        assert_eq!(bridge.lookup_egress(Some(100), mac, 10, now), None);
        assert_eq!(bridge.lookup_egress(Some(200), mac, 10, now), Some(20));
    }

    #[test]
    fn parses_plain_and_8021q_vlan_ethernet_frames() {
        let mut buf = [0u8; 64];
        let l2 = write_l2_header(
            &mut buf,
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            [0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
            Some(300),
            ETHERTYPE_IPV4,
        )
        .unwrap();
        assert_eq!(l2, 18);
        let parsed = parse_l2(&buf).unwrap();
        assert_eq!(parsed.vlan_id, Some(300));
        assert_eq!(parsed.ethertype, ETHERTYPE_IPV4);
        assert_eq!(parsed.l3_offset, 18);
        assert_eq!(parsed.dst_mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    }

    #[test]
    fn l2_bridge_learns_unicast_macs_and_ignores_multicast_sources() {
        let mut bridge = L2BridgeTable::new(Duration::from_secs(60));
        bridge.bind_pair(10, 20);
        let now = Instant::now();
        let client_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mcast_mac = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];
        bridge.learn(Some(100), client_mac, 10, now);
        bridge.learn(Some(100), mcast_mac, 10, now);
        assert_eq!(
            bridge.lookup_egress(Some(100), client_mac, 20, now),
            Some(10)
        );
        assert_eq!(
            bridge.lookup_egress(Some(100), [0xff; 6], 10, now),
            Some(20)
        );
    }

    #[test]
    fn assemble_l2_transmit_computes_valid_syn_checksums_and_zeroes_ipv4_csum_for_hw_offload()
    -> io::Result<()> {
        // Construct a realistic IPv4 + 40-byte TCP SYN (with 20B TCP options),
        // pre-filled with a software IPv4 checksum and a TCP pseudo-header sum
        // just like vendor/tcpip produces.
        let mut head = [0u8; 60];
        head[0] = 0x45;
        head[2..4].copy_from_slice(&60u16.to_be_bytes());
        head[8] = 64;
        head[9] = 6;
        head[12..16].copy_from_slice(&[192, 0, 2, 10]);
        head[16..20].copy_from_slice(&[198, 51, 100, 20]);
        // Pre-fill valid IPv4 header checksum (non-zero).
        let ip_csum = etherparse::Ipv4HeaderSlice::from_slice(&head[..20])
            .expect("valid ipv4 header")
            .to_header()
            .calc_header_checksum();
        head[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        // TCP header: src 41000, dst 443, data offset 10 (40 bytes), SYN flag.
        head[20..22].copy_from_slice(&41000u16.to_be_bytes());
        head[22..24].copy_from_slice(&443u16.to_be_bytes());
        head[32] = 0xA0;
        head[33] = 0x02;
        head[34..36].copy_from_slice(&65535u16.to_be_bytes());
        // TCP options: MSS(4) + SACK_PERM(2) + NOP(1) + WSCALE(3) + TS(10) = 20B.
        head[40..44].copy_from_slice(&[2, 4, 5, 180]);
        head[44..46].copy_from_slice(&[4, 2]);
        head[46] = 1;
        head[47..50].copy_from_slice(&[3, 3, 7]);
        head[50..60].copy_from_slice(&[8, 10, 0, 0, 0, 1, 0, 0, 0, 0]);
        // Non-zero placeholder in TCP checksum slot (simulating pseudo-header sum).
        head[36..38].copy_from_slice(&0x1234u16.to_be_bytes());

        let transmit = tcpip::Transmit {
            head: &head,
            body: &[],
            checksum: xtun_wire::Checksum::Partial {
                start: 20,
                offset: 16,
            },
            gso: None,
        };
        let dst_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let src_mac = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];

        // Software checksum path (Generic XDP / TCP options fallback).
        let mut sw_buf = [0u8; 128];
        let (sw_len, sw_meta) =
            assemble_l2_transmit(&mut sw_buf, dst_mac, src_mac, None, &transmit, false)?;
        assert_eq!(sw_len, 14 + 60);
        assert!(sw_meta.is_none());
        let sw_seg = windivert_io::parse(&sw_buf[14..sw_len]).expect("parsed SW SYN");
        assert!(windivert_io::valid_checksums(&sw_seg));

        // Hardware checksum offload path must zero IPv4 header checksum bytes [10..12].
        let mut hw_buf = [0u8; 128];
        let (hw_len, hw_meta) =
            assemble_l2_transmit(&mut hw_buf, dst_mac, src_mac, None, &transmit, true)?;
        assert_eq!(hw_len, 14 + 60);
        assert!(hw_meta.is_some());
        assert_eq!(&hw_buf[14 + 10..14 + 12], &[0, 0]);
        Ok(())
    }
}
