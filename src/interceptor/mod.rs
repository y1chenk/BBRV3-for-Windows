//! Queue-local packet ownership and adapter discovery. Discovery and socket
//! creation are control-plane operations. A burst only transfers descriptors.
mod checksum;
pub mod l2;
pub mod port_pool;
pub mod segmentation;
#[cfg(windows)]
#[allow(unsafe_code)]
mod topology;
pub mod windivert_io;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod xdp_io;
pub use port_pool::WirePortPool;
#[cfg(windows)]
pub use topology::{
    Cpu, DriverRssState, HardwareQueueBinding, Nic, NumaSource, PhysicalCore, ProcessorGroupInfo,
    Rss, SoftwareFlowKey, SoftwareRssRouter, Topology, VerifiedToeplitzSteerer, core_inventory,
    discover, processor_groups, toeplitz_hash, toeplitz_ipv4, toeplitz_tcp_ipv4, toeplitz_tcp_ipv6,
};

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
};

pub const MAX_BURST: usize = 256;
pub const FRAME_ALIGNMENT: u32 = 4096;
const ETHERNET_WITH_TWO_TAGS: u32 = 22;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendMode {
    NativeXdp,
    GenericXdp,
    WinDivertFallback,
}
impl std::fmt::Display for BackendMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NativeXdp => "NativeXDP",
            Self::GenericXdp => "GenericXDP",
            Self::WinDivertFallback => "WinDivertFallback",
        })
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum LinkLayer {
    #[default]
    Ethernet,
    Network,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Direction {
    #[default]
    Inbound,
    Outbound,
}
/// `WinDivert` can preserve additional driver metadata in the leased slot.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PacketPath {
    pub link: LinkLayer,
    pub direction: Direction,
    pub interface_index: u32,
    pub subinterface_index: u32,
}

/// MTU is an L3 length. A coalesced input may be larger than one wire frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameLayout {
    chunk: u32,
    headroom: u16,
    mtu: u32,
}
impl FrameLayout {
    ///
    /// # Errors
    /// The MTU, headroom or coalesced length cannot fit a frame.
    pub fn for_mtu(mtu: u32, coalesced_l3: u32, headroom: u16) -> io::Result<Self> {
        if !(68..=65_536).contains(&mtu) || coalesced_l3 > 65_536 {
            return Err(invalid("unsupported L3 frame length"));
        }
        let required = mtu.max(coalesced_l3) + ETHERNET_WITH_TWO_TAGS + u32::from(headroom);
        Ok(Self {
            chunk: required.next_multiple_of(FRAME_ALIGNMENT),
            headroom,
            mtu,
        })
    }
    #[must_use]
    pub const fn chunk(self) -> u32 {
        self.chunk
    }
    #[must_use]
    pub const fn headroom(self) -> u16 {
        self.headroom
    }
    #[must_use]
    pub const fn mtu(self) -> u32 {
        self.mtu
    }
    #[must_use]
    pub const fn max_tx_frame(self) -> u32 {
        self.mtu + ETHERNET_WITH_TWO_TAGS
    }
}
pub(crate) fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}
#[cfg(windows)]
fn cleanup_error(op: &str, e: &io::Error) {
    use std::io::Write;
    let _ = writeln!(io::stderr().lock(), "bbr3-edge-relay: {op}: {e}");
}

/// An opaque, generation-checked lease. Copying it does not duplicate ownership.
/// Mutable access to UMEM requires an exclusive borrow of its owning backend.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PacketFrame {
    arena: u64,
    generation: u64,
    index: u32,
    offset: u16,
    len: u32,
    path: PacketPath,
}
impl PacketFrame {
    #[must_use]
    pub const fn len(self) -> usize {
        self.len as usize
    }
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }
    #[must_use]
    pub const fn offset(self) -> u16 {
        self.offset
    }
    #[must_use]
    pub const fn path(self) -> PacketPath {
        self.path
    }
    /// Request the local direction when injecting at the Windows network layer.
    pub const fn set_direction(&mut self, direction: Direction) {
        self.path.direction = direction;
    }
    /// A TX length is checked against both chunk and interface limits at submission.
    pub const fn set_len(&mut self, bytes: u32) {
        self.len = bytes;
    }
}

/// Prefix semantics: only the first returned number of leases changed owners.
///
/// A full ring returns zero. Leases outside the prefix belong to the caller.
/// Payload access, allocation, and recycling never outlive the backend borrow.
pub trait PacketIoBackend {
    fn mode(&self) -> BackendMode;
    ///
    /// # Errors
    /// The RX ring or received descriptor is invalid.
    fn rx_burst(&mut self, out: &mut [PacketFrame]) -> io::Result<usize>;
    ///
    /// # Errors
    /// A frame is stale, foreign or not receiver-owned.
    fn release_rx(&mut self, frames: &[PacketFrame]) -> io::Result<usize>;
    ///
    /// # Errors
    /// The TX ring or allocation state is invalid.
    fn alloc_tx(&mut self, out: &mut [PacketFrame]) -> io::Result<usize>;
    ///
    /// # Errors
    /// A frame is stale, foreign or not transmitter-owned.
    fn cancel_tx(&mut self, frames: &[PacketFrame]) -> io::Result<usize>;
    /// Submit wire-ready frames. The caller provides complete IP/TCP checksums
    /// and segments data to the interface MTU before transferring ownership.
    ///
    /// # Errors
    /// A frame, descriptor or TX ring submission is invalid.
    fn tx_burst(&mut self, frames: &[PacketFrame]) -> io::Result<usize>;
    ///
    /// # Errors
    /// The frame lease or payload bounds are invalid.
    fn payload(&self, frame: PacketFrame) -> io::Result<&[u8]>;
    ///
    /// # Errors
    /// The frame lease or writable bounds are invalid.
    fn buffer_mut(&mut self, frame: PacketFrame) -> io::Result<&mut [u8]>;
}

/// RFC 1624 Eq. 3. Inputs and outputs are host integers decoded from network order.
///
/// Start with a complete checksum. An offload pseudo-header seed requires full
/// software checksum completion before this operation can be used.
#[must_use]
pub fn replace_word(checksum: u16, old: u16, new: u16) -> u16 {
    if old == new {
        return checksum;
    }
    let sum = u32::from(!checksum) + u32::from(!old) + u32::from(new);
    let folded = (sum & 0xffff) + (sum >> 16);
    let [lo, hi, _, _] = ((folded & 0xffff) + (folded >> 16)).to_le_bytes();
    !u16::from_le_bytes([lo, hi])
}
#[must_use]
pub fn replace_u32(checksum: u16, old: u32, new: u32) -> u16 {
    let [o0, o1, o2, o3] = old.to_be_bytes();
    let [n0, n1, n2, n3] = new.to_be_bytes();
    replace_word(
        replace_word(
            checksum,
            u16::from_be_bytes([o0, o1]),
            u16::from_be_bytes([n0, n1]),
        ),
        u16::from_be_bytes([o2, o3]),
        u16::from_be_bytes([n2, n3]),
    )
}
/// Equal-length field in an already checksummed header/pseudo-header. An odd
/// byte starts in the low half of a word. Untouched neighboring bytes cancel.
///
/// # Errors
/// The replacement slices differ in length.
pub fn replace_bytes(mut sum: u16, offset: usize, old: &[u8], new: &[u8]) -> io::Result<u16> {
    if old.len() != new.len() {
        return Err(invalid("checksum replacement lengths differ"));
    }
    let mut i = if offset & 1 != 0 && !old.is_empty() {
        sum = replace_word(sum, u16::from(old[0]), u16::from(new[0]));
        1
    } else {
        0
    };
    while i + 1 < old.len() {
        sum = replace_word(
            sum,
            u16::from_be_bytes([old[i], old[i + 1]]),
            u16::from_be_bytes([new[i], new[i + 1]]),
        );
        i += 2;
    }
    if i < old.len() {
        sum = replace_word(sum, u16::from(old[i]) << 8, u16::from(new[i]) << 8);
    }
    Ok(sum)
}
/// Apply to both the IPv4 header checksum and the TCP pseudo-header checksum.
#[must_use]
pub fn replace_ipv4(sum: u16, old: Ipv4Addr, new: Ipv4Addr) -> u16 {
    replace_u32(sum, u32::from(old), u32::from(new))
}
/// IPv6 address changes affect the TCP pseudo-header. IPv6 has no header checksum.
#[must_use]
pub fn replace_ipv6(mut sum: u16, old: Ipv6Addr, new: Ipv6Addr) -> u16 {
    for (a, b) in old.segments().into_iter().zip(new.segments()) {
        sum = replace_word(sum, a, b);
    }
    sum
}

#[cfg(test)]
mod step1_tests {
    use super::*;
    fn full(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        for w in bytes.chunks(2) {
            sum += u32::from(u16::from_be_bytes([w[0], w.get(1).copied().unwrap_or(0)]));
            sum = (sum & 65535) + (sum >> 16);
        }
        let [lo, hi, _, _] = sum.to_le_bytes();
        !u16::from_le_bytes([lo, hi])
    }
    #[test]
    fn rfc1624_positive_zero_and_odd_replacements() {
        assert_eq!(replace_word(0xdd2f, 0x5555, 0x3285), 0);
        assert_eq!(replace_word(0xffff, 0, 0), 0xffff);
        let bytes: [u8; 45] = std::array::from_fn(|n| n.wrapping_mul(37).to_le_bytes()[0]);
        for start in 0..bytes.len() {
            for end in start..=bytes.len() {
                let mut changed = bytes;
                for v in &mut changed[start..end] {
                    *v ^= 0x95;
                }
                assert_eq!(
                    replace_bytes(
                        full(&bytes),
                        start,
                        &bytes[start..end],
                        &changed[start..end]
                    )
                    .unwrap(),
                    full(&changed)
                );
            }
        }
    }
    #[test]
    fn tcp_pseudoheader_and_sequence_changes_match_full_checksums() {
        use etherparse::TcpHeader;
        let mut tcp = TcpHeader::new(42310, 443, 0xffff_fffe, 32768);
        let payload = b"odd payload";
        let a4 = Ipv4Addr::new(192, 0, 2, 20);
        let b4 = Ipv4Addr::new(198, 51, 100, 7);
        let dst4 = Ipv4Addr::new(203, 0, 113, 5);
        let a6: Ipv6Addr = "2001:db8:1::101".parse().unwrap();
        let b6: Ipv6Addr = "2001:db8:2::abcd".parse().unwrap();
        let dst6: Ipv6Addr = "2001:db8:3::1".parse().unwrap();
        let sum4 = tcp
            .calc_checksum_ipv4_raw(a4.octets(), dst4.octets(), payload)
            .unwrap();
        let sum6 = tcp
            .calc_checksum_ipv6_raw(a6.octets(), dst6.octets(), payload)
            .unwrap();
        let old_sequence = tcp.sequence_number;
        tcp.sequence_number = 3;
        let updated4 = replace_u32(
            replace_ipv4(sum4, a4, b4),
            old_sequence,
            tcp.sequence_number,
        );
        let updated6 = replace_u32(
            replace_ipv6(sum6, a6, b6),
            old_sequence,
            tcp.sequence_number,
        );
        assert_eq!(
            updated4,
            tcp.calc_checksum_ipv4_raw(b4.octets(), dst4.octets(), payload)
                .unwrap()
        );
        assert_eq!(
            updated6,
            tcp.calc_checksum_ipv6_raw(b6.octets(), dst6.octets(), payload)
                .unwrap()
        );
    }
    #[test]
    fn standard_jumbo_and_coalesced_layout() {
        assert_eq!(FrameLayout::for_mtu(1500, 0, 0).unwrap().chunk(), 4096);
        assert_eq!(FrameLayout::for_mtu(9000, 0, 128).unwrap().chunk(), 12288);
        let f = FrameLayout::for_mtu(1500, 65536, 128).unwrap();
        assert_eq!((f.chunk(), f.max_tx_frame()), (69632, 1522));
    }
}
