//! Reading and writing headers. Every reader checks lengths before it touches a byte and
//! returns an [`Error`] for bytes that are not what they were taken for; none of them panics on
//! any input. Writers are given buffers of the right length by their callers.

pub mod arp;
pub mod ethernet;
pub mod icmpv4;
pub mod icmpv6;
pub mod igmp;
pub mod ipv4;
pub mod ipv6;
pub mod mld;
pub mod ndp;
pub mod tcp;
pub mod udp;

/// Why bytes could not be read as the header they were taken for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// There are fewer bytes than the header, or than a length in the header, says.
    Truncated,
    /// A field has a value that the format does not allow.
    Malformed,
    /// A checksum is wrong.
    Checksum,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Truncated => "fewer bytes than the header says",
            Error::Malformed => "a field with a value the format does not allow",
            Error::Checksum => "a wrong checksum",
        })
    }
}

impl std::error::Error for Error {}

/// What reading a header gives.
pub type Result<T> = std::result::Result<T, Error>;

/// The protocol numbers of IP that the stack knows.
pub mod protocol {
    /// IPv6 hop-by-hop options.
    pub const HOP_BY_HOP: u8 = 0;
    /// ICMP for IPv4.
    pub const ICMP: u8 = 1;
    /// IGMP.
    pub const IGMP: u8 = 2;
    /// TCP.
    pub const TCP: u8 = 6;
    /// UDP.
    pub const UDP: u8 = 17;
    /// The IPv6 routing header.
    pub const ROUTING: u8 = 43;
    /// The IPv6 fragment header.
    pub const FRAGMENT: u8 = 44;
    /// ICMP for IPv6.
    pub const ICMPV6: u8 = 58;
    /// Nothing follows an IPv6 header.
    pub const NO_NEXT: u8 = 59;
    /// IPv6 destination options.
    pub const DESTINATION: u8 = 60;
}

/// The big-endian 16 bits at `at`. The caller has checked the length.
#[inline]
pub(crate) fn get16(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}

/// The big-endian 32 bits at `at`. The caller has checked the length.
#[inline]
pub(crate) fn get32(data: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

/// Writes 16 bits at `at`, big-endian.
#[inline]
pub(crate) fn put16(data: &mut [u8], at: usize, value: u16) {
    data[at..at + 2].copy_from_slice(&value.to_be_bytes());
}

/// Writes 32 bits at `at`, big-endian.
#[inline]
pub(crate) fn put32(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

/// The IPv4 address in the four bytes at `at`.
#[inline]
pub(crate) fn get_v4(data: &[u8], at: usize) -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::new(data[at], data[at + 1], data[at + 2], data[at + 3])
}

/// The IPv6 address in the sixteen bytes at `at`.
#[inline]
pub(crate) fn get_v6(data: &[u8], at: usize) -> std::net::Ipv6Addr {
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&data[at..at + 16]);
    std::net::Ipv6Addr::from(octets)
}

/// `Err(Truncated)` unless `data` has at least `len` bytes.
#[inline]
pub(crate) fn need(data: &[u8], len: usize) -> Result<()> {
    if data.len() < len {
        Err(Error::Truncated)
    } else {
        Ok(())
    }
}
