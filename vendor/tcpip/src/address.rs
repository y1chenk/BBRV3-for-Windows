//! Addresses with their prefixes, and what kind of address an address is.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// An address together with how many of its leading bits name its network, as in
/// `10.0.0.1/24`. Used both for the address of an interface, where all bits count, and for a
/// route, where only the leading ones do.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Prefix {
    addr: IpAddr,
    len: u8,
}

/// A prefix that cannot be: longer than its address, or not written as an address, a slash
/// and a length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidPrefix;

impl fmt::Display for InvalidPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a prefix is an address, a slash and a length no longer than the address")
    }
}

impl std::error::Error for InvalidPrefix {}

impl Prefix {
    /// The prefix of `len` bits that `addr` lies in, with `addr` kept whole.
    pub fn new(addr: IpAddr, len: u8) -> Result<Prefix, InvalidPrefix> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if len > max {
            Err(InvalidPrefix)
        } else {
            Ok(Prefix { addr, len })
        }
    }

    /// The prefix that holds only `addr`.
    pub fn host(addr: IpAddr) -> Prefix {
        Prefix {
            addr,
            len: if addr.is_ipv4() { 32 } else { 128 },
        }
    }

    /// The address, all bits of it.
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    /// How many leading bits name the network.
    pub fn len(&self) -> u8 {
        self.len
    }

    /// Whether the prefix has no bits and so holds every address of its family.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether this is an IPv4 prefix.
    pub fn is_ipv4(&self) -> bool {
        self.addr.is_ipv4()
    }

    /// The address as 128 bits, an IPv4 address in the upper 32, and the prefix length.
    pub(crate) fn bits(&self) -> (u128, u8) {
        (bits(self.addr), self.len)
    }

    /// The prefix with the bits beyond its length cleared.
    pub fn network(&self) -> Prefix {
        let masked = bits(self.addr) & mask(self.len);
        let addr = match self.addr {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::from((masked >> 96) as u32)),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::from(masked)),
        };
        Prefix {
            addr,
            len: self.len,
        }
    }

    /// Whether `addr` lies in the prefix.
    pub fn contains(&self, addr: IpAddr) -> bool {
        addr.is_ipv4() == self.addr.is_ipv4()
            && (bits(addr) ^ bits(self.addr)) & mask(self.len) == 0
    }

    /// The broadcast address of an IPv4 prefix that has one: prefixes of 31 and 32 bits have
    /// none (RFC 3021).
    pub fn broadcast(&self) -> Option<Ipv4Addr> {
        match self.addr {
            IpAddr::V4(addr) if self.len < 31 => {
                Some(Ipv4Addr::from(u32::from(addr) | (u32::MAX >> self.len)))
            }
            _ => None,
        }
    }
}

/// An address as 128 bits, an IPv4 address in the upper 32.
pub(crate) fn bits(addr: IpAddr) -> u128 {
    match addr {
        IpAddr::V4(addr) => u128::from(u32::from(addr)) << 96,
        IpAddr::V6(addr) => u128::from(addr),
    }
}

/// The leading `len` bits set.
pub(crate) fn mask(len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(len))
    }
}

impl FromStr for Prefix {
    type Err = InvalidPrefix;

    fn from_str(text: &str) -> Result<Prefix, InvalidPrefix> {
        let (addr, len) = text.split_once('/').ok_or(InvalidPrefix)?;
        if len.is_empty() || !len.bytes().all(|digit| digit.is_ascii_digit()) {
            return Err(InvalidPrefix);
        }
        Prefix::new(
            addr.parse().map_err(|_| InvalidPrefix)?,
            len.parse().map_err(|_| InvalidPrefix)?,
        )
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl fmt::Debug for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Whether packets from this address may be taken: not from a broadcast, a group or the
/// loopback network, unless they came over the loopback interface.
pub(crate) fn valid_source_v4(addr: Ipv4Addr, loopback: bool) -> bool {
    !(addr.is_broadcast() || addr.is_multicast() || (addr.is_loopback() && !loopback))
}

/// Whether packets from this address may be taken: not from a group or the loopback address,
/// unless they came over the loopback interface.
pub(crate) fn valid_source_v6(addr: Ipv6Addr, loopback: bool) -> bool {
    !(addr.is_multicast() || (addr.is_loopback() && !loopback))
}

/// Whether an IPv6 address is link-local (`fe80::/10`).
pub(crate) fn is_link_local_v6(addr: Ipv6Addr) -> bool {
    addr.segments()[0] & 0xffc0 == 0xfe80
}

/// How far an IPv6 address reaches, as RFC 6724 orders scopes: 1 for the node, 2 for the
/// link, 5 for the site, 14 for the whole network.
pub(crate) fn scope_v6(addr: Ipv6Addr) -> u8 {
    if addr.is_multicast() {
        (addr.segments()[0] & 0x000f) as u8
    } else if addr.is_loopback() {
        1
    } else if is_link_local_v6(addr) {
        2
    } else if addr.segments()[0] & 0xffc0 == 0xfec0 {
        5
    } else {
        14
    }
}

/// How far an IPv4 address reaches, in the scopes of IPv6 (RFC 6724, section 3.2).
pub(crate) fn scope_v4(addr: Ipv4Addr) -> u8 {
    if addr.is_loopback() || addr.is_link_local() {
        2
    } else {
        14
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn prefixes_read_and_print() {
        let prefix: Prefix = "10.1.2.3/24".parse().unwrap();
        assert_eq!(
            (prefix.addr(), prefix.len()),
            (IpAddr::from([10, 1, 2, 3]), 24)
        );
        assert_eq!(prefix.to_string(), "10.1.2.3/24");
        assert_eq!(prefix.network().to_string(), "10.1.2.0/24");
        assert_eq!(prefix.broadcast(), Some(Ipv4Addr::new(10, 1, 2, 255)));
        let prefix: Prefix = "fd00:1::7/64".parse().unwrap();
        assert_eq!(prefix.network().to_string(), "fd00:1::/64");
        assert_eq!(prefix.broadcast(), None);
        for wrong in [
            "10.0.0.1",
            "10.0.0.1/33",
            "fd00::/129",
            "10.0.0.1/",
            "/8",
            "10.0.0.1/+8",
            "10.0.0/8",
            "10.0.0.1/8/8",
        ] {
            assert_eq!(wrong.parse::<Prefix>(), Err(InvalidPrefix), "{wrong}");
        }
        assert_eq!(
            "0.0.0.0/0".parse::<Prefix>().unwrap().network().to_string(),
            "0.0.0.0/0"
        );
        assert!("::/0".parse::<Prefix>().unwrap().is_empty());
        assert_eq!(
            Prefix::host("10.0.0.9".parse().unwrap()).to_string(),
            "10.0.0.9/32"
        );
    }

    #[test]
    fn a_prefix_holds_the_addresses_that_share_its_bits() {
        let prefix: Prefix = "192.168.4.0/22".parse().unwrap();
        assert!(prefix.contains("192.168.7.255".parse().unwrap()));
        assert!(!prefix.contains("192.168.8.0".parse().unwrap()));
        assert!(!prefix.contains("::ffff:192.168.4.1".parse().unwrap()));
        assert!(
            "0.0.0.0/0"
                .parse::<Prefix>()
                .unwrap()
                .contains("8.8.8.8".parse().unwrap())
        );
        assert!(
            !"0.0.0.0/0"
                .parse::<Prefix>()
                .unwrap()
                .contains("::1".parse().unwrap())
        );
        assert!(
            "::/0"
                .parse::<Prefix>()
                .unwrap()
                .contains("2001:db8::1".parse().unwrap())
        );
        assert_eq!("10.0.0.1/31".parse::<Prefix>().unwrap().broadcast(), None);
        assert_eq!(
            "10.0.0.5/30".parse::<Prefix>().unwrap().broadcast(),
            Some(Ipv4Addr::new(10, 0, 0, 7))
        );
    }

    #[test]
    fn sources_that_cannot_be_are_told() {
        assert!(
            valid_source_v4(Ipv4Addr::new(10, 0, 0, 1), false)
                && valid_source_v4(Ipv4Addr::UNSPECIFIED, false)
        );
        assert!(
            !valid_source_v4(Ipv4Addr::BROADCAST, false)
                && !valid_source_v4(Ipv4Addr::new(224, 0, 0, 1), false)
        );
        assert!(
            !valid_source_v4(Ipv4Addr::LOCALHOST, false)
                && valid_source_v4(Ipv4Addr::LOCALHOST, true)
        );
        assert!(
            valid_source_v6("fe80::1".parse().unwrap(), false)
                && !valid_source_v6("ff02::1".parse().unwrap(), false)
        );
        assert!(
            !valid_source_v6(Ipv6Addr::LOCALHOST, false)
                && valid_source_v6(Ipv6Addr::LOCALHOST, true)
        );
    }

    #[test]
    fn addresses_have_their_scopes() {
        assert_eq!(scope_v6(Ipv6Addr::LOCALHOST), 1);
        assert_eq!(scope_v6("fe80::1".parse().unwrap()), 2);
        assert_eq!(scope_v6("fec0::1".parse().unwrap()), 5);
        assert_eq!(scope_v6("2001:db8::1".parse().unwrap()), 14);
        assert_eq!(scope_v6("fd00::1".parse().unwrap()), 14);
        assert_eq!(scope_v6("ff02::1".parse().unwrap()), 2);
        assert_eq!(scope_v6("ff0e::1".parse().unwrap()), 14);
        assert_eq!(
            (
                scope_v4(Ipv4Addr::new(169, 254, 1, 1)),
                scope_v4(Ipv4Addr::new(10, 0, 0, 1))
            ),
            (2, 14)
        );
        assert!(
            is_link_local_v6("febf::1".parse().unwrap())
                && !is_link_local_v6("fec0::1".parse().unwrap())
        );
    }

    proptest! {
        #[test]
        fn a_prefix_holds_what_its_bits_say(addr in any::<u32>(), other in any::<u32>(), len in 0u8..=32) {
            let prefix = Prefix::new(IpAddr::V4(Ipv4Addr::from(addr)), len).unwrap();
            let same = len == 0 || addr >> (32 - u32::from(len)) == other >> (32 - u32::from(len));
            prop_assert_eq!(prefix.contains(IpAddr::V4(Ipv4Addr::from(other))), same);
            prop_assert!(prefix.contains(prefix.network().addr()));
            prop_assert_eq!(prefix.to_string().parse::<Prefix>(), Ok(prefix));
        }

        #[test]
        fn an_ipv6_prefix_holds_what_its_bits_say(addr in any::<u128>(), other in any::<u128>(), len in 0u8..=128) {
            let prefix = Prefix::new(IpAddr::V6(Ipv6Addr::from(addr)), len).unwrap();
            let same = len == 0 || addr >> (128 - u32::from(len)) == other >> (128 - u32::from(len));
            prop_assert_eq!(prefix.contains(IpAddr::V6(Ipv6Addr::from(other))), same);
            prop_assert_eq!(prefix.to_string().parse::<Prefix>(), Ok(prefix));
        }
    }
}
