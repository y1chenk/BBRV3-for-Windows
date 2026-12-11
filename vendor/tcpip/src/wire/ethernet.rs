//! Ethernet II frames.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use super::{Result, get16, need, put16};

/// How long the header is.
pub const HEADER_LEN: usize = 14;

/// The types of payload the stack knows.
pub mod ethertype {
    /// IPv4.
    pub const IPV4: u16 = 0x0800;
    /// ARP.
    pub const ARP: u16 = 0x0806;
    /// IPv6.
    pub const IPV6: u16 = 0x86dd;
}

/// A hardware address.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address(pub [u8; 6]);

impl Address {
    /// The address every interface listens to.
    pub const BROADCAST: Address = Address([0xff; 6]);

    /// Whether this is the broadcast address.
    pub fn is_broadcast(&self) -> bool {
        *self == Address::BROADCAST
    }

    /// Whether this is a group address, the broadcast address included.
    pub fn is_multicast(&self) -> bool {
        self.0[0] & 1 == 1
    }

    /// Whether this is the address of one interface.
    pub fn is_unicast(&self) -> bool {
        !self.is_multicast() && self.0 != [0; 6]
    }

    /// The group address that frames for an IPv4 group go to (RFC 1112).
    pub fn of_ipv4_group(group: Ipv4Addr) -> Address {
        let ip = group.octets();
        Address([0x01, 0x00, 0x5e, ip[1] & 0x7f, ip[2], ip[3]])
    }

    /// The group address that frames for an IPv6 group go to (RFC 2464).
    pub fn of_ipv6_group(group: Ipv6Addr) -> Address {
        let ip = group.octets();
        Address([0x33, 0x33, ip[12], ip[13], ip[14], ip[15]])
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let a = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            a[0], a[1], a[2], a[3], a[4], a[5]
        )
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A string that is not six bytes in hexadecimal with colons between them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidAddress;

impl fmt::Display for InvalidAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a hardware address is six bytes in hexadecimal with colons between them")
    }
}

impl std::error::Error for InvalidAddress {}

impl FromStr for Address {
    type Err = InvalidAddress;

    fn from_str(text: &str) -> std::result::Result<Address, InvalidAddress> {
        let mut address = [0u8; 6];
        let mut parts = text.split(':');
        for byte in &mut address {
            let part = parts.next().ok_or(InvalidAddress)?;
            if part.is_empty()
                || part.len() > 2
                || !part.bytes().all(|digit| digit.is_ascii_hexdigit())
            {
                return Err(InvalidAddress);
            }
            *byte = u8::from_str_radix(part, 16).map_err(|_| InvalidAddress)?;
        }
        if parts.next().is_some() {
            return Err(InvalidAddress);
        }
        Ok(Address(address))
    }
}

/// The header of a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Where the frame goes.
    pub dst: Address,
    /// Where the frame comes from.
    pub src: Address,
    /// What the payload is.
    pub ethertype: u16,
}

impl Header {
    /// Reads the header at the start of a frame. The payload follows after [`HEADER_LEN`] bytes.
    pub fn parse(frame: &[u8]) -> Result<Header> {
        need(frame, HEADER_LEN)?;
        let (mut dst, mut src) = ([0u8; 6], [0u8; 6]);
        dst.copy_from_slice(&frame[..6]);
        src.copy_from_slice(&frame[6..12]);
        Ok(Header {
            dst: Address(dst),
            src: Address(src),
            ethertype: get16(frame, 12),
        })
    }

    /// Writes the header into the first [`HEADER_LEN`] bytes of `out`.
    pub fn emit(&self, out: &mut [u8]) {
        out[..6].copy_from_slice(&self.dst.0);
        out[6..12].copy_from_slice(&self.src.0);
        put16(out, 12, self.ethertype);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::super::Error;
    use super::*;

    #[test]
    fn addresses_read_and_print() {
        let address: Address = "02:00:5E:10:0:ff".parse().unwrap();
        assert_eq!(address, Address([0x02, 0x00, 0x5e, 0x10, 0x00, 0xff]));
        assert_eq!(address.to_string(), "02:00:5e:10:00:ff");
        for wrong in [
            "",
            "02:00:5e:10:00",
            "02:00:5e:10:00:ff:01",
            "02:00:5e:10:00:fg",
            "02:00:5e:10:00:fff",
            "02:00:5e:10::ff",
            "+2:00:5e:10:00:ff",
        ] {
            assert_eq!(wrong.parse::<Address>(), Err(InvalidAddress), "{wrong}");
        }
        assert!(address.is_unicast() && !address.is_multicast() && !address.is_broadcast());
        assert!(
            Address::BROADCAST.is_broadcast()
                && Address::BROADCAST.is_multicast()
                && !Address::BROADCAST.is_unicast()
        );
        assert!(!Address::default().is_unicast());
    }

    #[test]
    fn groups_have_their_addresses() {
        assert_eq!(
            Address::of_ipv4_group(Ipv4Addr::new(224, 0, 0, 251)).to_string(),
            "01:00:5e:00:00:fb"
        );
        assert_eq!(
            Address::of_ipv4_group(Ipv4Addr::new(239, 255, 1, 2)).to_string(),
            "01:00:5e:7f:01:02"
        );
        assert_eq!(
            Address::of_ipv6_group("ff02::1:ff12:3456".parse().unwrap()).to_string(),
            "33:33:ff:12:34:56"
        );
    }

    #[test]
    fn a_short_frame_has_no_header() {
        assert_eq!(Header::parse(&[0; 13]), Err(Error::Truncated));
    }

    proptest! {
        #[test]
        fn a_header_reads_as_it_was_written(dst in any::<[u8; 6]>(), src in any::<[u8; 6]>(), ethertype in any::<u16>()) {
            let header = Header { dst: Address(dst), src: Address(src), ethertype };
            let mut frame = [0u8; HEADER_LEN];
            header.emit(&mut frame);
            prop_assert_eq!(Header::parse(&frame), Ok(header));
        }

        #[test]
        fn any_bytes_are_read_without_a_panic(frame in prop::collection::vec(any::<u8>(), 0..32)) {
            let _ = Header::parse(&frame);
        }
    }
}
