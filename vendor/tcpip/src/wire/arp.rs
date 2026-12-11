//! ARP for IPv4 over Ethernet (RFC 826).

use std::net::Ipv4Addr;

use super::ethernet::Address;
use super::{Error, Result, get_v4, get16, need, put16};

/// How long a packet is.
pub const LEN: usize = 28;

/// What a packet asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// Who has the target address?
    Request,
    /// The sender has the address that was asked for.
    Reply,
}

/// An ARP packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    /// Request or reply.
    pub operation: Operation,
    /// The hardware address of the sender.
    pub sender_hardware: Address,
    /// The IPv4 address of the sender.
    pub sender_protocol: Ipv4Addr,
    /// The hardware address of the target; zero in a request.
    pub target_hardware: Address,
    /// The IPv4 address that is asked for or answered to.
    pub target_protocol: Ipv4Addr,
}

impl Packet {
    /// Reads a packet. Anything but IPv4 over Ethernet is malformed.
    pub fn parse(data: &[u8]) -> Result<Packet> {
        need(data, LEN)?;
        if get16(data, 0) != 1
            || get16(data, 2) != super::ethernet::ethertype::IPV4
            || data[4] != 6
            || data[5] != 4
        {
            return Err(Error::Malformed);
        }
        let operation = match get16(data, 6) {
            1 => Operation::Request,
            2 => Operation::Reply,
            _ => return Err(Error::Malformed),
        };
        let (mut sender, mut target) = ([0u8; 6], [0u8; 6]);
        sender.copy_from_slice(&data[8..14]);
        target.copy_from_slice(&data[18..24]);
        Ok(Packet {
            operation,
            sender_hardware: Address(sender),
            sender_protocol: get_v4(data, 14),
            target_hardware: Address(target),
            target_protocol: get_v4(data, 24),
        })
    }

    /// Writes the packet into the first [`LEN`] bytes of `out`.
    pub fn emit(&self, out: &mut [u8]) {
        put16(out, 0, 1);
        put16(out, 2, super::ethernet::ethertype::IPV4);
        out[4] = 6;
        out[5] = 4;
        put16(
            out,
            6,
            match self.operation {
                Operation::Request => 1,
                Operation::Reply => 2,
            },
        );
        out[8..14].copy_from_slice(&self.sender_hardware.0);
        out[14..18].copy_from_slice(&self.sender_protocol.octets());
        out[18..24].copy_from_slice(&self.target_hardware.0);
        out[24..28].copy_from_slice(&self.target_protocol.octets());
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_request_reads_field_by_field() {
        let bytes = [
            0, 1, 8, 0, 6, 4, 0, 1, 0x52, 0x54, 0, 0x12, 0x34, 0x56, 10, 0, 0, 2, 0, 0, 0, 0, 0, 0,
            10, 0, 0, 1,
        ];
        let packet = Packet::parse(&bytes).unwrap();
        assert_eq!(packet.operation, Operation::Request);
        assert_eq!(packet.sender_hardware.to_string(), "52:54:00:12:34:56");
        assert_eq!(
            (packet.sender_protocol, packet.target_protocol),
            (Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1))
        );
        let mut out = [0u8; LEN];
        packet.emit(&mut out);
        assert_eq!(out, bytes);
    }

    #[test]
    fn other_kinds_of_arp_are_refused() {
        let mut bytes = [0u8; LEN];
        Packet {
            operation: Operation::Reply,
            sender_hardware: Address([2; 6]),
            sender_protocol: Ipv4Addr::LOCALHOST,
            target_hardware: Address([4; 6]),
            target_protocol: Ipv4Addr::BROADCAST,
        }
        .emit(&mut bytes);
        assert!(Packet::parse(&bytes).is_ok());
        assert_eq!(Packet::parse(&bytes[..27]), Err(Error::Truncated));
        for (at, value) in [(1, 6), (2, 0x86), (4, 8), (5, 16), (7, 3)] {
            let mut wrong = bytes;
            wrong[at] = value;
            assert_eq!(Packet::parse(&wrong), Err(Error::Malformed), "byte {at}");
        }
    }

    proptest! {
        #[test]
        fn a_packet_reads_as_it_was_written(reply in any::<bool>(), sender in any::<[u8; 6]>(), target in any::<[u8; 6]>(), from in any::<u32>(), to in any::<u32>()) {
            let packet = Packet {
                operation: if reply { Operation::Reply } else { Operation::Request },
                sender_hardware: Address(sender),
                sender_protocol: Ipv4Addr::from(from),
                target_hardware: Address(target),
                target_protocol: Ipv4Addr::from(to),
            };
            let mut out = [0u8; LEN];
            packet.emit(&mut out);
            prop_assert_eq!(Packet::parse(&out), Ok(packet));
        }

        #[test]
        fn any_bytes_are_read_without_a_panic(data in prop::collection::vec(any::<u8>(), 0..40)) {
            let _ = Packet::parse(&data);
        }
    }
}
