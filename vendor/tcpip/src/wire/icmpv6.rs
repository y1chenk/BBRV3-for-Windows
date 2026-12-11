//! ICMP for IPv6 (RFC 4443). Neighbor discovery and MLD messages are ICMPv6 messages too;
//! their bodies are read by [`super::ndp`] and [`super::mld`].

use std::net::Ipv6Addr;

use xtun_wire::checksum::{Sum, pseudo_v6};

use super::{Error, Result, get16, get32, need, protocol, put16};

/// How long the header is. An error message quotes the packet it is about behind it; an echo
/// carries its data there.
pub const HEADER_LEN: usize = 8;

/// The types of message.
pub mod kind {
    /// A packet could not be delivered.
    pub const DESTINATION_UNREACHABLE: u8 = 1;
    /// A packet is larger than the next link takes.
    pub const PACKET_TOO_BIG: u8 = 2;
    /// A packet was dropped because its time ran out.
    pub const TIME_EXCEEDED: u8 = 3;
    /// A packet was dropped because of a wrong header.
    pub const PARAMETER_PROBLEM: u8 = 4;
    /// A request to be answered with the same data.
    pub const ECHO_REQUEST: u8 = 128;
    /// The answer to an echo request.
    pub const ECHO_REPLY: u8 = 129;
    /// MLD: which groups have listeners?
    pub const MLD_QUERY: u8 = 130;
    /// MLD version 1: a listener for a group.
    pub const MLD_REPORT: u8 = 131;
    /// MLD version 1: a listener has left a group.
    pub const MLD_DONE: u8 = 132;
    /// Neighbor discovery: which routers are there?
    pub const ROUTER_SOLICIT: u8 = 133;
    /// Neighbor discovery: a router and what it knows about the link.
    pub const ROUTER_ADVERT: u8 = 134;
    /// Neighbor discovery: who has this address?
    pub const NEIGHBOR_SOLICIT: u8 = 135;
    /// Neighbor discovery: the sender has this address.
    pub const NEIGHBOR_ADVERT: u8 = 136;
    /// Neighbor discovery: a router knows a better first hop.
    pub const REDIRECT: u8 = 137;
    /// MLD version 2: the groups of a listener.
    pub const MLD2_REPORT: u8 = 143;
}

/// The codes of a destination unreachable message.
pub mod unreachable {
    /// No route to the destination.
    pub const NO_ROUTE: u8 = 0;
    /// A filter refused the packet.
    pub const ADMINISTRATIVELY_PROHIBITED: u8 = 1;
    /// The address does not answer.
    pub const ADDRESS: u8 = 3;
    /// Nothing at the destination listens on the port.
    pub const PORT: u8 = 4;
}

/// The codes of a time exceeded message.
pub mod time_exceeded {
    /// The packet ran out of hops.
    pub const HOPS: u8 = 0;
    /// The fragments of the packet did not all arrive in time.
    pub const REASSEMBLY: u8 = 1;
}

/// An ICMPv6 message without what follows its header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    /// A packet could not be delivered.
    DestinationUnreachable {
        /// Why: one of [`mod@unreachable`].
        code: u8,
    },
    /// A packet is larger than the next link takes.
    PacketTooBig {
        /// The MTU of that link.
        mtu: u32,
    },
    /// A packet was dropped because its time ran out.
    TimeExceeded {
        /// Which time: one of [`time_exceeded`].
        code: u8,
    },
    /// A packet was dropped because of a wrong header.
    ParameterProblem {
        /// What kind of problem.
        code: u8,
        /// Which byte of the packet is wrong.
        pointer: u32,
    },
    /// A request to be answered with the same data.
    EchoRequest {
        /// Chosen by the sender to tell its requests from those of others.
        id: u16,
        /// Chosen by the sender to tell its requests apart.
        seq: u16,
    },
    /// The answer to an echo request.
    EchoReply {
        /// What the request carried.
        id: u16,
        /// What the request carried.
        seq: u16,
    },
    /// Any other message: neighbor discovery, MLD, or a kind the stack does not know.
    Other {
        /// The type.
        kind: u8,
        /// The code.
        code: u8,
        /// The four bytes behind the checksum.
        rest: [u8; 4],
    },
}

/// Whether the checksum of a message between `src` and `dst` is right. `message` is the whole
/// ICMPv6 message.
pub fn verify(src: Ipv6Addr, dst: Ipv6Addr, message: &[u8]) -> bool {
    let pseudo = pseudo_v6(
        &src.octets(),
        &dst.octets(),
        protocol::ICMPV6,
        message.len() as u32,
    );
    pseudo.bytes(message).fold() == 0xffff
}

impl Message {
    /// Reads the header at the start of a message. The checksum is checked by [`verify`].
    pub fn parse(message: &[u8]) -> Result<Message> {
        need(message, HEADER_LEN)?;
        let (kind, code) = (message[0], message[1]);
        let (id, seq) = (get16(message, 4), get16(message, 6));
        Ok(match kind {
            kind::DESTINATION_UNREACHABLE => Message::DestinationUnreachable { code },
            kind::PACKET_TOO_BIG if code == 0 => Message::PacketTooBig {
                mtu: get32(message, 4),
            },
            kind::TIME_EXCEEDED => Message::TimeExceeded { code },
            kind::PARAMETER_PROBLEM => Message::ParameterProblem {
                code,
                pointer: get32(message, 4),
            },
            kind::ECHO_REQUEST if code == 0 => Message::EchoRequest { id, seq },
            kind::ECHO_REPLY if code == 0 => Message::EchoReply { id, seq },
            _ => Message::Other {
                kind,
                code,
                rest: [message[4], message[5], message[6], message[7]],
            },
        })
    }

    /// Whether the message reports an error about another packet, which it then quotes.
    pub fn is_error(&self) -> bool {
        match self {
            Message::DestinationUnreachable { .. }
            | Message::PacketTooBig { .. }
            | Message::TimeExceeded { .. }
            | Message::ParameterProblem { .. } => true,
            // Types below 128 are errors, known or not (RFC 4443, section 2.1).
            Message::Other { kind, .. } => *kind < 128,
            Message::EchoRequest { .. } | Message::EchoReply { .. } => false,
        }
    }

    /// Writes the header into the first [`HEADER_LEN`] bytes of `out`, with the checksum of a
    /// message from `src` to `dst` whose bytes behind the header are `payload_len` long and
    /// sum up to `payload`.
    pub fn emit(
        &self,
        src: Ipv6Addr,
        dst: Ipv6Addr,
        payload: Sum,
        payload_len: usize,
        out: &mut [u8],
    ) {
        let (kind, code, rest) = match *self {
            Message::DestinationUnreachable { code } => {
                (kind::DESTINATION_UNREACHABLE, code, [0; 4])
            }
            Message::PacketTooBig { mtu } => (kind::PACKET_TOO_BIG, 0, mtu.to_be_bytes()),
            Message::TimeExceeded { code } => (kind::TIME_EXCEEDED, code, [0; 4]),
            Message::ParameterProblem { code, pointer } => {
                (kind::PARAMETER_PROBLEM, code, pointer.to_be_bytes())
            }
            Message::EchoRequest { id, seq } => (kind::ECHO_REQUEST, 0, pair(id, seq)),
            Message::EchoReply { id, seq } => (kind::ECHO_REPLY, 0, pair(id, seq)),
            Message::Other { kind, code, rest } => (kind, code, rest),
        };
        out[0] = kind;
        out[1] = code;
        put16(out, 2, 0);
        out[4..8].copy_from_slice(&rest);
        let pseudo = pseudo_v6(
            &src.octets(),
            &dst.octets(),
            protocol::ICMPV6,
            (HEADER_LEN + payload_len) as u32,
        );
        let checksum = pseudo.bytes(&out[..HEADER_LEN]).combine(payload).checksum();
        put16(out, 2, checksum);
    }
}

fn pair(first: u16, second: u16) -> [u8; 4] {
    let (first, second) = (first.to_be_bytes(), second.to_be_bytes());
    [first[0], first[1], second[0], second[1]]
}

/// Writes the checksum of a whole message from `src` to `dst` into its checksum field.
pub fn fill_checksum(src: Ipv6Addr, dst: Ipv6Addr, message: &mut [u8]) {
    put16(message, 2, 0);
    let pseudo = pseudo_v6(
        &src.octets(),
        &dst.octets(),
        protocol::ICMPV6,
        message.len() as u32,
    );
    let checksum = pseudo.bytes(message).checksum();
    put16(message, 2, checksum);
}

/// `Err(Checksum)` unless the checksum of the message is right.
pub fn check(src: Ipv6Addr, dst: Ipv6Addr, message: &[u8]) -> Result<()> {
    if verify(src, dst, message) {
        Ok(())
    } else {
        Err(Error::Checksum)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn an_echo_request_is_written_with_its_pseudo_header() {
        let (src, dst): (Ipv6Addr, Ipv6Addr) =
            ("fe80::1".parse().unwrap(), "fe80::2".parse().unwrap());
        let mut out = [0u8; 12];
        out[8..].copy_from_slice(b"ping");
        Message::EchoRequest { id: 0x1234, seq: 1 }.emit(
            src,
            dst,
            Sum::ZERO.bytes(b"ping"),
            4,
            &mut out,
        );
        // fe80 twice, 1 and 2, length 12, next header 58, then the message itself.
        let expected = !Sum::ZERO
            .word(0xfe80)
            .word(0xfe80)
            .word(1)
            .word(2)
            .word(12)
            .word(58)
            .word(0x8000)
            .word(0x1234)
            .word(1)
            .word(0x7069)
            .word(0x6e67)
            .fold();
        assert_eq!(get16(&out, 2), expected);
        assert!(verify(src, dst, &out));
        assert!(!verify(dst, "fe80::3".parse().unwrap(), &out));
        assert_eq!(
            Message::parse(&out),
            Ok(Message::EchoRequest { id: 0x1234, seq: 1 })
        );
        out[2] = 0;
        out[3] = 0;
        fill_checksum(src, dst, &mut out);
        assert_eq!((get16(&out, 2), check(src, dst, &out)), (expected, Ok(())));
        out[9] ^= 1;
        assert_eq!(check(src, dst, &out), Err(Error::Checksum));
    }

    #[test]
    fn errors_are_told_from_the_rest() {
        assert!(Message::PacketTooBig { mtu: 1280 }.is_error());
        assert!(
            Message::Other {
                kind: 100,
                code: 0,
                rest: [0; 4]
            }
            .is_error()
        );
        assert!(
            !Message::Other {
                kind: kind::NEIGHBOR_SOLICIT,
                code: 0,
                rest: [0; 4]
            }
            .is_error()
        );
        assert!(!Message::EchoReply { id: 1, seq: 1 }.is_error());
        assert_eq!(
            Message::parse(&[2, 0, 0, 0, 0, 0, 5, 0]),
            Ok(Message::PacketTooBig { mtu: 1280 })
        );
        assert!(matches!(
            Message::parse(&[128, 1, 0, 0, 0, 0, 0, 0]),
            Ok(Message::Other { .. })
        ));
        assert_eq!(
            Message::parse(&[128, 0, 0, 0, 0, 0, 0]),
            Err(Error::Truncated)
        );
    }

    fn message() -> impl Strategy<Value = Message> {
        prop_oneof![
            any::<u8>().prop_map(|code| Message::DestinationUnreachable { code }),
            any::<u32>().prop_map(|mtu| Message::PacketTooBig { mtu }),
            any::<u8>().prop_map(|code| Message::TimeExceeded { code }),
            any::<(u8, u32)>()
                .prop_map(|(code, pointer)| Message::ParameterProblem { code, pointer }),
            any::<(u16, u16)>().prop_map(|(id, seq)| Message::EchoRequest { id, seq }),
            any::<(u16, u16)>().prop_map(|(id, seq)| Message::EchoReply { id, seq }),
            (130u8..=255, any::<u8>(), any::<[u8; 4]>())
                .prop_map(|(kind, code, rest)| Message::Other { kind, code, rest }),
        ]
    }

    proptest! {
        #[test]
        fn a_message_reads_as_it_was_written(message in message(), src in any::<u128>(), dst in any::<u128>(), payload in prop::collection::vec(any::<u8>(), 0..64)) {
            let (src, dst) = (Ipv6Addr::from(src), Ipv6Addr::from(dst));
            let mut out = vec![0u8; HEADER_LEN + payload.len()];
            out[HEADER_LEN..].copy_from_slice(&payload);
            message.emit(src, dst, Sum::ZERO.bytes(&payload), payload.len(), &mut out);
            prop_assert!(verify(src, dst, &out));
            prop_assert_eq!(Message::parse(&out), Ok(message));
        }

        #[test]
        fn any_bytes_are_read_without_a_panic(data in prop::collection::vec(any::<u8>(), 0..32)) {
            let _ = Message::parse(&data);
            let _ = verify(Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST, &data);
        }
    }
}
