//! ICMP for IPv4 (RFC 792, RFC 1191).

use std::net::Ipv4Addr;

use xtun_wire::checksum::Sum;

use super::{Error, Result, get_v4, get16, need, put16};

/// How long the header is. An error message quotes the packet it is about behind it; an echo
/// carries its data there.
pub const HEADER_LEN: usize = 8;

/// The codes of a destination unreachable message.
pub mod unreachable {
    /// No route to the network.
    pub const NETWORK: u8 = 0;
    /// The host does not answer.
    pub const HOST: u8 = 1;
    /// Nothing at the destination takes the protocol.
    pub const PROTOCOL: u8 = 2;
    /// Nothing at the destination listens on the port.
    pub const PORT: u8 = 3;
    /// The packet is larger than the next link takes and must not be fragmented.
    pub const FRAGMENTATION_NEEDED: u8 = 4;
    /// A filter refused the packet.
    pub const ADMINISTRATIVELY_PROHIBITED: u8 = 13;
}

/// The codes of a time exceeded message.
pub mod time_exceeded {
    /// The packet ran out of hops.
    pub const HOPS: u8 = 0;
    /// The fragments of the packet did not all arrive in time.
    pub const REASSEMBLY: u8 = 1;
}

/// An ICMP message without what follows its header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    /// The answer to an echo request.
    EchoReply {
        /// What the request carried.
        id: u16,
        /// What the request carried.
        seq: u16,
    },
    /// A packet could not be delivered.
    DestinationUnreachable {
        /// Why: one of [`mod@unreachable`].
        code: u8,
        /// The MTU of the link the packet did not fit, for
        /// [`unreachable::FRAGMENTATION_NEEDED`]; zero from routers older than RFC 1191.
        mtu: u16,
    },
    /// A router knows a better first hop.
    Redirect {
        /// What the redirect is for.
        code: u8,
        /// The better first hop.
        gateway: Ipv4Addr,
    },
    /// A request to be answered with the same data.
    EchoRequest {
        /// Chosen by the sender to tell its requests from those of others.
        id: u16,
        /// Chosen by the sender to tell its requests apart.
        seq: u16,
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
        pointer: u8,
    },
    /// A message of a kind the stack does not know.
    Other {
        /// The type.
        kind: u8,
        /// The code.
        code: u8,
        /// The four bytes behind the checksum.
        rest: [u8; 4],
    },
}

impl Message {
    /// Reads the header at the start of a message. `message` is the whole payload of the IP
    /// packet, which the checksum covers.
    pub fn parse(message: &[u8], verify: bool) -> Result<Message> {
        need(message, HEADER_LEN)?;
        if verify && Sum::ZERO.bytes(message).fold() != 0xffff {
            return Err(Error::Checksum);
        }
        let (kind, code) = (message[0], message[1]);
        let (id, seq) = (get16(message, 4), get16(message, 6));
        Ok(match kind {
            0 if code == 0 => Message::EchoReply { id, seq },
            3 => Message::DestinationUnreachable { code, mtu: seq },
            5 => Message::Redirect {
                code,
                gateway: get_v4(message, 4),
            },
            8 if code == 0 => Message::EchoRequest { id, seq },
            11 => Message::TimeExceeded { code },
            12 => Message::ParameterProblem {
                code,
                pointer: message[4],
            },
            _ => Message::Other {
                kind,
                code,
                rest: [message[4], message[5], message[6], message[7]],
            },
        })
    }

    /// Whether the message reports an error about another packet, which it then quotes.
    pub fn is_error(&self) -> bool {
        matches!(
            self,
            Message::DestinationUnreachable { .. }
                | Message::Redirect { .. }
                | Message::TimeExceeded { .. }
                | Message::ParameterProblem { .. }
        )
    }

    /// Writes the header into the first [`HEADER_LEN`] bytes of `out`, with the checksum of
    /// the header and of what follows it, whose sum is `payload`.
    pub fn emit(&self, payload: Sum, out: &mut [u8]) {
        let (kind, code, rest) = match *self {
            Message::EchoReply { id, seq } => (0, 0, pair(id, seq)),
            Message::DestinationUnreachable { code, mtu } => (3, code, pair(0, mtu)),
            Message::Redirect { code, gateway } => (5, code, gateway.octets()),
            Message::EchoRequest { id, seq } => (8, 0, pair(id, seq)),
            Message::TimeExceeded { code } => (11, code, [0; 4]),
            Message::ParameterProblem { code, pointer } => (12, code, [pointer, 0, 0, 0]),
            Message::Other { kind, code, rest } => (kind, code, rest),
        };
        out[0] = kind;
        out[1] = code;
        put16(out, 2, 0);
        out[4..8].copy_from_slice(&rest);
        let checksum = Sum::ZERO
            .bytes(&out[..HEADER_LEN])
            .combine(payload)
            .checksum();
        put16(out, 2, checksum);
    }
}

fn pair(first: u16, second: u16) -> [u8; 4] {
    let (first, second) = (first.to_be_bytes(), second.to_be_bytes());
    [first[0], first[1], second[0], second[1]]
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_captured_echo_request_reads_field_by_field() {
        let bytes = [
            0x08, 0x00, 0x06, 0xfa, 0x12, 0x34, 0x00, 0x01, b'p', b'i', b'n', b'g',
        ];
        assert_eq!(
            Message::parse(&bytes, true),
            Ok(Message::EchoRequest { id: 0x1234, seq: 1 })
        );
        let mut out = [0u8; HEADER_LEN];
        Message::EchoRequest { id: 0x1234, seq: 1 }.emit(Sum::ZERO.bytes(b"ping"), &mut out);
        assert_eq!(out, bytes[..8]);
        let mut wrong = bytes;
        wrong[11] ^= 1;
        assert_eq!(Message::parse(&wrong, true), Err(Error::Checksum));
        assert!(Message::parse(&wrong, false).is_ok());
        assert_eq!(Message::parse(&bytes[..7], false), Err(Error::Truncated));
    }

    #[test]
    fn errors_are_told_from_the_rest() {
        let error = Message::DestinationUnreachable {
            code: unreachable::FRAGMENTATION_NEEDED,
            mtu: 1400,
        };
        let mut out = [0u8; HEADER_LEN];
        error.emit(Sum::ZERO, &mut out);
        assert_eq!(&out[4..], &[0, 0, 5, 120]);
        assert_eq!(Message::parse(&out, true), Ok(error));
        assert!(
            error.is_error()
                && Message::TimeExceeded {
                    code: time_exceeded::HOPS
                }
                .is_error()
        );
        assert!(
            !Message::EchoRequest { id: 0, seq: 0 }.is_error()
                && !Message::Other {
                    kind: 13,
                    code: 0,
                    rest: [0; 4]
                }
                .is_error()
        );
        let mut echo = [8, 1, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            Message::parse(&echo, false),
            Ok(Message::Other {
                kind: 8,
                code: 1,
                rest: [0; 4]
            }),
            "an echo has code zero"
        );
        echo[0] = 0;
        assert!(matches!(
            Message::parse(&echo, false),
            Ok(Message::Other { .. })
        ));
    }

    fn message() -> impl Strategy<Value = Message> {
        prop_oneof![
            any::<(u16, u16)>().prop_map(|(id, seq)| Message::EchoReply { id, seq }),
            any::<(u16, u16)>().prop_map(|(id, seq)| Message::EchoRequest { id, seq }),
            any::<(u8, u16)>()
                .prop_map(|(code, mtu)| Message::DestinationUnreachable { code, mtu }),
            any::<(u8, u32)>().prop_map(|(code, gateway)| Message::Redirect {
                code,
                gateway: Ipv4Addr::from(gateway)
            }),
            any::<u8>().prop_map(|code| Message::TimeExceeded { code }),
            any::<(u8, u8)>()
                .prop_map(|(code, pointer)| Message::ParameterProblem { code, pointer }),
            (13u8..=255, any::<u8>(), any::<[u8; 4]>())
                .prop_map(|(kind, code, rest)| Message::Other { kind, code, rest }),
        ]
    }

    proptest! {
        #[test]
        fn a_message_reads_as_it_was_written(message in message(), payload in prop::collection::vec(any::<u8>(), 0..64)) {
            let mut out = vec![0u8; HEADER_LEN + payload.len()];
            out[HEADER_LEN..].copy_from_slice(&payload);
            message.emit(Sum::ZERO.bytes(&payload), &mut out);
            prop_assert_eq!(Message::parse(&out, true), Ok(message));
        }

        #[test]
        fn any_bytes_are_read_without_a_panic(data in prop::collection::vec(any::<u8>(), 0..32), verify in any::<bool>()) {
            let _ = Message::parse(&data, verify);
        }
    }
}
