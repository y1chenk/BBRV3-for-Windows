//! Neighbor discovery messages and their options (RFC 4861, RFC 8106).
//!
//! Every message is an ICMPv6 message; the functions here read and write it from its ICMPv6
//! header on. Checking the checksum and the hop limit of 255 is left to the caller, which has
//! the IP header.

use std::net::Ipv6Addr;

use smallvec::SmallVec;

use super::ethernet::Address;
use super::icmpv6::kind;
use super::{Error, Result, get_v6, get16, get32, need};

/// A prefix that a router announces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrefixInformation {
    /// The prefix; the bits beyond `prefix_len` are ignored.
    pub prefix: Ipv6Addr,
    /// How many bits the prefix has.
    pub prefix_len: u8,
    /// Addresses of the prefix are on the link.
    pub on_link: bool,
    /// Hosts may form addresses of the prefix on their own.
    pub autonomous: bool,
    /// For how many seconds the prefix is valid; all ones for ever.
    pub valid_lifetime: u32,
    /// For how many seconds addresses of the prefix are preferred; all ones for ever.
    pub preferred_lifetime: u32,
}

/// Recursive DNS servers that a router announces in one option (RFC 8106, section 5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsServers {
    /// For how many seconds they may be used.
    pub lifetime: u32,
    /// The servers: one at least.
    pub servers: SmallVec<[Ipv6Addr; 2]>,
}

/// The options of a message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// The hardware address of the sender.
    pub source_link: Option<Address>,
    /// The hardware address of the target.
    pub target_link: Option<Address>,
    /// The MTU of the link.
    pub mtu: Option<u32>,
    /// The prefixes of the link.
    pub prefixes: SmallVec<[PrefixInformation; 2]>,
    /// Recursive DNS servers, an option at a time: each option says for how long its own
    /// may be used.
    pub dns: SmallVec<[DnsServers; 1]>,
}

const SOURCE_LINK: u8 = 1;
const TARGET_LINK: u8 = 2;
const PREFIX: u8 = 3;
const MTU: u8 = 5;
const DNS: u8 = 25;

impl Options {
    /// Reads options, which fill `bytes` to its end. Options of unknown kinds are passed over;
    /// one of length zero makes the message malformed (RFC 4861, section 4.6).
    fn parse(mut bytes: &[u8]) -> Result<Options> {
        let mut options = Options::default();
        while !bytes.is_empty() {
            need(bytes, 2)?;
            let len = usize::from(bytes[1]) * 8;
            if len == 0 {
                return Err(Error::Malformed);
            }
            need(bytes, len)?;
            let option = &bytes[..len];
            match (option[0], len) {
                (SOURCE_LINK, 8) => options.source_link = Some(link(option)),
                (TARGET_LINK, 8) => options.target_link = Some(link(option)),
                (MTU, 8) => options.mtu = Some(get32(option, 4)),
                (PREFIX, 32) => {
                    if option[2] > 128 {
                        return Err(Error::Malformed);
                    }
                    options.prefixes.push(PrefixInformation {
                        prefix: get_v6(option, 16),
                        prefix_len: option[2],
                        on_link: option[3] & 0x80 != 0,
                        autonomous: option[3] & 0x40 != 0,
                        valid_lifetime: get32(option, 4),
                        preferred_lifetime: get32(option, 8),
                    });
                }
                (DNS, len) if len >= 24 && len % 16 == 8 => {
                    let servers = option[8..]
                        .as_chunks::<16>()
                        .0
                        .iter()
                        .map(|server| get_v6(server, 0))
                        .collect();
                    options.dns.push(DnsServers {
                        lifetime: get32(option, 4),
                        servers,
                    });
                }
                _ => {}
            }
            bytes = &bytes[len..];
        }
        Ok(options)
    }

    fn emit(&self, out: &mut Vec<u8>) {
        if let Some(address) = self.source_link {
            out.extend_from_slice(&[SOURCE_LINK, 1]);
            out.extend_from_slice(&address.0);
        }
        if let Some(address) = self.target_link {
            out.extend_from_slice(&[TARGET_LINK, 1]);
            out.extend_from_slice(&address.0);
        }
        if let Some(mtu) = self.mtu {
            out.extend_from_slice(&[MTU, 1, 0, 0]);
            out.extend_from_slice(&mtu.to_be_bytes());
        }
        for prefix in &self.prefixes {
            let flags = u8::from(prefix.on_link) << 7 | u8::from(prefix.autonomous) << 6;
            out.extend_from_slice(&[PREFIX, 4, prefix.prefix_len, flags]);
            out.extend_from_slice(&prefix.valid_lifetime.to_be_bytes());
            out.extend_from_slice(&prefix.preferred_lifetime.to_be_bytes());
            out.extend_from_slice(&[0; 4]);
            out.extend_from_slice(&prefix.prefix.octets());
        }
        for announced in &self.dns {
            let count = announced.servers.len();
            assert!(
                (1..=127).contains(&count),
                "{count} servers do not make one option"
            );
            out.extend_from_slice(&[DNS, 1 + 2 * count as u8, 0, 0]);
            out.extend_from_slice(&announced.lifetime.to_be_bytes());
            for server in &announced.servers {
                out.extend_from_slice(&server.octets());
            }
        }
    }
}

fn link(option: &[u8]) -> Address {
    let mut address = [0u8; 6];
    address.copy_from_slice(&option[2..8]);
    Address(address)
}

/// A neighbor discovery message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// A host asks the routers of the link to announce themselves.
    RouterSolicit {
        /// The options.
        options: Options,
    },
    /// A router announces itself and what it knows about the link.
    RouterAdvert {
        /// The hop limit hosts should use; zero when the router does not say.
        hop_limit: u8,
        /// Addresses are to be had from DHCPv6.
        managed: bool,
        /// Other configuration is to be had from DHCPv6.
        other: bool,
        /// For how many seconds the router is a default router; zero when it is none.
        lifetime: u16,
        /// For how many milliseconds a neighbor counts as reachable; zero when the router does
        /// not say.
        reachable_time: u32,
        /// How many milliseconds lie between solicitations; zero when the router does not say.
        retransmit_time: u32,
        /// The options.
        options: Options,
    },
    /// Who has the target address?
    NeighborSolicit {
        /// The address that is asked for.
        target: Ipv6Addr,
        /// The options.
        options: Options,
    },
    /// The sender has the target address.
    NeighborAdvert {
        /// The sender is a router.
        router: bool,
        /// The message answers a solicitation.
        solicited: bool,
        /// The message replaces what the receiver has cached.
        overriding: bool,
        /// The address the message is about.
        target: Ipv6Addr,
        /// The options.
        options: Options,
    },
}

impl Message {
    /// Reads an ICMPv6 message that is one of neighbor discovery. `Ok(None)` for a redirect,
    /// which the stack does not act on, and for any other type.
    pub fn parse(message: &[u8]) -> Result<Option<Message>> {
        need(message, 8)?;
        if !(kind::ROUTER_SOLICIT..=kind::NEIGHBOR_ADVERT).contains(&message[0]) {
            return Ok(None);
        }
        if message[1] != 0 {
            return Err(Error::Malformed);
        }
        Ok(Some(match message[0] {
            kind::ROUTER_SOLICIT => Message::RouterSolicit {
                options: Options::parse(&message[8..])?,
            },
            kind::ROUTER_ADVERT => {
                need(message, 16)?;
                Message::RouterAdvert {
                    hop_limit: message[4],
                    managed: message[5] & 0x80 != 0,
                    other: message[5] & 0x40 != 0,
                    lifetime: get16(message, 6),
                    reachable_time: get32(message, 8),
                    retransmit_time: get32(message, 12),
                    options: Options::parse(&message[16..])?,
                }
            }
            kind => {
                need(message, 24)?;
                let target = get_v6(message, 8);
                if target.is_multicast() {
                    return Err(Error::Malformed);
                }
                let options = Options::parse(&message[24..])?;
                if kind == kind::NEIGHBOR_SOLICIT {
                    Message::NeighborSolicit { target, options }
                } else {
                    Message::NeighborAdvert {
                        router: message[4] & 0x80 != 0,
                        solicited: message[4] & 0x40 != 0,
                        overriding: message[4] & 0x20 != 0,
                        target,
                        options,
                    }
                }
            }
        }))
    }

    /// Appends the message to `out` as an ICMPv6 message whose checksum field is zero.
    pub fn emit(&self, out: &mut Vec<u8>) {
        match self {
            Message::RouterSolicit { options } => {
                out.extend_from_slice(&[kind::ROUTER_SOLICIT, 0, 0, 0, 0, 0, 0, 0]);
                options.emit(out);
            }
            Message::RouterAdvert {
                hop_limit,
                managed,
                other,
                lifetime,
                reachable_time,
                retransmit_time,
                options,
            } => {
                let flags = u8::from(*managed) << 7 | u8::from(*other) << 6;
                out.extend_from_slice(&[kind::ROUTER_ADVERT, 0, 0, 0, *hop_limit, flags]);
                out.extend_from_slice(&lifetime.to_be_bytes());
                out.extend_from_slice(&reachable_time.to_be_bytes());
                out.extend_from_slice(&retransmit_time.to_be_bytes());
                options.emit(out);
            }
            Message::NeighborSolicit { target, options } => {
                out.extend_from_slice(&[kind::NEIGHBOR_SOLICIT, 0, 0, 0, 0, 0, 0, 0]);
                out.extend_from_slice(&target.octets());
                options.emit(out);
            }
            Message::NeighborAdvert {
                router,
                solicited,
                overriding,
                target,
                options,
            } => {
                let flags =
                    u8::from(*router) << 7 | u8::from(*solicited) << 6 | u8::from(*overriding) << 5;
                out.extend_from_slice(&[kind::NEIGHBOR_ADVERT, 0, 0, 0, flags, 0, 0, 0]);
                out.extend_from_slice(&target.octets());
                options.emit(out);
            }
        }
    }
}

/// The group that solicitations for `address` go to (RFC 4291, section 2.7.1).
pub fn solicited_node(address: Ipv6Addr) -> Ipv6Addr {
    let octets = address.octets();
    Ipv6Addr::new(
        0xff02,
        0,
        0,
        0,
        0,
        1,
        0xff00 | u16::from(octets[13]),
        u16::from(octets[14]) << 8 | u16::from(octets[15]),
    )
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_captured_solicitation_reads_field_by_field() {
        let mut bytes = vec![135, 0, 0xaa, 0xbb, 0, 0, 0, 0];
        bytes.extend_from_slice(
            &"fe80::5054:ff:fe12:3456"
                .parse::<Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        bytes.extend_from_slice(&[1, 1, 0x52, 0x54, 0, 0xaa, 0xbb, 0xcc]);
        let message = Message::parse(&bytes).unwrap().unwrap();
        let Message::NeighborSolicit { target, options } = &message else {
            panic!("{message:?}")
        };
        assert_eq!(target.to_string(), "fe80::5054:ff:fe12:3456");
        assert_eq!(
            options.source_link.unwrap().to_string(),
            "52:54:00:aa:bb:cc"
        );
        let mut out = Vec::new();
        message.emit(&mut out);
        bytes[2] = 0;
        bytes[3] = 0;
        assert_eq!(out, bytes);
        assert_eq!(solicited_node(*target).to_string(), "ff02::1:ff12:3456");
    }

    #[test]
    fn a_router_advertisement_carries_what_a_link_needs() {
        let mut options = Options {
            source_link: Some(Address([2, 0, 0, 0, 0, 1])),
            mtu: Some(1400),
            ..Options::default()
        };
        options.prefixes.push(PrefixInformation {
            prefix: "fd00:1::".parse().unwrap(),
            prefix_len: 64,
            on_link: true,
            autonomous: true,
            valid_lifetime: 86_400,
            preferred_lifetime: 14_400,
        });
        options.dns.push(DnsServers {
            lifetime: 600,
            servers: ["fd00:1::53".parse().unwrap(), "fd00:1::54".parse().unwrap()]
                .into_iter()
                .collect(),
        });
        // Another option with servers for another time.
        options.dns.push(DnsServers {
            lifetime: 60,
            servers: ["fd00:1::55".parse().unwrap()].into_iter().collect(),
        });
        let message = Message::RouterAdvert {
            hop_limit: 64,
            managed: false,
            other: true,
            lifetime: 1800,
            reachable_time: 30_000,
            retransmit_time: 1_000,
            options,
        };
        let mut out = Vec::new();
        message.emit(&mut out);
        assert_eq!(out.len(), 16 + 8 + 8 + 32 + 40 + 24);
        assert_eq!(&out[..8], &[134, 0, 0, 0, 64, 0x40, 0x07, 0x08]);
        assert_eq!(&out[32..36], &[3, 4, 64, 0xc0]);
        assert_eq!(&out[64..72], &[25, 5, 0, 0, 0, 0, 0x02, 0x58]);
        assert_eq!(&out[104..112], &[25, 3, 0, 0, 0, 0, 0, 60]);
        assert_eq!(Message::parse(&out), Ok(Some(message)));
    }

    #[test]
    fn wrong_messages_are_refused() {
        let mut solicit = vec![135, 0, 0, 0, 0, 0, 0, 0];
        solicit.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        assert!(Message::parse(&solicit).unwrap().is_some());
        assert_eq!(Message::parse(&solicit[..23]), Err(Error::Truncated));
        let mut coded = solicit.clone();
        coded[1] = 1;
        assert_eq!(Message::parse(&coded), Err(Error::Malformed));
        let mut group = solicit.clone();
        group[8] = 0xff;
        assert_eq!(
            Message::parse(&group),
            Err(Error::Malformed),
            "a target that is a group"
        );
        let mut empty = solicit.clone();
        empty.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            Message::parse(&empty),
            Err(Error::Malformed),
            "an option of length zero"
        );
        let mut cut = solicit.clone();
        cut.extend_from_slice(&[1, 2, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            Message::parse(&cut),
            Err(Error::Truncated),
            "an option longer than the message"
        );
        let mut unknown = solicit.clone();
        unknown.extend_from_slice(&[14, 1, 1, 2, 3, 4, 5, 6]);
        assert!(
            Message::parse(&unknown).unwrap().is_some(),
            "an option of an unknown kind is passed over"
        );
        assert_eq!(Message::parse(&[137, 0, 0, 0, 0, 0, 0, 0]), Ok(None));
        assert_eq!(Message::parse(&[128, 0, 0, 0, 0, 0, 0, 0]), Ok(None));
        assert_eq!(
            Message::parse(&[134, 0, 0, 0, 0, 0, 0, 0]),
            Err(Error::Truncated)
        );
    }

    fn options() -> impl Strategy<Value = Options> {
        let prefix = (
            any::<u128>(),
            0u8..=128,
            any::<bool>(),
            any::<bool>(),
            any::<u32>(),
            any::<u32>(),
        )
            .prop_map(
                |(prefix, prefix_len, on_link, autonomous, valid_lifetime, preferred_lifetime)| {
                    PrefixInformation {
                        prefix: Ipv6Addr::from(prefix),
                        prefix_len,
                        on_link,
                        autonomous,
                        valid_lifetime,
                        preferred_lifetime,
                    }
                },
            );
        let dns = (any::<u32>(), prop::collection::vec(any::<u128>(), 1..3)).prop_map(
            |(lifetime, servers)| DnsServers {
                lifetime,
                servers: servers.into_iter().map(Ipv6Addr::from).collect(),
            },
        );
        (
            any::<Option<[u8; 6]>>(),
            any::<Option<[u8; 6]>>(),
            any::<Option<u32>>(),
            prop::collection::vec(prefix, 0..3),
            prop::collection::vec(dns, 0..3),
        )
            .prop_map(|(source, target, mtu, prefixes, dns)| Options {
                source_link: source.map(Address),
                target_link: target.map(Address),
                mtu,
                prefixes: prefixes.into_iter().collect(),
                dns: dns.into_iter().collect(),
            })
    }

    fn message() -> impl Strategy<Value = Message> {
        let unicast = any::<u128>()
            .prop_map(Ipv6Addr::from)
            .prop_filter("not a group", |address| !address.is_multicast());
        prop_oneof![
            options().prop_map(|options| Message::RouterSolicit { options }),
            (
                any::<u8>(),
                any::<bool>(),
                any::<bool>(),
                any::<u16>(),
                any::<u32>(),
                any::<u32>(),
                options()
            )
                .prop_map(
                    |(
                        hop_limit,
                        managed,
                        other,
                        lifetime,
                        reachable_time,
                        retransmit_time,
                        options,
                    )| {
                        Message::RouterAdvert {
                            hop_limit,
                            managed,
                            other,
                            lifetime,
                            reachable_time,
                            retransmit_time,
                            options,
                        }
                    }
                ),
            (unicast.clone(), options())
                .prop_map(|(target, options)| Message::NeighborSolicit { target, options }),
            (
                any::<bool>(),
                any::<bool>(),
                any::<bool>(),
                unicast,
                options()
            )
                .prop_map(|(router, solicited, overriding, target, options)| {
                    Message::NeighborAdvert {
                        router,
                        solicited,
                        overriding,
                        target,
                        options,
                    }
                }),
        ]
    }

    proptest! {
        #[test]
        fn a_message_reads_as_it_was_written(message in message()) {
            let mut out = Vec::new();
            message.emit(&mut out);
            prop_assert_eq!(Message::parse(&out), Ok(Some(message)));
        }

        #[test]
        fn any_bytes_are_read_without_a_panic(kind in 130u8..140, data in prop::collection::vec(any::<u8>(), 0..96)) {
            let mut message = vec![kind, 0];
            message.extend_from_slice(&data);
            let _ = Message::parse(&message);
        }
    }
}
