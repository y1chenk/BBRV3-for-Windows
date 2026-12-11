//! IGMP versions 2 and 3 (RFC 2236, RFC 3376), as a host reads and writes them.

use std::net::Ipv4Addr;
use std::time::Duration;

use xtun_wire::checksum::Sum;

use super::{Error, Result, get_v4, get16, need, put16};

/// The group every host listens to.
pub const ALL_HOSTS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 1);
/// The group every router listens to; leave messages go there.
pub const ALL_ROUTERS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 2);
/// The group every router of version 3 listens to; version 3 reports go there.
pub const ALL_V3_ROUTERS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 22);

/// A record of a version 3 report says that the listener takes a group from every source.
pub const MODE_IS_EXCLUDE: u8 = 2;
/// A record of a version 3 report says that the listener has stopped taking a group.
pub const CHANGE_TO_INCLUDE: u8 = 3;
/// A record of a version 3 report says that the listener has started taking a group.
pub const CHANGE_TO_EXCLUDE: u8 = 4;

/// Which version of the protocol a query speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// Version 1 (RFC 1112): hosts answer within ten seconds.
    V1,
    /// Version 2.
    V2,
    /// Version 3.
    V3,
}

/// One group in a version 3 report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// What the record says about the group.
    pub kind: u8,
    /// The group.
    pub group: Ipv4Addr,
    /// The sources the record lists.
    pub sources: Vec<Ipv4Addr>,
}

/// An IGMP message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// A router asks which groups have listeners.
    Query {
        /// The version the querier speaks.
        version: Version,
        /// How long hosts may wait with their answer.
        max_response: Duration,
        /// The group that is asked about; unspecified for all groups.
        group: Ipv4Addr,
    },
    /// A version 1 or version 2 host listens to a group.
    Report {
        /// The version of the report.
        version: Version,
        /// The group.
        group: Ipv4Addr,
    },
    /// A version 2 host has left a group.
    Leave {
        /// The group.
        group: Ipv4Addr,
    },
    /// The groups of a version 3 host.
    Report3 {
        /// One record per group.
        records: Vec<Record>,
    },
}

/// The time a version 3 code stands for, in the unit of the code (RFC 3376, section 4.1.1).
fn decode(code: u8) -> u32 {
    if code < 128 {
        u32::from(code)
    } else {
        let (exponent, mantissa) = (u32::from(code >> 4 & 0x07), u32::from(code & 0x0f));
        (mantissa | 0x10) << (exponent + 3)
    }
}

impl Message {
    /// Reads a message: the whole payload of the IP packet, which the checksum covers.
    /// `Ok(None)` for a type the stack does not know.
    pub fn parse(message: &[u8]) -> Result<Option<Message>> {
        need(message, 8)?;
        if Sum::ZERO.bytes(message).fold() != 0xffff {
            return Err(Error::Checksum);
        }
        let group = get_v4(message, 4);
        Ok(Some(match message[0] {
            0x11 => {
                let (version, tenths) = match (message.len(), message[1]) {
                    (8, 0) => (Version::V1, 100),
                    (8, code) => (Version::V2, u32::from(code)),
                    (len, code) if len >= 12 => (Version::V3, decode(code)),
                    _ => return Err(Error::Truncated),
                };
                Message::Query {
                    version,
                    max_response: Duration::from_millis(u64::from(tenths) * 100),
                    group,
                }
            }
            0x12 => Message::Report {
                version: Version::V1,
                group,
            },
            0x16 => Message::Report {
                version: Version::V2,
                group,
            },
            0x17 => Message::Leave { group },
            0x22 => {
                let count = usize::from(get16(message, 6));
                let mut records = Vec::with_capacity(count.min(64));
                let mut rest = &message[8..];
                for _ in 0..count {
                    need(rest, 8)?;
                    let (auxiliary, sources) =
                        (usize::from(rest[1]) * 4, usize::from(get16(rest, 2)));
                    let len = 8 + sources * 4 + auxiliary;
                    need(rest, len)?;
                    let sources = rest[8..8 + sources * 4]
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|source| get_v4(source, 0))
                        .collect();
                    records.push(Record {
                        kind: rest[0],
                        group: get_v4(rest, 4),
                        sources,
                    });
                    rest = &rest[len..];
                }
                Message::Report3 { records }
            }
            _ => return Ok(None),
        }))
    }

    /// Appends the message to `out`, checksum included. A host writes reports and leaves;
    /// queries are written for tests, version 3 ones without sources.
    pub fn emit(&self, out: &mut Vec<u8>) {
        let start = out.len();
        match self {
            Message::Query {
                version,
                max_response,
                group,
            } => {
                let tenths = (max_response.as_millis() / 100).min(127) as u8;
                out.extend_from_slice(&[
                    0x11,
                    if *version == Version::V1 { 0 } else { tenths },
                    0,
                    0,
                ]);
                out.extend_from_slice(&group.octets());
                if *version == Version::V3 {
                    out.extend_from_slice(&[2, 125, 0, 0]);
                }
            }
            Message::Report { version, group } => {
                out.extend_from_slice(&[
                    if *version == Version::V1 { 0x12 } else { 0x16 },
                    0,
                    0,
                    0,
                ]);
                out.extend_from_slice(&group.octets());
            }
            Message::Leave { group } => {
                out.extend_from_slice(&[0x17, 0, 0, 0]);
                out.extend_from_slice(&group.octets());
            }
            Message::Report3 { records } => {
                out.extend_from_slice(&[0x22, 0, 0, 0, 0, 0]);
                out.extend_from_slice(&(records.len() as u16).to_be_bytes());
                for record in records {
                    out.extend_from_slice(&[record.kind, 0]);
                    out.extend_from_slice(&(record.sources.len() as u16).to_be_bytes());
                    out.extend_from_slice(&record.group.octets());
                    for source in &record.sources {
                        out.extend_from_slice(&source.octets());
                    }
                }
            }
        }
        let checksum = Sum::ZERO.bytes(&out[start..]).checksum();
        put16(&mut out[start..], 2, checksum);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_captured_report_reads_field_by_field() {
        let bytes = [0x16, 0x00, 0x09, 0x04, 0xe0, 0x00, 0x00, 0xfb];
        let message = Message::parse(&bytes).unwrap().unwrap();
        assert_eq!(
            message,
            Message::Report {
                version: Version::V2,
                group: Ipv4Addr::new(224, 0, 0, 251)
            }
        );
        let mut out = Vec::new();
        message.emit(&mut out);
        assert_eq!(out, bytes);
        let mut wrong = bytes;
        wrong[7] = 0xfc;
        assert_eq!(Message::parse(&wrong), Err(Error::Checksum));
        assert_eq!(Message::parse(&bytes[..7]), Err(Error::Truncated));
    }

    fn checked(mut bytes: Vec<u8>) -> Vec<u8> {
        put16(&mut bytes, 2, 0);
        let checksum = Sum::ZERO.bytes(&bytes).checksum();
        put16(&mut bytes, 2, checksum);
        bytes
    }

    #[test]
    fn queries_tell_their_version_by_their_length() {
        let general = |bytes: Vec<u8>| Message::parse(&checked(bytes)).unwrap().unwrap();
        assert_eq!(
            general(vec![0x11, 0, 0, 0, 0, 0, 0, 0]),
            Message::Query {
                version: Version::V1,
                max_response: Duration::from_secs(10),
                group: Ipv4Addr::UNSPECIFIED
            }
        );
        assert_eq!(
            general(vec![0x11, 25, 0, 0, 224, 1, 2, 3]),
            Message::Query {
                version: Version::V2,
                max_response: Duration::from_millis(2500),
                group: Ipv4Addr::new(224, 1, 2, 3)
            }
        );
        // Version 3 with a code above 127: mantissa 2, exponent 1, so (2 | 16) << 4 tenths.
        assert_eq!(
            general(vec![0x11, 0x92, 0, 0, 0, 0, 0, 0, 2, 125, 0, 0]),
            Message::Query {
                version: Version::V3,
                max_response: Duration::from_millis(28_800),
                group: Ipv4Addr::UNSPECIFIED
            }
        );
        assert_eq!(
            Message::parse(&checked(vec![0x11, 5, 0, 0, 0, 0, 0, 0, 2, 125])),
            Err(Error::Truncated)
        );
        assert_eq!(
            Message::parse(&checked(vec![0x13, 5, 0, 0, 0, 0, 0, 0])),
            Ok(None)
        );
    }

    #[test]
    fn a_version_3_report_lists_its_groups() {
        let message = Message::Report3 {
            records: vec![
                Record {
                    kind: CHANGE_TO_EXCLUDE,
                    group: Ipv4Addr::new(239, 1, 1, 1),
                    sources: vec![],
                },
                Record {
                    kind: MODE_IS_EXCLUDE,
                    group: Ipv4Addr::new(239, 1, 1, 2),
                    sources: vec![Ipv4Addr::new(10, 0, 0, 9)],
                },
            ],
        };
        let mut out = Vec::new();
        message.emit(&mut out);
        assert_eq!(out.len(), 8 + 8 + 12);
        assert_eq!(&out[6..10], &[0, 2, 4, 0]);
        assert_eq!(Message::parse(&out), Ok(Some(message)));
        let cut = checked(out[..20].to_vec());
        assert_eq!(Message::parse(&cut), Err(Error::Truncated));
        // A record with auxiliary data, which a reader passes over.
        let auxiliary = checked(vec![
            0x22, 0, 0, 0, 0, 0, 0, 1, 2, 1, 0, 0, 239, 0, 0, 1, 9, 9, 9, 9,
        ]);
        assert_eq!(
            Message::parse(&auxiliary),
            Ok(Some(Message::Report3 {
                records: vec![Record {
                    kind: 2,
                    group: Ipv4Addr::new(239, 0, 0, 1),
                    sources: vec![]
                }]
            }))
        );
    }

    fn message() -> impl Strategy<Value = Message> {
        let group = any::<u32>().prop_map(Ipv4Addr::from);
        let record = (
            1u8..=6,
            any::<u32>(),
            prop::collection::vec(any::<u32>(), 0..3),
        )
            .prop_map(|(kind, group, sources)| Record {
                kind,
                group: Ipv4Addr::from(group),
                sources: sources.into_iter().map(Ipv4Addr::from).collect(),
            });
        prop_oneof![
            (1u64..=127, group.clone()).prop_map(|(tenths, group)| Message::Query {
                version: Version::V2,
                max_response: Duration::from_millis(tenths * 100),
                group
            }),
            (1u64..=127, group.clone()).prop_map(|(tenths, group)| Message::Query {
                version: Version::V3,
                max_response: Duration::from_millis(tenths * 100),
                group
            }),
            group.clone().prop_map(|group| Message::Query {
                version: Version::V1,
                max_response: Duration::from_secs(10),
                group
            }),
            (any::<bool>(), group.clone()).prop_map(|(old, group)| Message::Report {
                version: if old { Version::V1 } else { Version::V2 },
                group
            }),
            group.prop_map(|group| Message::Leave { group }),
            prop::collection::vec(record, 0..4).prop_map(|records| Message::Report3 { records }),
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
        fn any_bytes_are_read_without_a_panic(kind in prop::sample::select(vec![0x11u8, 0x12, 0x16, 0x17, 0x22, 0x30]), data in prop::collection::vec(any::<u8>(), 0..64)) {
            let mut message = vec![kind];
            message.extend_from_slice(&data);
            if message.len() >= 4 {
                message = checked(message);
            }
            let _ = Message::parse(&message);
        }
    }
}
