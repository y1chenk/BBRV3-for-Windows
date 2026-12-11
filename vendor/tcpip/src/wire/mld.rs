//! MLD versions 1 and 2 (RFC 2710, RFC 3810), as a host reads and writes them.
//!
//! Every message is an ICMPv6 message; the functions here read and write it from its ICMPv6
//! header on. Checking the checksum is left to the caller, which has the IP header.

use std::net::Ipv6Addr;
use std::time::Duration;

use super::icmpv6::kind;
use super::{Error, Result, get_v6, get16, need};

/// The group every node of a link listens to.
pub const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
/// The group every router of a link listens to; done messages go there.
pub const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
/// The group every router of version 2 listens to; version 2 reports go there.
pub const ALL_V2_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x16);

/// The hop-by-hop options header that every MLD message travels behind: a Router Alert for MLD
/// and padding (RFC 2711). Its first byte, the next header, is ICMPv6.
pub const ROUTER_ALERT: [u8; 8] = [super::protocol::ICMPV6, 0, 5, 2, 0, 0, 1, 0];

/// A record of a version 2 report says that the listener takes a group from every source.
pub const MODE_IS_EXCLUDE: u8 = 2;
/// A record of a version 2 report says that the listener has stopped taking a group.
pub const CHANGE_TO_INCLUDE: u8 = 3;
/// A record of a version 2 report says that the listener has started taking a group.
pub const CHANGE_TO_EXCLUDE: u8 = 4;

/// One group in a version 2 report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// What the record says about the group.
    pub kind: u8,
    /// The group.
    pub group: Ipv6Addr,
    /// The sources the record lists.
    pub sources: Vec<Ipv6Addr>,
}

/// An MLD message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// A router asks which groups have listeners.
    Query {
        /// Whether the querier speaks version 2.
        version2: bool,
        /// How long hosts may wait with their answer.
        max_response: Duration,
        /// The group that is asked about; unspecified for all groups.
        group: Ipv6Addr,
    },
    /// A version 1 host listens to a group.
    Report {
        /// The group.
        group: Ipv6Addr,
    },
    /// A version 1 host has left a group.
    Done {
        /// The group.
        group: Ipv6Addr,
    },
    /// The groups of a version 2 host.
    Report2 {
        /// One record per group.
        records: Vec<Record>,
    },
}

/// The milliseconds a version 2 code stands for (RFC 3810, section 5.1.3).
fn decode(code: u16) -> u32 {
    if code < 0x8000 {
        u32::from(code)
    } else {
        let (exponent, mantissa) = (u32::from(code >> 12 & 0x07), u32::from(code & 0x0fff));
        (mantissa | 0x1000) << (exponent + 3)
    }
}

impl Message {
    /// Reads an ICMPv6 message that is one of MLD. `Ok(None)` for any other type.
    pub fn parse(message: &[u8]) -> Result<Option<Message>> {
        need(message, 8)?;
        let is_mld = matches!(
            message[0],
            kind::MLD_QUERY | kind::MLD_REPORT | kind::MLD_DONE | kind::MLD2_REPORT
        );
        if !is_mld {
            return Ok(None);
        }
        if message[0] == kind::MLD2_REPORT {
            let count = usize::from(get16(message, 6));
            let mut records = Vec::with_capacity(count.min(64));
            let mut rest = &message[8..];
            for _ in 0..count {
                need(rest, 20)?;
                let (auxiliary, sources) = (usize::from(rest[1]) * 4, usize::from(get16(rest, 2)));
                let len = 20 + sources * 16 + auxiliary;
                need(rest, len)?;
                let sources = rest[20..20 + sources * 16]
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .map(|source| get_v6(source, 0))
                    .collect();
                records.push(Record {
                    kind: rest[0],
                    group: get_v6(rest, 4),
                    sources,
                });
                rest = &rest[len..];
            }
            return Ok(Some(Message::Report2 { records }));
        }
        need(message, 24)?;
        let group = get_v6(message, 8);
        Ok(Some(match message[0] {
            kind::MLD_QUERY => {
                let code = get16(message, 4);
                let (version2, millis) = match message.len() {
                    24 => (false, u32::from(code)),
                    len if len >= 28 => (true, decode(code)),
                    _ => return Err(Error::Truncated),
                };
                Message::Query {
                    version2,
                    max_response: Duration::from_millis(u64::from(millis)),
                    group,
                }
            }
            kind::MLD_REPORT => Message::Report { group },
            _ => Message::Done { group },
        }))
    }

    /// Appends the message to `out` as an ICMPv6 message whose checksum field is zero. A host
    /// writes reports and done messages; queries are written for tests, version 2 ones without
    /// sources.
    pub fn emit(&self, out: &mut Vec<u8>) {
        match self {
            Message::Query {
                version2,
                max_response,
                group,
            } => {
                let millis = max_response.as_millis().min(0x7fff) as u16;
                out.extend_from_slice(&[kind::MLD_QUERY, 0, 0, 0]);
                out.extend_from_slice(&millis.to_be_bytes());
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(&group.octets());
                if *version2 {
                    out.extend_from_slice(&[2, 125, 0, 0]);
                }
            }
            Message::Report { group } | Message::Done { group } => {
                let kind = if matches!(self, Message::Report { .. }) {
                    kind::MLD_REPORT
                } else {
                    kind::MLD_DONE
                };
                out.extend_from_slice(&[kind, 0, 0, 0, 0, 0, 0, 0]);
                out.extend_from_slice(&group.octets());
            }
            Message::Report2 { records } => {
                out.extend_from_slice(&[kind::MLD2_REPORT, 0, 0, 0, 0, 0]);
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
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_report_reads_field_by_field() {
        let mut bytes = vec![131, 0, 0x12, 0x34, 0, 0, 0, 0];
        bytes.extend_from_slice(&"ff02::1:ff12:3456".parse::<Ipv6Addr>().unwrap().octets());
        let message = Message::parse(&bytes).unwrap().unwrap();
        assert_eq!(
            message,
            Message::Report {
                group: "ff02::1:ff12:3456".parse().unwrap()
            }
        );
        let mut out = Vec::new();
        message.emit(&mut out);
        bytes[2] = 0;
        bytes[3] = 0;
        assert_eq!(out, bytes);
        assert_eq!(Message::parse(&bytes[..23]), Err(Error::Truncated));
        assert_eq!(Message::parse(&[135, 0, 0, 0, 0, 0, 0, 0]), Ok(None));
    }

    #[test]
    fn queries_tell_their_version_by_their_length() {
        let mut query = vec![130, 0, 0, 0, 0x03, 0xe8, 0, 0];
        query.extend_from_slice(&[0; 16]);
        assert_eq!(
            Message::parse(&query),
            Ok(Some(Message::Query {
                version2: false,
                max_response: Duration::from_secs(1),
                group: Ipv6Addr::UNSPECIFIED
            }))
        );
        query.extend_from_slice(&[2, 125]);
        assert_eq!(Message::parse(&query), Err(Error::Truncated));
        query.extend_from_slice(&[0, 0]);
        assert_eq!(
            Message::parse(&query),
            Ok(Some(Message::Query {
                version2: true,
                max_response: Duration::from_secs(1),
                group: Ipv6Addr::UNSPECIFIED
            }))
        );
        // Mantissa 1, exponent 2: (1 | 4096) << 5 milliseconds.
        query[4] = 0xa0;
        query[5] = 0x01;
        assert_eq!(
            Message::parse(&query),
            Ok(Some(Message::Query {
                version2: true,
                max_response: Duration::from_millis(131_104),
                group: Ipv6Addr::UNSPECIFIED
            }))
        );
    }

    #[test]
    fn a_version_2_report_lists_its_groups() {
        let message = Message::Report2 {
            records: vec![
                Record {
                    kind: CHANGE_TO_EXCLUDE,
                    group: "ff02::1:ff00:1".parse().unwrap(),
                    sources: vec![],
                },
                Record {
                    kind: MODE_IS_EXCLUDE,
                    group: "ff05::7".parse().unwrap(),
                    sources: vec!["fd00::9".parse().unwrap()],
                },
            ],
        };
        let mut out = Vec::new();
        message.emit(&mut out);
        assert_eq!(out.len(), 8 + 20 + 36);
        assert_eq!(Message::parse(&out), Ok(Some(message)));
        assert_eq!(Message::parse(&out[..40]), Err(Error::Truncated));
    }

    fn message() -> impl Strategy<Value = Message> {
        let group = any::<u128>().prop_map(Ipv6Addr::from);
        let record = (
            1u8..=6,
            any::<u128>(),
            prop::collection::vec(any::<u128>(), 0..3),
        )
            .prop_map(|(kind, group, sources)| Record {
                kind,
                group: Ipv6Addr::from(group),
                sources: sources.into_iter().map(Ipv6Addr::from).collect(),
            });
        prop_oneof![
            (any::<bool>(), 0u64..0x8000, group.clone()).prop_map(|(version2, millis, group)| {
                Message::Query {
                    version2,
                    max_response: Duration::from_millis(millis),
                    group,
                }
            }),
            group.clone().prop_map(|group| Message::Report { group }),
            group.prop_map(|group| Message::Done { group }),
            prop::collection::vec(record, 0..4).prop_map(|records| Message::Report2 { records }),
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
        fn any_bytes_are_read_without_a_panic(kind in prop::sample::select(vec![130u8, 131, 132, 143, 128]), data in prop::collection::vec(any::<u8>(), 0..96)) {
            let mut message = vec![kind];
            message.extend_from_slice(&data);
            let _ = Message::parse(&message);
        }
    }
}
