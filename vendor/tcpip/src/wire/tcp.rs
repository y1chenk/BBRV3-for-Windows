//! TCP headers and options (RFC 9293, RFC 7323, RFC 2018, RFC 7413).

use super::{Error, Result, get16, get32, need, put16, put32};

/// How long a header without options is.
pub const HEADER_LEN: usize = 20;
/// How long a header with all the options it can hold is.
pub const MAX_HEADER_LEN: usize = 60;
/// How many bytes of options a header can hold.
pub const MAX_OPTIONS_LEN: usize = MAX_HEADER_LEN - HEADER_LEN;
/// How many SACK blocks a header can hold when it holds nothing else.
pub const MAX_SACK_BLOCKS: usize = 4;
/// The longest Fast Open cookie.
pub const MAX_COOKIE_LEN: usize = 16;

/// The flags of a segment.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Flags(pub u8);

impl Flags {
    /// The sender has finished sending.
    pub const FIN: Flags = Flags(0x01);
    /// Synchronize sequence numbers.
    pub const SYN: Flags = Flags(0x02);
    /// Reset the connection.
    pub const RST: Flags = Flags(0x04);
    /// Hand the data to the application without waiting for more.
    pub const PSH: Flags = Flags(0x08);
    /// The acknowledgment number counts.
    pub const ACK: Flags = Flags(0x10);
    /// The urgent pointer counts.
    pub const URG: Flags = Flags(0x20);
    /// ECN echo.
    pub const ECE: Flags = Flags(0x40);
    /// The congestion window was reduced.
    pub const CWR: Flags = Flags(0x80);
    /// No flag.
    pub const NONE: Flags = Flags(0);

    /// Whether every flag of `other` is set.
    pub const fn contains(self, other: Flags) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether any flag of `other` is set.
    pub const fn intersects(self, other: Flags) -> bool {
        self.0 & other.0 != 0
    }

    /// These flags without those of `other`.
    pub const fn without(self, other: Flags) -> Flags {
        Flags(self.0 & !other.0)
    }
}

impl std::ops::BitOr for Flags {
    type Output = Flags;

    fn bitor(self, other: Flags) -> Flags {
        Flags(self.0 | other.0)
    }
}

impl std::ops::BitOrAssign for Flags {
    fn bitor_assign(&mut self, other: Flags) {
        self.0 |= other.0;
    }
}

impl std::fmt::Debug for Flags {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names = [
            (Flags::SYN, "S"),
            (Flags::FIN, "F"),
            (Flags::RST, "R"),
            (Flags::PSH, "P"),
            (Flags::ACK, "."),
            (Flags::URG, "U"),
            (Flags::ECE, "E"),
            (Flags::CWR, "W"),
        ];
        for (flag, name) in names {
            if self.contains(flag) {
                f.write_str(name)?;
            }
        }
        if self.0 == 0 {
            f.write_str("-")?;
        }
        Ok(())
    }
}

/// A TCP header without its options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The port of the sender.
    pub src_port: u16,
    /// The port of the receiver.
    pub dst_port: u16,
    /// The sequence number of the first byte of the segment.
    pub seq: u32,
    /// The next sequence number the sender expects.
    pub ack: u32,
    /// The flags.
    pub flags: Flags,
    /// The window, as the field holds it, before scaling.
    pub window: u16,
    /// The checksum field.
    pub checksum: u16,
    /// The urgent pointer.
    pub urgent: u16,
    /// How long the header is with its options.
    pub header_len: usize,
}

impl Header {
    /// Reads the header at the start of a segment. The options are
    /// `segment[HEADER_LEN..header.header_len]`, the payload is what follows.
    pub fn parse(segment: &[u8]) -> Result<Header> {
        need(segment, HEADER_LEN)?;
        let header_len = usize::from(segment[12] >> 4) * 4;
        if header_len < HEADER_LEN {
            return Err(Error::Malformed);
        }
        need(segment, header_len)?;
        Ok(Header {
            src_port: get16(segment, 0),
            dst_port: get16(segment, 2),
            seq: get32(segment, 4),
            ack: get32(segment, 8),
            flags: Flags(segment[13]),
            window: get16(segment, 14),
            checksum: get16(segment, 16),
            urgent: get16(segment, 18),
            header_len,
        })
    }

    /// Writes the header into the first [`HEADER_LEN`] bytes of `out`. The reserved bits are
    /// zero and the checksum field holds what `checksum` says.
    pub fn emit(&self, out: &mut [u8]) {
        assert!(
            self.header_len.is_multiple_of(4)
                && (HEADER_LEN..=MAX_HEADER_LEN).contains(&self.header_len),
            "a header of {} bytes",
            self.header_len
        );
        put16(out, 0, self.src_port);
        put16(out, 2, self.dst_port);
        put32(out, 4, self.seq);
        put32(out, 8, self.ack);
        out[12] = ((self.header_len / 4) as u8) << 4;
        out[13] = self.flags.0;
        put16(out, 14, self.window);
        put16(out, 16, self.checksum);
        put16(out, 18, self.urgent);
    }
}

/// A Fast Open cookie, or the request for one when it is empty.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Cookie {
    bytes: [u8; MAX_COOKIE_LEN],
    len: u8,
}

impl Cookie {
    /// The request for a cookie.
    pub const REQUEST: Cookie = Cookie {
        bytes: [0; MAX_COOKIE_LEN],
        len: 0,
    };

    /// A cookie of these bytes: none, or four to sixteen of them.
    pub fn new(bytes: &[u8]) -> Option<Cookie> {
        if !(bytes.is_empty() || (4..=MAX_COOKIE_LEN).contains(&bytes.len())) {
            return None;
        }
        let mut cookie = Cookie {
            bytes: [0; MAX_COOKIE_LEN],
            len: bytes.len() as u8,
        };
        cookie.bytes[..bytes.len()].copy_from_slice(bytes);
        Some(cookie)
    }

    /// The bytes of the cookie.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Whether this asks for a cookie.
    pub fn is_request(&self) -> bool {
        self.len == 0
    }
}

impl std::fmt::Debug for Cookie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Cookie({:02x?})", self.as_bytes())
    }
}

/// The options of a segment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// The largest segment the sender takes.
    pub mss: Option<u16>,
    /// How far the sender shifts its window field.
    pub window_scale: Option<u8>,
    /// The sender takes SACK blocks.
    pub sack_permitted: bool,
    /// The timestamp of the sender, and the one of the receiver that it echoes.
    pub timestamp: Option<(u32, u32)>,
    /// The SACK blocks: the first `sack_count` entries, each a left edge and a right edge.
    pub sack: [(u32, u32); MAX_SACK_BLOCKS],
    /// How many SACK blocks there are.
    pub sack_count: u8,
    /// A Fast Open cookie or the request for one.
    pub fast_open: Option<Cookie>,
}

const END: u8 = 0;
const NOP: u8 = 1;
const MSS: u8 = 2;
const WINDOW_SCALE: u8 = 3;
const SACK_PERMITTED: u8 = 4;
const SACK: u8 = 5;
const TIMESTAMP: u8 = 8;
const FAST_OPEN: u8 = 34;

impl Options {
    /// The SACK blocks.
    pub fn sack_blocks(&self) -> &[(u32, u32)] {
        &self.sack[..usize::from(self.sack_count)]
    }

    /// Reads the options of a header. An option with a wrong length ends the reading there:
    /// what came before it counts, as in other implementations.
    pub fn parse(mut bytes: &[u8]) -> Options {
        let mut options = Options::default();
        while let Some(&kind) = bytes.first() {
            match kind {
                END => break,
                NOP => {
                    bytes = &bytes[1..];
                    continue;
                }
                _ => {}
            }
            let Some(&len) = bytes.get(1) else { break };
            let len = usize::from(len);
            if len < 2 || len > bytes.len() {
                break;
            }
            let body = &bytes[2..len];
            match (kind, body.len()) {
                (MSS, 2) => options.mss = Some(get16(body, 0)),
                (WINDOW_SCALE, 1) => options.window_scale = Some(body[0]),
                (SACK_PERMITTED, 0) => options.sack_permitted = true,
                (TIMESTAMP, 8) => options.timestamp = Some((get32(body, 0), get32(body, 4))),
                (SACK, size) if size % 8 == 0 && size > 0 && size / 8 <= MAX_SACK_BLOCKS => {
                    // A later SACK option replaces an earlier one whole.
                    options.sack = [(0, 0); MAX_SACK_BLOCKS];
                    options.sack_count = (size / 8) as u8;
                    for (index, block) in body.as_chunks::<8>().0.iter().enumerate() {
                        options.sack[index] = (get32(block, 0), get32(block, 4));
                    }
                }
                (FAST_OPEN, _) => options.fast_open = Cookie::new(body),
                _ => {}
            }
            bytes = &bytes[len..];
        }
        options
    }

    /// How many bytes the options take in a header, padding included.
    pub fn len(&self) -> usize {
        let mut len = 0;
        if self.mss.is_some() {
            len += 4;
        }
        if self.window_scale.is_some() {
            len += 3;
        }
        if self.sack_permitted {
            len += 2;
        }
        if self.timestamp.is_some() {
            len += 10;
        }
        if self.sack_count > 0 {
            len += 2 + 8 * usize::from(self.sack_count);
        }
        if let Some(cookie) = &self.fast_open {
            len += 2 + cookie.as_bytes().len();
        }
        len.next_multiple_of(4)
    }

    /// Whether there is no option.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Writes the options into the first [`Options::len`] bytes of `out`, padded with
    /// no-operations.
    pub fn emit(&self, out: &mut [u8]) {
        let len = self.len();
        assert!(
            len <= MAX_OPTIONS_LEN,
            "{len} bytes of options do not fit into a header"
        );
        let mut at = 0;
        if let Some(mss) = self.mss {
            out[at..at + 2].copy_from_slice(&[MSS, 4]);
            put16(out, at + 2, mss);
            at += 4;
        }
        if self.sack_permitted {
            out[at..at + 2].copy_from_slice(&[SACK_PERMITTED, 2]);
            at += 2;
        }
        if let Some((value, echo)) = self.timestamp {
            out[at..at + 2].copy_from_slice(&[TIMESTAMP, 10]);
            put32(out, at + 2, value);
            put32(out, at + 6, echo);
            at += 10;
        }
        if let Some(shift) = self.window_scale {
            out[at..at + 3].copy_from_slice(&[WINDOW_SCALE, 3, shift]);
            at += 3;
        }
        if self.sack_count > 0 {
            out[at..at + 2].copy_from_slice(&[SACK, 2 + 8 * self.sack_count]);
            at += 2;
            for (left, right) in self.sack_blocks() {
                put32(out, at, *left);
                put32(out, at + 4, *right);
                at += 8;
            }
        }
        if let Some(cookie) = &self.fast_open {
            let bytes = cookie.as_bytes();
            out[at..at + 2].copy_from_slice(&[FAST_OPEN, 2 + bytes.len() as u8]);
            out[at + 2..at + 2 + bytes.len()].copy_from_slice(bytes);
            at += 2 + bytes.len();
        }
        out[at..len].fill(NOP);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// A SYN as Linux sends it: MSS 1460, SACK permitted, timestamps, window scale 7.
    const SYN: [u8; 40] = [
        0xc3, 0x50, 0x01, 0xbb, 0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00, 0x00, 0xa0, 0x02, 0xfa,
        0xf0, 0xab, 0xcd, 0x00, 0x00, 0x02, 0x04, 0x05, 0xb4, 0x04, 0x02, 0x08, 0x0a, 0x00, 0x01,
        0x02, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01, 0x03, 0x03, 0x07,
    ];

    #[test]
    fn a_captured_syn_reads_field_by_field() {
        let header = Header::parse(&SYN).unwrap();
        assert_eq!(
            (header.src_port, header.dst_port, header.seq, header.ack),
            (50_000, 443, 0x1234_5678, 0)
        );
        assert_eq!(
            (
                header.flags,
                header.window,
                header.checksum,
                header.header_len
            ),
            (Flags::SYN, 64_240, 0xabcd, 40)
        );
        let options = Options::parse(&SYN[HEADER_LEN..header.header_len]);
        assert_eq!(
            (options.mss, options.window_scale, options.sack_permitted),
            (Some(1460), Some(7), true)
        );
        assert_eq!(options.timestamp, Some((0x0001_0203, 0)));
        assert_eq!(options.len(), 20);
        let mut out = [0u8; 40];
        header.emit(&mut out);
        assert_eq!(out[..20], SYN[..20]);
        assert_eq!(format!("{:?}", Flags::SYN | Flags::ACK), "S.");
    }

    #[test]
    fn wrong_headers_are_refused() {
        assert_eq!(Header::parse(&SYN[..19]), Err(Error::Truncated));
        assert_eq!(
            Header::parse(&SYN[..39]),
            Err(Error::Truncated),
            "shorter than its data offset"
        );
        let mut wrong = SYN;
        wrong[12] = 0x40;
        assert_eq!(Header::parse(&wrong), Err(Error::Malformed));
    }

    #[test]
    fn options_fill_their_space_in_a_fixed_order() {
        let mut options = Options {
            mss: Some(1400),
            window_scale: Some(9),
            sack_permitted: true,
            timestamp: Some((7, 8)),
            ..Options::default()
        };
        let mut out = [0u8; 20];
        assert_eq!(options.len(), 20);
        options.emit(&mut out);
        assert_eq!(
            out,
            [
                2, 4, 5, 120, 4, 2, 8, 10, 0, 0, 0, 7, 0, 0, 0, 8, 3, 3, 9, 1
            ]
        );
        options = Options {
            timestamp: Some((1, 2)),
            sack: [(10, 20), (30, 40), (50, 60), (0, 0)],
            sack_count: 3,
            ..Options::default()
        };
        assert_eq!(options.len(), 36);
        let mut out = [0u8; 36];
        options.emit(&mut out);
        assert_eq!(&out[..12], &[8, 10, 0, 0, 0, 1, 0, 0, 0, 2, 5, 26]);
        assert_eq!(Options::parse(&out), options);
        assert!(Options::default().is_empty());
    }

    #[test]
    fn a_wrong_option_ends_the_reading() {
        assert_eq!(Options::parse(&[2, 4, 5, 180, 3, 0, 9]).mss, Some(1460));
        assert_eq!(Options::parse(&[2, 4, 5, 180, 3, 0, 9]).window_scale, None);
        assert_eq!(
            Options::parse(&[3, 9, 1]),
            Options::default(),
            "longer than what is there"
        );
        assert_eq!(
            Options::parse(&[2, 3, 1, 3, 3, 4]).window_scale,
            Some(4),
            "a known kind with a length that is not its own is passed over"
        );
        assert_eq!(
            Options::parse(&[0, 2, 4, 5, 180]),
            Options::default(),
            "nothing counts behind the end"
        );
        assert_eq!(
            Options::parse(&[
                1, 1, 4, 2, 250, 6, 0, 0, 0, 0, 5, 10, 0, 0, 0, 1, 0, 0, 0, 9
            ])
            .sack_blocks(),
            &[(1, 9)]
        );
        assert_eq!(Options::parse(&[5, 6, 0, 0, 0, 1]).sack_count, 0);
        let twice = Options::parse(&[
            5, 18, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 5, 10, 0, 0, 0, 7, 0, 0, 0, 8,
        ]);
        assert_eq!(
            (twice.sack_blocks(), twice.sack[1]),
            (&[(7, 8)][..], (0, 0)),
            "the last SACK option counts alone"
        );
        assert_eq!(Options::parse(&[8]), Options::default());
    }

    #[test]
    fn fast_open_cookies_come_in_their_lengths() {
        assert!(Options::parse(&[34, 2]).fast_open.unwrap().is_request());
        assert_eq!(
            Options::parse(&[34, 6, 1, 2, 3, 4])
                .fast_open
                .unwrap()
                .as_bytes(),
            &[1, 2, 3, 4]
        );
        assert_eq!(Options::parse(&[34, 5, 1, 2, 3]).fast_open, None);
        assert!(Cookie::new(&[0; 17]).is_none());
        assert_eq!(Cookie::new(&[]), Some(Cookie::REQUEST));
    }

    fn options() -> impl Strategy<Value = Options> {
        let cookie = prop::option::of(prop_oneof![
            Just(vec![]),
            prop::collection::vec(any::<u8>(), 4..=16)
        ]);
        (
            any::<Option<u16>>(),
            any::<Option<u8>>(),
            any::<bool>(),
            any::<Option<(u32, u32)>>(),
            prop::collection::vec(any::<(u32, u32)>(), 0..=4),
            cookie,
        )
            .prop_map(
                |(mss, window_scale, sack_permitted, timestamp, blocks, cookie)| {
                    let mut options = Options {
                        mss,
                        window_scale,
                        sack_permitted,
                        timestamp,
                        ..Options::default()
                    };
                    options.fast_open = cookie.map(|bytes| Cookie::new(&bytes).unwrap());
                    for (index, block) in blocks.iter().enumerate() {
                        options.sack[index] = *block;
                    }
                    options.sack_count = blocks.len() as u8;
                    options
                },
            )
            .prop_filter("the options fit into a header", |options| {
                options.len() <= MAX_OPTIONS_LEN
            })
    }

    proptest! {
        #[test]
        fn a_header_reads_as_it_was_written(
            src in any::<u16>(), dst in any::<u16>(), seq in any::<u32>(), ack in any::<u32>(), flags in any::<u8>(), window in any::<u16>(),
            checksum in any::<u16>(), urgent in any::<u16>(), options in options(),
        ) {
            let header = Header { src_port: src, dst_port: dst, seq, ack, flags: Flags(flags), window, checksum, urgent, header_len: HEADER_LEN + options.len() };
            let mut out = vec![0u8; header.header_len];
            header.emit(&mut out);
            options.emit(&mut out[HEADER_LEN..]);
            prop_assert_eq!(Header::parse(&out), Ok(header));
            prop_assert_eq!(Options::parse(&out[HEADER_LEN..]), options);
        }

        #[test]
        fn any_bytes_are_read_without_a_panic(data in prop::collection::vec(any::<u8>(), 0..80)) {
            if let Ok(header) = Header::parse(&data) {
                let options = Options::parse(&data[HEADER_LEN..header.header_len]);
                prop_assert!(usize::from(options.sack_count) <= MAX_SACK_BLOCKS);
            }
            Options::parse(&data);
        }
    }
}
