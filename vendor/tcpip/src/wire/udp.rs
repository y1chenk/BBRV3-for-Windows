//! UDP headers (RFC 768).

use super::{Error, Result, get16, need, put16};

/// How long the header is.
pub const HEADER_LEN: usize = 8;

/// A UDP header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The port of the sender.
    pub src_port: u16,
    /// The port of the receiver.
    pub dst_port: u16,
    /// How long the datagram is, header included.
    pub len: usize,
    /// The checksum field; zero says that an IPv4 datagram has none.
    pub checksum: u16,
}

impl Header {
    /// Reads the header at the start of a datagram, which may have bytes behind it. The
    /// payload is `datagram[HEADER_LEN..header.len]`.
    pub fn parse(datagram: &[u8]) -> Result<Header> {
        need(datagram, HEADER_LEN)?;
        let len = usize::from(get16(datagram, 4));
        if len < HEADER_LEN {
            return Err(Error::Malformed);
        }
        need(datagram, len)?;
        Ok(Header {
            src_port: get16(datagram, 0),
            dst_port: get16(datagram, 2),
            len,
            checksum: get16(datagram, 6),
        })
    }

    /// Writes the header into the first [`HEADER_LEN`] bytes of `out`.
    pub fn emit(&self, out: &mut [u8]) {
        assert!(
            (HEADER_LEN..=0xffff).contains(&self.len),
            "a datagram of {} bytes",
            self.len
        );
        put16(out, 0, self.src_port);
        put16(out, 2, self.dst_port);
        put16(out, 4, self.len as u16);
        put16(out, 6, self.checksum);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_header_reads_field_by_field() {
        let bytes = [
            0x00, 0x35, 0xd4, 0x31, 0x00, 0x0a, 0x12, 0x34, b'h', b'i', 0xee,
        ];
        let header = Header::parse(&bytes).unwrap();
        assert_eq!(
            header,
            Header {
                src_port: 53,
                dst_port: 54_321,
                len: 10,
                checksum: 0x1234
            }
        );
        let mut out = [0u8; HEADER_LEN];
        header.emit(&mut out);
        assert_eq!(out, bytes[..8]);
        assert_eq!(Header::parse(&bytes[..7]), Err(Error::Truncated));
        assert_eq!(Header::parse(&bytes[..9]), Err(Error::Truncated));
        let mut wrong = bytes;
        wrong[5] = 7;
        assert_eq!(Header::parse(&wrong), Err(Error::Malformed));
    }

    proptest! {
        #[test]
        fn a_header_reads_as_it_was_written(src in any::<u16>(), dst in any::<u16>(), payload in 0usize..64, checksum in any::<u16>()) {
            let header = Header { src_port: src, dst_port: dst, len: HEADER_LEN + payload, checksum };
            let mut out = vec![0u8; header.len];
            header.emit(&mut out);
            prop_assert_eq!(Header::parse(&out), Ok(header));
        }

        #[test]
        fn any_bytes_are_read_without_a_panic(data in prop::collection::vec(any::<u8>(), 0..32)) {
            if let Ok(header) = Header::parse(&data) {
                prop_assert!(header.len <= data.len());
            }
        }
    }
}
