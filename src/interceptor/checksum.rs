use super::windivert_io::Segment;
use xtun_wire::checksum::Sum;

/// Pseudo-header, options and payload stay in their original storage. The TCP
/// checksum field is treated as zero, even if a NIC left a partial seed there.
pub(super) fn tcp(seg: &Segment<'_>) -> Option<u16> {
    let hdr = seg.tcp.slice();
    let length = u16::try_from(hdr.len().checked_add(seg.payload.len())?).ok()?;
    let sum = match (seg.src.ip(), seg.dst.ip()) {
        (std::net::IpAddr::V6(src), std::net::IpAddr::V6(dst)) => Sum::ZERO
            .bytes(&src.octets())
            .bytes(&dst.octets())
            .word(length)
            .word(6),
        (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) => Sum::ZERO
            .bytes(&src.octets())
            .bytes(&dst.octets())
            .word(6)
            .word(length),
        _ => return None,
    }
    .bytes(hdr.get(..16)?)
    .bytes(hdr.get(18..)?);
    // Header length is a multiple of four, so the next word starts aligned
    // in the checksum stream regardless of its address in memory.
    #[cfg(target_arch = "x86_64")]
    if seg.payload.len() >= 4096 && std::arch::is_x86_feature_detected!("avx512bw") {
        // SAFETY: runtime detection includes the required OS vector state.
        #[allow(unsafe_code)]
        let words = unsafe { jumbo_sum(seg.payload) };
        return Some(sum.word(words).checksum());
    }
    Some(sum.bytes(seg.payload).checksum())
}

/// Accumulate the high and low network-order bytes independently. VPS hosts
/// without AVX-512BW use xtun-wire's runtime AVX2 / scalar implementation.
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
#[target_feature(enable = "avx512bw")]
unsafe fn jumbo_sum(bytes: &[u8]) -> u16 {
    use std::arch::x86_64::{
        _mm512_add_epi64, _mm512_and_si512, _mm512_loadu_si512, _mm512_reduce_add_epi64,
        _mm512_sad_epu8, _mm512_set1_epi16, _mm512_setzero_si512, _mm512_srli_epi16,
    };
    let mut high = _mm512_setzero_si512();
    let mut low = high;
    let zero = high;
    let mask = _mm512_set1_epi16(255);
    let (chunks, remainder) = bytes.as_chunks::<64>();
    for chunk in chunks {
        // SAFETY: each unaligned load stays inside a complete 64-byte chunk.
        let v = unsafe { _mm512_loadu_si512(chunk.as_ptr().cast()) };
        high = _mm512_add_epi64(high, _mm512_sad_epu8(_mm512_and_si512(v, mask), zero));
        low = _mm512_add_epi64(low, _mm512_sad_epu8(_mm512_srli_epi16::<8>(v), zero));
    }
    let mut total = ((u64::from_ne_bytes(_mm512_reduce_add_epi64(high).to_ne_bytes())) << 8)
        + u64::from_ne_bytes(_mm512_reduce_add_epi64(low).to_ne_bytes())
        + u64::from(Sum::ZERO.bytes(remainder).fold());
    while total > 65535 {
        total = (total >> 16) + (total & 65535);
    }
    u16::try_from(total).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interceptor::windivert_io::parse;
    #[test]
    fn packet_checksums_match_reference_for_all_vector_tails() {
        for base in [1usize, 64, 1460, 4128, 9000, 65_430] {
            for tail in 0usize..64 {
                let data: Vec<_> = (0usize..base + tail)
                    .map(|v| (v ^ (v >> 3)).to_le_bytes()[0])
                    .collect();
                let mut frame = Vec::new();
                etherparse::PacketBuilder::ipv4([192, 0, 2, 1], [192, 0, 2, 2], 64)
                    .tcp(50000, 443, 11, 32768)
                    .ack(10)
                    .write(&mut frame, &data)
                    .unwrap();
                let seg = parse(&frame).unwrap();
                assert_eq!(tcp(&seg), Some(seg.tcp.checksum()));
            }
        }
    }
}
