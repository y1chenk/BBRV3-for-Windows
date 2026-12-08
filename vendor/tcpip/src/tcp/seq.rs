//! Sequence numbers. On the wire they are 32 bits that wrap around; inside a connection they
//! are 64-bit offsets into its two streams of bytes, which never wrap and compare as plain
//! numbers. Offset zero is the SYN, offset one the first byte of data.

/// The offset that a sequence number from the wire stands for: the one nearest to `near`,
/// which stands for the sequence number `near_seq`. Negative for a number from before the
/// start of the stream.
pub(crate) fn widen(seq: u32, near_seq: u32, near: u64) -> i64 {
    near as i64 + i64::from(seq.wrapping_sub(near_seq) as i32)
}

/// The sequence number of an offset in a stream whose offset zero is `initial`.
pub(crate) fn narrow(initial: u32, offset: u64) -> u32 {
    initial.wrapping_add(offset as u32)
}

/// Whether `a` comes before `b` among sequence numbers less than half the number space apart
/// (RFC 9293, section 3.4).
pub(crate) fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn numbers_near_the_wrap_keep_their_order() {
        assert!(before(0xffff_fff0, 5));
        assert!(!before(5, 0xffff_fff0));
        assert!(!before(7, 7));
        assert!(before(0, 0x7fff_ffff) && !before(0, 0x8000_0001));
        assert_eq!(widen(5, 0xffff_fff0, 1000), 1021);
        assert_eq!(widen(0xffff_fff0, 5, 1000), 979);
        assert_eq!(widen(100, 200, 50), -50);
        assert_eq!(narrow(0xffff_ffff, 3), 2);
    }

    proptest! {
        /// An offset within two gigabytes of a known one survives the trip over the wire,
        /// wherever the stream started and however often it has wrapped.
        #[test]
        fn offsets_survive_the_wire(initial in any::<u32>(), near in 0u64..(1 << 40), delta in -0x7fff_ffffi64..0x7fff_ffff) {
            let offset = near as i64 + delta;
            prop_assume!(offset >= 0);
            let seq = narrow(initial, offset as u64);
            prop_assert_eq!(widen(seq, narrow(initial, near), near), offset);
        }

        #[test]
        fn before_is_the_order_of_offsets(initial in any::<u32>(), a in 0u64..(1 << 40), delta in 1u64..0x7fff_ffff) {
            let (first, second) = (narrow(initial, a), narrow(initial, a + delta));
            prop_assert!(before(first, second));
            prop_assert!(!before(second, first));
        }
    }
}
