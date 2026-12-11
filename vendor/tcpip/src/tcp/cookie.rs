//! SYN cookies (RFC 4987, section 3.6): a listener that has no room to remember another
//! handshake answers a SYN all the same, and puts what it has to remember into the answer.
//! The sequence number of the SYN-ACK is a keyed hash of the two ends and of the peer's
//! sequence number, with the size of the peer's segments in its lowest bits; the timestamp
//! of the SYN-ACK carries what else the SYN offered. The acknowledgment that comes back
//! brings both, and is checked against the hash.

use std::time::Duration;

use super::Tuple;
use super::conn::{MIN_MSS, tuple_bytes};
use crate::random::Keys;
use crate::time::Instant;

/// How long a key is used. A cookie is taken while its key or the one after it is in use:
/// for one to two of these.
const KEY_LIFE: Duration = Duration::from_secs(64);

/// How long after a listener last gave out a cookie it takes cookies back.
pub(crate) const VALID: Duration = Duration::from_secs(128);

/// The segment sizes a cookie can tell of. A peer that named a size between two of them is
/// sent segments of the smaller one; the smallest is the least a connection sends with, so
/// that no peer is sent more than it named.
const SIZES: [u16; 8] = [MIN_MSS as u16, 216, 536, 1220, 1300, 1380, 1440, 1460];

/// The bits of a timestamp that carry what the SYN offered.
const OFFER_BITS: u32 = 0x3f;

/// What a SYN offered besides its segment size, as far as a timestamp carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Offer {
    /// How far the peer shifts its window, if it offered to scale windows.
    pub window_scale: Option<u8>,
    pub sack: bool,
    pub ecn: bool,
}

fn hash(keys: &Keys, tuple: &Tuple, peer_seq: u32, period: u64) -> u32 {
    let (local, remote) = tuple_bytes(tuple);
    keys.cookie
        .derive(period)
        .hash_parts(&[&local, &remote, &peer_seq.to_be_bytes()]) as u32
}

fn period(now: Instant) -> u64 {
    now.since(Instant::ZERO).as_secs() / KEY_LIFE.as_secs()
}

/// The sequence number of the answer to a SYN with the sequence number `peer_seq` that names
/// segments of `mss` bytes.
pub(crate) fn make(keys: &Keys, tuple: &Tuple, peer_seq: u32, mss: u16, now: Instant) -> u32 {
    let size = SIZES.iter().rposition(|size| *size <= mss).unwrap_or(0) as u32;
    hash(keys, tuple, peer_seq, period(now)) ^ size
}

/// The segment size that the cookie `cookie` tells of, if it is one that [`make`] gave out
/// for these two ends and this sequence number of the peer, not too long ago.
pub(crate) fn check(
    keys: &Keys,
    tuple: &Tuple,
    peer_seq: u32,
    cookie: u32,
    now: Instant,
) -> Option<u16> {
    let current = period(now);
    [Some(current), current.checked_sub(1)]
        .into_iter()
        .flatten()
        .find_map(|period| {
            let size = cookie ^ hash(keys, tuple, peer_seq, period);
            SIZES.get(size as usize).copied()
        })
}

/// The timestamp for the answer to a SYN: the latest one before `timestamp`, or `timestamp`
/// itself, that has what the SYN offered in its lowest bits. A round trip that is measured
/// by its echo comes out longer than it was, by 63 ms at most, and never shorter.
pub(crate) fn stamp(timestamp: u32, offer: Offer) -> u32 {
    let bits = u32::from(offer.window_scale.map_or(0xf, |shift| shift.min(14)))
        | u32::from(offer.sack) << 4
        | u32::from(offer.ecn) << 5;
    let stamped = (timestamp & !OFFER_BITS) | bits;
    if bits > timestamp & OFFER_BITS {
        stamped.wrapping_sub(OFFER_BITS + 1)
    } else {
        stamped
    }
}

/// Whether `echo` can be the timestamp of an answer to a SYN whose cookie is still good, by
/// the clock `clock` that this end stamps the segments between the two ends with: it is
/// neither later than the clock nor older than a cookie lives. Only such an echo tells what
/// the SYN offered, and how long a round trip took.
pub(crate) fn echoed(clock: u32, echo: u32) -> bool {
    u64::from(clock.wrapping_sub(echo)) <= (2 * KEY_LIFE).as_millis() as u64 + u64::from(OFFER_BITS)
}

/// What the SYN offered, from the timestamp that its peer echoes.
pub(crate) fn offer(echo: u32) -> Offer {
    let shift = (echo & 0xf) as u8;
    Offer {
        window_scale: (shift != 0xf).then_some(shift),
        sack: echo & 0x10 != 0,
        ecn: echo & 0x20 != 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tuple(port: u16) -> Tuple {
        Tuple {
            local: "10.0.0.1:80".parse().unwrap(),
            remote: std::net::SocketAddr::new("10.0.0.2".parse().unwrap(), port),
        }
    }

    #[test]
    fn a_cookie_tells_the_segment_size_to_whoever_has_the_key() {
        let keys = Keys::new([3; 32]);
        let now = Instant::from_secs(1000);
        for (named, told) in [
            (1460, 1460),
            (1459, 1440),
            (9000, 1460),
            (1420, 1380),
            (1400, 1380),
            (536, 536),
            (216, 216),
            (215, 48),
            (100, 48),
            (10, 48),
            (1220, 1220),
        ] {
            let cookie = make(&keys, &tuple(4000), 77, named, now);
            assert_eq!(check(&keys, &tuple(4000), 77, cookie, now), Some(told));
            // Not for another connection, another sequence number, or another stack.
            assert_eq!(check(&keys, &tuple(4001), 77, cookie, now), None);
            assert_eq!(check(&keys, &tuple(4000), 78, cookie, now), None);
            assert_eq!(
                check(&Keys::new([4; 32]), &tuple(4000), 77, cookie, now),
                None
            );
            assert_eq!(
                check(&keys, &tuple(4000), 77, cookie.wrapping_add(8), now),
                None
            );
        }
    }

    #[test]
    fn a_cookie_is_good_for_a_minute_or_two() {
        let keys = Keys::new([3; 32]);
        let made = Instant::from_secs(64 * 20 + 5);
        let cookie = make(&keys, &tuple(4000), 1, 1460, made);
        assert_eq!(
            check(
                &keys,
                &tuple(4000),
                1,
                cookie,
                made + Duration::from_secs(58)
            ),
            Some(1460)
        );
        assert_eq!(
            check(
                &keys,
                &tuple(4000),
                1,
                cookie,
                made + Duration::from_secs(122)
            ),
            Some(1460),
            "the key after the one it was made with is in use"
        );
        assert_eq!(
            check(
                &keys,
                &tuple(4000),
                1,
                cookie,
                made + Duration::from_secs(123)
            ),
            None
        );
        assert_eq!(
            check(
                &keys,
                &tuple(4000),
                1,
                cookie,
                Instant::from_secs(64 * 20 - 1)
            ),
            None,
            "not before it was made either"
        );
        // At the very start of a stack there is no earlier key to try.
        let early = make(&keys, &tuple(4000), 1, 1460, Instant::ZERO);
        assert_eq!(
            check(&keys, &tuple(4000), 1, early, Instant::from_secs(1)),
            Some(1460)
        );
    }

    #[test]
    fn a_timestamp_carries_what_the_syn_offered() {
        for offered in [
            Offer {
                window_scale: None,
                sack: false,
                ecn: false,
            },
            Offer {
                window_scale: Some(0),
                sack: true,
                ecn: false,
            },
            Offer {
                window_scale: Some(7),
                sack: true,
                ecn: true,
            },
            Offer {
                window_scale: Some(14),
                sack: false,
                ecn: true,
            },
        ] {
            for clock in [0x1234_5678u32, 0x1234_5640, 0x1234_567f, 5, 0] {
                let stamped = stamp(clock, offered);
                assert_eq!(offer(stamped), offered);
                assert!(
                    clock.wrapping_sub(stamped) < 64,
                    "{stamped:#x} is the latest one before {clock:#x}"
                );
                assert!(echoed(clock, stamped) && echoed(clock.wrapping_add(128_000), stamped));
            }
        }
    }

    #[test]
    fn an_echo_that_no_cookie_can_have_brought_is_told_apart() {
        let clock = 0x8000_1000u32;
        let stamped = stamp(
            clock,
            Offer {
                window_scale: Some(7),
                sack: true,
                ecn: false,
            },
        );
        // Later than the clock, or older than any cookie that is still good.
        assert!(!echoed(clock, clock.wrapping_add(1)));
        assert!(!echoed(clock.wrapping_add(128_064), stamped));
        assert!(!echoed(clock, 0));
        assert!(echoed(clock.wrapping_add(127_000), stamped));
    }
}
