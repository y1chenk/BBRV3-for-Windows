//! Everything the stack chooses at random comes from the seed it was built with: the keys of
//! its hashes and the generator behind its random numbers. The same seed gives the same
//! choices, and nobody without the seed can predict them.

use std::hash::{BuildHasher, Hasher};

use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};
use siphasher::sip::{SipHasher13, SipHasher24};

/// A key for hashes that nobody outside can predict.
#[derive(Clone, Copy)]
pub struct Key([u8; 16]);

impl Key {
    /// SipHash-2-4 of `bytes` under the key.
    pub fn hash(&self, bytes: &[u8]) -> u64 {
        SipHasher24::new_with_key(&self.0).hash(bytes)
    }

    /// SipHash-2-4 of the parts one after another under the key.
    pub fn hash_parts(&self, parts: &[&[u8]]) -> u64 {
        let mut hasher = SipHasher24::new_with_key(&self.0);
        for part in parts {
            hasher.write(part);
        }
        hasher.finish()
    }

    /// The key that follows from this one and a number, as the key of a period follows from
    /// the key that all periods share.
    pub fn derive(&self, number: u64) -> Key {
        let number = number.to_be_bytes();
        let (low, high) = (
            self.hash_parts(&[&[0], &number]),
            self.hash_parts(&[&[1], &number]),
        );
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&low.to_be_bytes());
        key[8..].copy_from_slice(&high.to_be_bytes());
        Key(key)
    }
}

/// Hash tables under a key: SipHash-1-3, as the standard library uses it.
impl BuildHasher for Key {
    type Hasher = SipHasher13;

    fn build_hasher(&self) -> SipHasher13 {
        SipHasher13::new_with_key(&self.0)
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key")
    }
}

/// The streams of the generator, one for every use of the seed.
#[derive(Clone, Copy)]
enum Stream {
    Numbers = 0,
    Tables = 1,
    Sequence = 2,
    Timestamp = 3,
    PortOffset = 4,
    PortStep = 5,
    FlowLabel = 6,
    Fragment = 7,
    Cookie = 8,
    FastOpen = 9,
    Interface = 10,
}

/// The keys of a stack.
#[derive(Clone, Debug)]
pub struct Keys {
    /// Hash tables.
    pub tables: Key,
    /// Initial sequence numbers.
    pub sequence: Key,
    /// The offsets of the timestamp clocks of connections.
    pub timestamp: Key,
    /// Where the search for an ephemeral port starts.
    pub port_offset: Key,
    /// How far the search for an ephemeral port moves on between destinations.
    pub port_step: Key,
    /// IPv6 flow labels.
    pub flow_label: Key,
    /// Fragment identifications.
    pub fragment: Key,
    /// SYN cookies; the key of a period derives from it.
    pub cookie: Key,
    /// Fast Open cookies.
    pub fast_open: Key,
    /// Stable interface identifiers of IPv6 addresses.
    pub interface: Key,
}

fn generator(seed: [u8; 32], stream: Stream) -> ChaCha20Rng {
    let mut generator = ChaCha20Rng::from_seed(seed);
    generator.set_stream(stream as u64);
    generator
}

fn key(seed: [u8; 32], stream: Stream) -> Key {
    let mut key = [0u8; 16];
    generator(seed, stream).fill_bytes(&mut key);
    Key(key)
}

impl Keys {
    /// The keys that follow from a seed.
    pub fn new(seed: [u8; 32]) -> Keys {
        Keys {
            tables: key(seed, Stream::Tables),
            sequence: key(seed, Stream::Sequence),
            timestamp: key(seed, Stream::Timestamp),
            port_offset: key(seed, Stream::PortOffset),
            port_step: key(seed, Stream::PortStep),
            flow_label: key(seed, Stream::FlowLabel),
            fragment: key(seed, Stream::Fragment),
            cookie: key(seed, Stream::Cookie),
            fast_open: key(seed, Stream::FastOpen),
            interface: key(seed, Stream::Interface),
        }
    }
}

/// The random numbers of a stack, in the order they are asked for.
pub struct Numbers(ChaCha20Rng);

impl Numbers {
    /// The numbers that follow from a seed.
    pub fn new(seed: [u8; 32]) -> Numbers {
        Numbers(generator(seed, Stream::Numbers))
    }

    /// The next 32 bits.
    pub fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }

    /// The next 64 bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }

    /// A number below `bound`, every one as likely as any other. `bound` is not zero.
    pub fn below(&mut self, bound: u64) -> u64 {
        assert!(bound > 0, "a bound of zero leaves no number");
        // Numbers at or above the largest multiple of the bound would favour the small ones.
        let limit = u64::MAX - u64::MAX % bound;
        loop {
            let number = self.next_u64();
            if number < limit {
                return number % bound;
            }
        }
    }

    /// A duration between `low` and `high`, both included, in nanoseconds.
    pub fn between(&mut self, low: u64, high: u64) -> u64 {
        assert!(low <= high, "the range from {low} to {high} is empty");
        match (high - low).checked_add(1) {
            Some(span) => low + self.below(span),
            None => self.next_u64(),
        }
    }
}

impl std::fmt::Debug for Numbers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Numbers")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn a_seed_gives_the_same_keys_and_numbers_every_time() {
        let (first, again) = (Keys::new([7; 32]), Keys::new([7; 32]));
        assert_eq!(first.sequence.hash(b"flow"), again.sequence.hash(b"flow"));
        let (mut numbers, mut same) = (Numbers::new([7; 32]), Numbers::new([7; 32]));
        let drawn: Vec<u64> = (0..16).map(|_| numbers.next_u64()).collect();
        assert_eq!(drawn, (0..16).map(|_| same.next_u64()).collect::<Vec<_>>());
        let mut other = Numbers::new([8; 32]);
        assert_ne!(drawn, (0..16).map(|_| other.next_u64()).collect::<Vec<_>>());
    }

    #[test]
    fn every_use_of_a_seed_has_a_key_of_its_own() {
        let keys = Keys::new([1; 32]);
        let all = [
            keys.tables,
            keys.sequence,
            keys.timestamp,
            keys.port_offset,
            keys.port_step,
            keys.flow_label,
            keys.fragment,
            keys.cookie,
            keys.fast_open,
            keys.interface,
        ];
        let hashes: HashSet<u64> = all.iter().map(|key| key.hash(b"the same bytes")).collect();
        assert_eq!(hashes.len(), all.len());
        assert_ne!(
            keys.cookie.derive(1).hash(b"x"),
            keys.cookie.derive(2).hash(b"x")
        );
        assert_eq!(
            keys.cookie.derive(1).hash(b"x"),
            keys.cookie.derive(1).hash(b"x")
        );
    }

    #[test]
    fn hashing_in_parts_is_hashing_the_whole() {
        let key = Keys::new([3; 32]).tables;
        assert_eq!(key.hash_parts(&[b"ab", b"", b"cde"]), key.hash(b"abcde"));
    }

    #[test]
    fn bounded_numbers_stay_in_their_bounds() {
        let mut numbers = Numbers::new([9; 32]);
        let mut seen = [false; 5];
        for _ in 0..200 {
            seen[numbers.below(5) as usize] = true;
            let between = numbers.between(10, 12);
            assert!((10..=12).contains(&between));
        }
        assert_eq!(seen, [true; 5]);
        assert_eq!(numbers.between(4, 4), 4);
        numbers.between(0, u64::MAX);
    }
}
