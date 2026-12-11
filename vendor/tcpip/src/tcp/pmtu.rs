//! The largest packet a path takes: what routers say about it (RFC 1191, RFC 8201), what
//! the stack remembers of it, and the search for it by probing where routers say nothing
//! (RFC 4821).

use std::net::IpAddr;
use std::sync::PoisonError;
use std::time::Duration;

use hashbrown::HashMap;

use crate::error::Error;
use crate::random::Key;
use crate::sync::Mutex;
use crate::sync::atomic::{AtomicUsize, Ordering};
use crate::time::Instant;

/// The smallest packets every IPv4 and every IPv6 path takes: no path MTU is below these.
pub(crate) const MIN_V4: usize = 68;
pub(crate) const MIN_V6: usize = 1280;
/// The least that a router is believed to say an IPv4 path takes, as Linux believes it
/// (`min_pmtu`): an error that names less is taken to name this much, so that one forged
/// error does not have the packets to a host cut to nothing.
const TOLD_V4: usize = 552;

/// For how long what a router said about a path counts, and how long a search that has
/// found its size rests before it looks for a larger one (RFC 1191, section 6.3).
pub(crate) const KEPT: Duration = Duration::from_secs(600);
/// How many destinations a stack remembers the path MTU of.
const REMEMBERED: usize = 16_384;
/// The sizes that links are known to have (RFC 1191, section 7.1): a router that does not
/// say what its link takes is taken to mean the next one below the packet it turned away.
const PLATEAUS: [usize; 11] = [
    65_535, 32_000, 17_914, 8_166, 4_352, 2_002, 1_492, 1_006, 508, 296, 68,
];
/// A search has found its size when what it knows to pass and what it knows to fail are
/// this close.
const CLOSE: usize = 8;
/// The payload of the segments of a connection whose packets seem to vanish for their
/// size, from which it searches upward again.
pub(crate) const BASE_MSS: u32 = 1024;

/// What an ICMP error says to whoever sent the packet it quotes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Signal {
    /// The destination cannot be reached at the moment, for a reason that may pass.
    Soft(Error),
    /// The packet ran out of hops on its way.
    HopsExceeded,
    /// Nothing at the destination takes the packet.
    Refused,
    /// A link on the path takes packets of `mtu` bytes at most; zero if the router did not
    /// say. The packet it turned away was `packet` bytes long.
    TooBig { mtu: usize, packet: usize },
}

/// The next size that links are known to have below a packet of `packet` bytes.
pub(crate) fn plateau(packet: usize) -> usize {
    PLATEAUS
        .iter()
        .copied()
        .find(|size| *size < packet)
        .unwrap_or(MIN_V4)
}

/// The smallest path MTU of the family of `addr` that a router is believed to say.
pub(crate) fn floor(addr: IpAddr) -> usize {
    if addr.is_ipv4() { TOLD_V4 } else { MIN_V6 }
}

/// What a stack remembers about the paths to destinations.
#[derive(Debug)]
pub(crate) struct Cache {
    /// The path MTU to a destination, and until when it counts.
    paths: HashMap<IpAddr, (usize, Instant), Key>,
}

impl Cache {
    pub fn new(key: Key) -> Cache {
        Cache {
            paths: HashMap::with_hasher(key),
        }
    }

    /// The path MTU to `dst` as far as it is known at `now`.
    pub fn get(&mut self, dst: IpAddr, now: Instant) -> Option<usize> {
        let (mtu, until) = *self.paths.get(&dst)?;
        if now >= until {
            self.paths.remove(&dst);
            return None;
        }
        Some(mtu)
    }

    /// Notes that the path to `dst` takes packets of `mtu` bytes at most.
    pub fn set(&mut self, dst: IpAddr, mtu: usize, now: Instant) {
        if self.paths.len() >= REMEMBERED && !self.paths.contains_key(&dst) {
            self.paths.retain(|_, (_, until)| *until > now);
            if self.paths.len() >= REMEMBERED {
                // The entry that has the least time left gives its place.
                let oldest = self
                    .paths
                    .iter()
                    .min_by_key(|(_, (_, until))| *until)
                    .map(|(dst, _)| *dst);
                self.paths
                    .remove(&oldest.expect("a full cache has an oldest entry"));
            }
        }
        self.paths.insert(dst, (mtu, now + KEPT));
    }

    /// Notes what a router said: the path to `dst` takes packets of `mtu` bytes at most. A
    /// path that is known to take less already stays as it is: no error makes a path wider.
    pub fn lower(&mut self, dst: IpAddr, mtu: usize, now: Instant) {
        if self.get(dst, now).is_none_or(|known| mtu < known) {
            self.set(dst, mtu, now);
        }
    }

    /// Notes that the path to `dst` takes what the interface takes.
    pub fn forget(&mut self, dst: IpAddr) {
        self.paths.remove(&dst);
    }
}

/// The paths a stack remembers, for everyone who sends: a lock around the [`Cache`], and a
/// count beside it that says without the lock that nothing is remembered.
#[derive(Debug)]
pub(crate) struct Paths {
    known: AtomicUsize,
    cache: Mutex<Cache>,
}

impl Paths {
    pub fn new(key: Key) -> Paths {
        Paths {
            known: AtomicUsize::new(0),
            cache: Mutex::new(Cache::new(key)),
        }
    }

    fn with<T>(&self, change: impl FnOnce(&mut Cache) -> T) -> T {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        let result = change(&mut cache);
        self.known.store(cache.paths.len(), Ordering::Release);
        result
    }

    /// The path MTU to `dst` as far as it is known at `now`.
    pub fn get(&self, dst: IpAddr, now: Instant) -> Option<usize> {
        if self.known.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.with(|cache| cache.get(dst, now))
    }

    /// Notes that the path to `dst` takes packets of `mtu` bytes at most.
    pub fn set(&self, dst: IpAddr, mtu: usize, now: Instant) {
        self.with(|cache| cache.set(dst, mtu, now));
    }

    /// [`Cache::lower`].
    pub fn lower(&self, dst: IpAddr, mtu: usize, now: Instant) {
        self.with(|cache| cache.lower(dst, mtu, now));
    }

    /// Notes that the path to `dst` takes what the interface takes.
    pub fn forget(&self, dst: IpAddr) {
        self.with(|cache| cache.forget(dst));
    }
}

/// The search of a connection for the largest packet its path takes, by sending one that is
/// larger than those it sends and seeing whether it arrives (RFC 4821).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Search {
    /// The largest size that is known to pass.
    pub low: usize,
    /// The largest size that may pass.
    pub high: usize,
    /// The largest size has had its probe since the search began or last rested.
    top_tried: bool,
    /// The probe that is on its way: the stretch of the stream it carries, and its size as a
    /// packet.
    pub probe: Option<(u64, u64, usize)>,
    /// When the next probe may go.
    pub next: Instant,
}

impl Search {
    /// A search between a size that passes and the largest one worth trying, that starts at
    /// `next`.
    pub fn new(low: usize, high: usize, next: Instant) -> Search {
        Search {
            low,
            high,
            top_tried: false,
            probe: None,
            next,
        }
    }

    /// The size of the next probe, if there is anything left to find. The first probe is
    /// the largest size: a path that was narrow for a while, or lost packets for another
    /// reason than their size, takes it and the search is over. After that each probe
    /// halves what is left.
    pub fn size(&self) -> Option<usize> {
        if !self.top_tried {
            return (self.high > self.low).then_some(self.high);
        }
        (self.high > self.low + CLOSE).then(|| self.low + (self.high - self.low).div_ceil(2))
    }

    /// The probe has arrived: packets of its size pass. Once the search is over it rests,
    /// and then looks whether the path takes up to `ceiling` again.
    pub fn passed(&mut self, now: Instant, ceiling: usize) -> usize {
        let (_, _, size) = self.probe.take().expect("a probe was on its way");
        self.low = size;
        self.settle(now, ceiling);
        size
    }

    /// The probe was lost: packets of its size are taken not to pass.
    pub fn failed(&mut self, now: Instant, ceiling: usize) {
        let (_, _, size) = self.probe.take().expect("a probe was on its way");
        self.high = size - 1;
        self.settle(now, ceiling);
    }

    fn settle(&mut self, now: Instant, ceiling: usize) {
        self.top_tried = true;
        if self.size().is_none() {
            self.high = ceiling;
            self.top_tried = false;
            self.next = now + KEPT;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::Keys;

    #[test]
    fn a_router_that_names_no_size_means_the_next_one_links_have() {
        assert_eq!(plateau(1500), 1492);
        assert_eq!(plateau(1492), 1006);
        assert_eq!(plateau(9000), 8166);
        assert_eq!(plateau(65_535), 32_000);
        assert_eq!(plateau(300), 296);
        assert_eq!(plateau(68), 68);
        assert_eq!(plateau(20), 68);
    }

    #[test]
    fn what_a_router_said_counts_for_ten_minutes() {
        let mut cache = Cache::new(Keys::new([1; 32]).tables);
        let dst: IpAddr = "192.0.2.1".parse().unwrap();
        let now = Instant::from_secs(100);
        assert_eq!(cache.get(dst, now), None);
        cache.set(dst, 1400, now);
        assert_eq!(cache.get(dst, now + Duration::from_secs(599)), Some(1400));
        assert_eq!(cache.get(dst, now + Duration::from_secs(600)), None);
        assert!(cache.paths.is_empty());
        cache.set(dst, 1400, now);
        cache.forget(dst);
        assert_eq!(cache.get(dst, now), None);
        // No more destinations than the cache holds: what has run out goes first, then
        // what is closest to it.
        for index in 0..REMEMBERED as u32 + 10 {
            cache.set(
                IpAddr::from(index.to_be_bytes()),
                1300,
                now + Duration::from_secs(u64::from(index / 1000)),
            );
        }
        assert_eq!(cache.paths.len(), REMEMBERED);
        let gone = (0..1000u32)
            .filter(|index| cache.get(IpAddr::from(index.to_be_bytes()), now).is_none())
            .count();
        assert_eq!(gone, 10, "ten of those that were noted first made room");
        assert_eq!(
            cache.get(IpAddr::from((REMEMBERED as u32 + 9).to_be_bytes()), now),
            Some(1300)
        );
    }

    #[test]
    fn a_search_tries_the_largest_size_and_then_halves_what_is_left_until_it_is_close() {
        let start = Instant::from_secs(10);
        let mut search = Search::new(1064, 1500, start);
        // The path takes 1400.
        let mut probes = Vec::new();
        while let Some(size) = search.size() {
            probes.push(size);
            search.probe = Some((0, 0, size));
            if size <= 1400 {
                assert_eq!(search.passed(start, 1500), size);
            } else {
                search.failed(start, 1500);
            }
            if search.next > start {
                break;
            }
        }
        assert_eq!(probes, [1500, 1282, 1391, 1445, 1418, 1404, 1397]);
        // It knows that 1397 passes and 1403 at most may; it rests, and then tries the
        // whole way up again.
        assert_eq!(
            (search.low, search.high, search.next),
            (1397, 1500, start + KEPT)
        );
        assert_eq!(search.size(), Some(1500));
        // A path that takes the largest size ends the search with one probe, however close
        // the sizes are.
        let mut search = Search::new(1496, 1500, start);
        assert_eq!(search.size(), Some(1500));
        search.probe = Some((0, 0, 1500));
        assert_eq!(search.passed(start, 1500), 1500);
        assert_eq!(
            (search.low, search.size(), search.next),
            (1500, None, start + KEPT)
        );
    }
}
