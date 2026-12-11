//! Packets that arrive in fragments are put together again (RFC 791, section 3.2; RFC 8200,
//! section 4.5), within a limit of memory and of time.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::Duration;

use bytes::Bytes;
use hashbrown::HashMap;
use xtun_wire::checksum::Sum;

use crate::buffer::Memory;
use crate::random::Key as HashKey;
use crate::stats::DropReason;
use crate::time::Instant;
use crate::wire::ipv6;

/// How much memory the fragments that wait may hold in all.
pub(crate) const LIMIT: usize = 4 << 20;
/// How long the fragments of an IPv4 packet wait for the rest (RFC 1122, section 3.3.2).
pub(crate) const TIMEOUT_V4: Duration = Duration::from_secs(30);
/// How long the fragments of an IPv6 packet wait for the rest (RFC 8200, section 4.5).
pub(crate) const TIMEOUT_V6: Duration = Duration::from_secs(60);
/// What a fragment that waits is counted for besides its bytes.
const PER_FRAGMENT: usize = 64;
/// What a packet that waits for fragments is counted for besides its fragments.
const PER_PACKET: usize = 256;
/// The largest packet there is.
const LARGEST: usize = 65_535;
/// How much of its first fragment a packet keeps for the error that says its fragments did
/// not all arrive.
const QUOTE: usize = ipv6::MIN_MTU;

/// Which packet a fragment belongs to (RFC 791, section 2.3; RFC 8200, section 4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Key {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// The protocol of an IPv4 packet; zero for IPv6, where the identification alone tells
    /// the packets between two addresses apart.
    pub protocol: u8,
    pub id: u32,
}

/// A fragment as it arrived.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Fragment<'a> {
    /// Where its payload lies in the payload of the whole packet.
    pub offset: usize,
    /// Whether more fragments lie behind it.
    pub more: bool,
    /// What comes before the payload in the whole packet: the IPv4 header, or the IPv6 header
    /// and the extension headers before the fragment header.
    pub head: &'a [u8],
    pub payload: &'a [u8],
    /// For IPv6: where in `head` the byte lies that names the fragment header, and what the
    /// fragment header names.
    pub named_at: usize,
    pub next: u8,
    /// The fragment as a packet, from its IP header on.
    pub packet: &'a [u8],
    /// The interface and the port it arrived on.
    pub arrived: (u32, usize),
    /// Whether its sender may be told that the others did not arrive.
    pub answerable: bool,
}

/// What became of a fragment.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// It waits for the others.
    Kept,
    /// It was dropped.
    Dropped(DropReason),
    /// It was the last one missing: the whole packet, from its IP header on.
    Whole(Vec<u8>),
}

/// A packet whose fragments did not all arrive in time, and whose sender is told so.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Expired {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// The beginning of the first fragment, from its IP header on.
    pub quote: Vec<u8>,
    pub arrived: (u32, usize),
}

/// A stretch of the payload of a packet.
#[derive(Debug)]
struct Piece {
    start: usize,
    data: Bytes,
}

impl Piece {
    fn end(&self) -> usize {
        self.start + self.data.len()
    }
}

/// A packet that waits for fragments.
#[derive(Debug)]
struct Waiting {
    /// The stretches that have arrived, in order and apart from one another.
    pieces: Vec<Piece>,
    /// How long the payload is, once the last fragment has said so.
    total: Option<usize>,
    /// The headers of the whole packet, once the first fragment has brought them.
    head: Option<Vec<u8>>,
    named_at: usize,
    next: u8,
    quote: Vec<u8>,
    answerable: bool,
    arrived: (u32, usize),
    /// How much memory is counted for the packet.
    memory: usize,
    /// Which of the packets that ever waited this one is.
    order: u64,
    /// Fragments of it overlapped: whatever else arrives of it is dropped until its time is
    /// up (RFC 5722).
    spoiled: bool,
    /// A bit for each value of the ECN field that a fragment of it carried.
    ecn: u8,
}

/// The value of the ECN field of a fragment, from its IP header on.
fn ecn_of(packet: &[u8]) -> u8 {
    if packet[0] >> 4 == 6 {
        (packet[1] >> 4) & 3
    } else {
        packet[1] & 3
    }
}

/// The bits of [`Waiting::ecn`]: a fragment that is not ECN-capable, and one that a router
/// marked.
const NOT_ECT: u8 = 1 << 0;
const CE: u8 = 1 << 3;

/// The fragments that wait.
#[derive(Debug)]
pub(crate) struct Reassembly {
    waiting: HashMap<Key, Waiting, HashKey>,
    /// The packets by when their time is up, for each of the two times: in the order they
    /// began to wait, which is the order they run out in.
    deadlines: [VecDeque<(Instant, u64, Key)>; 2],
    memory: usize,
    begun: u64,
}

impl Reassembly {
    pub fn new(key: HashKey) -> Reassembly {
        Reassembly {
            waiting: HashMap::with_hasher(key),
            deadlines: [VecDeque::new(), VecDeque::new()],
            memory: 0,
            begun: 0,
        }
    }

    /// How much memory the fragments that wait hold.
    #[cfg(test)]
    fn memory(&self) -> usize {
        self.memory
    }

    /// How many packets wait for fragments.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.waiting.len()
    }

    /// Forgets a packet and what was counted for it.
    fn forget(&mut self, counted: &Memory, key: &Key) -> Option<Waiting> {
        let waiting = self.waiting.remove(key)?;
        self.memory -= waiting.memory;
        counted.release(waiting.memory as u64);
        Some(waiting)
    }

    /// Drops what a packet has gathered, and what still arrives of it.
    fn spoil(&mut self, counted: &Memory, key: &Key) {
        let waiting = self.waiting.get_mut(key).expect("the packet waits");
        let freed = waiting.memory - PER_PACKET;
        waiting.pieces.clear();
        waiting.head = None;
        waiting.quote = Vec::new();
        waiting.spoiled = true;
        waiting.memory = PER_PACKET;
        self.memory -= freed;
        counted.release(freed as u64);
    }

    /// The packet that began to wait first, of those that still wait.
    fn oldest(&mut self) -> Option<Key> {
        loop {
            let front =
                |queue: &VecDeque<(Instant, u64, Key)>| queue.front().map(|(_, order, _)| *order);
            let which = match (front(&self.deadlines[0]), front(&self.deadlines[1])) {
                (Some(v4), Some(v6)) => usize::from(v6 < v4),
                (Some(_), None) => 0,
                (None, Some(_)) => 1,
                (None, None) => return None,
            };
            let (_, order, key) = *self.deadlines[which]
                .front()
                .expect("the queue has a front");
            if self
                .waiting
                .get(&key)
                .is_some_and(|waiting| waiting.order == order)
            {
                return Some(key);
            }
            self.deadlines[which].pop_front();
        }
    }

    /// Takes a fragment at `now`.
    pub fn add(
        &mut self,
        counted: &Memory,
        now: Instant,
        key: Key,
        fragment: Fragment<'_>,
    ) -> Outcome {
        let end = fragment.offset + fragment.payload.len();
        let v6 = key.dst.is_ipv6();
        // The length field of an IPv6 packet does not count its fixed header.
        let counted_head = fragment.head.len() - if v6 { ipv6::HEADER_LEN } else { 0 };
        if fragment.payload.is_empty() || counted_head + end > LARGEST {
            return Outcome::Dropped(DropReason::Reassembly);
        }
        if !self.waiting.contains_key(&key) {
            self.begun += 1;
            let deadline = now + if v6 { TIMEOUT_V6 } else { TIMEOUT_V4 };
            self.deadlines[usize::from(v6)].push_back((deadline, self.begun, key));
            let waiting = Waiting {
                pieces: Vec::new(),
                total: None,
                head: None,
                named_at: 0,
                next: 0,
                quote: Vec::new(),
                answerable: false,
                arrived: fragment.arrived,
                memory: PER_PACKET,
                order: self.begun,
                spoiled: false,
                ecn: 0,
            };
            self.waiting.insert(key, waiting);
            self.memory += PER_PACKET;
            counted.charge(PER_PACKET as u64);
        }
        let waiting = self.waiting.get_mut(&key).expect("the packet waits");
        if waiting.spoiled {
            return Outcome::Dropped(DropReason::Reassembly);
        }
        // Where the fragment goes among those that have arrived.
        let at = waiting
            .pieces
            .partition_point(|piece| piece.start < fragment.offset);
        let same = waiting.pieces.get(at).is_some_and(|piece| {
            piece.start == fragment.offset && piece.data.len() == fragment.payload.len()
        });
        if same {
            // The network may deliver a fragment twice.
            return Outcome::Dropped(DropReason::Reassembly);
        }
        let overlaps = at
            .checked_sub(1)
            .is_some_and(|before| waiting.pieces[before].end() > fragment.offset)
            || waiting
                .pieces
                .get(at)
                .is_some_and(|piece| piece.start < end);
        // A fragment behind the last one, or a second last one that ends elsewhere.
        let beyond = waiting
            .total
            .is_some_and(|total| end > total || (!fragment.more && end != total))
            || (!fragment.more && waiting.pieces.last().is_some_and(|last| last.end() > end));
        if overlaps || beyond {
            self.spoil(counted, &key);
            return Outcome::Dropped(DropReason::Reassembly);
        }
        let mut charge = fragment.payload.len() + PER_FRAGMENT;
        if !fragment.more {
            waiting.total = Some(end);
        }
        if fragment.offset == 0 {
            waiting.head = Some(fragment.head.to_vec());
            waiting.named_at = fragment.named_at;
            waiting.next = fragment.next;
            waiting.quote = fragment.packet[..fragment.packet.len().min(QUOTE)].to_vec();
            waiting.answerable = fragment.answerable;
            waiting.arrived = fragment.arrived;
            charge += fragment.head.len() + waiting.quote.len();
        }
        waiting.pieces.insert(
            at,
            Piece {
                start: fragment.offset,
                data: Bytes::copy_from_slice(fragment.payload),
            },
        );
        waiting.ecn |= 1 << ecn_of(fragment.packet);
        waiting.memory += charge;
        self.memory += charge;
        counted.charge(charge as u64);
        let whole = waiting.head.is_some()
            && waiting.total.is_some_and(|total| {
                waiting
                    .pieces
                    .iter()
                    .map(|piece| piece.data.len())
                    .sum::<usize>()
                    == total
            });
        if whole {
            let waiting = self.forget(counted, &key).expect("the packet waits");
            // The headers of the first fragment and the payload of all: a packet that would
            // be longer than a packet can be, though no fragment was, is none.
            let head = waiting
                .head
                .as_ref()
                .expect("the first fragment has arrived")
                .len()
                - if v6 { ipv6::HEADER_LEN } else { 0 };
            let total = waiting.total.expect("the last fragment has arrived");
            // The fragments of a packet left with one ECN field, which routers may have
            // marked: a mark on one is a mark on the packet, and fragments that were not all
            // ECN-capable cannot be (RFC 3168, section 5.3), as Linux has it.
            let mixed = waiting.ecn & NOT_ECT != 0 && waiting.ecn != NOT_ECT;
            if head + total > LARGEST || mixed {
                return Outcome::Dropped(DropReason::Reassembly);
            }
            let marked = waiting.ecn & CE != 0;
            return Outcome::Whole(assemble(&key, waiting, marked));
        }
        // Over the limit, the packets that have waited longest make room.
        while self.memory > LIMIT {
            let oldest = self.oldest().expect("what holds memory waits");
            self.forget(counted, &oldest);
            if oldest == key {
                return Outcome::Dropped(DropReason::Reassembly);
            }
        }
        Outcome::Kept
    }

    /// When the first of the packets that wait runs out of time.
    pub fn next_deadline(&mut self) -> Option<Instant> {
        for which in 0..2 {
            while let Some((_, order, key)) = self.deadlines[which].front().copied() {
                if self
                    .waiting
                    .get(&key)
                    .is_some_and(|waiting| waiting.order == order)
                {
                    break;
                }
                self.deadlines[which].pop_front();
            }
        }
        let front =
            |queue: &VecDeque<(Instant, u64, Key)>| queue.front().map(|(deadline, ..)| *deadline);
        match (front(&self.deadlines[0]), front(&self.deadlines[1])) {
            (Some(v4), Some(v6)) => Some(v4.min(v6)),
            (v4, v6) => v4.or(v6),
        }
    }

    /// Gives up the packets whose time is up at `now`. Those whose first fragment arrived
    /// and whose sender may be told are handed to `expired`.
    pub fn expire(&mut self, counted: &Memory, now: Instant, expired: &mut Vec<Expired>) -> usize {
        let mut given_up = 0;
        for which in 0..2 {
            while let Some((deadline, order, key)) = self.deadlines[which].front().copied() {
                if deadline > now {
                    break;
                }
                self.deadlines[which].pop_front();
                if self
                    .waiting
                    .get(&key)
                    .is_none_or(|waiting| waiting.order != order)
                {
                    continue;
                }
                let waiting = self.forget(counted, &key).expect("the packet waits");
                given_up += 1;
                if waiting.answerable && !waiting.quote.is_empty() {
                    expired.push(Expired {
                        src: key.src,
                        dst: key.dst,
                        quote: waiting.quote,
                        arrived: waiting.arrived,
                    });
                }
            }
        }
        given_up
    }
}

/// The whole packet of fragments that have all arrived, with the ECN field marked if
/// `marked` says so.
fn assemble(key: &Key, waiting: Waiting, marked: bool) -> Vec<u8> {
    let mut packet = waiting.head.expect("the first fragment has arrived");
    let head = packet.len();
    let total = waiting.total.expect("the last fragment has arrived");
    packet.reserve(total);
    for piece in &waiting.pieces {
        debug_assert_eq!(
            packet.len() - head,
            piece.start,
            "the pieces follow one another"
        );
        packet.extend_from_slice(&piece.data);
    }
    if key.dst.is_ipv4() {
        // The header of the first fragment, for a packet that is no fragment: its length,
        // no flags and no offset, and the checksum of that.
        packet[2..4].copy_from_slice(&((head + total) as u16).to_be_bytes());
        packet[6..8].copy_from_slice(&[0, 0]);
        if marked {
            packet[1] |= 3;
        }
        packet[10..12].copy_from_slice(&[0, 0]);
        let checksum = Sum::ZERO.bytes(&packet[..head]).checksum();
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    } else {
        // The fragment header is gone: what named it names what it named.
        packet[waiting.named_at] = waiting.next;
        let payload = (head - ipv6::HEADER_LEN + total) as u16;
        packet[4..6].copy_from_slice(&payload.to_be_bytes());
        if marked {
            packet[1] |= 3 << 4;
        }
    }
    packet
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::random::Keys;
    use crate::wire::ipv4;

    fn key(id: u32) -> Key {
        Key {
            src: "10.0.0.2".parse().unwrap(),
            dst: "10.0.0.1".parse().unwrap(),
            protocol: 17,
            id,
        }
    }

    fn header(total: usize, more: bool, offset: usize) -> Vec<u8> {
        let mut header = ipv4::Header::new(
            "10.0.0.2".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            17,
            total - ipv4::HEADER_LEN,
        );
        header.id = 7;
        header.more_fragments = more;
        header.fragment_offset = offset;
        let mut out = vec![0u8; ipv4::HEADER_LEN];
        header.emit(&[], &mut out);
        out
    }

    /// The fragment that carries `payload[range]` of a packet with that payload.
    fn piece<'a>(head: &'a [u8], payload: &'a [u8], range: std::ops::Range<usize>) -> Fragment<'a> {
        Fragment {
            offset: range.start,
            more: range.end < payload.len(),
            head,
            payload: &payload[range],
            named_at: 0,
            next: 0,
            packet: head,
            arrived: (1, 0),
            answerable: true,
        }
    }

    fn fresh() -> (Reassembly, Memory) {
        (
            Reassembly::new(Keys::new([3; 32]).tables),
            Memory::new(1 << 30),
        )
    }

    #[test]
    fn fragments_in_any_order_make_the_packet() {
        let payload: Vec<u8> = (0..3000u32).map(|index| index as u8).collect();
        let head = header(1500, true, 0);
        for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0], [2, 0, 1]] {
            let (mut reassembly, memory) = fresh();
            let ranges = [0..1480, 1480..2960, 2960..3000];
            let now = Instant::from_secs(1);
            for (step, index) in order.into_iter().enumerate() {
                let outcome = reassembly.add(
                    &memory,
                    now,
                    key(7),
                    piece(&head, &payload, ranges[index].clone()),
                );
                if step < 2 {
                    assert_eq!(outcome, Outcome::Kept);
                    assert_eq!(memory.used(), reassembly.memory() as u64);
                    continue;
                }
                let Outcome::Whole(packet) = outcome else {
                    panic!("{outcome:?}")
                };
                let read = ipv4::Header::parse(&packet, true).unwrap();
                assert_eq!(
                    (read.total_len, read.is_fragment(), read.id, read.protocol),
                    (3020, false, 7, 17)
                );
                assert_eq!(&packet[20..], &payload[..]);
            }
            assert_eq!(
                (reassembly.len(), reassembly.memory(), memory.used()),
                (0, 0, 0)
            );
            assert_eq!(reassembly.next_deadline(), None);
        }
    }

    #[test]
    fn fragments_that_overlap_spoil_the_packet_and_a_fragment_that_comes_twice_does_not() {
        let payload = vec![9u8; 3000];
        let head = header(1500, true, 0);
        let (mut reassembly, memory) = fresh();
        let now = Instant::from_secs(1);
        assert_eq!(
            reassembly.add(&memory, now, key(7), piece(&head, &payload, 0..1480)),
            Outcome::Kept
        );
        assert_eq!(
            reassembly.add(&memory, now, key(7), piece(&head, &payload, 0..1480)),
            Outcome::Dropped(DropReason::Reassembly)
        );
        assert!(matches!(
            reassembly.add(&memory, now, key(7), piece(&head, &payload, 1480..3000)),
            Outcome::Whole(_)
        ));
        // Another packet: its second fragment reaches into the first.
        assert_eq!(
            reassembly.add(&memory, now, key(8), piece(&head, &payload, 0..1480)),
            Outcome::Kept
        );
        assert_eq!(
            reassembly.add(&memory, now, key(8), piece(&head, &payload, 1472..2960)),
            Outcome::Dropped(DropReason::Reassembly)
        );
        assert_eq!((reassembly.len(), reassembly.memory()), (1, PER_PACKET));
        // What still comes of it is dropped, though it would have made the packet whole.
        assert_eq!(
            reassembly.add(&memory, now, key(8), piece(&head, &payload, 1480..3000)),
            Outcome::Dropped(DropReason::Reassembly)
        );
        // Its time runs out without a word to its sender.
        let mut expired = Vec::new();
        assert_eq!(
            reassembly.expire(&memory, now + TIMEOUT_V4, &mut expired),
            1
        );
        assert!(expired.is_empty());
        assert_eq!((reassembly.len(), memory.used()), (0, 0));
    }

    #[test]
    fn a_first_fragment_whose_header_makes_the_packet_too_long_spoils_it() {
        // The last fragment, with a header of twenty bytes, ends just within the largest
        // packet; the first one comes later with options in its header that take it beyond.
        let payload = vec![9u8; 65_512];
        let short = header(1500, false, 64_000);
        let mut long = vec![0u8; 60];
        let mut first = ipv4::Header::new(
            "10.0.0.2".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            17,
            1480,
        );
        first.header_len = 60;
        first.total_len = 1540;
        first.more_fragments = true;
        first.emit(&[1; 40], &mut long);
        let (mut reassembly, memory) = fresh();
        let now = Instant::from_secs(1);
        for start in (1480..64_000).step_by(1480) {
            assert_eq!(
                reassembly.add(
                    &memory,
                    now,
                    key(7),
                    piece(&short, &payload, start..(start + 1480).min(64_000))
                ),
                Outcome::Kept
            );
        }
        assert_eq!(
            reassembly.add(
                &memory,
                now,
                key(7),
                piece(&short, &payload, 64_000..65_512)
            ),
            Outcome::Kept
        );
        assert_eq!(
            reassembly.add(&memory, now, key(7), piece(&long, &payload, 0..1480)),
            Outcome::Dropped(DropReason::Reassembly)
        );
        assert_eq!((reassembly.len(), memory.used()), (0, 0));
    }

    #[test]
    fn a_mark_on_a_fragment_marks_the_packet() {
        let payload: Vec<u8> = (0..3000u32).map(|index| index as u8).collect();
        let with = |ecn: u8| {
            let mut head = header(1500, true, 0);
            head[1] = ecn;
            head[10..12].copy_from_slice(&[0, 0]);
            let checksum = Sum::ZERO.bytes(&head).checksum();
            head[10..12].copy_from_slice(&checksum.to_be_bytes());
            head
        };
        let (capable, marked, not_capable) = (with(2), with(3), with(0));
        let (mut reassembly, memory) = fresh();
        let now = Instant::from_secs(1);
        // One of two fragments of an ECN-capable packet was marked on its way.
        assert_eq!(
            reassembly.add(&memory, now, key(1), piece(&capable, &payload, 0..1480)),
            Outcome::Kept
        );
        let Outcome::Whole(packet) =
            reassembly.add(&memory, now, key(1), piece(&marked, &payload, 1480..3000))
        else {
            panic!()
        };
        let read = ipv4::Header::parse(&packet, true).unwrap();
        assert_eq!(read.tos & 3, 3);
        // Fragments of which some are ECN-capable and some are not.
        assert_eq!(
            reassembly.add(&memory, now, key(2), piece(&not_capable, &payload, 0..1480)),
            Outcome::Kept
        );
        assert_eq!(
            reassembly.add(&memory, now, key(2), piece(&marked, &payload, 1480..3000)),
            Outcome::Dropped(DropReason::Reassembly)
        );
        // Fragments that are none of them ECN-capable make a packet that is not.
        assert_eq!(
            reassembly.add(&memory, now, key(3), piece(&not_capable, &payload, 0..1480)),
            Outcome::Kept
        );
        let Outcome::Whole(packet) = reassembly.add(
            &memory,
            now,
            key(3),
            piece(&not_capable, &payload, 1480..3000),
        ) else {
            panic!()
        };
        assert_eq!(packet[1] & 3, 0);
        assert_eq!(memory.used(), 0);
    }

    #[test]
    fn fragments_beyond_the_end_or_the_largest_packet_are_refused() {
        let payload = vec![9u8; 4000];
        let head = header(1500, true, 0);
        let (mut reassembly, memory) = fresh();
        let now = Instant::from_secs(1);
        // The last fragment says where the packet ends; one behind it cannot be.
        let last = Fragment {
            more: false,
            ..piece(&head, &payload, 1480..2000)
        };
        assert_eq!(reassembly.add(&memory, now, key(1), last), Outcome::Kept);
        assert_eq!(
            reassembly.add(&memory, now, key(1), piece(&head, &payload, 2000..3000)),
            Outcome::Dropped(DropReason::Reassembly)
        );
        // A last fragment that ends before one that has arrived.
        assert_eq!(
            reassembly.add(&memory, now, key(2), piece(&head, &payload, 2000..3000)),
            Outcome::Kept
        );
        let early = Fragment {
            more: false,
            ..piece(&head, &payload, 1000..1500)
        };
        assert_eq!(
            reassembly.add(&memory, now, key(2), early),
            Outcome::Dropped(DropReason::Reassembly)
        );
        // A fragment that ends behind the largest packet there is.
        let far = Fragment {
            offset: 65_000,
            ..piece(&head, &payload, 0..1000)
        };
        assert_eq!(
            reassembly.add(&memory, now, key(3), far),
            Outcome::Dropped(DropReason::Reassembly)
        );
        // One without payload.
        assert_eq!(
            reassembly.add(&memory, now, key(4), piece(&head, &payload, 8..8)),
            Outcome::Dropped(DropReason::Reassembly)
        );
    }

    #[test]
    fn a_packet_that_stays_incomplete_is_given_up_and_its_sender_told_if_its_beginning_arrived() {
        let payload = vec![9u8; 3000];
        let head = header(1500, true, 0);
        let (mut reassembly, memory) = fresh();
        let start = Instant::from_secs(1);
        assert_eq!(
            reassembly.add(&memory, start, key(1), piece(&head, &payload, 0..1480)),
            Outcome::Kept
        );
        let later = start + Duration::from_secs(10);
        assert_eq!(
            reassembly.add(&memory, later, key(2), piece(&head, &payload, 1480..2960)),
            Outcome::Kept
        );
        let v6 = Key {
            src: "fd00::2".parse().unwrap(),
            dst: "fd00::1".parse().unwrap(),
            protocol: 0,
            id: 1,
        };
        let head_v6 = vec![0x60u8; 40];
        assert_eq!(
            reassembly.add(&memory, later, v6, piece(&head_v6, &payload, 0..1480)),
            Outcome::Kept
        );
        assert_eq!(reassembly.next_deadline(), Some(start + TIMEOUT_V4));
        let mut expired = Vec::new();
        let just_before = Instant::from_nanos((start + TIMEOUT_V4).as_nanos() - 1);
        assert_eq!(reassembly.expire(&memory, just_before, &mut expired), 0);
        assert_eq!(
            reassembly.expire(&memory, start + TIMEOUT_V4, &mut expired),
            1
        );
        assert_eq!(expired.len(), 1, "the one whose first fragment arrived");
        assert_eq!(
            (expired[0].src, &expired[0].quote[..], expired[0].arrived),
            (key(1).src, &head[..], (1, 0))
        );
        assert_eq!(reassembly.next_deadline(), Some(later + TIMEOUT_V4));
        expired.clear();
        assert_eq!(
            reassembly.expire(&memory, later + TIMEOUT_V4, &mut expired),
            1
        );
        assert!(
            expired.is_empty(),
            "nobody is told of a packet whose beginning never came"
        );
        assert_eq!(reassembly.next_deadline(), Some(later + TIMEOUT_V6));
        assert_eq!(
            reassembly.expire(&memory, later + TIMEOUT_V6, &mut expired),
            1
        );
        assert_eq!((expired.len(), reassembly.len(), memory.used()), (1, 0, 0));
    }

    #[test]
    fn the_packets_that_waited_longest_make_room() {
        let payload = vec![9u8; 60_000];
        let head = header(1500, true, 0);
        let (mut reassembly, memory) = fresh();
        let now = Instant::from_secs(1);
        let each = 59_992 + PER_FRAGMENT + PER_PACKET;
        let fit = LIMIT / each;
        for id in 0..fit as u32 + 5 {
            assert_eq!(
                reassembly.add(&memory, now, key(id), piece(&head, &payload, 8..60_000)),
                Outcome::Kept
            );
            assert!(reassembly.memory() <= LIMIT);
        }
        assert_eq!(reassembly.len(), fit);
        // The first five are gone: a fragment of one of them begins a packet anew.
        assert_eq!(
            reassembly.add(&memory, now, key(0), piece(&head, &payload, 0..8)),
            Outcome::Kept
        );
        assert_eq!(reassembly.len(), fit + 1);
        // One of those that stayed is made whole.
        let Outcome::Whole(packet) = reassembly.add(
            &memory,
            now,
            key(fit as u32 + 4),
            piece(&head, &payload, 0..8),
        ) else {
            panic!()
        };
        assert_eq!(packet.len(), 20 + 60_000);
        assert_eq!(memory.used(), reassembly.memory() as u64);
    }

    proptest! {
        /// However a packet is cut and in whatever order its fragments arrive, with some of
        /// them twice, the packet comes out as it went in, once.
        #[test]
        fn any_cut_in_any_order_gives_the_packet(
            len in 1usize..5000,
            cuts in prop::collection::btree_set(1usize..600, 0..12),
            seed in any::<u64>(),
            again in 0usize..4,
            v6 in any::<bool>(),
        ) {
            let payload: Vec<u8> = (0..len).map(|index| (index * 7) as u8).collect();
            let mut bounds: Vec<usize> = cuts.into_iter().map(|cut| cut * 8).filter(|cut| *cut < len).collect();
            bounds.insert(0, 0);
            bounds.push(len);
            let mut ranges: Vec<std::ops::Range<usize>> = bounds.windows(2).map(|pair| pair[0]..pair[1]).collect();
            // Some of them twice, but never all of them: that would be the packet twice.
            for index in 0..again.min(ranges.len() - 1) {
                ranges.push(ranges[index].clone());
            }
            // A shuffle that the seed decides.
            let mut state = seed | 1;
            for index in (1..ranges.len()).rev() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                ranges.swap(index, (state % (index as u64 + 1)) as usize);
            }
            let (head, key) = if v6 {
                let mut head = vec![0u8; 48];
                ipv6::Header::new("fd00::2".parse().unwrap(), "fd00::1".parse().unwrap(), 60, 8).emit(&mut head);
                head[40] = 44;
                head[41] = 0;
                (head, Key { src: "fd00::2".parse().unwrap(), dst: "fd00::1".parse().unwrap(), protocol: 0, id: 9 })
            } else {
                (header(1500, true, 0), key(9))
            };
            let (mut reassembly, memory) = fresh();
            let mut whole = Vec::new();
            for range in ranges {
                let fragment = Fragment { named_at: 40, next: 17, ..piece(&head, &payload, range) };
                match reassembly.add(&memory, Instant::from_secs(1), key, fragment) {
                    Outcome::Whole(packet) => whole.push(packet),
                    Outcome::Kept | Outcome::Dropped(_) => {}
                }
                prop_assert_eq!(memory.used(), reassembly.memory() as u64);
            }
            prop_assert_eq!(whole.len(), 1);
            let packet = &whole[0];
            prop_assert_eq!(&packet[head.len()..], &payload[..]);
            if v6 {
                let read = ipv6::Header::parse(packet).unwrap();
                prop_assert_eq!((read.payload_len, read.next_header, packet[40]), (8 + len, 60, 17));
            } else {
                let read = ipv4::Header::parse(packet, true).unwrap();
                prop_assert_eq!((read.total_len, read.is_fragment()), (20 + len, false));
            }
        }
    }
}
