//! The receiving half of a connection: the data that waits for the application in order, the
//! data that arrived ahead of a gap, and what the peer is told about both.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use smallvec::SmallVec;

use crate::buffer::{Chunk, Memory, Pool, Pressure};
use crate::stats::DropReason;
use crate::time::Instant;

/// The least a round trip counts as when it is measured on a clock of milliseconds.
const TICK: Duration = Duration::from_millis(1);

/// What the size of the receive buffer follows: how long a round trip takes as the receiver
/// of data sees it, and how much the application takes in one.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tuning {
    /// The round-trip time: smoothed where timestamps measure it, the smallest seen where
    /// the time a window takes to arrive does.
    pub rtt: Option<Duration>,
    /// The timestamp of this end whose echo was measured last.
    echoed: u32,
    /// The longest packet of data the peer has sent.
    largest: u64,
    /// The offset at which the window that is being timed ends, and when it began.
    window_end: u64,
    window_since: Instant,
    /// When the round trip that is being counted began, and how much the application had
    /// taken by then.
    since: Instant,
    taken: u64,
    /// The most the application has taken in a round trip.
    most: u64,
}

/// Payload in pieces, in order.
pub(crate) type Chunks = SmallVec<[Chunk; 1]>;

/// How many bytes pieces hold together.
pub(crate) fn chunks_len(chunks: &[Chunk]) -> u64 {
    chunks.iter().map(|chunk| chunk.len() as u64).sum()
}

fn chunks_charge(chunks: &[Chunk]) -> u64 {
    chunks.iter().map(|chunk| u64::from(chunk.charge)).sum()
}

/// Splits the first `len` bytes off the front of `chunks`.
pub(crate) fn take_front(chunks: &mut Chunks, mut len: u64) -> Chunks {
    let mut front = Chunks::new();
    while len > 0 {
        let first = &mut chunks[0];
        if first.len() as u64 <= len {
            len -= first.len() as u64;
            front.push(chunks.remove(0));
        } else {
            front.push(first.split_to(len as usize));
            len = 0;
        }
    }
    front
}

/// A stretch of data that arrived ahead of a gap.
#[derive(Debug)]
struct Run {
    end: u64,
    chunks: Chunks,
}

/// What became of a segment's data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Taken {
    /// How many bytes `nxt` moved on by, the ones that waited behind the gap included.
    pub advanced: u64,
    /// How many of the segment's bytes are new to the receiver.
    pub new: u64,
    /// Whether some of the segment's bytes had arrived before.
    pub duplicate: bool,
    /// Whether data waits behind a gap now.
    pub out_of_order: bool,
    /// Why the segment's data, or the part of it that was new, was not kept.
    pub dropped: Option<DropReason>,
}

/// The receiving half of a connection. Offsets count the bytes of the peer's stream: zero is
/// its SYN, one its first byte of data.
#[derive(Debug)]
pub(crate) struct Receiver {
    /// The sequence number of the peer's SYN.
    pub irs: u32,
    /// The next offset expected in order.
    pub nxt: u64,
    /// The farthest right edge of a window that the peer was told of, up to which data is
    /// taken. It never moves back.
    pub edge: u64,
    /// How far the window field is shifted.
    pub wscale: u8,
    /// How much memory the two queues may hold.
    pub buffer: u64,
    /// The data that waits for the application.
    queue: VecDeque<Chunk>,
    /// How many bytes wait for the application.
    pub queued: u64,
    /// The memory counted for the bytes that wait for the application.
    pub charged: u64,
    /// The data that arrived ahead of a gap, by where each stretch starts. Stretches neither
    /// touch nor overlap.
    ooo: BTreeMap<u64, Run>,
    /// How many bytes wait behind gaps.
    pub ooo_bytes: u64,
    /// The memory counted for the bytes that wait behind gaps.
    pub ooo_charged: u64,
    /// The stretches behind gaps that the peer is told of, the one that changed last first.
    sacks: SmallVec<[(u64, u64); 4]>,
    /// A stretch that arrived twice, to be reported once (RFC 2883).
    pub dsack: Option<(u64, u64)>,
    /// Where the peer's FIN lies, once it has arrived, in order or not.
    pub fin: Option<u64>,
    /// How many bytes the application has taken.
    pub taken: u64,
    /// How much of the memory counted for received data is payload, in 1/1024.
    pub ratio: u64,
    /// What a connection may hold whatever the rest of the stack holds.
    pub reserve: u64,
    /// What the size of the buffer follows.
    pub tuning: Tuning,
}

impl Receiver {
    /// A receiver for a stream whose SYN had the sequence number `irs`.
    pub fn new(irs: u32, buffer: u64, wscale: u8, reserve: u64) -> Receiver {
        Receiver {
            irs,
            nxt: 1,
            edge: 1,
            wscale,
            buffer,
            queue: VecDeque::new(),
            queued: 0,
            charged: 0,
            ooo: BTreeMap::new(),
            ooo_bytes: 0,
            ooo_charged: 0,
            sacks: SmallVec::new(),
            dsack: None,
            fin: None,
            taken: 0,
            ratio: 512,
            reserve,
            tuning: Tuning {
                rtt: None,
                echoed: 0,
                largest: 0,
                window_end: 0,
                window_since: Instant::ZERO,
                since: Instant::ZERO,
                taken: 0,
                most: 0,
            },
        }
    }

    /// Measures the round trip as data arrives in order at `now`, in packets of `packet`
    /// bytes. `echo` is the timestamp of this end that the segment echoes and how long ago
    /// that was sent; it counts on packets as long as the peer's packets get, which are
    /// sent without waiting for more data. Without timestamps a round trip is what a window
    /// of data takes to arrive.
    pub fn measure(
        &mut self,
        now: Instant,
        packet: u64,
        timestamps: bool,
        echo: Option<(u32, Duration)>,
    ) {
        let tuning = &mut self.tuning;
        tuning.largest = tuning.largest.max(packet);
        if timestamps {
            if let Some((echoed, took)) = echo
                && echoed != tuning.echoed
                && packet >= tuning.largest
            {
                tuning.echoed = echoed;
                let took = took.max(TICK);
                tuning.rtt = Some(tuning.rtt.map_or(took, |rtt| (rtt * 7 + took) / 8));
            }
        } else if self.nxt >= tuning.window_end {
            if tuning.window_end != 0 {
                let took = now.since(tuning.window_since).max(TICK);
                tuning.rtt = Some(tuning.rtt.map_or(took, |rtt| rtt.min(took)));
            }
            tuning.window_end = self.nxt + self.edge.saturating_sub(self.nxt).max(1);
            tuning.window_since = now;
        }
    }

    /// Sizes the buffer when the application reads at `now`, before it takes anything: once
    /// a round trip is over and the application took more in it than in any before, the
    /// buffer is made to hold twice that and sixteen packets of `mss` bytes, and more by
    /// twice the share that the amount has grown by, so that a sender that doubles its rate
    /// every round trip is not held back by the window; no more than `most`. `rtt` is the
    /// round-trip time of the sending half, for a connection whose receiving half has
    /// measured none. With `grow` unset the buffer stays as it is: the stack is short of
    /// memory.
    pub fn tune(&mut self, now: Instant, rtt: Option<Duration>, mss: u64, most: u64, grow: bool) {
        let Some(rtt) = self.tuning.rtt.or(rtt) else {
            return;
        };
        let tuning = &mut self.tuning;
        if now.since(tuning.since) < rtt {
            return;
        }
        let taken = self.taken.saturating_sub(tuning.taken);
        if taken > tuning.most {
            if grow {
                let mut window = u128::from(taken) * 2 + 16 * u128::from(mss);
                if tuning.most > 0 {
                    window +=
                        2 * window * u128::from(taken - tuning.most) / u128::from(tuning.most);
                }
                // The payload, in the memory that payload has been arriving in.
                let wanted = (window * 1024 / u128::from(self.ratio)).min(u128::from(most)) as u64;
                self.buffer = self.buffer.max(wanted);
            }
            tuning.most = taken;
        }
        tuning.since = now;
        tuning.taken = self.taken;
    }

    /// How many bytes of payload the receiver could take now: the memory that is left of its
    /// buffer, as payload.
    pub fn window(&self) -> u64 {
        self.buffer.saturating_sub(self.charged + self.ooo_charged) * self.ratio / 1024
    }

    /// By how much the window has to be able to open before the peer is told of a larger one:
    /// a segment of `mss` bytes, or half of what the buffer holds when it is empty, whichever
    /// is less (RFC 9293, section 3.8.6.2.2).
    pub fn step(&self, mss: u64) -> u64 {
        mss.min(self.buffer * self.ratio / 1024 / 2).max(1)
    }

    /// How far the peer may send: the edge it was told of, or what the buffer takes now if
    /// that is more.
    pub fn limit(&self) -> u64 {
        self.edge.max(self.nxt + self.window())
    }

    /// Whether data waits behind a gap.
    pub fn has_gap(&self) -> bool {
        !self.ooo.is_empty()
    }

    fn release_ooo(&mut self, memory: &Memory, run: Run) {
        let (bytes, charge) = (chunks_len(&run.chunks), chunks_charge(&run.chunks));
        self.ooo_bytes -= bytes;
        self.ooo_charged -= charge;
        memory.release(charge);
    }

    /// Drops the data behind gaps with the highest offsets until `needed` bytes of memory are
    /// free in the buffer or nothing waits behind a gap any more.
    fn prune(&mut self, memory: &Memory, needed: u64) {
        while self.charged + self.ooo_charged + needed > self.buffer {
            let Some((start, run)) = self.ooo.pop_last() else {
                break;
            };
            self.sacks.retain(|(left, _)| *left != start);
            self.release_ooo(memory, run);
        }
    }

    /// Drops all the data behind gaps, as a stack under memory pressure may (RFC 2018,
    /// section 8).
    pub fn renege(&mut self, memory: &Memory) {
        while let Some((_, run)) = self.ooo.pop_last() {
            self.release_ooo(memory, run);
        }
        self.sacks.clear();
    }

    /// Notes that the stretch that starts at `start` changed last.
    fn touch(&mut self, start: u64, end: u64) {
        self.sacks
            .retain(|(left, right)| *right < start || *left > end);
        if self.sacks.len() == self.sacks.inline_size() {
            self.sacks.pop();
        }
        self.sacks.insert(0, (start, end));
    }

    /// Notes a stretch that arrived twice. The first one of a segment is the one reported.
    fn duplicate(&mut self, start: u64, end: u64) {
        if self.dsack.is_none() && start < end {
            self.dsack = Some((start, end));
        }
    }

    /// Makes room for a segment that the buffer cannot take as things are: every piece that
    /// keeps much more memory than it holds payload, in the queues and in the segment itself,
    /// is copied into memory of its own size and lets go of what it kept.
    ///
    /// The window the peer was told of is the memory that was free then, taken as payload. A
    /// peer that stays within it sends no more payload than the buffer has memory for; this
    /// makes the payload fit, whatever memory it arrived in. It is the one place where
    /// payload is copied while the lock of the connection's shard is held.
    pub fn make_room(&mut self, memory: &Memory, pool: &Pool, chunks: &mut Chunks) {
        // First the pieces that keep a quarter more than they hold, then every piece that
        // keeps more than it holds at all: copied, a piece is counted at its own size.
        for wasteful in [5, 4] {
            if self.charged + self.ooo_charged + chunks_charge(chunks) <= self.buffer {
                return;
            }
            self.compact(memory, pool, chunks, wasteful);
        }
    }

    /// Copies every piece whose memory is more than `quarters` quarters of its payload.
    fn compact(&mut self, memory: &Memory, pool: &Pool, chunks: &mut Chunks, quarters: u64) {
        // Returns how much less memory is counted for the pieces afterwards.
        let compact =
            |pieces: &mut dyn Iterator<Item = Chunk>, out: &mut dyn FnMut(Chunk)| -> u64 {
                let mut saved = 0;
                for chunk in pieces {
                    if u64::from(chunk.charge) > chunk.len() as u64 * quarters / 4 {
                        let mut counted = 0;
                        for copy in pool.copy(&chunk.bytes) {
                            counted += u64::from(copy.charge);
                            out(copy);
                        }
                        saved += u64::from(chunk.charge) - counted;
                    } else {
                        out(chunk);
                    }
                }
                saved
            };
        let mut queue = VecDeque::with_capacity(self.queue.len());
        let saved = compact(&mut self.queue.drain(..), &mut |chunk| {
            queue.push_back(chunk)
        });
        self.queue = queue;
        self.charged -= saved;
        memory.release(saved);
        for run in self.ooo.values_mut() {
            let mut pieces = Chunks::new();
            let saved = compact(&mut run.chunks.drain(..), &mut |chunk| pieces.push(chunk));
            run.chunks = pieces;
            self.ooo_charged -= saved;
            memory.release(saved);
        }
        if self.charged + self.ooo_charged + chunks_charge(chunks) > self.buffer {
            let mut pieces = Chunks::new();
            compact(&mut chunks.drain(..), &mut |chunk| pieces.push(chunk));
            *chunks = pieces;
        }
    }

    /// Takes the data of a segment that starts at offset `start`.
    pub fn insert(&mut self, memory: &Memory, start: i64, mut chunks: Chunks) -> Taken {
        let len = chunks_len(&chunks);
        let mut taken = Taken::default();
        let end = start + len as i64;
        if len == 0 {
            return taken;
        }
        if end <= self.nxt as i64 {
            // All of it has been received before.
            self.duplicate(start.max(0) as u64, end.max(0) as u64);
            taken.duplicate = true;
            taken.out_of_order = self.has_gap();
            return taken;
        }
        let (mut start, end) = (start, end as u64);
        if start < self.nxt as i64 {
            self.duplicate(start.max(0) as u64, self.nxt);
            taken.duplicate = true;
            take_front(&mut chunks, (self.nxt as i64 - start) as u64);
            start = self.nxt as i64;
        }
        let start = start as u64;
        // Nothing comes after the peer's FIN.
        let limit = self.fin.map_or(self.limit(), |fin| self.limit().min(fin));
        if start >= limit {
            taken.dropped = Some(DropReason::OutOfWindow);
            taken.out_of_order = self.has_gap();
            return taken;
        }
        let end = if end > limit {
            chunks = take_front(&mut chunks, limit - start);
            limit
        } else {
            end
        };
        // Memory: first what waits behind gaps at the highest offsets goes, then the segment.
        let charge = chunks_charge(&chunks);
        if self.charged + self.ooo_charged + charge > self.buffer {
            self.prune(memory, charge);
        }
        if memory.pressure() != Pressure::Low {
            // The stack is short of memory. The connection makes room for the segment out of
            // what it holds behind gaps beyond it, the farthest first; a segment that is
            // the farthest itself and lies behind a gap is the one to go.
            let mut freed = 0;
            while freed < charge {
                let Some(entry) = self.ooo.last_entry().filter(|entry| *entry.key() >= end) else {
                    break;
                };
                let (run_start, run) = entry.remove_entry();
                self.sacks.retain(|(left, _)| *left != run_start);
                freed += chunks_charge(&run.chunks);
                self.release_ooo(memory, run);
            }
            if start > self.nxt
                && freed < charge
                && self.charged + self.ooo_charged + charge > self.reserve
            {
                taken.dropped = Some(DropReason::MemoryLimit);
                taken.out_of_order = self.has_gap();
                return taken;
            }
        }
        // The window the peer was told of is an estimate of how much payload the memory that
        // is left will hold. A segment that arrives while memory is left is taken even if it
        // turns out to need a little more: only a buffer that is full already turns data away.
        let held = self.charged + self.ooo_charged;
        let over_buffer = held >= self.buffer && held + charge > self.reserve;
        let over_limit = memory.would_exceed(charge)
            || (memory.pressure() == Pressure::Full && held + charge > self.reserve);
        if over_buffer || over_limit {
            taken.dropped = Some(if over_buffer {
                DropReason::ReceiveBuffer
            } else {
                DropReason::MemoryLimit
            });
            taken.out_of_order = self.has_gap();
            return taken;
        }
        let before = self.nxt;
        if start == self.nxt
            && self
                .ooo
                .first_key_value()
                .is_none_or(|(first, _)| *first >= end)
        {
            // The common case: in order, and nothing that waits is touched.
            taken.new = end - start;
            self.accept(memory, chunks);
        } else {
            taken.new = self.insert_ahead(memory, start, end, chunks);
            taken.duplicate |= taken.new < end - start;
        }
        self.pull();
        taken.advanced = self.nxt - before;
        taken.out_of_order = self.has_gap();
        taken
    }

    /// Appends data that is next in order to what waits for the application.
    fn accept(&mut self, memory: &Memory, chunks: Chunks) {
        for chunk in chunks {
            let (len, charge) = (chunk.len() as u64, u64::from(chunk.charge));
            memory.charge(charge);
            self.nxt += len;
            self.queued += len;
            self.charged += charge;
            // The share of payload in what is counted, smoothed with a weight of one eighth.
            // It never reaches zero: a window of nothing would stay shut whatever the buffer
            // holds.
            if let Some(share) = (len * 1024).checked_div(charge) {
                self.ratio = ((self.ratio * 7 + share.min(1024)) / 8).max(1);
            }
            self.queue.push_back(chunk);
        }
    }

    /// Keeps the parts of `[start, end)` that are not there yet among the data behind gaps,
    /// and returns how many bytes that were.
    fn insert_ahead(&mut self, memory: &Memory, start: u64, end: u64, mut chunks: Chunks) -> u64 {
        let mut new = 0;
        let mut at = start;
        // The stretch that starts at or before `start` may cover its beginning.
        let mut cursor = self
            .ooo
            .range(..=start)
            .next_back()
            .map(|(first, run)| (*first, run.end))
            .filter(|(_, run_end)| *run_end > start);
        if cursor.is_none() {
            cursor = self
                .ooo
                .range(start..)
                .next()
                .map(|(first, run)| (*first, run.end))
                .filter(|(first, _)| *first < end);
        }
        let mut pieces: SmallVec<[(u64, Chunks); 2]> = SmallVec::new();
        while at < end {
            match cursor {
                Some((run_start, run_end)) if run_start <= at => {
                    // Covered by a stretch that is there: this part arrived twice.
                    let covered = run_end.min(end);
                    self.duplicate(at, covered);
                    take_front(&mut chunks, covered - at);
                    at = covered;
                    cursor = self
                        .ooo
                        .range(run_end..)
                        .next()
                        .map(|(first, run)| (*first, run.end))
                        .filter(|(first, _)| *first < end);
                }
                Some((run_start, _)) => {
                    pieces.push((at, take_front(&mut chunks, run_start - at)));
                    at = run_start;
                }
                None => {
                    pieces.push((at, std::mem::take(&mut chunks)));
                    at = end;
                }
            }
        }
        for (piece_start, piece) in pieces {
            let (len, charge) = (chunks_len(&piece), chunks_charge(&piece));
            new += len;
            memory.charge(charge);
            self.ooo_bytes += len;
            self.ooo_charged += charge;
            self.ooo.insert(
                piece_start,
                Run {
                    end: piece_start + len,
                    chunks: piece,
                },
            );
        }
        if new > 0 {
            let (left, right) = self.join(start, end);
            if left > self.nxt {
                self.touch(left, right);
            }
        }
        new
    }

    /// Joins the stretches that touch within or next to `[start, end)` into one, and returns
    /// that one's bounds.
    fn join(&mut self, start: u64, end: u64) -> (u64, u64) {
        let before = self
            .ooo
            .range(..start)
            .next_back()
            .filter(|(_, run)| run.end >= start)
            .map(|(first, _)| *first);
        let first = before.unwrap_or_else(|| {
            *self
                .ooo
                .range(start..end)
                .next()
                .expect("a stretch was just put in")
                .0
        });
        loop {
            let run_end = self.ooo[&first].end;
            let Some(next) = self.ooo.remove(&run_end) else {
                return (first, run_end);
            };
            self.sacks.retain(|(left, _)| *left != run_end);
            let run = self.ooo.get_mut(&first).expect("the stretch is there");
            run.end = next.end;
            run.chunks.extend(next.chunks);
        }
    }

    /// Moves the stretch that the data in order has reached from behind its gap to what waits
    /// for the application.
    fn pull(&mut self) {
        while let Some(entry) = self.ooo.first_entry() {
            if *entry.key() > self.nxt {
                break;
            }
            let (start, mut run) = entry.remove_entry();
            self.sacks.retain(|(left, _)| *left != start);
            let (bytes, charge) = (chunks_len(&run.chunks), chunks_charge(&run.chunks));
            self.ooo_bytes -= bytes;
            self.ooo_charged -= charge;
            if run.end <= self.nxt {
                continue;
            }
            // What the data in order has overtaken is not needed twice.
            take_front(&mut run.chunks, self.nxt - start);
            for chunk in run.chunks {
                let len = chunk.len() as u64;
                self.nxt += len;
                self.queued += len;
                self.charged += u64::from(chunk.charge);
                self.queue.push_back(chunk);
            }
        }
        self.sacks.retain(|(_, right)| *right > self.nxt);
    }

    /// Hands the application the next piece of data.
    pub fn read(&mut self, memory: &Memory) -> Option<Chunk> {
        let chunk = self.queue.pop_front()?;
        let (len, charge) = (chunk.len() as u64, u64::from(chunk.charge));
        self.queued -= len;
        self.charged -= charge;
        self.taken += len;
        memory.release(charge);
        Some(chunk)
    }

    /// Puts back the part of a piece that the application did not take.
    pub fn unread(&mut self, memory: &Memory, chunk: Chunk) {
        let (len, charge) = (chunk.len() as u64, u64::from(chunk.charge));
        self.queued += len;
        self.charged += charge;
        self.taken -= len;
        memory.charge(charge);
        self.queue.push_front(chunk);
    }

    /// Drops everything that waits, in order or behind gaps.
    pub fn clear(&mut self, memory: &Memory) {
        memory.release(self.charged);
        self.queue.clear();
        self.queued = 0;
        self.charged = 0;
        self.renege(memory);
    }

    /// The stretches the next acknowledgment reports, at most `max` of them: a stretch that
    /// arrived twice first, then those behind gaps, the one that changed last first
    /// (RFC 2018, section 4; RFC 2883, section 4).
    pub fn sack_blocks(&self, max: usize) -> SmallVec<[(u64, u64); 4]> {
        let mut blocks: SmallVec<[(u64, u64); 4]> = SmallVec::new();
        if let Some(dsack) = self.dsack {
            blocks.push(dsack);
            // A duplicate inside a stretch behind a gap is followed by that stretch.
            if let Some(holder) = self
                .sacks
                .iter()
                .find(|(left, right)| *left <= dsack.0 && dsack.1 <= *right)
            {
                blocks.push(*holder);
            }
        }
        for block in &self.sacks {
            if blocks.len() >= max {
                break;
            }
            if !blocks[usize::from(self.dsack.is_some())..].contains(block) {
                blocks.push(*block);
            }
        }
        blocks.truncate(max);
        blocks
    }

    /// The stretches that wait behind gaps, in order.
    #[cfg(test)]
    fn runs(&self) -> Vec<(u64, u64)> {
        self.ooo
            .iter()
            .map(|(start, run)| (*start, run.end))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use proptest::prelude::*;

    use super::*;

    fn chunk(bytes: &[u8]) -> Chunks {
        Chunks::from_iter([Chunk::plain(Bytes::copy_from_slice(bytes))])
    }

    fn receiver() -> (Receiver, Memory) {
        (Receiver::new(1000, 1 << 20, 7, 4096), Memory::new(1 << 30))
    }

    fn read_all(receiver: &mut Receiver, memory: &Memory) -> Vec<u8> {
        let mut data = Vec::new();
        while let Some(chunk) = receiver.read(memory) {
            data.extend_from_slice(&chunk.bytes);
        }
        data
    }

    #[test]
    fn data_in_order_waits_for_the_application() {
        let (mut receiver, memory) = receiver();
        let taken = receiver.insert(&memory, 1, chunk(b"hello "));
        assert_eq!(
            taken,
            Taken {
                advanced: 6,
                new: 6,
                ..Taken::default()
            }
        );
        receiver.insert(&memory, 7, chunk(b"world"));
        assert_eq!((receiver.nxt, receiver.queued, memory.used()), (12, 11, 11));
        assert_eq!(read_all(&mut receiver, &memory), b"hello world");
        assert_eq!((receiver.queued, receiver.taken, memory.used()), (0, 11, 0));
        assert!(receiver.sack_blocks(4).is_empty());
    }

    #[test]
    fn data_behind_a_gap_waits_for_the_gap_to_close() {
        let (mut receiver, memory) = receiver();
        let taken = receiver.insert(&memory, 11, chunk(b"cccc"));
        assert_eq!(
            taken,
            Taken {
                new: 4,
                out_of_order: true,
                ..Taken::default()
            }
        );
        receiver.insert(&memory, 21, chunk(b"eeee"));
        assert_eq!(
            &receiver.sack_blocks(4)[..],
            &[(21, 25), (11, 15)],
            "the stretch that changed last comes first"
        );
        receiver.insert(&memory, 15, chunk(b"dd"));
        assert_eq!(&receiver.sack_blocks(4)[..], &[(11, 17), (21, 25)]);
        assert_eq!(
            (receiver.nxt, receiver.ooo_bytes, receiver.runs()),
            (1, 10, vec![(11, 17), (21, 25)])
        );
        let taken = receiver.insert(&memory, 1, chunk(b"aaaaabbbbb"));
        assert_eq!(
            taken,
            Taken {
                advanced: 16,
                new: 10,
                out_of_order: true,
                ..Taken::default()
            }
        );
        assert_eq!(&receiver.sack_blocks(4)[..], &[(21, 25)]);
        let taken = receiver.insert(&memory, 17, chunk(b"xxxx"));
        assert_eq!(
            taken,
            Taken {
                advanced: 8,
                new: 4,
                ..Taken::default()
            }
        );
        assert_eq!(
            read_all(&mut receiver, &memory),
            b"aaaaabbbbbccccddxxxxeeee"
        );
        assert_eq!(
            (receiver.ooo_bytes, receiver.ooo_charged, memory.used()),
            (0, 0, 0)
        );
    }

    #[test]
    fn data_that_arrives_twice_is_reported_once() {
        let (mut receiver, memory) = receiver();
        receiver.insert(&memory, 1, chunk(b"0123456789"));
        // All of it before what is expected.
        let taken = receiver.insert(&memory, 3, chunk(b"2345"));
        assert_eq!(
            taken,
            Taken {
                duplicate: true,
                ..Taken::default()
            }
        );
        assert_eq!(&receiver.sack_blocks(4)[..], &[(3, 7)]);
        receiver.dsack = None;
        // Part of it before what is expected.
        let taken = receiver.insert(&memory, 9, chunk(b"89ab"));
        assert_eq!(
            taken,
            Taken {
                advanced: 2,
                new: 2,
                duplicate: true,
                ..Taken::default()
            }
        );
        assert_eq!(&receiver.sack_blocks(4)[..], &[(9, 11)]);
        receiver.dsack = None;
        // A duplicate of data behind a gap is reported with the stretch it lies in.
        receiver.insert(&memory, 21, chunk(b"klmnop"));
        let taken = receiver.insert(&memory, 23, chunk(b"mn"));
        assert_eq!(
            taken,
            Taken {
                duplicate: true,
                out_of_order: true,
                ..Taken::default()
            }
        );
        assert_eq!(&receiver.sack_blocks(4)[..], &[(23, 25), (21, 27)]);
        receiver.dsack = None;
        // New data on both sides of data that is there.
        let taken = receiver.insert(&memory, 19, chunk(b"ijKLMNOPqr"));
        assert_eq!(
            taken,
            Taken {
                new: 4,
                duplicate: true,
                out_of_order: true,
                ..Taken::default()
            }
        );
        assert_eq!(&receiver.sack_blocks(4)[..], &[(21, 27), (19, 29)]);
        receiver.insert(&memory, 13, chunk(b"cdefgh"));
        assert_eq!(
            read_all(&mut receiver, &memory),
            b"0123456789abcdefghijklmnopqr",
            "what came first is kept"
        );
    }

    #[test]
    fn data_beyond_the_window_is_left_out() {
        let (mut receiver, memory) = (Receiver::new(0, 1024, 0, 256), Memory::new(1 << 30));
        // Half of what is counted is taken as payload at first: a window of 512 bytes.
        assert_eq!((receiver.window(), receiver.limit()), (512, 513));
        let taken = receiver.insert(&memory, 513, chunk(b"x"));
        assert_eq!(taken.dropped, Some(DropReason::OutOfWindow));
        let taken = receiver.insert(&memory, 510, chunk(b"abcdef"));
        assert_eq!(
            (taken.new, receiver.runs()),
            (3, vec![(510, 513)]),
            "what reaches beyond the window is cut off"
        );
        receiver.edge = 600;
        assert_eq!(
            receiver.limit(),
            600,
            "what the peer was told of still holds"
        );
    }

    #[test]
    fn a_full_buffer_gives_up_what_waits_behind_gaps_first() {
        let memory = Memory::new(1 << 30);
        let mut receiver = Receiver::new(0, 3000, 0, 0);
        receiver.edge = 100_000;
        let block = |byte: u8| Chunks::from_iter([Chunk::plain(Bytes::from(vec![byte; 1000]))]);
        receiver.insert(&memory, 5001, block(5));
        receiver.insert(&memory, 3001, block(3));
        receiver.insert(&memory, 7001, block(7));
        assert_eq!((receiver.ooo_charged, receiver.runs().len()), (3000, 3));
        // In order data needs the memory: the stretch at the highest offset goes.
        let taken = receiver.insert(&memory, 1, block(1));
        assert_eq!((taken.new, taken.dropped), (1000, None));
        assert_eq!(receiver.runs(), [(3001, 4001), (5001, 6001)]);
        assert_eq!(&receiver.sack_blocks(4)[..], &[(3001, 4001), (5001, 6001)]);
        receiver.insert(&memory, 1001, block(2));
        receiver.insert(&memory, 2001, block(2));
        assert_eq!(
            (receiver.charged, receiver.ooo_charged, receiver.nxt),
            (3000, 0, 3001)
        );
        // Nothing is left to give up: the segment is dropped.
        let taken = receiver.insert(&memory, 3001, block(4));
        assert_eq!(
            (taken.new, taken.dropped),
            (0, Some(DropReason::ReceiveBuffer))
        );
        assert_eq!(memory.used(), 3000);
        receiver.clear(&memory);
        assert_eq!(
            (memory.used(), receiver.queued, receiver.charged),
            (0, 0, 0)
        );
    }

    #[test]
    fn payload_in_wasteful_memory_is_copied_when_the_buffer_runs_out() {
        let (memory, pool) = (Memory::new(1 << 30), Pool::new());
        let mut receiver = Receiver::new(0, 70_000, 0, 0);
        receiver.edge = 1 << 20;
        // A frame of 3000 bytes that keeps 64 KiB, as a device hands them over.
        let frame = |byte: u8| {
            Chunks::from_iter([Chunk {
                bytes: Bytes::from(vec![byte; 3000]),
                charge: 65_664,
            }])
        };
        receiver.insert(&memory, 1, frame(1));
        // One behind a gap.
        receiver.insert(&memory, 9001, frame(4));
        assert_eq!((receiver.charged, receiver.ooo_charged), (65_664, 65_664));
        // The buffer is over its size: the next frame makes everything that is there shrink
        // to what it holds, and as that is not enough, is copied itself.
        let mut next = frame(2);
        receiver.make_room(&memory, &pool, &mut next);
        assert_eq!(
            (receiver.charged, receiver.ooo_charged, chunks_charge(&next)),
            (3000, 3000, 3000)
        );
        assert_eq!(receiver.insert(&memory, 3001, next).dropped, None);
        // What is there is compact already: the one after that is copied alone.
        let mut next = frame(3);
        receiver.make_room(&memory, &pool, &mut next);
        assert_eq!((receiver.charged, chunks_charge(&next)), (6000, 3000));
        assert_eq!(
            receiver.insert(&memory, 6001, next).advanced,
            6000,
            "the gap is closed"
        );
        assert_eq!(
            (receiver.charged, receiver.ooo_charged, memory.used()),
            (12_000, 0, 12_000)
        );
        let data = read_all(&mut receiver, &memory);
        assert_eq!(data.len(), 12_000);
        assert!(
            data.chunks(3000)
                .enumerate()
                .all(|(index, piece)| piece.iter().all(|byte| *byte == index as u8 + 1))
        );
        // With room to spare nothing is touched.
        let mut next = frame(5);
        receiver.make_room(&memory, &pool, &mut next);
        assert_eq!(next[0].charge, 65_664);
    }

    #[test]
    fn payload_that_nearly_fills_its_memory_is_copied_last() {
        let (memory, pool) = (Memory::new(1 << 30), Pool::new());
        let mut receiver = Receiver::new(0, 121_000, 0, 0);
        receiver.edge = 1 << 20;
        // Segments of 60,000 bytes that keep 65,664 each: two of them are 120,000 bytes of
        // payload, which the buffer has room for, in 131,328 bytes of memory.
        let segment = |byte: u8| {
            Chunks::from_iter([Chunk {
                bytes: Bytes::from(vec![byte; 60_000]),
                charge: 65_664,
            }])
        };
        receiver.insert(&memory, 1, segment(1));
        let mut next = segment(2);
        receiver.make_room(&memory, &pool, &mut next);
        assert_eq!((receiver.charged, chunks_charge(&next)), (60_000, 60_000));
        assert_eq!(receiver.insert(&memory, 60_001, next).dropped, None);
        assert_eq!((receiver.charged, memory.used()), (120_000, 120_000));
        let data = read_all(&mut receiver, &memory);
        assert!(
            data[..60_000].iter().all(|byte| *byte == 1)
                && data[60_000..].iter().all(|byte| *byte == 2)
        );
    }

    #[test]
    fn the_stack_at_its_limit_leaves_a_connection_its_reserve() {
        let memory = Memory::new(10_000);
        memory.charge(10_000);
        let mut receiver = Receiver::new(0, 1 << 20, 0, 2000);
        let block = || Chunks::from_iter([Chunk::plain(Bytes::from(vec![0u8; 1500]))]);
        assert_eq!(receiver.insert(&memory, 1, block()).dropped, None);
        assert_eq!(
            receiver.insert(&memory, 1501, block()).dropped,
            Some(DropReason::MemoryLimit)
        );
        memory.release(10_000);
        assert_eq!(receiver.insert(&memory, 1501, block()).dropped, None);
    }

    #[test]
    fn the_share_of_payload_follows_what_arrives() {
        let (mut receiver, memory) = receiver();
        let before = receiver.window();
        // Payload that fills a tenth of what is counted for it.
        for index in 0..64 {
            receiver.insert(
                &memory,
                1 + index * 100,
                Chunks::from_iter([Chunk {
                    bytes: Bytes::from(vec![0u8; 100]),
                    charge: 1000,
                }]),
            );
        }
        assert!(receiver.ratio < 120, "{}", receiver.ratio);
        assert!(receiver.window() < before / 4);
        assert_eq!(receiver.charged, 64_000);
    }

    #[test]
    fn a_piece_that_was_not_taken_goes_back_to_the_front() {
        let (mut receiver, memory) = receiver();
        receiver.insert(&memory, 1, chunk(b"abcdef"));
        receiver.insert(&memory, 7, chunk(b"ghi"));
        let mut first = receiver.read(&memory).unwrap();
        let head = first.split_to(2);
        assert_eq!(&head.bytes[..], b"ab");
        receiver.unread(&memory, first);
        assert_eq!((receiver.queued, receiver.taken), (7, 2));
        assert_eq!(read_all(&mut receiver, &memory), b"cdefghi");
    }

    proptest! {
        /// Segments in any order, overlapping in any way, give the application the stream as
        /// it was sent, and the receiver reports exactly the stretches that wait behind gaps.
        #[test]
        fn any_order_of_segments_gives_the_stream(
            segments in prop::collection::vec((0usize..600, 1usize..80), 1..60),
            closing in any::<bool>(),
        ) {
            let stream: Vec<u8> = (0..700usize).map(|index| (index * 7 + index / 256) as u8).collect();
            let memory = Memory::new(1 << 30);
            let mut receiver = Receiver::new(77, 1 << 20, 0, 0);
            receiver.edge = 701;
            let mut have = vec![false; 700];
            let mut expected_new_total = 0u64;
            let mut all = segments;
            if closing {
                // Fill every gap at the end so the whole stream comes through.
                all.extend((0..700).step_by(50).map(|at| (at, 50)));
            }
            for (at, len) in all {
                let end = (at + len).min(700);
                let fresh = have[at..end].iter().filter(|there| !**there).count() as u64;
                let nxt_before = receiver.nxt;
                receiver.dsack = None;
                let taken = receiver.insert(&memory, at as i64 + 1, chunk(&stream[at..end]));
                have[at..end].fill(true);
                prop_assert_eq!(taken.dropped, None);
                prop_assert_eq!(taken.new, fresh);
                prop_assert_eq!(taken.duplicate, fresh < (end - at) as u64);
                prop_assert_eq!(receiver.dsack.is_some(), taken.duplicate);
                expected_new_total += fresh;
                let in_order = have.iter().take_while(|there| **there).count() as u64;
                prop_assert_eq!(receiver.nxt, in_order + 1);
                prop_assert_eq!(taken.advanced, receiver.nxt - nxt_before);
                // The stretches behind gaps are those of the plain record.
                let mut runs = Vec::new();
                let mut index = in_order as usize;
                while index < 700 {
                    if have[index] {
                        let start = index;
                        while index < 700 && have[index] {
                            index += 1;
                        }
                        runs.push((start as u64 + 1, index as u64 + 1));
                    } else {
                        index += 1;
                    }
                }
                prop_assert_eq!(receiver.runs(), runs.clone());
                prop_assert_eq!(taken.out_of_order, !runs.is_empty());
                prop_assert_eq!(receiver.queued + receiver.ooo_bytes, expected_new_total - receiver.taken);
                prop_assert_eq!(memory.used(), receiver.charged + receiver.ooo_charged);
                let blocks = receiver.sack_blocks(4);
                let reported = &blocks[usize::from(receiver.dsack.is_some())..];
                for block in reported {
                    prop_assert!(runs.contains(block), "{:?} is no stretch of {:?}", block, runs);
                }
                if fresh > 0 && at as u64 >= in_order && !runs.is_empty() {
                    let holder = runs.iter().find(|(left, right)| *left <= at as u64 + 1 && at as u64 + 1 < *right);
                    if let Some(holder) = holder
                        && receiver.dsack.is_none()
                    {
                        prop_assert_eq!(Some(&blocks[0]), Some(holder), "the stretch that changed last comes first");
                    }
                }
            }
            let in_order = have.iter().take_while(|there| **there).count();
            prop_assert_eq!(read_all(&mut receiver, &memory), &stream[..in_order]);
            if closing {
                prop_assert_eq!(in_order, 700);
                prop_assert_eq!(memory.used(), 0);
            }
        }
    }
}
