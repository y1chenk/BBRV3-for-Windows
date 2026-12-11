//! The sending half of a connection: the data the application has written and the peer has
//! not acknowledged, and the record of what was sent when and what has become of it.

use std::collections::{BTreeSet, VecDeque};
use std::time::Duration;

use bytes::Bytes;
use smallvec::SmallVec;

use super::seq::before;
use crate::buffer::{Chunk, Memory};
use crate::time::Instant;

/// The data of a connection from the first byte the peer has not acknowledged to the last
/// byte the application has written. Offsets count the bytes of the stream: one is the first
/// byte of data.
#[derive(Debug)]
pub(crate) struct SendQueue {
    chunks: VecDeque<Chunk>,
    /// The offset of the first byte in the queue.
    start: u64,
    len: u64,
    charged: u64,
    /// Where the piece with index `hint.0` starts: sending reads the queue front to back, so
    /// the next read starts near the last one.
    hint: (usize, u64),
}

impl SendQueue {
    /// An empty queue whose first byte will have the offset `start`.
    pub fn new(start: u64) -> SendQueue {
        SendQueue {
            chunks: VecDeque::new(),
            start,
            len: 0,
            charged: 0,
            hint: (0, start),
        }
    }

    /// The offset of the first byte in the queue.
    pub fn start(&self) -> u64 {
        self.start
    }

    /// The offset behind the last byte in the queue.
    pub fn end(&self) -> u64 {
        self.start + self.len
    }

    /// How many bytes the queue holds.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// The memory counted for the queue.
    pub fn charged(&self) -> u64 {
        self.charged
    }

    /// Appends data.
    pub fn push(&mut self, memory: &Memory, chunk: Chunk) {
        if chunk.is_empty() {
            return;
        }
        memory.charge(u64::from(chunk.charge));
        self.len += chunk.len() as u64;
        self.charged += u64::from(chunk.charge);
        self.chunks.push_back(chunk);
    }

    /// Drops the data before offset `to`, which the peer has acknowledged.
    pub fn acknowledge(&mut self, memory: &Memory, to: u64) {
        while self.start < to {
            let Some(first) = self.chunks.front_mut() else {
                break;
            };
            let gone = (to - self.start).min(first.len() as u64);
            let charge = if gone == first.len() as u64 {
                let chunk = self
                    .chunks
                    .pop_front()
                    .expect("the queue has a first piece");
                self.hint.0 = self.hint.0.saturating_sub(1);
                chunk.charge
            } else {
                first.split_to(gone as usize).charge
            };
            self.start += gone;
            self.len -= gone;
            self.charged -= u64::from(charge);
            memory.release(u64::from(charge));
        }
        if self.hint.1 < self.start || self.hint.0 == 0 {
            self.hint = (0, self.start);
        }
    }

    /// Appends the pieces of `[from, from + len)` to `out`, without copying a byte, and no
    /// more than `most` of them. Returns how many bytes the pieces hold.
    pub fn slice(
        &mut self,
        from: u64,
        len: u64,
        most: usize,
        out: &mut SmallVec<[Bytes; 2]>,
    ) -> u64 {
        assert!(
            self.start <= from && from + len <= self.end(),
            "{from}+{len} is not within {}..{}",
            self.start,
            self.end()
        );
        let (mut index, mut at) = if from >= self.hint.1 {
            self.hint
        } else {
            (0, self.start)
        };
        while len > 0 && at + self.chunks[index].len() as u64 <= from {
            at += self.chunks[index].len() as u64;
            index += 1;
        }
        self.hint = (index, at);
        let mut left = len;
        let mut skip = (from - at) as usize;
        let mut pieces = 0;
        while left > 0 && pieces < most {
            let bytes = &self.chunks[index].bytes;
            let take = (bytes.len() - skip).min(left as usize);
            out.push(bytes.slice(skip..skip + take));
            left -= take as u64;
            skip = 0;
            index += 1;
            pieces += 1;
        }
        len - left
    }

    /// Drops all the data.
    pub fn clear(&mut self, memory: &Memory) {
        memory.release(self.charged);
        self.start += self.len;
        self.chunks.clear();
        self.len = 0;
        self.charged = 0;
        self.hint = (0, self.start);
    }
}

/// What the connection had counted when a stretch was last sent: what the rate of delivery
/// is measured against once the stretch is reported as received.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Stamp {
    pub wire: Geometry,
    pub delivered_packets: u64,
    pub lost_packets: u64,
    pub flight_packets: u32,
    /// How many bytes had been delivered.
    pub delivered: u64,
    /// When the latest of them were.
    pub delivered_at: Instant,
    /// When the first stretch of the flight that this one belongs to was sent.
    pub first_sent: Instant,
    /// How many bytes had been counted as lost.
    pub lost: u64,
    /// How many bytes were in flight with this stretch.
    pub in_flight: u32,
    /// Whether the application had nothing more to send.
    pub app_limited: bool,
}

/// Physical data-segment boundaries. Counting right edges makes partial ACKs
/// additive and credits a short TCP write as one actual segment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Geometry {
    pub start: u64,
    pub end: u64,
    pub segment: u32,
}

impl Geometry {
    fn edges(self, at: u64) -> u64 {
        if self.segment == 0 {
            return 0;
        }
        let offset = at.min(self.end).saturating_sub(self.start);
        if at >= self.end {
            offset.div_ceil(u64::from(self.segment))
        } else {
            offset / u64::from(self.segment)
        }
    }
    pub fn count(self, start: u64, end: u64) -> u32 {
        (self.edges(end) - self.edges(start)) as u32
    }
}

/// What was sent of a stretch of the stream, and what has become of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    original: Geometry,
    ever_sacked: bool,
    pub start: u64,
    pub end: u64,
    /// When the stretch was first sent.
    pub first_sent: Instant,
    /// When the stretch was last sent.
    pub last_sent: Instant,
    /// Which of everything the connection sent the last sending of the stretch was: what
    /// was sent later has a higher number, also within one instant.
    pub order: u64,
    /// How often the stretch was sent.
    pub transmissions: u32,
    /// The peer has reported the stretch in a SACK block.
    pub sacked: bool,
    /// The stretch counts as lost.
    pub lost: bool,
    /// A copy of the stretch that was sent again is on its way.
    pub retransmitted: bool,
    pub stamp: Stamp,
}

impl Record {
    fn packet_flight(&self) -> u32 {
        if self.sacked {
            return 0;
        }
        let original = if self.lost {
            0
        } else {
            self.original.count(self.start, self.end)
        };
        original
            + if self.retransmitted {
                self.stamp.wire.count(self.start, self.end)
            } else {
                0
            }
    }
    fn len(&self) -> u64 {
        self.end - self.start
    }

    /// Whether a copy of the stretch is taken to be on its way.
    fn in_flight(&self) -> bool {
        !self.sacked && (!self.lost || self.retransmitted)
    }

    /// Where the record stands among those that are on their way.
    fn key(&self) -> (Instant, u64, u64) {
        (self.last_sent, self.order, self.start)
    }

    /// Where the last sending of the stretch ended.
    fn sent(&self) -> Sent {
        (self.last_sent, self.order, self.end)
    }
}

/// Where a stretch of the stream stands among everything a connection has sent: when it was
/// last sent, which of the connection's sendings that was, and where the stretch ends. Of
/// two stretches the one with the smaller value was sent before the other: the packets of
/// one sending leave in the order of the stream.
pub(crate) type Sent = (Instant, u64, u64);

/// A stretch that has come to count as lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Dropped {
    pub packets: u32,
    pub bytes: u64,
    pub stamp: Stamp,
}

/// What one acknowledgment reported as received, gathered from the records it touched.
#[derive(Clone, Debug)]
pub(crate) struct Tally {
    pub delivered_packets: u32,
    now: Instant,
    /// The timestamp the acknowledgment echoes, and what this end adds to its clock to make
    /// its timestamps.
    echo: Option<(u32, u32)>,
    min_rtt: Option<Duration>,
    /// The highest offset that was reported as received before this acknowledgment.
    prior_fack: u64,
    /// How many bytes of the stream it acknowledged cumulatively.
    pub acked: u64,
    /// How many bytes it newly reported in SACK blocks.
    pub sacked: u64,
    /// How many bytes it reported for the first time, either way.
    pub delivered: u64,
    /// The round-trip time of the latest stretch it acknowledged cumulatively that was sent
    /// only once: one that was sent again says nothing, as its acknowledgment may be for
    /// either copy (Karn's algorithm).
    pub rtt: Option<Duration>,
    /// The same of the latest such stretch it reported in a SACK block.
    pub sacked_rtt: Option<Duration>,
    /// Of the stretches it reported, the one that was sent last and whose report can be told
    /// to be for that sending (RFC 8985, section 6.2, step 2), and the time it took.
    pub rack: Option<(Sent, Duration)>,
    /// Of all the stretches it reported, the one that was sent last, what the connection
    /// had counted then, and whether it had been sent before.
    pub newest: Option<(Sent, Stamp, bool)>,
    /// A stretch that had been sent again was acknowledged cumulatively.
    pub retransmitted_acked: bool,
    /// A stretch that was never sent again and ends at or before `original_below` was
    /// reported.
    pub original_delivered: bool,
    /// Where the stretches end that count for `original_delivered`: after a timeout, only
    /// what was sent before it tells whether the timeout was needed.
    pub original_below: u64,
    /// The highest offset reported as received so far.
    pub fack: u64,
    /// How far below the highest offset reported before a stretch lay that was never sent
    /// again and is reported only now: data that arrived out of order.
    pub reordering: Option<u64>,
}

impl Tally {
    /// A tally for an acknowledgment that arrived at `now` and echoes the timestamp
    /// `echo.0`, on a connection that adds `echo.1` to its clock for its timestamps, has
    /// measured `min_rtt` as its smallest round-trip time and has had everything up to `fack`
    /// reported at some time.
    pub fn new(
        now: Instant,
        echo: Option<(u32, u32)>,
        min_rtt: Option<Duration>,
        fack: u64,
    ) -> Tally {
        Tally {
            delivered_packets: 0,
            now,
            echo,
            min_rtt,
            prior_fack: fack,
            acked: 0,
            sacked: 0,
            delivered: 0,
            rtt: None,
            sacked_rtt: None,
            rack: None,
            newest: None,
            retransmitted_acked: false,
            original_delivered: false,
            original_below: u64::MAX,
            fack,
            reordering: None,
        }
    }

    /// Notes that the acknowledgment reports `record`, cumulatively or in a SACK block.
    fn deliver(&mut self, record: &Record, cumulative: bool) {
        let len = record.len();
        if cumulative {
            self.acked += len;
        }
        if record.sacked {
            // It was counted when a SACK block reported it.
            return;
        }
        if !cumulative {
            self.sacked += len;
        }
        self.delivered += len;
        if !record.ever_sacked {
            self.delivered_packets += record.original.count(record.start, record.end);
        }
        let again = record.transmissions > 1;
        let took = self.now.since(record.last_sent);
        if again {
            self.retransmitted_acked |= cumulative;
        } else {
            self.original_delivered |= record.end <= self.original_below;
            if cumulative {
                self.rtt = Some(took);
            } else {
                self.sacked_rtt = Some(self.sacked_rtt.map_or(took, |earlier| earlier.min(took)));
            }
            if record.end < self.prior_fack {
                let distance = self.prior_fack - record.start;
                self.reordering = Some(
                    self.reordering
                        .map_or(distance, |other| other.max(distance)),
                );
            }
        }
        self.fack = self.fack.max(record.end);
        // The report of a stretch that was sent again may be for an earlier copy: when the
        // timestamp it echoes is from before the last one was sent, or when it came sooner
        // than any round trip has taken. It tells then neither when the last copy arrived
        // nor what the connection had counted when that one went out.
        let stamped = |offset: u32| (record.last_sent.as_millis() as u32).wrapping_add(offset);
        let earlier = again
            && (self
                .echo
                .is_some_and(|(echo, offset)| before(echo, stamped(offset)))
                || self.min_rtt.is_some_and(|min| took < min));
        if earlier {
            return;
        }
        let sent = record.sent();
        if self.newest.is_none_or(|(other, ..)| sent > other) {
            self.newest = Some((sent, record.stamp, again));
        }
        if self.rack.is_none_or(|(other, _)| sent > other) {
            self.rack = Some((sent, took));
        }
    }
}

/// The record of everything that is sent and not acknowledged, in the order of the stream.
/// The records cover `una..nxt` without gaps.
#[derive(Debug, Default)]
pub(crate) struct Records {
    pub flight_packets: u32,
    list: VecDeque<Record>,
    /// The records of which a copy is on its way, by when they were last sent: the order in
    /// which their time to be reported runs out.
    by_time: BTreeSet<(Instant, u64, u64)>,
    /// How many sendings the connection has made.
    sendings: u64,
    /// How many bytes the peer has reported in SACK blocks.
    pub sacked: u64,
    /// How many bytes count as lost.
    pub lost: u64,
    /// How many bytes were sent again and are on their way a second time.
    pub retransmitted: u64,
    /// No record before this offset counts as lost without having been sent again.
    lost_from: u64,
    /// How many records were left when neighbours were last joined.
    joined: usize,
    /// A complete SACK interval already reflected in the scoreboard. Peers
    /// commonly repeat this interval or extend its right edge at each ACK.
    cached_sack: Option<(u64, u64)>,
}

impl Records {
    /// Whether nothing is outstanding.
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// How many records there are.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.list.len()
    }

    /// The first record: the oldest data that is outstanding.
    pub fn first(&self) -> Option<&Record> {
        self.list.front()
    }

    /// The last record: the latest data that was sent.
    pub fn last(&self) -> Option<&Record> {
        self.list.back()
    }

    /// The records in the order of the stream.
    #[cfg(test)]
    pub fn iter(&self) -> impl Iterator<Item = &Record> {
        self.list.iter()
    }

    /// Notes that `[start, end)`, which follows everything sent before, was sent at `now`.
    pub fn sent(&mut self, start: u64, end: u64, now: Instant, stamp: Stamp) {
        debug_assert!(
            self.list.back().is_none_or(|last| last.end == start),
            "new data follows what was sent"
        );
        self.sendings += 1;
        let record = Record {
            start,
            end,
            first_sent: now,
            last_sent: now,
            order: self.sendings,
            transmissions: 1,
            sacked: false,
            lost: false,
            retransmitted: false,
            original: stamp.wire,
            ever_sacked: false,
            stamp,
        };
        self.flight_packets += record.packet_flight();
        self.by_time.insert(record.key());
        self.list.push_back(record);
    }

    /// The index of the record that holds offset `at`.
    fn find(&self, at: u64) -> Option<usize> {
        let index = self.list.partition_point(|record| record.end <= at);
        (index < self.list.len() && self.list[index].start <= at).then_some(index)
    }

    /// Cuts the record at `index` in two at offset `at`, which lies inside it.
    fn split(&mut self, index: usize, at: u64) {
        let record = &mut self.list[index];
        debug_assert!(record.start < at && at < record.end);
        let mut rest = record.clone();
        record.end = at;
        rest.start = at;
        if rest.in_flight() {
            self.by_time.insert(rest.key());
        }
        self.list.insert(index + 1, rest);
    }

    /// Makes `[start, end)` a run of whole records and returns their indices. Where records
    /// may not be cut, the run is the whole records that lie within the stretch.
    fn isolate(&mut self, start: u64, end: u64, cut: bool) -> std::ops::Range<usize> {
        let Some(mut first) = self.find(start) else {
            return 0..0;
        };
        if self.list[first].start < start {
            if cut {
                self.split(first, start);
            }
            first += 1;
        }
        let mut last = first;
        while last < self.list.len() && self.list[last].start < end {
            if self.list[last].end > end {
                if !cut {
                    break;
                }
                self.split(last, end);
            }
            last += 1;
        }
        first..last
    }

    /// Notes that `[start, end)`, which was sent before, was sent again at `now`.
    pub fn resent(&mut self, start: u64, end: u64, now: Instant, stamp: Stamp) {
        self.sendings += 1;
        for index in self.isolate(start, end, true) {
            let record = &mut self.list[index];
            if record.sacked {
                continue;
            }
            if record.in_flight() {
                self.by_time.remove(&record.key());
            }
            record.last_sent = now;
            self.flight_packets -= record.packet_flight();
            record.order = self.sendings;
            record.transmissions += 1;
            record.stamp = stamp;
            if !record.retransmitted {
                record.retransmitted = true;
                self.retransmitted += record.len();
            }
            self.flight_packets += record.packet_flight();
            self.by_time.insert(record.key());
        }
    }

    /// Takes out what lies before offset `to`, which the peer has acknowledged.
    pub fn acknowledge(&mut self, to: u64, tally: &mut Tally) {
        // Consume complete records first. Only a partial cumulative ACK
        // needs a split, always at the new front.
        while let Some(front) = self.list.front().filter(|record| record.start < to) {
            if front.end > to {
                self.split(0, to);
            }
            let record = self
                .list
                .front()
                .expect("the acknowledged record is at the front");
            tally.deliver(record, true);
            self.flight_packets -= record.packet_flight();
            let len = record.len();
            if record.sacked {
                self.sacked -= len;
            } else {
                if record.in_flight() {
                    self.by_time.remove(&record.key());
                }
                if record.lost {
                    self.lost -= len;
                }
                if record.retransmitted {
                    self.retransmitted -= len;
                }
            }
            self.list.pop_front();
        }
        self.joined = self.joined.min(self.list.len());
    }

    /// Notes that the peer has reported `[start, end)` in a SACK block. Where `cut` is not
    /// set, only records that lie in the block as a whole are marked.
    pub fn sack(&mut self, start: u64, end: u64, cut: bool, tally: &mut Tally) {
        let mut from = start;
        if let Some((left, right)) = self.cached_sack
            && start >= left
            && start < right
        {
            if end <= right {
                return;
            }
            from = right;
        }
        let range = self.isolate(from, end, cut);
        if range.is_empty() {
            return;
        }
        let mut left = self.list[range.start].start;
        let mut right = self.list[range.end - 1].end;
        if let Some((old_left, old_right)) = self.cached_sack
            && old_right >= left
            && old_left <= right
        {
            left = left.min(old_left);
            right = right.max(old_right);
        }
        self.cached_sack = Some((left, right));
        for index in range {
            let record = &mut self.list[index];
            if record.sacked {
                continue;
            }
            tally.deliver(record, false);
            self.flight_packets -= record.packet_flight();
            record.ever_sacked = true;
            let len = record.len();
            if record.in_flight() {
                self.by_time.remove(&record.key());
            }
            if record.lost {
                record.lost = false;
                self.lost -= len;
            }
            if record.retransmitted {
                record.retransmitted = false;
                self.retransmitted -= len;
            }
            record.sacked = true;
            self.sacked += len;
        }
    }

    /// Counts the record at `index` as lost, with any copy of it that is on its way.
    fn lose(&mut self, index: usize, dropped: &mut Vec<Dropped>) {
        let record = &mut self.list[index];
        if record.sacked || (record.lost && !record.retransmitted) {
            return;
        }
        self.flight_packets -= record.packet_flight();
        let len = record.len();
        self.by_time.remove(&record.key());
        if record.retransmitted {
            record.retransmitted = false;
            self.retransmitted -= len;
        }
        if !record.lost {
            record.lost = true;
            self.lost += len;
        }
        self.lost_from = self.lost_from.min(record.start);
        dropped.push(Dropped {
            bytes: len,
            packets: record.stamp.wire.count(record.start, record.end),
            stamp: record.stamp,
        });
    }

    /// Counts as lost every stretch that was sent before `rack`, which the peer has
    /// reported, and has had `wait` since it was sent to be reported itself (RFC 8985,
    /// section 6.2, step 5). Returns how long the last of the others that were sent before
    /// has left.
    pub fn detect(
        &mut self,
        rack: Sent,
        wait: Duration,
        now: Instant,
        dropped: &mut Vec<Dropped>,
    ) -> Option<Duration> {
        // A stretch of the same sending went before if it begins before the end of `rack`.
        let before = ..rack;
        let due: SmallVec<[u64; 8]> = self
            .by_time
            .range(before)
            .take_while(|(sent, ..)| *sent + wait <= now)
            .map(|(.., start)| *start)
            .collect();
        for start in due {
            let index = self.find(start).expect("what is on its way has a record");
            self.lose(index, dropped);
        }
        self.by_time
            .range(before)
            .next_back()
            .map(|(sent, ..)| (*sent + wait).since(now))
    }

    /// Counts the first `len` bytes that are outstanding as lost, as a sender does that
    /// learns of losses from duplicate acknowledgments alone (RFC 6582).
    pub fn lose_first(&mut self, len: u64, dropped: &mut Vec<Dropped>) {
        let Some(first) = self.list.front() else {
            return;
        };
        if first.len() > len {
            let at = first.start + len;
            self.split(0, at);
        }
        self.lose(0, dropped);
    }

    /// What a retransmission timeout makes of the records (RFC 8985, section 6.3): the first
    /// one counts as lost, and so does every other one that has had `wait` since it was
    /// sent; without a `wait`, all of them. A peer whose first outstanding data was
    /// reported in a SACK block has thrown away what it reported (RFC 2018, section 8):
    /// its reports are forgotten and everything counts as lost.
    pub fn lose_on_timeout(
        &mut self,
        wait: Option<Duration>,
        now: Instant,
        dropped: &mut Vec<Dropped>,
    ) {
        let reneged = self.list.front().is_some_and(|first| first.sacked);
        if reneged {
            self.cached_sack = None;
            for record in &mut self.list {
                let old = record.packet_flight();
                record.sacked = false;
                self.flight_packets += record.packet_flight() - old;
            }
            self.sacked = 0;
        }
        for index in 0..self.list.len() {
            let record = &self.list[index];
            if index == 0 || reneged || wait.is_none_or(|wait| record.last_sent + wait <= now) {
                self.lose(index, dropped);
            }
        }
    }

    /// Whether the stretch that holds offset `at` counts as lost.
    pub fn lost_at(&self, at: u64) -> bool {
        self.find(at).is_some_and(|index| self.list[index].lost)
    }

    /// Takes back that anything counts as lost: what was sent is on its way after all.
    pub fn unmark_lost(&mut self) {
        for record in &mut self.list {
            if record.lost {
                let old = record.packet_flight();
                record.lost = false;
                self.flight_packets += record.packet_flight() - old;
                if !record.retransmitted {
                    self.by_time.insert(record.key());
                }
            }
        }
        self.lost = 0;
    }

    /// The first stretch that counts as lost and of which no copy is on its way: the record
    /// that begins it and those that follow it in the same state, up to 64 KiB, so that what
    /// goes again is cut into packets anew.
    pub fn next_lost(&mut self) -> Option<(u64, u64)> {
        if self.lost == 0 {
            return None;
        }
        let waits = |record: &Record| record.lost && !record.retransmitted;
        let from = self
            .list
            .partition_point(|record| record.end <= self.lost_from);
        let Some(first) = self
            .list
            .range(from..)
            .position(waits)
            .map(|offset| from + offset)
        else {
            self.lost_from = u64::MAX;
            return None;
        };
        let start = self.list[first].start;
        let mut end = self.list[first].end;
        for record in self.list.range(first + 1..) {
            if !waits(record) || record.end - start > 65_535 {
                break;
            }
            end = record.end;
        }
        self.lost_from = start;
        Some((start, end))
    }

    /// Joins neighbours that have fared alike, once there are more than `limit` records and
    /// twice as many as joining left the last time. Returns whether records may be cut
    /// where the peer's reports ask for it: not while there are more than `limit`.
    pub fn bound(&mut self, limit: usize) -> bool {
        if self.list.len() > limit && self.list.len() > 2 * self.joined {
            let mut joined: VecDeque<Record> = VecDeque::with_capacity(self.list.len());
            for record in self.list.drain(..) {
                match joined.back_mut() {
                    Some(last)
                        if last.sacked == record.sacked
                            && last.original == record.original
                            && last.stamp == record.stamp
                            && last.ever_sacked == record.ever_sacked
                            && last.lost == record.lost
                            && last.retransmitted == record.retransmitted
                            && (last.transmissions > 1) == (record.transmissions > 1) =>
                    {
                        let on_its_way = last.in_flight();
                        if on_its_way {
                            self.by_time.remove(&last.key());
                            self.by_time.remove(&record.key());
                        }
                        last.end = record.end;
                        last.first_sent = last.first_sent.min(record.first_sent);
                        last.transmissions = last.transmissions.max(record.transmissions);
                        if record.order >= last.order {
                            last.last_sent = record.last_sent;
                            last.order = record.order;
                            last.stamp = record.stamp;
                        }
                        if on_its_way {
                            self.by_time.insert(last.key());
                        }
                    }
                    _ => joined.push_back(record),
                }
            }
            self.list = joined;
            self.joined = self.list.len();
        }
        self.list.len() <= limit
    }

    /// Forgets everything that is outstanding.
    pub fn clear(&mut self) {
        self.list.clear();
        self.flight_packets = 0;
        self.by_time.clear();
        self.sacked = 0;
        self.lost = 0;
        self.retransmitted = 0;
        self.lost_from = 0;
        self.joined = 0;
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn ms(millis: u64) -> Instant {
        Instant::from_millis(millis)
    }

    fn tally(now: Instant) -> Tally {
        Tally::new(now, None, None, 0)
    }

    #[test]
    fn the_queue_hands_out_slices_and_gives_up_what_is_acknowledged() {
        let memory = Memory::new(1 << 20);
        let mut queue = SendQueue::new(1);
        queue.push(&memory, Chunk::plain(Bytes::from_static(b"hello ")));
        queue.push(&memory, Chunk::plain(Bytes::new()));
        queue.push(
            &memory,
            Chunk {
                bytes: Bytes::from_static(b"wide world"),
                charge: 100,
            },
        );
        assert_eq!(
            (
                queue.start(),
                queue.end(),
                queue.len(),
                queue.charged(),
                memory.used()
            ),
            (1, 17, 16, 106, 106)
        );
        let mut out = SmallVec::new();
        assert_eq!(queue.slice(4, 8, 9, &mut out), 8);
        assert_eq!(
            out.iter().map(|piece| &piece[..]).collect::<Vec<_>>(),
            [&b"lo "[..], b"wide "]
        );
        out.clear();
        assert_eq!(
            queue.slice(4, 8, 1, &mut out),
            3,
            "no more pieces than asked for"
        );
        assert_eq!(
            out.iter().map(|piece| &piece[..]).collect::<Vec<_>>(),
            [&b"lo "[..]]
        );
        out.clear();
        queue.slice(12, 5, 9, &mut out);
        assert_eq!(&out[0][..], b"world");
        out.clear();
        assert_eq!(queue.slice(1, 0, 9, &mut out), 0);
        assert!(out.is_empty());
        queue.acknowledge(&memory, 9);
        assert_eq!(
            (queue.start(), queue.len(), queue.charged(), memory.used()),
            (9, 8, 80, 80)
        );
        queue.slice(9, 8, 9, &mut out);
        assert_eq!(&out[0][..], b"de world");
        queue.acknowledge(&memory, 5);
        assert_eq!(queue.start(), 9, "an old acknowledgment changes nothing");
        queue.acknowledge(&memory, 17);
        assert_eq!((queue.len(), queue.charged(), memory.used()), (0, 0, 0));
        queue.push(&memory, Chunk::plain(Bytes::from_static(b"more")));
        queue.clear(&memory);
        assert_eq!((queue.start(), queue.end(), memory.used()), (21, 21, 0));
    }

    #[test]
    fn records_follow_what_is_sent_and_acknowledged() {
        let mut records = Records::default();
        records.sent(1, 1001, ms(0), Stamp::default());
        records.sent(1001, 2001, ms(10), Stamp::default());
        records.sent(2001, 3001, ms(20), Stamp::default());
        // An acknowledgment in the middle of a record cuts it.
        let mut acked = tally(ms(50));
        records.acknowledge(1501, &mut acked);
        assert_eq!(
            (
                acked.acked,
                acked.delivered,
                acked.rtt,
                acked.retransmitted_acked
            ),
            (1500, 1500, Some(Duration::from_millis(40)), false)
        );
        assert_eq!(
            acked.rack,
            Some(((ms(10), 2, 1501), Duration::from_millis(40)))
        );
        assert_eq!(
            records.first().map(|record| (record.start, record.end)),
            Some((1501, 2001))
        );
        let mut nothing = tally(ms(60));
        records.acknowledge(1501, &mut nothing);
        assert_eq!((nothing.acked, nothing.rtt), (0, None));
        // A timeout without a wait: everything counts as lost, and is sent again piece by piece.
        let mut dropped = Vec::new();
        records.lose_on_timeout(None, ms(300), &mut dropped);
        assert_eq!(
            (records.lost, records.next_lost(), dropped.len()),
            (1500, Some((1501, 3001)), 2)
        );
        records.resent(1501, 1801, ms(300), Stamp::default());
        assert_eq!(
            (
                records.lost,
                records.retransmitted,
                records.next_lost(),
                records.len()
            ),
            (1500, 300, Some((1801, 3001)), 3)
        );
        // What was sent twice measures no round trip.
        let mut acked = tally(ms(350));
        records.acknowledge(1801, &mut acked);
        assert_eq!(
            (
                acked.acked,
                acked.rtt,
                acked.retransmitted_acked,
                acked.original_delivered
            ),
            (300, None, true, false)
        );
        assert_eq!((records.lost, records.retransmitted), (1200, 0));
        records.resent(1801, 3001, ms(400), Stamp::default());
        assert_eq!((records.retransmitted, records.next_lost()), (1200, None));
        // A second timeout loses the copies too.
        dropped.clear();
        records.lose_on_timeout(None, ms(900), &mut dropped);
        assert_eq!(
            (records.lost, records.retransmitted, dropped.len()),
            (1200, 0, 2)
        );
        let mut acked = tally(ms(1000));
        records.acknowledge(3001, &mut acked);
        assert_eq!(
            (acked.acked, acked.rtt, records.is_empty(), records.lost),
            (1200, None, true, 0)
        );
    }

    #[test]
    fn reports_in_sack_blocks_mark_what_arrived() {
        let mut records = Records::default();
        for index in 0..5u64 {
            records.sent(
                1 + index * 1000,
                1001 + index * 1000,
                ms(index),
                Stamp {
                    delivered: index,
                    ..Stamp::default()
                },
            );
        }
        // The third packet and half of the fourth are reported.
        let mut report = tally(ms(100));
        records.sack(2001, 3501, true, &mut report);
        assert_eq!(
            (
                report.sacked,
                report.delivered,
                report.acked,
                records.sacked,
                records.len()
            ),
            (1500, 1500, 0, 1500, 6)
        );
        assert_eq!(
            (report.fack, report.rack),
            (3501, Some(((ms(3), 4, 3501), Duration::from_millis(97))))
        );
        assert_eq!(
            report
                .newest
                .map(|(sent, stamp, again)| (sent, stamp.delivered, again)),
            Some(((ms(3), 4, 3501), 3, false))
        );
        assert_eq!(report.sacked_rtt, Some(Duration::from_millis(97)));
        // What was sent before the latest one reported, more than the wait ago, is lost.
        let mut dropped = Vec::new();
        let left = records.detect(
            (ms(3), 4, 3501),
            Duration::from_millis(98),
            ms(100),
            &mut dropped,
        );
        assert_eq!((dropped.len(), records.lost, left), (2, 2000, None));
        assert_eq!(
            records.next_lost(),
            Some((1, 2001)),
            "the two that follow one another, as one stretch"
        );
        // With a longer wait the second one has a millisecond left; the fifth was sent later.
        records.unmark_lost();
        dropped.clear();
        let left = records.detect(
            (ms(3), 4, 3501),
            Duration::from_millis(100),
            ms(100),
            &mut dropped,
        );
        assert_eq!(
            (dropped.len(), records.lost, left),
            (1, 1000, Some(Duration::from_millis(1)))
        );
        // The same report again changes nothing; the cumulative acknowledgment of it counts
        // only what no block had reported.
        let mut again = tally(ms(110));
        records.sack(2001, 3501, true, &mut again);
        assert_eq!((again.sacked, again.delivered), (0, 0));
        let mut acked = tally(ms(120));
        records.resent(1, 1001, ms(111), Stamp::default());
        records.acknowledge(3501, &mut acked);
        assert_eq!(
            (
                acked.acked,
                acked.delivered,
                records.sacked,
                records.lost,
                records.retransmitted
            ),
            (3500, 2000, 0, 0, 0)
        );
        assert_eq!(
            (acked.retransmitted_acked, acked.original_delivered),
            (true, true)
        );
    }

    #[test]
    fn data_that_arrives_late_shows_as_reordering() {
        let mut records = Records::default();
        records.sent(1, 1001, ms(0), Stamp::default());
        records.sent(1001, 2001, ms(1), Stamp::default());
        records.sent(2001, 3001, ms(2), Stamp::default());
        let mut first = tally(ms(10));
        records.sack(2001, 3001, true, &mut first);
        assert_eq!((first.fack, first.reordering), (3001, None));
        let mut second = Tally::new(ms(11), None, None, first.fack);
        records.sack(1001, 2001, true, &mut second);
        assert_eq!(second.reordering, Some(2000));
        // A stretch that was sent again and reported sooner than any round trip takes was
        // reported for its first copy.
        records.resent(1, 1001, ms(12), Stamp::default());
        let mut third = Tally::new(ms(13), None, Some(Duration::from_millis(5)), second.fack);
        records.acknowledge(3001, &mut third);
        // It says nothing of when the copy arrived, nor of what was counted when it went.
        assert_eq!(
            (third.rack, third.newest, third.reordering, third.delivered),
            (None, None, None, 1000)
        );
        // The timestamp an acknowledgment echoes tells the same.
        records.sent(3001, 4001, ms(20), Stamp::default());
        records.resent(3001, 4001, ms(30), Stamp::default());
        let offset = 77u32;
        let mut early = Tally::new(ms(40), Some((25 + offset, offset)), None, 3001);
        records.acknowledge(3501, &mut early);
        assert_eq!((early.rack, early.newest), (None, None));
        let mut late = Tally::new(ms(41), Some((30 + offset, offset)), None, 3001);
        records.acknowledge(4001, &mut late);
        assert_eq!(
            late.rack,
            Some(((ms(30), 6, 4001), Duration::from_millis(11)))
        );
        assert_eq!(
            late.newest,
            Some(((ms(30), 6, 4001), Stamp::default(), true))
        );
    }

    #[test]
    fn what_is_sent_within_one_instant_keeps_the_order_it_was_sent_in() {
        let mut records = Records::default();
        records.sent(1, 1001, ms(0), Stamp::default());
        records.sent(1001, 2001, ms(0), Stamp::default());
        let mut dropped = Vec::new();
        records.lose_first(1000, &mut dropped);
        // The first stretch goes again, and new data after it, at the same time.
        records.resent(1, 1001, ms(50), Stamp::default());
        records.sent(2001, 3001, ms(50), Stamp::default());
        records.sent(3001, 4001, ms(50), Stamp::default());
        // The report of the first new stretch: of what is on its way, the copy and the
        // second stretch were sent before it, the last stretch after it.
        let mut report = tally(ms(100));
        records.sack(2001, 3001, true, &mut report);
        let (rack, _) = report.rack.unwrap();
        assert_eq!(rack, (ms(50), 4, 3001));
        dropped.clear();
        let left = records.detect(rack, Duration::from_millis(60), ms(100), &mut dropped);
        assert_eq!(
            (dropped.len(), records.lost, records.retransmitted, left),
            (1, 2000, 1000, Some(Duration::from_millis(10)))
        );
        records.detect(rack, Duration::from_millis(50), ms(100), &mut dropped);
        assert_eq!(
            (dropped.len(), records.lost, records.retransmitted),
            (2, 2000, 0),
            "the copy went before what was reported"
        );
        // A copy that goes after new data of the same instant is not lost by the report of
        // that data, though it lies before it in the stream.
        let mut records = Records::default();
        records.sent(1, 1001, ms(0), Stamp::default());
        records.sent(1001, 2001, ms(50), Stamp::default());
        records.resent(1, 1001, ms(50), Stamp::default());
        let mut report = tally(ms(100));
        records.sack(1001, 2001, true, &mut report);
        dropped.clear();
        records.detect(
            report.rack.unwrap().0,
            Duration::ZERO,
            ms(100),
            &mut dropped,
        );
        assert_eq!(
            (dropped.len(), records.lost, records.retransmitted),
            (0, 0, 1000),
            "the copy went after what was reported"
        );
        // The packets of one sending leave in the order of the stream: the report of a
        // later one loses those before it, and none of those after it.
        let mut records = Records::default();
        records.sent(1, 10_001, ms(0), Stamp::default());
        let mut report = tally(ms(100));
        records.sack(2001, 5001, true, &mut report);
        dropped.clear();
        records.detect(
            report.rack.unwrap().0,
            Duration::ZERO,
            ms(100),
            &mut dropped,
        );
        assert_eq!(
            (dropped.len(), records.lost, records.next_lost()),
            (1, 2000, Some((1, 2001)))
        );
    }

    #[test]
    fn a_timeout_spares_what_was_sent_lately_and_forgets_reports_of_a_peer_that_reneged() {
        let mut records = Records::default();
        records.sent(1, 1001, ms(0), Stamp::default());
        records.sent(1001, 2001, ms(0), Stamp::default());
        records.sent(2001, 3001, ms(900), Stamp::default());
        let mut dropped = Vec::new();
        records.lose_on_timeout(Some(Duration::from_millis(200)), ms(1000), &mut dropped);
        assert_eq!((records.lost, dropped.len()), (2000, 2));
        records.unmark_lost();
        assert_eq!(records.lost, 0);
        // The first stretch only: the others are spared whatever their age when the wait is
        // longer than that.
        dropped.clear();
        records.lose_on_timeout(Some(Duration::from_secs(5)), ms(1000), &mut dropped);
        assert_eq!((records.lost, records.next_lost()), (1000, Some((1, 1001))));
        records.unmark_lost();
        // The peer reports the first two and then acts as if it had not.
        let mut report = tally(ms(1001));
        records.sack(1, 2001, true, &mut report);
        dropped.clear();
        records.lose_on_timeout(Some(Duration::from_secs(5)), ms(2000), &mut dropped);
        assert_eq!((records.sacked, records.lost, dropped.len()), (0, 3000, 3));
        // The first bytes alone, as duplicate acknowledgments ask for.
        records.unmark_lost();
        dropped.clear();
        records.lose_first(400, &mut dropped);
        assert_eq!(
            (records.lost, records.next_lost(), records.len()),
            (400, Some((1, 401)), 4)
        );
    }

    #[test]
    fn neighbours_that_fared_alike_are_joined_when_there_are_too_many() {
        let mut records = Records::default();
        for index in 0..100u64 {
            records.sent(1 + index * 10, 11 + index * 10, ms(index), Stamp::default());
        }
        let mut report = tally(ms(200));
        records.sack(501, 601, true, &mut report);
        assert!(records.bound(200), "below the limit nothing is joined");
        assert_eq!(records.len(), 100);
        assert!(records.bound(50));
        assert_eq!(
            records
                .iter()
                .map(|record| (record.start, record.end, record.sacked))
                .collect::<Vec<_>>(),
            [(1, 501, false), (501, 601, true), (601, 1001, false)]
        );
        assert_eq!(
            records
                .first()
                .map(|record| (record.first_sent, record.last_sent)),
            Some((ms(0), ms(49)))
        );
        // Over the limit with nothing to join, a report that would cut a record marks only
        // the whole records within it.
        assert!(!records.bound(2));
        let mut partial = tally(ms(300));
        records.sack(301, 801, false, &mut partial);
        assert_eq!((partial.sacked, records.len()), (0, 3));
        records.sack(1, 501, false, &mut partial);
        assert_eq!((partial.sacked, records.sacked), (500, 600));
    }

    proptest! {
        /// Whatever is pushed, acknowledged and read, a slice is the bytes of the stream at
        /// its offsets and the count of memory is that of what the queue holds.
        #[test]
        fn slices_are_the_stream(
            pieces in prop::collection::vec(1usize..300, 1..20),
            steps in prop::collection::vec((0usize..6000, 0usize..400, 0usize..6000), 0..40),
        ) {
            let memory = Memory::new(1 << 30);
            let mut queue = SendQueue::new(1);
            let mut stream = Vec::new();
            for len in pieces {
                let piece: Vec<u8> = (stream.len()..stream.len() + len).map(|index| (index * 31 % 251) as u8).collect();
                stream.extend_from_slice(&piece);
                queue.push(&memory, Chunk::plain(Bytes::from(piece)));
            }
            let total = stream.len() as u64;
            for (from, len, acknowledge) in steps {
                let to = queue.start().max((acknowledge as u64 % (total + 1)) + 1).min(queue.end());
                queue.acknowledge(&memory, to);
                prop_assert_eq!(queue.start(), to);
                prop_assert_eq!(memory.used(), queue.len());
                if queue.len() == 0 {
                    break;
                }
                let from = queue.start() + from as u64 % queue.len();
                let len = (len as u64).min(queue.end() - from);
                let mut out = SmallVec::new();
                prop_assert_eq!(queue.slice(from, len, usize::MAX, &mut out), len);
                let read: Vec<u8> = out.iter().flat_map(|piece| piece.iter().copied()).collect();
                prop_assert_eq!(&read[..], &stream[from as usize - 1..(from + len) as usize - 1]);
            }
        }

        /// Whatever happens to the records, the counts are those of the records, the records
        /// cover what is outstanding without gaps, and the order by time holds exactly the
        /// records of which a copy is on its way.
        #[test]
        fn the_counts_are_those_of_the_records(steps in prop::collection::vec((0u8..10, 0u64..4000, 1u64..900), 1..80)) {
            let mut records = Records::default();
            let (mut una, mut nxt) = (1u64, 1u64);
            let mut dropped = Vec::new();
            for (index, (step, at, len)) in steps.into_iter().enumerate() {
                let now = ms(index as u64);
                match step {
                    0 | 1 => {
                        records.sent(nxt, nxt + len, now, Stamp::default());
                        nxt += len;
                    }
                    2 if nxt > una => {
                        let to = una + at % (nxt - una + 1);
                        let mut acked = tally(now);
                        records.acknowledge(to, &mut acked);
                        prop_assert_eq!(acked.acked, to - una);
                        una = to;
                    }
                    3 => records.lose_on_timeout(None, now, &mut dropped),
                    4 if nxt > una => {
                        let start = una + at % (nxt - una);
                        records.resent(start, (start + len).min(nxt), now, Stamp::default());
                    }
                    5 if nxt > una => {
                        let start = una + at % (nxt - una);
                        let mut report = tally(now);
                        let sacked = records.sacked;
                        records.sack(start, (start + len).min(nxt), at % 3 != 0, &mut report);
                        prop_assert_eq!(report.sacked, records.sacked - sacked);
                    }
                    6 if nxt > una => {
                        let sent = ms(at % (index as u64 + 1));
                        records.detect((sent, len % (index as u64 + 1), una + len), Duration::from_millis(len % 7), now, &mut dropped);
                    }
                    7 => records.unmark_lost(),
                    8 => records.lose_first(len, &mut dropped),
                    9 => {
                        records.bound(at as usize % 8);
                    }
                    _ => {}
                }
                let sum = |pick: fn(&Record) -> bool| records.iter().filter(|record| pick(record)).map(Record::len).sum::<u64>();
                prop_assert_eq!(records.sacked, sum(|record| record.sacked));
                prop_assert_eq!(records.lost, sum(|record| record.lost));
                prop_assert_eq!(records.retransmitted, sum(|record| record.retransmitted));
                prop_assert!(records.iter().all(|record| !record.sacked || !(record.lost || record.retransmitted)));
                let on_their_way: BTreeSet<(Instant, u64, u64)> =records.iter().filter(|record| record.in_flight()).map(Record::key).collect();
                prop_assert_eq!(&records.by_time, &on_their_way);
                let waits = |record: &Record| record.lost && !record.retransmitted;
                let first = records.iter().find(|record| waits(record)).map(|record| record.start);
                let next = records.next_lost();
                prop_assert_eq!(next.map(|(start, _)| start), first);
                if let Some((start, end)) = next {
                    prop_assert!(end > start && records.iter().filter(|record| record.end > start && record.start < end).all(waits));
                    prop_assert!(records.iter().any(|record| record.end == end));
                }
                prop_assert_eq!(records.first().map_or(nxt, |record| record.start), una);
                let mut at = una;
                for record in records.iter() {
                    prop_assert_eq!(record.start, at);
                    prop_assert!(record.end > record.start);
                    at = record.end;
                }
                prop_assert_eq!(at, nxt);
            }
        }
    }
}
