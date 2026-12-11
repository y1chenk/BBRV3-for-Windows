//! Where payload lives: blocks of a pool, shared as `Bytes`, and the count of how much memory
//! the stack holds.
//!
//! A block is filled once, while one caller holds it alone, and then frozen into `Bytes` that
//! any number of queues may share. When the last of them lets go, the block goes back to its
//! pool. Payload that a device handed over lives in the device's memory instead and is counted
//! the same way: every piece of payload is a [`Chunk`], bytes next to the memory they keep.

use std::sync::{Arc, PoisonError};

use bytes::Bytes;
use xtun_wire::checksum::{self, Sum};

use crate::sync::Mutex;
use crate::sync::atomic::{AtomicU64, Ordering};

/// The sizes blocks come in.
pub const CLASSES: [usize; 3] = [2 << 10, 16 << 10, 64 << 10];

/// How many free blocks of each size a pool keeps by default.
const KEEP: [usize; 3] = [1024, 256, 128];

struct Shared {
    free: [Mutex<Vec<Box<[u8]>>>; 3],
    keep: [usize; 3],
}

/// Blocks of three sizes. A handle; clones share the blocks.
#[derive(Clone)]
pub struct Pool(Arc<Shared>);

impl Default for Pool {
    fn default() -> Pool {
        Pool::new()
    }
}

impl Pool {
    /// A pool that keeps a default number of free blocks.
    pub fn new() -> Pool {
        Pool::keeping(KEEP)
    }

    /// A pool that keeps up to `keep` free blocks of the three sizes.
    pub fn keeping(keep: [usize; 3]) -> Pool {
        Pool(Arc::new(Shared {
            free: [
                Mutex::new(Vec::new()),
                Mutex::new(Vec::new()),
                Mutex::new(Vec::new()),
            ],
            keep,
        }))
    }

    /// The smallest size of block that holds `len` bytes.
    pub fn class_for(len: usize) -> Option<usize> {
        CLASSES.iter().copied().find(|size| len <= *size)
    }

    /// Whether `len` bytes that keep `memory` bytes allocated are better copied: the memory
    /// that [`Pool::whole`] gives them is at most half of that.
    pub fn worth_copying(len: usize, memory: usize) -> bool {
        let copied = if len < CLASSES[0] {
            len
        } else {
            Pool::class_for(len).unwrap_or(len)
        };
        copied <= memory / 2
    }

    /// An empty block of the size with index `class`.
    fn block_of(&self, class: usize) -> BlockMut {
        let kept = self.0.free[class]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop();
        let data = kept.unwrap_or_else(|| vec![0u8; CLASSES[class]].into_boxed_slice());
        BlockMut {
            data,
            len: 0,
            class: Some(class),
            pool: self.0.clone(),
        }
    }

    /// An empty block for `len` bytes that are still to come: the largest size they fill. For
    /// less than the smallest size, memory of exactly `len` bytes that belongs to no size and
    /// is freed when it is let go: what is copied keeps as much memory as it is long.
    pub fn block(&self, len: usize) -> BlockMut {
        match CLASSES.iter().rposition(|size| *size <= len) {
            Some(class) => self.block_of(class),
            None => self.measured(len),
        }
    }

    /// An empty block that holds `len` bytes in one piece: the smallest size that does, or
    /// below the smallest size and above the largest memory of exactly `len` bytes, which
    /// belongs to no size and is freed when it is let go.
    pub fn whole(&self, len: usize) -> BlockMut {
        match CLASSES.iter().position(|size| len <= *size) {
            Some(class) if len >= CLASSES[0] => self.block_of(class),
            _ => self.measured(len),
        }
    }

    /// An empty block of exactly `len` bytes, which belongs to no size.
    fn measured(&self, len: usize) -> BlockMut {
        BlockMut {
            data: vec![0u8; len].into_boxed_slice(),
            len: 0,
            class: None,
            pool: self.0.clone(),
        }
    }

    /// `data` copied into blocks, as few and as full as its length allows.
    pub fn copy(&self, data: &[u8]) -> Vec<Chunk> {
        let mut packer = Packer::new(self, data.len());
        let piece = packer.put(data).0;
        packer.finish().take(piece)
    }

    /// How many free blocks of each size the pool holds.
    pub fn free(&self) -> [usize; 3] {
        [0, 1, 2].map(|class| {
            self.0.free[class]
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len()
        })
    }
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool").field("free", &self.free()).finish()
    }
}

/// A block that is being filled by whoever holds it.
pub struct BlockMut {
    data: Box<[u8]>,
    len: usize,
    /// Which size of the pool the block has; none for memory that was cut to measure.
    class: Option<usize>,
    pool: Arc<Shared>,
}

impl BlockMut {
    /// How many bytes the block has.
    pub fn capacity(&self) -> usize {
        self.data.len()
    }

    /// How many bytes have been written.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether nothing has been written.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// How many bytes still fit.
    pub fn remaining(&self) -> usize {
        self.data.len() - self.len
    }

    /// The part that nothing has been written to.
    pub fn spare(&mut self) -> &mut [u8] {
        &mut self.data[self.len..]
    }

    /// Counts the first `count` bytes of [`BlockMut::spare`] as written.
    pub fn advance(&mut self, count: usize) {
        assert!(
            count <= self.remaining(),
            "{count} bytes do not fit into the {} that are left",
            self.remaining()
        );
        self.len += count;
    }

    /// Writes as much of `data` as fits and returns how much that was.
    pub fn put(&mut self, data: &[u8]) -> usize {
        let count = data.len().min(self.remaining());
        self.data[self.len..self.len + count].copy_from_slice(&data[..count]);
        self.len += count;
        count
    }

    /// The block as bytes to share, and the size of the block they keep allocated.
    pub fn freeze(self) -> (Bytes, usize) {
        let size = self.data.len();
        let filled = Filled {
            data: Some(self.data),
            len: self.len,
            class: self.class,
            pool: self.pool,
        };
        (Bytes::from_owner(filled), size)
    }
}

/// A block that is not written to any more. It goes back to its pool when it is dropped.
struct Filled {
    data: Option<Box<[u8]>>,
    len: usize,
    class: Option<usize>,
    pool: Arc<Shared>,
}

impl AsRef<[u8]> for Filled {
    fn as_ref(&self) -> &[u8] {
        match &self.data {
            Some(data) => &data[..self.len],
            None => &[],
        }
    }
}

impl Drop for Filled {
    fn drop(&mut self) {
        let (Some(data), Some(class)) = (self.data.take(), self.class) else {
            return;
        };
        let mut free = self.pool.free[class]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if free.len() < self.pool.keep[class] {
            free.push(data);
        }
    }
}

/// A piece of payload: its bytes, and how much memory is counted for it. A block that several
/// pieces share is counted in parts, each piece by its share of the bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    /// The payload.
    pub bytes: Bytes,
    /// The memory counted for it, in bytes.
    pub charge: u32,
}

impl Chunk {
    /// A piece that is counted by its own length, such as bytes an application handed in.
    ///
    /// # Panics
    ///
    /// When the piece holds four gigabytes or more.
    pub fn plain(bytes: Bytes) -> Chunk {
        let charge = u32::try_from(bytes.len()).expect("a piece holds less than four gigabytes");
        Chunk { bytes, charge }
    }

    /// `bytes` as one of the pieces of `memory` bytes of memory that hold `used` bytes in all.
    pub fn share(bytes: Bytes, memory: usize, used: usize) -> Chunk {
        let charge = share(bytes.len(), memory, used);
        Chunk { bytes, charge }
    }

    /// How many bytes of payload there are.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether there is no payload.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Splits the first `at` bytes off and returns them; the memory is counted for both parts
    /// by their bytes.
    pub fn split_to(&mut self, at: usize) -> Chunk {
        let len = self.bytes.len();
        assert!(at <= len, "a piece of {len} bytes has no first {at}");
        let charge = if len == 0 {
            0
        } else {
            (u64::from(self.charge) * at as u64 / len as u64) as u32
        };
        self.charge -= charge;
        Chunk {
            bytes: self.bytes.split_to(at),
            charge,
        }
    }

    /// Keeps the first `len` bytes and returns what the rest was counted for.
    pub fn truncate(&mut self, len: usize) -> u32 {
        if len >= self.bytes.len() {
            return 0;
        }
        let mut rest = self.clone();
        *self = rest.split_to(len);
        rest.charge
    }
}

/// What `len` bytes are counted for when they are among `used` bytes that keep `memory` bytes
/// allocated: their share, rounded up, and never less than their own length.
fn share(len: usize, memory: usize, used: usize) -> u32 {
    if len == 0 {
        return 0;
    }
    let memory = memory.max(used) as u64;
    let share = (len as u64 * memory).div_ceil(used.max(1) as u64);
    share.min(u64::from(u32::MAX)) as u32
}

/// A piece that a [`Packer`] has copied, to be redeemed for chunks once the packer is finished.
#[derive(Clone, Copy, Debug)]
pub struct Packed {
    /// The first block of the piece.
    block: usize,
    /// Where the piece starts in that block.
    start: usize,
    len: usize,
}

impl Packed {
    /// How many bytes the piece has.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the piece has no bytes.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Copies pieces of payload into blocks one behind the other, so that the pieces of one batch
/// of frames fill their blocks together.
pub struct Packer<'a> {
    pool: &'a Pool,
    /// How many bytes are still expected.
    expected: usize,
    blocks: Vec<BlockMut>,
}

impl<'a> Packer<'a> {
    /// A packer for about `expected` bytes in all; it takes blocks to match.
    pub fn new(pool: &'a Pool, expected: usize) -> Packer<'a> {
        Packer {
            pool,
            expected,
            blocks: Vec::new(),
        }
    }

    /// Copies `data` and returns where it went and the sum of its bytes.
    pub fn put(&mut self, mut data: &[u8]) -> (Packed, Sum) {
        let mut sum = Sum::ZERO;
        let mut piece = Packed {
            block: 0,
            start: 0,
            len: data.len(),
        };
        let mut first = true;
        while !data.is_empty() {
            if self
                .blocks
                .last()
                .is_none_or(|block| block.remaining() == 0)
            {
                self.blocks
                    .push(self.pool.block(self.expected.max(data.len())));
            }
            let index = self.blocks.len() - 1;
            let block = &mut self.blocks[index];
            if first {
                piece.block = index;
                piece.start = block.len();
                first = false;
            }
            let count = data.len().min(block.remaining());
            sum = sum.combine(checksum::copy(&mut block.spare()[..count], &data[..count]));
            block.advance(count);
            self.expected = self.expected.saturating_sub(count);
            data = &data[count..];
        }
        (piece, sum)
    }

    /// Ends the copying: the blocks are frozen and their pieces can be taken.
    pub fn finish(self) -> Packedup {
        let blocks = self.blocks.into_iter().map(|block| {
            let used = block.len();
            let (bytes, size) = block.freeze();
            (bytes, size, used)
        });
        Packedup {
            blocks: blocks.collect(),
        }
    }
}

/// The blocks a [`Packer`] filled.
pub struct Packedup {
    /// The bytes of each block, its size and how many bytes of it are used.
    blocks: Vec<(Bytes, usize, usize)>,
}

impl Packedup {
    /// The chunks of a piece: one, or one per block the piece runs over.
    pub fn take(&self, piece: Packed) -> Vec<Chunk> {
        let mut chunks = Vec::with_capacity(1);
        self.take_into(piece, &mut |chunk| chunks.push(chunk));
        chunks
    }

    /// Hands the chunks of a piece to `each`, in order.
    pub fn take_into(&self, piece: Packed, each: &mut impl FnMut(Chunk)) {
        let (mut index, mut start, mut left) = (piece.block, piece.start, piece.len);
        while left > 0 {
            let (bytes, size, used) = &self.blocks[index];
            let count = left.min(bytes.len() - start);
            each(Chunk::share(
                bytes.slice(start..start + count),
                *size,
                *used,
            ));
            left -= count;
            index += 1;
            start = 0;
        }
    }
}

/// How far the memory of a stack is used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Pressure {
    /// Below three quarters of the limit: buffers may grow.
    Low,
    /// Between three quarters and all of the limit: buffers stop growing.
    High,
    /// At the limit: only what a connection has reserved is taken.
    Full,
}

/// The count of the memory a stack holds, against its limit.
#[derive(Debug)]
pub struct Memory {
    used: AtomicU64,
    limit: AtomicU64,
    bounded_tcp: bool,
}

impl Memory {
    /// A count that starts at zero.
    pub fn new(limit: u64) -> Memory {
        Self::with_policy(limit, false)
    }

    pub(crate) fn with_policy(limit: u64, bounded_tcp: bool) -> Memory {
        Memory {
            used: AtomicU64::new(0),
            limit: AtomicU64::new(limit),
            bounded_tcp,
        }
    }

    pub(crate) fn set_limit(&self, limit: u64) {
        self.limit.store(limit, Ordering::Relaxed);
    }

    pub(crate) fn bounded_tcp(&self) -> bool {
        self.bounded_tcp
    }

    pub(crate) fn would_exceed(&self, bytes: u64) -> bool {
        self.bounded_tcp && bytes > self.limit().saturating_sub(self.used())
    }

    /// Counts `bytes` more.
    pub fn charge(&self, bytes: u64) {
        self.used.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Counts `bytes` less.
    pub fn release(&self, bytes: u64) {
        let before = self.used.fetch_sub(bytes, Ordering::Relaxed);
        debug_assert!(
            before >= bytes,
            "{bytes} bytes released of {before} counted"
        );
    }

    /// How many bytes are counted.
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    /// The limit.
    pub fn limit(&self) -> u64 {
        self.limit.load(Ordering::Relaxed)
    }

    /// How far the limit is used.
    pub fn pressure(&self) -> Pressure {
        let used = self.used();
        let limit = self.limit();
        if used >= limit {
            Pressure::Full
        } else if used >= limit / 4 * 3 {
            Pressure::High
        } else {
            Pressure::Low
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_block_goes_back_to_its_pool_when_the_last_bytes_are_dropped() {
        let pool = Pool::new();
        let mut block = pool.block(2 << 10);
        assert_eq!((block.capacity(), block.len()), (2 << 10, 0));
        assert_eq!(block.put(b"hello"), 5);
        block.spare()[..2].copy_from_slice(b", ");
        block.advance(2);
        let (bytes, size) = block.freeze();
        assert_eq!((&bytes[..], size), (&b"hello, "[..], 2 << 10));
        let part = bytes.slice(1..3);
        drop(bytes);
        assert_eq!(pool.free(), [0, 0, 0], "a part of the block is still held");
        drop(part);
        assert_eq!(pool.free(), [1, 0, 0]);
        let again = pool.block(3000);
        assert_eq!((pool.free(), again.len()), ([0, 0, 0], 0));
    }

    #[test]
    fn less_than_a_block_gets_memory_cut_to_measure() {
        let pool = Pool::new();
        let mut small = pool.block(700);
        assert_eq!(small.capacity(), 700);
        small.put(&[1; 700]);
        let (bytes, size) = small.freeze();
        assert_eq!((bytes.len(), size), (700, 700));
        drop(bytes);
        assert_eq!(
            pool.free(),
            [0, 0, 0],
            "it belongs to no size of the pool and is freed"
        );
        let chunks = pool.copy(&[7u8; 5000]);
        assert_eq!(
            chunks
                .iter()
                .map(|chunk| (chunk.len(), chunk.charge))
                .collect::<Vec<_>>(),
            [(2048, 2048), (2048, 2048), (904, 904)]
        );
        assert!(pool.copy(&[]).is_empty());
    }

    #[test]
    fn a_pool_keeps_no_more_free_blocks_than_it_was_told() {
        let pool = Pool::keeping([1, 0, 0]);
        let blocks: Vec<_> = (0..3).map(|_| pool.block(2 << 10).freeze()).collect();
        let large = pool.block(64 << 10).freeze();
        drop((blocks, large));
        assert_eq!(pool.free(), [1, 0, 0]);
    }

    #[test]
    fn blocks_are_chosen_by_what_is_to_come() {
        let pool = Pool::new();
        assert_eq!(pool.block(100).capacity(), 100);
        assert_eq!(pool.block(5_000).capacity(), 2 << 10);
        assert_eq!(pool.block(16 << 10).capacity(), 16 << 10);
        assert_eq!(pool.block(1 << 20).capacity(), 64 << 10);
        assert_eq!(Pool::class_for(2049), Some(16 << 10));
        assert_eq!(Pool::class_for((64 << 10) + 1), None);
    }

    #[test]
    fn a_whole_block_is_cut_to_measure_beyond_the_largest_size() {
        let pool = Pool::new();
        assert_eq!(pool.whole(700).capacity(), 700);
        assert_eq!(pool.whole(2049).capacity(), 16 << 10);
        assert_eq!(pool.whole(64 << 10).capacity(), 64 << 10);
        // An IPv6 packet with a payload of 65,535 bytes behind its header of forty.
        let mut large = pool.whole(65_575);
        assert_eq!(large.capacity(), 65_575);
        assert_eq!(large.put(&[9; 65_575]), 65_575);
        let (bytes, size) = large.freeze();
        assert_eq!((bytes.len(), size), (65_575, 65_575));
        drop(bytes);
        assert_eq!(
            pool.free(),
            [0, 0, 0],
            "it belongs to no size of the pool and is freed"
        );
    }

    #[test]
    fn frames_are_copied_when_the_copy_keeps_half_the_memory_or_less() {
        let block = 65_664;
        assert!(Pool::worth_copying(1_500, block));
        assert!(Pool::worth_copying(16 << 10, block));
        assert!(!Pool::worth_copying((16 << 10) + 1, block));
        assert!(!Pool::worth_copying(1_500, 2_048));
        assert!(Pool::worth_copying(1_500, 4_096));
        // Below the smallest size a copy keeps its own length.
        assert!(Pool::worth_copying(41, 2_048));
        assert!(Pool::worth_copying(1_024, 2_048));
        assert!(!Pool::worth_copying(1_025, 2_048));
        // Beyond the largest size too.
        assert!(Pool::worth_copying(65_575, 131_150));
        assert!(!Pool::worth_copying(65_575, 131_149));
    }

    #[test]
    fn a_chunk_splits_its_charge_with_its_bytes() {
        let mut chunk = Chunk {
            bytes: Bytes::from_static(&[0; 100]),
            charge: 1_000,
        };
        let first = chunk.split_to(30);
        assert_eq!(
            (first.len(), first.charge, chunk.len(), chunk.charge),
            (30, 300, 70, 700)
        );
        assert_eq!(chunk.truncate(7), 630);
        assert_eq!((chunk.len(), chunk.charge), (7, 70));
        assert_eq!(chunk.truncate(7), 0);
        let mut empty = Chunk::plain(Bytes::new());
        assert_eq!(empty.split_to(0).charge, 0);
        assert_eq!(Chunk::plain(Bytes::from_static(b"abc")).charge, 3);
    }

    #[test]
    fn pressure_follows_the_limit() {
        let memory = Memory::new(1_000);
        assert_eq!(memory.pressure(), Pressure::Low);
        memory.charge(749);
        assert_eq!(memory.pressure(), Pressure::Low);
        memory.charge(1);
        assert_eq!(memory.pressure(), Pressure::High);
        memory.charge(250);
        assert_eq!((memory.pressure(), memory.used()), (Pressure::Full, 1_000));
        memory.release(1_000);
        assert_eq!((memory.pressure(), memory.used()), (Pressure::Low, 0));
    }

    proptest! {
        /// Pieces come back as they went in, their sums are those of their bytes, and the memory
        /// counted for them is that of the blocks, give or take the rounding of each piece.
        #[test]
        fn packed_pieces_come_back_whole(lengths in prop::collection::vec(0usize..40_000, 0..12), seed in any::<u8>()) {
            let pool = Pool::new();
            let pieces: Vec<Vec<u8>> = lengths
                .iter()
                .enumerate()
                .map(|(index, len)| (0..*len).map(|at| (at + index) as u8 ^ seed).collect())
                .collect();
            let total: usize = lengths.iter().sum();
            let mut packer = Packer::new(&pool, total);
            let packed: Vec<(Packed, Sum)> = pieces.iter().map(|piece| packer.put(piece)).collect();
            let done = packer.finish();
            let memory: usize = done.blocks.iter().map(|(_, size, _)| *size).sum();
            let used: usize = done.blocks.iter().map(|(_, _, used)| *used).sum();
            prop_assert_eq!(used, total);
            prop_assert_eq!(memory, total, "the blocks hold what was packed and nothing more");
            let mut charged = 0u64;
            for (piece, (packed, sum)) in pieces.iter().zip(&packed) {
                let mut back = Vec::new();
                done.take_into(*packed, &mut |chunk| {
                    charged += u64::from(chunk.charge);
                    back.extend_from_slice(&chunk.bytes);
                });
                prop_assert_eq!(&back, piece);
                prop_assert_eq!(sum.fold(), Sum::ZERO.bytes(piece).fold());
                prop_assert_eq!(packed.len(), piece.len());
            }
            prop_assert_eq!(charged, memory as u64, "every piece is counted for its own bytes");
        }
    }
}
