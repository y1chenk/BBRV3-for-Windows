//! NUMA-local UMEM allocation, Large-Page negotiation, pin-counted zero-copy `Bytes`
//! ownership, proactive NUMA-local slab spillback, and explicit copy-boundary accounting.
//!
//! MEMORY SAFETY INVARIANTS:
//! 1. An `Arena` mapping is wrapped in `Arc<Arena>` whenever any `Bytes` slice borrows
//!    a UMEM RX frame (`UmemRxBytesOwner`). Even if a queue shuts down while a `Bytes`
//!    handle still lives inside a TCP receive buffer or cross-thread channel, the
//!    underlying `VirtualAllocExNuma` region remains committed and locked until the
//!    very last `Bytes` clone drops.
//! 2. A UMEM RX slot pinned into `Bytes` transitions to `Owner::PinnedRx` and CANNOT
//!    be pushed back to the XSK `Fill` ring until `UmemRxBytesOwner::drop` enqueues its
//!    slot index into `FrameReturnQueue` (which happens strictly after `Bytes`'s atomic
//!    reference count reaches zero across all slices and clones).
//! 3. Proactive Spillback (`NumaSlabPool`) executes while the worker still holds
//!    exclusive `Owner::UserRx` ownership — either when queue free/fill headroom drops
//!    below `umem_spill_threshold_pct`, when a flow reaches `max_umem_frames_per_flow`,
//!    or before crossing a NUMA boundary.
use super::super::{FRAME_ALIGNMENT, cleanup_error, invalid};
use crate::config::LargePagesPolicy;
use bytes::Bytes;
use crossbeam_channel::{Receiver, Sender, TrySendError};
use std::{
    io,
    mem::{size_of, size_of_val},
    ptr::{NonNull, null, null_mut},
    sync::{
        Arc, Mutex,
        atomic::{
            AtomicBool, AtomicU32, AtomicU64, AtomicUsize,
            Ordering::{Acquire, Relaxed, Release},
        },
    },
};
use windows_sys::{
    Win32::{
        Foundation::{CloseHandle, ERROR_NOT_ALL_ASSIGNED, GetLastError, HANDLE, LUID},
        Security::{
            AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
            SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
        },
        System::{
            Memory::{
                GetLargePageMinimum, GetProcessWorkingSetSizeEx, MEM_COMMIT, MEM_LARGE_PAGES,
                MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, SetProcessWorkingSetSizeEx,
                VirtualAllocExNuma, VirtualFree, VirtualLock, VirtualUnlock,
            },
            ProcessStatus::{K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION},
            Threading::{GetCurrentProcess, GetNumaHighestNodeNumber, OpenProcessToken},
        },
    },
    core::w,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Limits {
    min: usize,
    max: usize,
    flags: u32,
}
impl Limits {
    fn get() -> io::Result<Self> {
        let mut value = Self {
            min: 0,
            max: 0,
            flags: 0,
        };
        if unsafe {
            GetProcessWorkingSetSizeEx(
                GetCurrentProcess(),
                &raw mut value.min,
                &raw mut value.max,
                &raw mut value.flags,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(value)
    }
    fn set(self) -> io::Result<()> {
        if unsafe {
            SetProcessWorkingSetSizeEx(GetCurrentProcess(), self.min, self.max, self.flags)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    fn plus(self, bytes: usize) -> io::Result<Self> {
        Ok(Self {
            min: self
                .min
                .checked_add(bytes)
                .ok_or_else(|| invalid("working set overflow"))?,
            max: self
                .max
                .checked_add(bytes)
                .ok_or_else(|| invalid("working set overflow"))?,
            flags: self.flags,
        })
    }
}

#[derive(Default)]
struct Budget {
    base: Option<Limits>,
    applied: Option<Limits>,
    reserved: usize,
}
// Only the startup/teardown control path touches the process-wide working-set quota.
static BUDGET: Mutex<Budget> = Mutex::new(Budget {
    base: None,
    applied: None,
    reserved: 0,
});

struct Reservation(usize);
impl Reservation {
    fn new(bytes: usize) -> io::Result<Self> {
        let mut b = BUDGET
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = Limits::get()?;
        if b.applied.is_some_and(|v| v != current) {
            return Err(io::Error::other(
                "process working-set limits changed externally",
            ));
        }
        let base = b.base.unwrap_or(current);
        let total = b
            .reserved
            .checked_add(bytes)
            .ok_or_else(|| invalid("total UMEM overflow"))?;
        let target = base.plus(total)?;
        target.set()?;
        let applied = match Limits::get() {
            Ok(v) => v,
            Err(e) => {
                if let Err(restore) = current.set() {
                    cleanup_error("restore working set", &restore);
                }
                return Err(e);
            }
        };
        *b = Budget {
            base: Some(base),
            applied: Some(applied),
            reserved: total,
        };
        drop(b);
        Ok(Self(bytes))
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if self.0 == 0 {
            return;
        }
        let mut b = BUDGET
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        b.reserved = b.reserved.saturating_sub(self.0);
        if let (Some(base), Some(applied)) = (b.base, b.applied) {
            match Limits::get() {
                Ok(current) if current == applied => {
                    match base
                        .plus(b.reserved)
                        .and_then(Limits::set)
                        .and_then(|()| Limits::get())
                    {
                        Ok(now) => b.applied = Some(now),
                        Err(e) => cleanup_error("restore process working set", &e),
                    }
                }
                Ok(_) => {}
                Err(e) => cleanup_error("read process working set", &e),
            }
        }
        if b.reserved == 0 {
            *b = Budget::default();
        }
    }
}

struct TokenGuard(HANDLE);
impl Drop for TokenGuard {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// Attempt to enable `SeLockMemoryPrivilege` on the current process token for 2 MiB Large Pages.
///
/// # Errors
/// The process cannot acquire the required lock-memory privilege.
pub fn try_enable_lock_memory_privilege() -> io::Result<()> {
    let mut token: HANDLE = null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &raw mut token,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let _guard = TokenGuard(token);
    let mut luid = LUID::default();
    if unsafe { LookupPrivilegeValueW(null(), w!("SeLockMemoryPrivilege"), &raw mut luid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    if unsafe {
        AdjustTokenPrivileges(
            token,
            0,
            &raw const tp,
            u32::try_from(size_of::<TOKEN_PRIVILEGES>()).map_err(io::Error::other)?,
            null_mut(),
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if unsafe { GetLastError() } == ERROR_NOT_ALL_ASSIGNED {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SeLockMemoryPrivilege is not assigned to this account",
        ));
    }
    Ok(())
}

pub struct Arena {
    pub base: NonNull<u8>,
    pub bytes: usize,
    pub numa_node: u32,
    pub large_pages: bool,
    locked: bool,
    _quota: Reservation,
    simulated: Option<Box<[u8]>>,
}
// SAFETY: `Arena` owns an immutable VirtualAllocExNuma region whose sub-slices are
// partitioned exclusively by `Queue` slot ownership and atomic `Bytes` refcounting.
unsafe impl Send for Arena {}
unsafe impl Sync for Arena {}

impl Arena {
    // Heap-backed UMEM for tests of the exact production ownership path.
    pub(super) fn simulated(bytes: usize) -> io::Result<Self> {
        if bytes == 0 {
            return Err(invalid("empty simulated UMEM"));
        }
        let mut storage = vec![0u8; bytes].into_boxed_slice();
        let base =
            NonNull::new(storage.as_mut_ptr()).ok_or_else(|| invalid("missing simulated UMEM"))?;
        Ok(Self {
            base,
            bytes,
            numa_node: 0,
            large_pages: false,
            locked: false,
            _quota: Reservation(0),
            simulated: Some(storage),
        })
    }
    ///
    /// # Errors
    /// NUMA allocation or page locking fails.
    pub fn new(bytes: usize, node: u32) -> io::Result<Self> {
        Self::with_policy(bytes, node, LargePagesPolicy::Disabled)
    }

    ///
    /// # Errors
    /// Allocation, page-lock negotiation or placement verification fails.
    pub fn with_policy(bytes: usize, node: u32, large_pages: LargePagesPolicy) -> io::Result<Self> {
        if bytes == 0
            || bytes > u32::MAX as usize
            || !bytes.is_multiple_of(FRAME_ALIGNMENT as usize)
        {
            return Err(invalid("invalid UMEM size or alignment"));
        }
        let mut highest = 0;
        if unsafe { GetNumaHighestNodeNumber(&raw mut highest) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if node > highest {
            return Err(invalid("requested NUMA node exceeds host topology"));
        }

        // 1. Attempt hardware 2 MiB Large Pages when requested and size/privilege permit.
        if large_pages != LargePagesPolicy::Disabled {
            let min_large = unsafe { GetLargePageMinimum() };
            let try_large = (|| -> io::Result<Self> {
                if min_large == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "OS does not support MEM_LARGE_PAGES",
                    ));
                }
                let alloc_bytes = bytes.next_multiple_of(min_large);
                if alloc_bytes > u32::MAX as usize {
                    return Err(invalid("large-page rounded UMEM exceeds MAXULONG"));
                }
                try_enable_lock_memory_privilege()?;
                let p = unsafe {
                    VirtualAllocExNuma(
                        GetCurrentProcess(),
                        null(),
                        alloc_bytes,
                        MEM_RESERVE | MEM_COMMIT | MEM_LARGE_PAGES,
                        PAGE_READWRITE,
                        node,
                    )
                };
                let base = NonNull::new(p.cast::<u8>()).ok_or_else(io::Error::last_os_error)?;
                Ok(Self {
                    base,
                    bytes: alloc_bytes,
                    numa_node: node,
                    large_pages: true,
                    // MEM_LARGE_PAGES allocations are inherently non-pageable in Windows;
                    // calling VirtualLock/VirtualUnlock on them returns ERROR_INVALID_PARAMETER.
                    locked: false,
                    _quota: Reservation(0),
                    simulated: None,
                })
            })();
            match try_large {
                Ok(arena) => return Ok(arena),
                Err(e) if large_pages == LargePagesPolicy::Required => return Err(e),
                Err(_) => {}
            }
        }

        // 2. Standard 4 KiB page-locked NUMA-local allocation.
        let quota = Reservation::new(bytes)?;
        let p = unsafe {
            VirtualAllocExNuma(
                GetCurrentProcess(),
                null(),
                bytes,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
                node,
            )
        };
        let base = NonNull::new(p.cast::<u8>()).ok_or_else(io::Error::last_os_error)?;
        let mut arena = Self {
            base,
            bytes,
            numa_node: node,
            large_pages: false,
            locked: false,
            _quota: quota,
            simulated: None,
        };
        if !(base.as_ptr() as usize).is_multiple_of(FRAME_ALIGNMENT as usize) {
            return Err(invalid("unaligned UMEM allocation"));
        }
        if unsafe { VirtualLock(p, bytes) } == 0 {
            return Err(io::Error::last_os_error());
        }
        arena.locked = true;
        arena.verify_node(node, highest)?;
        Ok(arena)
    }

    fn verify_node(&self, node: u32, highest_host_node: u32) -> io::Result<()> {
        // PSAPI_WORKING_SET_EX_BLOCK::Node is 6 bits wide (0..=63). When the host has
        // <= 64 NUMA nodes, verify both locking and exact NUMA placement; on >64-node
        // systems, verify residency and page-locking without false 6-bit aliasing failure.
        let check_exact_node = highest_host_node < 64 && node < 64;
        let mut pages = [PSAPI_WORKING_SET_EX_INFORMATION::default(); 256];
        let step = FRAME_ALIGNMENT as usize;
        for first in (0..self.bytes / step).step_by(pages.len()) {
            let n = (self.bytes / step - first).min(pages.len());
            let batch = &mut pages[..n];
            for (i, page) in batch.iter_mut().enumerate() {
                page.VirtualAddress = unsafe { self.base.as_ptr().add((first + i) * step) }.cast();
            }
            if unsafe {
                K32QueryWorkingSetEx(
                    GetCurrentProcess(),
                    batch.as_mut_ptr().cast(),
                    u32::try_from(size_of_val(batch)).map_err(io::Error::other)?,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            for p in batch {
                let attr = unsafe { p.VirtualAttributes.Flags };
                let resident = attr & 1 != 0;
                let locked = attr & (1 << 22) != 0;
                let node_ok = !check_exact_node || ((attr >> 16) & 63 == node as usize);
                if !resident || !locked || !node_ok {
                    return Err(io::Error::other(
                        "UMEM page is not resident/locked on the requested NUMA node",
                    ));
                }
            }
        }
        Ok(())
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        if self.simulated.is_some() {
            return;
        }
        let p = self.base.as_ptr().cast();
        if self.locked && unsafe { VirtualUnlock(p, self.bytes) } == 0 {
            cleanup_error("VirtualUnlock", &io::Error::last_os_error());
        }
        if unsafe { VirtualFree(p, 0, MEM_RELEASE) } == 0 {
            cleanup_error("VirtualFree", &io::Error::last_os_error());
        }
    }
}

/// Lock-free MPSC bounded return ring for UMEM RX slot indices.
///
/// Reclaims indices whose `Bytes` reference count reaches zero. Capacity equals
/// `rx_slot_count` (power of two), and each slot can be pinned at most once at
/// any instant, so `push` never overflows.
pub struct FrameReturnQueue {
    mask: usize,
    slots: Box<[AtomicU32]>,
    head: AtomicUsize,
    tail: AtomicUsize,
    pinned_count: AtomicU32,
    frame_state: Box<[AtomicU32]>,
    draining: AtomicBool,
}

const EMPTY_SLOT: u32 = u32::MAX;

impl FrameReturnQueue {
    /// Capacity is checked.
    ///
    /// # Errors
    /// Capacity is zero or is not a power of two.
    pub fn new(capacity_pow2: u32) -> io::Result<Self> {
        if !capacity_pow2.is_power_of_two() {
            return Err(invalid("return capacity must be a nonzero power of two"));
        }
        let cap = capacity_pow2 as usize;
        let slots = (0..cap)
            .map(|_| AtomicU32::new(EMPTY_SLOT))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Ok(Self {
            mask: cap - 1,
            slots,
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            pinned_count: AtomicU32::new(0),
            frame_state: (0..cap)
                .map(|_| AtomicU32::new(0))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            draining: AtomicBool::new(false),
        })
    }

    #[inline]
    pub fn pinned(&self) -> u32 {
        self.pinned_count.load(Relaxed)
    }

    #[inline]
    /// Reserve one distinct RX frame until its final reference is returned.
    ///
    /// # Errors
    /// Invalid index or a frame that is already reserved.
    pub fn on_pin(&self, slot_index: u32) -> io::Result<()> {
        let state = self
            .frame_state
            .get(slot_index as usize)
            .ok_or_else(|| invalid("invalid RX frame index"))?;
        state
            .compare_exchange(0, 3, std::sync::atomic::Ordering::AcqRel, Acquire)
            .map_err(|_| invalid("RX frame already reserved"))?;
        self.pinned_count.fetch_add(1, Relaxed);
        state.store(1, Release);
        Ok(())
    }

    /// Publish a reserved frame exactly once, after its final reference drops.
    ///
    /// # Errors
    /// Invalid index or frame not currently pinned.
    pub fn push_returned(&self, slot_index: u32) -> io::Result<()> {
        let state = self
            .frame_state
            .get(slot_index as usize)
            .ok_or_else(|| invalid("invalid RX frame index"))?;
        state
            .compare_exchange(1, 2, std::sync::atomic::Ordering::AcqRel, Acquire)
            .map_err(|_| invalid("RX frame not pinned"))?;
        // A distinct frame can occupy at most one ticket; queued frames remain
        // reserved until consumed. Therefore the bounded ring cannot overrun.
        let ticket = self.tail.fetch_add(1, Relaxed);
        let cell = self
            .slots
            .get(ticket & self.mask)
            .ok_or_else(|| invalid("invalid return-ring index"))?;
        cell.store(slot_index, Release);
        Ok(())
    }

    /// Pop up to `out.len()` returned UMEM RX frame indices on the owning worker thread.
    pub fn pop_batch(&self, out: &mut [u32]) -> usize {
        if self.draining.swap(true, Acquire) {
            return 0;
        }
        let mut head = self.head.load(Relaxed);
        let mut count = 0;
        while count < out.len() {
            let Some(cell) = self.slots.get(head & self.mask) else {
                break;
            };
            let val = cell.load(Acquire);
            if val == EMPTY_SLOT {
                break;
            }
            cell.store(EMPTY_SLOT, Release);
            let Some(output) = out.get_mut(count) else {
                break;
            };
            *output = val;
            if let Some(state) = self.frame_state.get(val as usize) {
                self.pinned_count.fetch_sub(1, Relaxed);
                state.store(0, Release);
            }
            count += 1;
            head = head.wrapping_add(1);
        }
        if count > 0 {
            self.head.store(head, Release);
        }
        self.draining.store(false, Release);
        count
    }
}

/// Per-TCP-flow UMEM RX frame holding counter, preventing a single slow/stalled
/// receiver window from exhausting an entire hardware queue's UMEM pool.
#[derive(Default, Debug)]
pub struct FlowUmemQuota {
    held_frames: AtomicU32,
}

impl FlowUmemQuota {
    pub fn try_acquire(&self, max_per_flow: u32) -> bool {
        let mut cur = self.held_frames.load(Relaxed);
        loop {
            if cur >= max_per_flow {
                return false;
            }
            match self
                .held_frames
                .compare_exchange_weak(cur, cur + 1, Relaxed, Relaxed)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn held(&self) -> u32 {
        self.held_frames.load(Relaxed)
    }

    pub(super) fn release(&self) {
        self.held_frames.fetch_sub(1, Release);
    }
}

/// Owner backing a zero-copy `bytes::Bytes` slice directly inside a pinned RX UMEM frame.
pub struct UmemRxBytesOwner {
    _arena: Arc<Arena>,
    returns: Arc<FrameReturnQueue>,
    flow_quota: Option<Arc<FlowUmemQuota>>,
    slot_index: u32,
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: While `UmemRxBytesOwner` exists, `slot_index` is in `Owner::PinnedRx` and
// immutable; `_arena` keeps the page-locked VirtualAllocExNuma mapping alive.
unsafe impl Send for UmemRxBytesOwner {}
unsafe impl Sync for UmemRxBytesOwner {}

impl UmemRxBytesOwner {
    /// Safety: Caller must have transitioned `slot_index` to `Owner::PinnedRx`,
    /// incremented `returns.on_pin()`, and validated `[ptr .. ptr + len]` lies
    /// within `arena`.
    pub(super) unsafe fn into_bytes(
        arena: Arc<Arena>,
        returns: Arc<FrameReturnQueue>,
        flow_quota: Option<Arc<FlowUmemQuota>>,
        slot_index: u32,
        ptr: NonNull<u8>,
        len: usize,
    ) -> Bytes {
        Bytes::from_owner(Self {
            _arena: arena,
            returns,
            flow_quota,
            slot_index,
            ptr,
            len,
        })
    }
}

impl AsRef<[u8]> for UmemRxBytesOwner {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for UmemRxBytesOwner {
    fn drop(&mut self) {
        if let Some(q) = &self.flow_quota {
            q.release();
        }
        if let Err(error) = self.returns.push_returned(self.slot_index) {
            cleanup_error("UMEM frame return", &error);
        }
    }
}

/// Preallocated NUMA-local fixed-block slab pool used for proactive spillback.
///
/// Serves copies when UMEM RX watermark or per-flow UMEM quota is reached, or
/// on cross-NUMA handoff, so spillback never hits the global heap allocator in
/// steady state.
pub struct NumaSlabPool {
    backing: Arc<SlabBacking>,
    free_indices: Receiver<u32>,
    return_indices: Sender<u32>,
    chunk_size: usize,
    capacity: u32,
}

struct SlabBacking {
    base: NonNull<u8>,
    total_bytes: usize,
}
// SAFETY: backing is owned and freed only after all pool/Bytes references end.
unsafe impl Send for SlabBacking {}
// SAFETY: writable slot access is exclusive via the bounded free-index queue.
unsafe impl Sync for SlabBacking {}

impl Drop for SlabBacking {
    fn drop(&mut self) {
        let _ = unsafe { VirtualFree(self.base.as_ptr().cast(), 0, MEM_RELEASE) };
        let _ = self.total_bytes;
    }
}

struct SlabSliceOwner {
    _backing: Arc<SlabBacking>,
    return_indices: Sender<u32>,
    slot: u32,
    ptr: NonNull<u8>,
    len: usize,
}
// SAFETY: the uniquely reserved slot remains allocated and immutable until last drop.
unsafe impl Send for SlabSliceOwner {}
// SAFETY: Bytes exposes only immutable slices; the slot is never recycled early.
unsafe impl Sync for SlabSliceOwner {}

impl AsRef<[u8]> for SlabSliceOwner {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for SlabSliceOwner {
    fn drop(&mut self) {
        // Last Bytes owner releases the slot. A disconnected receiver means
        // the slab pool is gone; the backing Arc still protects this slice.
        if let Err(TrySendError::Full(_)) = self.return_indices.try_send(self.slot) {
            cleanup_error(
                "NUMA slab duplicate return",
                &invalid("slab return queue full"),
            );
        }
    }
}

impl NumaSlabPool {
    ///
    /// # Errors
    /// Slab dimensions overflow or NUMA allocation fails.
    pub fn new(numa_node: u32, chunk_size: usize, capacity: u32) -> io::Result<Self> {
        if chunk_size == 0 || capacity == 0 {
            return Err(invalid(
                "NUMA slab pool requires non-zero chunk_size and capacity",
            ));
        }
        let aligned_chunk = chunk_size
            .checked_next_multiple_of(64)
            .ok_or_else(|| invalid("NUMA slab alignment overflow"))?;
        let total_bytes = aligned_chunk
            .checked_mul(capacity as usize)
            .ok_or_else(|| invalid("NUMA slab size overflow"))?
            .checked_next_multiple_of(FRAME_ALIGNMENT as usize)
            .ok_or_else(|| invalid("NUMA slab alignment overflow"))?;
        let p = unsafe {
            VirtualAllocExNuma(
                GetCurrentProcess(),
                null(),
                total_bytes,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
                numa_node,
            )
        };
        let base = NonNull::new(p.cast::<u8>()).ok_or_else(io::Error::last_os_error)?;
        let backing = Arc::new(SlabBacking { base, total_bytes });
        let (return_indices, free_indices) = crossbeam_channel::bounded(capacity as usize);
        for slot in (0..capacity).rev() {
            return_indices.try_send(slot).map_err(io::Error::other)?;
        }
        Ok(Self {
            backing,
            free_indices,
            return_indices,
            chunk_size: aligned_chunk,
            capacity,
        })
    }

    #[must_use]
    pub const fn capacity(&self) -> u32 {
        self.capacity
    }

    #[must_use]
    pub fn available(&self) -> u32 {
        let len = self.free_indices.len();
        u32::try_from(len).unwrap_or(self.capacity)
    }

    /// Proactively copy `payload` into a NUMA-local preallocated slab slot and return
    /// an owned `Bytes` whose `Drop` recycles the slab slot without heap freeing.
    /// Falls back to `Bytes::copy_from_slice` only if `payload.len() > chunk_size` or
    /// the bounded slab is momentarily exhausted.
    #[must_use]
    pub fn copy_into_numa_bytes(&self, payload: &[u8]) -> (Bytes, bool) {
        if payload.len() <= self.chunk_size
            && let Ok(slot) = self.free_indices.try_recv()
        {
            let offset = slot as usize * self.chunk_size;
            let ptr = unsafe { NonNull::new_unchecked(self.backing.base.as_ptr().add(offset)) };
            unsafe {
                std::ptr::copy_nonoverlapping(payload.as_ptr(), ptr.as_ptr(), payload.len());
            }
            return (
                Bytes::from_owner(SlabSliceOwner {
                    _backing: Arc::clone(&self.backing),
                    return_indices: self.return_indices.clone(),
                    slot,
                    ptr,
                    len: payload.len(),
                }),
                true,
            );
        }
        (Bytes::copy_from_slice(payload), false)
    }
}

/// Observed userspace copy and frame-boundary counters.
/// Kernel/DMA behavior is not inferred from successful queue activity.
#[repr(align(64))]
#[derive(Default, Debug)]
pub struct CopyBoundaryCounters {
    /// RX frames observed at the driver/UMEM boundary; not a DMA copy count.
    pub rx_driver_to_umem: AtomicU64,
    /// UMEM -> `vendor/tcpip` via zero-copy `PinnedRx` `Bytes` (`0` userspace copies).
    pub rx_umem_zero_copy_pinned: AtomicU64,
    /// Proactive exclusive-ownership copy from UMEM to NUMA slab (quota / low-water spillback).
    pub rx_spillback_to_numa_slab: AtomicU64,
    /// Proactive copy when steering a packet across NUMA nodes to avoid remote UMEM pinning.
    pub rx_cross_numa_copy: AtomicU64,
    /// Direct scatter-gather write of `tcpip::Transmit` (`head` + `body`) into TX UMEM (`0` intermediate `Vec<u8>`).
    pub tx_direct_umem_emit: AtomicU64,
    /// Generic-mode TX frame assembly events; kernel copy count is unverified.
    pub tx_generic_kernel_bounce: AtomicU64,
    /// Local-Host WFP capture -> shard buffer and `near` -> WFP reinjection boundaries.
    pub host_wfp_capture_copy: AtomicU64,
    pub host_wfp_inject_copy: AtomicU64,
    pub rx_umem_pinned_bytes: AtomicU64,
    pub rx_spillback_bytes: AtomicU64,
    pub rx_cross_numa_bytes: AtomicU64,
    pub rx_heap_spill_packets: AtomicU64,
    pub rx_heap_spill_bytes: AtomicU64,
    pub tx_assembled_bytes: AtomicU64,
    pub tx_payload_copy_bytes: AtomicU64,
    pub tx_raw_copy_bytes: AtomicU64,
    pub host_wfp_capture_bytes: AtomicU64,
    pub host_wfp_inject_bytes: AtomicU64,
    /// RX packet bytes copied before crossing queue ownership.
    pub rx_dispatch_copy_bytes: AtomicU64,
    /// Wire-ready bytes copied into bounded remote TX messages.
    pub tx_dispatch_copy_bytes: AtomicU64,
}

impl CopyBoundaryCounters {
    /// Merge queue-local deltas into a telemetry accumulator once per sample.
    /// Each nonzero delta is transferred exactly once.
    pub fn drain_into(&self, aggregate: &Self) {
        if std::ptr::eq(self, aggregate) {
            return;
        }
        let transfer = |source: &AtomicU64, destination: &AtomicU64| {
            let delta = source.swap(0, Relaxed);
            if delta != 0 {
                destination.fetch_add(delta, Relaxed);
            }
        };
        transfer(&self.rx_driver_to_umem, &aggregate.rx_driver_to_umem);
        transfer(
            &self.rx_umem_zero_copy_pinned,
            &aggregate.rx_umem_zero_copy_pinned,
        );
        transfer(
            &self.rx_spillback_to_numa_slab,
            &aggregate.rx_spillback_to_numa_slab,
        );
        transfer(&self.rx_cross_numa_copy, &aggregate.rx_cross_numa_copy);
        transfer(&self.tx_direct_umem_emit, &aggregate.tx_direct_umem_emit);
        transfer(
            &self.tx_generic_kernel_bounce,
            &aggregate.tx_generic_kernel_bounce,
        );
        transfer(
            &self.host_wfp_capture_copy,
            &aggregate.host_wfp_capture_copy,
        );
        transfer(&self.host_wfp_inject_copy, &aggregate.host_wfp_inject_copy);
        transfer(&self.rx_umem_pinned_bytes, &aggregate.rx_umem_pinned_bytes);
        transfer(&self.rx_spillback_bytes, &aggregate.rx_spillback_bytes);
        transfer(&self.rx_cross_numa_bytes, &aggregate.rx_cross_numa_bytes);
        transfer(
            &self.rx_heap_spill_packets,
            &aggregate.rx_heap_spill_packets,
        );
        transfer(&self.rx_heap_spill_bytes, &aggregate.rx_heap_spill_bytes);
        transfer(&self.tx_assembled_bytes, &aggregate.tx_assembled_bytes);
        transfer(
            &self.tx_payload_copy_bytes,
            &aggregate.tx_payload_copy_bytes,
        );
        transfer(&self.tx_raw_copy_bytes, &aggregate.tx_raw_copy_bytes);
        transfer(
            &self.rx_dispatch_copy_bytes,
            &aggregate.rx_dispatch_copy_bytes,
        );
        transfer(
            &self.tx_dispatch_copy_bytes,
            &aggregate.tx_dispatch_copy_bytes,
        );
        transfer(
            &self.host_wfp_capture_bytes,
            &aggregate.host_wfp_capture_bytes,
        );
        transfer(
            &self.host_wfp_inject_bytes,
            &aggregate.host_wfp_inject_bytes,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::{
        Kernel::PROCESSOR_NUMBER,
        Threading::{GetCurrentProcessorNumberEx, GetNumaProcessorNodeEx},
    };

    fn current_node() -> u32 {
        let mut cpu = PROCESSOR_NUMBER::default();
        unsafe { GetCurrentProcessorNumberEx(&raw mut cpu) };
        let mut node = 0;
        assert!(
            unsafe { GetNumaProcessorNodeEx(&raw const cpu, &raw mut node) } != 0,
            "{}",
            io::Error::last_os_error()
        );
        u32::from(node)
    }

    static TEST_WS_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn verify_locked_pages_and_restore_working_set() {
        let _guard = TEST_WS_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = Limits::get().unwrap();
        let node = current_node();
        match Arena::new(64 * 1024, node) {
            Ok(arena) => {
                arena.verify_node(node, node).unwrap();
                drop(arena);
                println!("locked_umem_bytes=65536 verified_numa_node={node}");
            }
            Err(e) if matches!(e.raw_os_error(), Some(5 | 1314 | 1453 | 1455)) => {
                println!("working_set_quota_unavailable={e}");
            }
            Err(e) => panic!("UMEM verification: {e}"),
        }
        assert_eq!(Limits::get().unwrap(), before);
    }

    #[test]
    fn pinned_umem_bytes_cannot_return_until_all_clones_and_slices_drop() {
        let arena = Arc::new(Arena::simulated(64 * 1024).expect("simulated memory"));
        unsafe {
            std::slice::from_raw_parts_mut(arena.base.as_ptr(), 16)
                .copy_from_slice(b"enterprise-xdp!!");
        }
        let returns = Arc::new(FrameReturnQueue::new(16).expect("valid return capacity"));
        let quota = Arc::new(FlowUmemQuota::default());
        assert!(quota.try_acquire(2));
        returns.on_pin(7).expect("unique frame pin");

        let b1 = unsafe {
            UmemRxBytesOwner::into_bytes(
                Arc::clone(&arena),
                Arc::clone(&returns),
                Some(Arc::clone(&quota)),
                7,
                arena.base,
                16,
            )
        };
        let sub = b1.slice(0..10);
        let cloned = sub.clone();
        drop(b1);
        let mut out = [0u32; 4];
        // Still held by `sub` and `cloned`! Must NOT appear in return queue!
        assert_eq!(returns.pop_batch(&mut out), 0);
        assert_eq!(returns.pinned(), 1);
        assert_eq!(quota.held(), 1);

        drop(sub);
        assert_eq!(returns.pop_batch(&mut out), 0);

        assert_eq!(&cloned[..], b"enterprise");
        drop(cloned);
        // Now and ONLY now must slot 7 return and quota drop to 0!
        assert_eq!(returns.pop_batch(&mut out), 1);
        assert_eq!(out[0], 7);
        assert_eq!(returns.pinned(), 0);
        assert_eq!(quota.held(), 0);
    }

    #[test]
    fn slab_slots_remain_exclusive_across_concurrent_last_drops() -> io::Result<()> {
        let pool = Arc::new(NumaSlabPool::new(current_node(), 256, 8)?);
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| -> io::Result<()> {
            let handles: Vec<_> = (0u8..8)
                .map(|id| {
                    let pool = Arc::clone(&pool);
                    let barrier = &barrier;
                    scope.spawn(move || {
                        let mut valid = true;
                        for _ in 0..128 {
                            let data = [id; 128];
                            let (bytes, from_slab) = pool.copy_into_numa_bytes(&data);
                            valid &= from_slab;
                            let clone = bytes.slice(16..64);
                            drop(bytes);
                            barrier.wait();
                            valid &= pool.available() == 0;
                            valid &= clone.iter().all(|b| *b == id);
                            barrier.wait();
                            drop(clone);
                            barrier.wait();
                        }
                        assert!(
                            valid,
                            "slab slots must be exclusive and return only on last drop"
                        );
                    })
                })
                .collect();
            for handle in handles {
                handle
                    .join()
                    .map_err(|_| io::Error::other("slab worker failed"))?;
            }
            Ok(())
        })?;
        assert_eq!(pool.available(), pool.capacity());
        let mut held = Vec::new();
        for _ in 0..pool.capacity() {
            let (bytes, from_slab) = pool.copy_into_numa_bytes(b"held");
            assert!(from_slab);
            held.push(bytes);
        }
        let (overflow, from_slab) = pool.copy_into_numa_bytes(b"overflow");
        assert!(!from_slab);
        assert_eq!(overflow.as_ref(), b"overflow");
        drop(held);
        assert_eq!(pool.available(), pool.capacity());
        Ok(())
    }

    #[test]
    fn queue_copy_counters_publish_deltas_once() {
        let local = CopyBoundaryCounters::default();
        let aggregate = CopyBoundaryCounters::default();
        local.tx_assembled_bytes.store(1536, Relaxed);
        local.tx_payload_copy_bytes.store(1460, Relaxed);
        local.rx_heap_spill_bytes.store(512, Relaxed);
        local.drain_into(&aggregate);
        local.drain_into(&aggregate);
        assert_eq!(aggregate.tx_assembled_bytes.load(Relaxed), 1536);
        assert_eq!(aggregate.tx_payload_copy_bytes.load(Relaxed), 1460);
        assert_eq!(aggregate.rx_heap_spill_bytes.load(Relaxed), 512);
        assert_eq!(local.tx_assembled_bytes.load(Relaxed), 0);
    }

    #[test]
    fn slab_bytes_outlive_the_pool() -> io::Result<()> {
        let pool = NumaSlabPool::new(current_node(), 256, 1)?;
        let (bytes, from_slab) = pool.copy_into_numa_bytes(b"retained");
        assert!(from_slab);
        drop(pool);
        assert_eq!(bytes.as_ref(), b"retained");
        drop(bytes);
        Ok(())
    }

    #[test]
    fn numa_slab_pool_recycles_on_bytes_drop_and_enforces_flow_quota() {
        let node = current_node();
        let pool = NumaSlabPool::new(node, 2048, 4).unwrap();
        assert_eq!(pool.available(), 4);
        let (b, from_slab) = pool.copy_into_numa_bytes(b"spillback-payload");
        assert!(from_slab);
        assert_eq!(pool.available(), 3);
        assert_eq!(&b[..], b"spillback-payload");
        drop(b);
        assert_eq!(pool.available(), 4);

        let quota = FlowUmemQuota::default();
        assert!(quota.try_acquire(2));
        assert!(quota.try_acquire(2));
        assert!(!quota.try_acquire(2));
    }
}
