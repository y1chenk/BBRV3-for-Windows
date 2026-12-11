//! Owned XSK queue, hardware offload negotiation, pin-safe zero-copy UMEM `Bytes`
//! handoff, proactive NUMA-local slab spillback, and operational verification.
//!
//! No backend is ever advertised as operational solely because `XskCreate` or
//! `XskBind` succeeded: `is_operational()` requires `XskActivate`, verified L2
//! RX/TX hook IDs, an attached RX redirect program (`eBPF` / `XSKMAP` / per-queue),
//! and healthy ring error flags.
mod api;
pub mod memory;
pub mod program;
mod ring;
pub mod simulation;

pub use api::{
    Bbr3XdpAbi, FrameChecksumExtension, FrameLayoutExtension, HookId, XskStatistics,
    query_interface_rss, verify_sdk_abi,
};
pub use memory::{Arena, CopyBoundaryCounters, FlowUmemQuota, FrameReturnQueue, NumaSlabPool};
pub use program::{ActiveRedirectKind, IpPrefix, NicRedirectAttachment, RedirectProfile};

use super::{
    BackendMode, Cpu, Direction, FrameLayout, LinkLayer, MAX_BURST, Nic, PacketFrame,
    PacketIoBackend, PacketPath, cleanup_error, invalid,
};
use crate::config::{FeatureToggle, LargePagesPolicy, PollMode, XdpConfig};
use api::{
    Api, ChecksumConfiguration, Descriptor, Handle, InfoSet, ProcessorNumber, Registration, flags,
    option,
};
use bytes::Bytes;
use memory::UmemRxBytesOwner;
use ring::Ring;
use serde::Serialize;
use std::{
    io, mem,
    net::IpAddr,
    num::NonZeroU16,
    path::Path,
    ptr::{NonNull, null_mut},
    sync::{
        Arc,
        atomic::{
            AtomicU64,
            Ordering::{Relaxed, SeqCst},
            fence,
        },
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::HANDLE,
    System::{
        IO::OVERLAPPED,
        Performance::{QueryPerformanceCounter, QueryPerformanceFrequency},
        Threading::{CreateEventW, ResetEvent},
    },
};

fn qpc_now() -> i64 {
    let mut ticks = 0i64;
    let _ = unsafe { QueryPerformanceCounter(&raw mut ticks) };
    ticks
}

fn qpc_hz() -> i64 {
    let mut hz = 0i64;
    if unsafe { QueryPerformanceFrequency(&raw mut hz) } == 0 || hz <= 0 {
        10_000_000
    } else {
        hz
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum XdpMode {
    Native,
    Generic,
}
impl XdpMode {
    const fn bind(self) -> u32 {
        match self {
            Self::Native => flags::BIND_NATIVE,
            Self::Generic => flags::BIND_GENERIC,
        }
    }
    const fn program(self) -> u32 {
        match self {
            Self::Native => flags::PROGRAM_NATIVE,
            Self::Generic => flags::PROGRAM_GENERIC,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct ChecksumOffloads {
    pub tx_checksum: bool,
    pub tx_checksum_tcp_options: bool,
    pub rx_checksum: bool,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct TimestampOffloads {
    pub rx_timestamp: bool,
    pub tx_timestamp: bool,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct NegotiatedOffloads {
    #[serde(flatten)]
    pub checksums: ChecksumOffloads,
    #[serde(flatten)]
    pub timestamps: TimestampOffloads,
    pub large_pages: bool,
    pub kernel_poll_mode: Option<u32>,
    pub tx_layout_ext_offset: Option<u16>,
    pub tx_checksum_ext_offset: Option<u16>,
    pub tx_timestamp_ext_offset: Option<u16>,
    pub rx_layout_ext_offset: Option<u16>,
    pub rx_checksum_ext_offset: Option<u16>,
    pub rx_timestamp_ext_offset: Option<u16>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RxPayloadOrigin {
    ZeroCopyUmemPinned,
    SpilledToNumaSlab,
    SpilledToHeap,
    CrossNumaCopied,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct QueueSnapshot {
    pub interface_index: u32,
    pub queue_id: u32,
    pub numa_node: u32,
    pub operational: bool,
    pub rx_ring_used: u32,
    pub rx_ring_capacity: u32,
    pub tx_ring_used: u32,
    pub tx_ring_capacity: u32,
    pub fill_ring_used: u32,
    pub fill_ring_capacity: u32,
    pub completion_ring_used: u32,
    pub completion_ring_capacity: u32,
    pub umem_total_frames: u32,
    pub umem_pinned_rx_frames: u32,
    pub umem_in_flight_tx_frames: u32,
    pub umem_free_tx_frames: u32,
    pub tx_completion_latency_last_us: u64,
    pub tx_completion_latency_max_us: u64,
    pub last_hw_rx_timestamp: Option<u64>,
    pub last_hw_wire_tx_timestamp: Option<u64>,
    pub affinity_drift_events: u64,
    pub rx_processor_affinity: Option<Cpu>,
    pub tx_processor_affinity: Option<Cpu>,
}

#[derive(Clone, Copy, Debug)]
pub struct XskConfig {
    pub interface_index: u32,
    pub queue_id: u32,
    pub numa_node: u32,
    pub layout: FrameLayout,
    pub ring_size: u32,
    pub rx_ring_size: u32,
    pub fill_ring_size: u32,
    pub tx_ring_size: u32,
    pub completion_ring_size: u32,
    pub umem_frames: u32,
    pub max_umem_frames_per_flow: u32,
    pub spill_threshold_pct: u8,
    pub large_pages: LargePagesPolicy,
    pub tx_checksum_offload: FeatureToggle,
    pub rx_checksum_offload: FeatureToggle,
    pub hw_timestamps: FeatureToggle,
    pub poll_mode: PollMode,
}

impl XskConfig {
    /// Derive locality and L3 MTU from one actual interface snapshot.
    ///
    /// # Errors
    /// Queue parameters, MTU or memory layout are invalid.
    pub fn for_queue(
        nic: &Nic,
        queue_id: u32,
        ring_size: u32,
        coalesced_l3: u32,
        headroom: u16,
    ) -> io::Result<Self> {
        if let Some(rss) = nic.rss {
            let queues = if rss.enabled {
                rss.configured_queues
            } else {
                1
            };
            if queue_id >= queues {
                return Err(invalid(
                    "queue id outside the adapter's active RSS configuration",
                ));
            }
        }
        let umem_frames = ring_size
            .checked_mul(2)
            .ok_or_else(|| invalid("UMEM frame count overflow"))?;
        let config = Self {
            interface_index: nic.index,
            queue_id,
            numa_node: nic
                .numa_node
                .ok_or_else(|| invalid("adapter NUMA node unavailable"))?,
            layout: FrameLayout::for_mtu(nic.mtu, coalesced_l3, headroom)?,
            ring_size,
            rx_ring_size: ring_size,
            fill_ring_size: ring_size,
            tx_ring_size: ring_size,
            completion_ring_size: ring_size,
            umem_frames,
            max_umem_frames_per_flow: (ring_size / 4).max(8),
            spill_threshold_pct: 25,
            large_pages: LargePagesPolicy::Disabled,
            tx_checksum_offload: FeatureToggle::Disabled,
            rx_checksum_offload: FeatureToggle::Disabled,
            hw_timestamps: FeatureToggle::Disabled,
            poll_mode: PollMode::Adaptive,
        };
        config.bytes()?;
        Ok(config)
    }

    /// Build an enterprise queue configuration from `XdpConfig` and discovered `Nic` capabilities.
    ///
    /// # Errors
    /// Enterprise settings cannot form a valid queue layout.
    pub fn from_enterprise(
        nic: &Nic,
        queue_id: u32,
        xdp: &XdpConfig,
        mtu_override: Option<u32>,
    ) -> io::Result<Self> {
        if let Some(rss) = nic.rss {
            let queues = if rss.enabled {
                rss.configured_queues.max(1)
            } else {
                1
            };
            if queue_id >= queues {
                return Err(invalid(
                    "queue id outside the adapter's active RSS configuration",
                ));
            }
        }
        let effective_mtu = mtu_override.unwrap_or(nic.mtu);
        let mut layout = FrameLayout::for_mtu(effective_mtu, 0, xdp.headroom)?;
        if xdp.frame_size > layout.chunk() {
            layout = FrameLayout::for_mtu(
                xdp.frame_size.saturating_sub(32 + u32::from(xdp.headroom)),
                0,
                xdp.headroom,
            )?;
        }
        let min_frames = xdp
            .fill_ring_size
            .checked_add(xdp.tx_ring_size)
            .ok_or_else(|| invalid("ring sum overflow"))?;
        let umem_frames = xdp
            .umem_frames_per_queue
            .max(min_frames.next_power_of_two());
        let cfg = Self {
            interface_index: nic.index,
            queue_id,
            numa_node: nic.numa_node.unwrap_or(0),
            layout,
            ring_size: xdp.rx_ring_size,
            rx_ring_size: xdp.rx_ring_size,
            fill_ring_size: xdp.fill_ring_size,
            tx_ring_size: xdp.tx_ring_size,
            completion_ring_size: xdp.completion_ring_size,
            umem_frames,
            max_umem_frames_per_flow: xdp.max_umem_frames_per_flow,
            spill_threshold_pct: xdp.umem_spill_threshold_pct,
            large_pages: xdp.large_pages,
            tx_checksum_offload: xdp.tx_checksum_offload,
            rx_checksum_offload: xdp.rx_checksum_offload,
            hw_timestamps: xdp.hw_timestamps,
            poll_mode: xdp.poll_mode,
        };
        cfg.bytes()?;
        Ok(cfg)
    }

    #[must_use]
    pub const fn frame_layout(self) -> FrameLayout {
        self.layout
    }

    fn effective_counts(self) -> io::Result<(u32, u32, u32, u32, u32)> {
        let rx = if self.rx_ring_size == 0 {
            self.ring_size
        } else {
            self.rx_ring_size
        };
        let fill = if self.fill_ring_size == 0 {
            self.ring_size
        } else {
            self.fill_ring_size
        };
        let tx = if self.tx_ring_size == 0 {
            self.ring_size
        } else {
            self.tx_ring_size
        };
        let comp = if self.completion_ring_size == 0 {
            self.ring_size
        } else {
            self.completion_ring_size
        };
        let frames = if self.umem_frames == 0 {
            self.ring_size.saturating_mul(2)
        } else {
            self.umem_frames
        };
        if self.interface_index == 0
            || !rx.is_power_of_two()
            || !fill.is_power_of_two()
            || !tx.is_power_of_two()
            || !comp.is_power_of_two()
            || rx < 2
            || fill < 2
            || tx < 2
            || comp < 2
            || frames < fill.saturating_add(tx)
        {
            return Err(invalid(
                "invalid interface index, XSK ring size, or UMEM frame budget",
            ));
        }
        Ok((rx, fill, tx, comp, frames))
    }

    fn bytes(self) -> io::Result<usize> {
        let (_, _, _, _, frames) = self.effective_counts()?;
        let total = u64::from(self.layout.chunk()) * u64::from(frames);
        // Microsoft's v1.4.0 XSK UMEM registration rejects TotalSize > MAXULONG.
        if total > u64::from(u32::MAX) {
            return Err(invalid("XSK UMEM exceeds the single-registration limit"));
        }
        usize::try_from(total).map_err(io::Error::other)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Owner {
    Fill,
    UserRx,
    /// Borrowed zero-copy by `Bytes` (`UmemRxBytesOwner`) inside userspace TCP receive/send buffers.
    /// CANNOT be recycled to `Fill` until `FrameReturnQueue` reports `Bytes` refcount == 0!
    PinnedRx,
    FreeTx,
    UserTx,
    InFlight,
    Refill,
}

#[derive(Clone, Copy)]
struct Slot {
    owner: Owner,
    generation: u64,
    batch: u64,
    offset: u16,
    rx_len: u32,
    tx_submit_qpc: i64,
    rx_hw_timestamp: Option<u64>,
    rx_checksum_ok: bool,
}

struct Queue {
    id: u64,
    nic: u32,
    layout: FrameLayout,
    base: NonNull<u8>,
    arena: Option<Arc<Arena>>,
    returns: Arc<FrameReturnQueue>,
    slab: Option<NumaSlabPool>,
    slots: Vec<Slot>,
    rx_count: u32,
    max_pinned_rx: u32,
    max_umem_per_flow: u32,
    free: Vec<u32>,
    refill: Vec<u32>,
    serial: u64,
    flight: usize,
    qpc_hz: i64,
    tx_completion_last_us: u64,
    tx_completion_max_us: u64,
    last_hw_rx_ts: Option<u64>,
    last_hw_wire_tx_ts: Option<u64>,
    offloads: NegotiatedOffloads,
    fill: Ring<u64>,
    rx: Ring<Descriptor>,
    tx: Ring<Descriptor>,
    completion: Ring<u64>,
}
// SAFETY: `Queue` is exclusively owned by a single worker thread; its `base` pointer
// refers to the committed `Arc<Arena>` mapping which outlives all operations.
unsafe impl Send for Queue {}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

impl Queue {
    fn new(
        cfg: XskConfig,
        base: NonNull<u8>,
        arena: Option<Arc<Arena>>,
        info: &InfoSet,
        offloads: NegotiatedOffloads,
    ) -> io::Result<Self> {
        let (rx_n, fill_n, tx_n, comp_n, total_frames) = cfg.effective_counts()?;
        let rx_pool_frames = total_frames - tx_n;
        let fill = Ring::map(info.fill, fill_n)?;
        let (p, room) = fill.writable(fill_n as usize)?;
        if room != fill_n as usize {
            return Err(invalid("new fill ring was not empty"));
        }
        let mut slots = vec![
            Slot {
                owner: Owner::Refill,
                generation: 0,
                batch: 0,
                offset: 0,
                rx_len: 0,
                tx_submit_qpc: 0,
                rx_hw_timestamp: None,
                rx_checksum_ok: false,
            };
            total_frames as usize
        ];
        for s in &mut slots[..fill_n as usize] {
            s.owner = Owner::Fill;
        }
        for s in &mut slots[rx_pool_frames as usize..] {
            s.owner = Owner::FreeTx;
        }
        let mut refill = Vec::with_capacity(rx_pool_frames as usize);
        for idx in (fill_n..rx_pool_frames).rev() {
            refill.push(idx);
        }
        let max_pinned_rx = rx_pool_frames.saturating_mul(u32::from(
            100u8.saturating_sub(cfg.spill_threshold_pct.clamp(5, 90)),
        )) / 100;
        let slab = NumaSlabPool::new(
            cfg.numa_node,
            cfg.layout.max_tx_frame() as usize,
            rx_n.clamp(64, 4096),
        )
        .ok();
        let return_cap = rx_pool_frames.next_power_of_two().max(16);
        let mut q = Self {
            id: NEXT_ID
                .try_update(Relaxed, Relaxed, |x| x.checked_add(1))
                .map_err(|_| invalid("arena identity exhausted"))?,
            nic: cfg.interface_index,
            layout: cfg.layout,
            base,
            arena,
            returns: Arc::new(FrameReturnQueue::new(return_cap)?),
            slab,
            slots,
            rx_count: rx_pool_frames,
            max_pinned_rx: max_pinned_rx.max(1),
            max_umem_per_flow: cfg.max_umem_frames_per_flow.max(1),
            free: (rx_pool_frames..total_frames).rev().collect(),
            refill,
            serial: 0,
            flight: 0,
            qpc_hz: qpc_hz(),
            tx_completion_last_us: 0,
            tx_completion_max_us: 0,
            last_hw_rx_ts: None,
            last_hw_wire_tx_ts: None,
            offloads,
            fill,
            rx: Ring::map(info.rx, rx_n)?,
            tx: Ring::map(info.tx, tx_n)?,
            completion: Ring::map(info.completion, comp_n)?,
        };
        for i in 0..fill_n {
            q.fill.write(
                p.wrapping_add(i),
                u64::from(i) * u64::from(q.layout.chunk()),
            );
        }
        q.fill.publish(p, fill_n)?;
        Ok(q)
    }

    fn next_batch(&mut self) -> io::Result<u64> {
        self.serial = self
            .serial
            .checked_add(1)
            .ok_or_else(|| invalid("lease generation exhausted"))?;
        Ok(self.serial)
    }

    fn lease(&self, i: u32) -> PacketFrame {
        let slot = &self.slots[i as usize];
        PacketFrame {
            arena: self.id,
            generation: slot.generation,
            index: i,
            offset: slot.offset,
            len: slot.rx_len,
            path: PacketPath {
                link: LinkLayer::Ethernet,
                direction: Direction::Outbound,
                interface_index: self.nic,
                subinterface_index: 0,
            },
        }
    }

    fn slot(&self, f: PacketFrame) -> io::Result<&Slot> {
        let s = self
            .slots
            .get(f.index as usize)
            .ok_or_else(|| invalid("invalid frame index"))?;
        let foreign_arena = f.arena != self.id;
        if foreign_arena
            || s.generation != f.generation
            || s.offset != f.offset
            || !matches!(s.owner, Owner::UserRx | Owner::UserTx)
        {
            return Err(invalid("stale, pinned, or foreign packet lease"));
        }
        Ok(s)
    }

    fn range(&self, f: PacketFrame) -> io::Result<(usize, usize)> {
        let s = self.slot(f)?;
        let available = if s.owner == Owner::UserRx {
            s.rx_len
        } else {
            self.layout.chunk() - u32::from(f.offset)
        };
        Ok((
            f.index as usize * self.layout.chunk() as usize + usize::from(f.offset),
            available as usize,
        ))
    }

    fn payload(&self, f: PacketFrame) -> io::Result<&[u8]> {
        let (offset, cap) = self.range(f)?;
        if f.len() > cap {
            return Err(invalid("frame length exceeds lease"));
        }
        Ok(unsafe { std::slice::from_raw_parts(self.base.as_ptr().add(offset), f.len()) })
    }

    fn buffer(&mut self, f: PacketFrame) -> io::Result<&mut [u8]> {
        let (offset, len) = self.range(f)?;
        Ok(unsafe { std::slice::from_raw_parts_mut(self.base.as_ptr().add(offset), len) })
    }

    fn base_index(&self, base: u64) -> io::Result<u32> {
        let chunk = u64::from(self.layout.chunk());
        if !base.is_multiple_of(chunk) || base / chunk >= self.slots.len() as u64 {
            return Err(invalid("driver returned address outside registered chunks"));
        }
        u32::try_from(base / chunk).map_err(io::Error::other)
    }

    /// Reclaim UMEM RX frames whose `Bytes` (`UmemRxBytesOwner`) refcount reached 0.
    fn reap_returned_pins(&mut self) -> io::Result<()> {
        let mut returned = [0u32; MAX_BURST];
        loop {
            let count = self.returns.pop_batch(&mut returned);
            if count == 0 {
                break;
            }
            for &idx in &returned[..count] {
                let s = self
                    .slots
                    .get_mut(idx as usize)
                    .ok_or_else(|| invalid("corrupt returned pinned frame index"))?;
                if s.owner != Owner::PinnedRx {
                    return Err(invalid("returned UMEM frame was not in PinnedRx state"));
                }
                s.owner = Owner::Refill;
                self.refill.push(idx);
            }
        }
        Ok(())
    }

    /// Convert `[sub_offset .. f.len()]` of an exclusively-owned `UserRx` frame into `Bytes`.
    /// - When UMEM headroom and per-flow quota permit (and `!cross_numa`), pins the UMEM
    ///   slot zero-copy (`Owner::UserRx -> Owner::PinnedRx`); caller must NOT pass `f` to `release_rx`.
    /// - Otherwise, proactively copies into the NUMA-local preallocated slab while exclusive
    ///   ownership is still held; `f` stays `Owner::UserRx` for immediate batch `release_rx`.
    fn extract_rx_bytes(
        &mut self,
        f: PacketFrame,
        sub_offset: usize,
        flow_quota: Option<&Arc<FlowUmemQuota>>,
        cross_numa: bool,
        counters: Option<&CopyBoundaryCounters>,
    ) -> io::Result<(Bytes, RxPayloadOrigin)> {
        if self.slot(f)?.owner != Owner::UserRx {
            return Err(invalid("only user-owned RX frames may be pinned"));
        }
        let (base_off, cap) = self.range(f)?;
        if f.len() > cap || sub_offset > f.len() {
            return Err(invalid("RX sub-slice exceeds UMEM frame bounds"));
        }
        let slice_len = f.len() - sub_offset;
        let ptr = unsafe { NonNull::new_unchecked(self.base.as_ptr().add(base_off + sub_offset)) };

        if !cross_numa
            && let Some(arena) = &self.arena
            && self.returns.pinned() < self.max_pinned_rx
        {
            let flow_ok = match flow_quota {
                Some(q) => q.try_acquire(self.max_umem_per_flow),
                None => true,
            };
            if flow_ok {
                let s = self
                    .slots
                    .get_mut(f.index as usize)
                    .ok_or_else(|| invalid("invalid RX slot"))?;
                s.owner = Owner::PinnedRx;
                s.generation = s.generation.wrapping_add(1);
                if let Err(e) = self.returns.on_pin(f.index) {
                    s.owner = Owner::UserRx;
                    s.generation = f.generation;
                    if let Some(q) = flow_quota {
                        q.release();
                    }
                    return Err(e);
                }
                if let Some(c) = counters {
                    c.rx_umem_zero_copy_pinned.fetch_add(1, Relaxed);
                    c.rx_umem_pinned_bytes.fetch_add(slice_len as u64, Relaxed);
                }
                let bytes = unsafe {
                    UmemRxBytesOwner::into_bytes(
                        Arc::clone(arena),
                        Arc::clone(&self.returns),
                        flow_quota.cloned(),
                        f.index,
                        ptr,
                        slice_len,
                    )
                };
                return Ok((bytes, RxPayloadOrigin::ZeroCopyUmemPinned));
            }
        }

        // Proactive exclusive-ownership spillback to NUMA-local slab (or cross-NUMA isolation copy).
        let raw_slice = unsafe { std::slice::from_raw_parts(ptr.as_ptr(), slice_len) };
        let (bytes, from_slab) = self.slab.as_ref().map_or_else(
            || (Bytes::copy_from_slice(raw_slice), false),
            |slab| slab.copy_into_numa_bytes(raw_slice),
        );
        if let Some(c) = counters {
            if cross_numa {
                c.rx_cross_numa_copy.fetch_add(1, Relaxed);
                c.rx_cross_numa_bytes.fetch_add(slice_len as u64, Relaxed);
            } else {
                c.rx_spillback_bytes.fetch_add(slice_len as u64, Relaxed);
                if from_slab {
                    c.rx_spillback_to_numa_slab.fetch_add(1, Relaxed);
                }
            }
            if !from_slab {
                c.rx_heap_spill_packets.fetch_add(1, Relaxed);
                c.rx_heap_spill_bytes.fetch_add(slice_len as u64, Relaxed);
            }
        }
        let origin = if cross_numa {
            RxPayloadOrigin::CrossNumaCopied
        } else if from_slab {
            RxPayloadOrigin::SpilledToNumaSlab
        } else {
            RxPayloadOrigin::SpilledToHeap
        };
        Ok((bytes, origin))
    }

    fn rx(&mut self, out: &mut [PacketFrame]) -> io::Result<usize> {
        self.reap_returned_pins()?;
        if !self.refill.is_empty() {
            self.replenish()?;
        }
        let (start, n) = self.rx.readable(out.len().min(MAX_BURST))?;
        if n == 0 {
            return Ok(0);
        }
        let generation = self.next_batch()?;
        let rx_csum_ext = self.offloads.rx_checksum_ext_offset;
        let rx_ts_ext = self.offloads.rx_timestamp_ext_offset;

        for (k, f) in out[..n].iter_mut().enumerate() {
            let ring_idx = start.wrapping_add(u32::try_from(k).map_err(io::Error::other)?);
            let d = self.rx.read(ring_idx);
            let i = self.base_index(d.address & 0x0000_ffff_ffff_ffff)?;
            let offset = (d.address >> 48) as u16;
            let hw_ts = rx_ts_ext.and_then(|off| self.rx.read_extension::<u64>(ring_idx, off));
            let csum_ok = rx_csum_ext
                .and_then(|off| {
                    self.rx
                        .read_extension::<FrameChecksumExtension>(ring_idx, off)
                })
                .is_some_and(api::FrameChecksumExtension::rx_l4_succeeded);

            let s = &mut self.slots[i as usize];
            if s.owner != Owner::Fill
                || s.batch == generation
                || d.length == 0
                || d.length > self.layout.chunk() - u32::from(offset).min(self.layout.chunk())
            {
                return Err(invalid("invalid or duplicate XSK RX descriptor"));
            }
            s.batch = generation;
            s.rx_hw_timestamp = hw_ts.filter(|&t| t != 0);
            s.rx_checksum_ok = csum_ok;
            if let Some(ts) = s.rx_hw_timestamp {
                self.last_hw_rx_ts = Some(ts);
            }
            *f = PacketFrame {
                arena: self.id,
                generation,
                index: i,
                offset,
                len: d.length,
                path: PacketPath {
                    link: LinkLayer::Ethernet,
                    direction: Direction::Inbound,
                    interface_index: self.nic,
                    subinterface_index: 0,
                },
            };
        }
        for f in &out[..n] {
            let s = &mut self.slots[f.index as usize];
            s.owner = Owner::UserRx;
            s.generation = generation;
            s.offset = f.offset;
            s.rx_len = f.len;
        }
        self.rx
            .consume(start, u32::try_from(n).map_err(io::Error::other)?)?;
        Ok(n)
    }

    fn validate_batch(
        &mut self,
        frames: &[PacketFrame],
        allowed: impl Fn(Owner) -> bool,
    ) -> io::Result<()> {
        let mark = self.next_batch()?;
        for &f in frames {
            let s = self.slot(f)?;
            if !allowed(s.owner) || s.batch == mark {
                return Err(invalid("invalid or duplicate frame ownership"));
            }
            self.slots[f.index as usize].batch = mark;
        }
        Ok(())
    }

    fn replenish(&mut self) -> io::Result<()> {
        if self.refill.is_empty() {
            return Ok(());
        }
        let (p, n) = self.fill.writable(self.refill.len())?;
        for k in 0..n {
            let i = self
                .refill
                .pop()
                .ok_or_else(|| invalid("fill ring over-reservation"))?;
            self.slots[i as usize].owner = Owner::Fill;
            self.fill.write(
                p.wrapping_add(u32::try_from(k).map_err(io::Error::other)?),
                u64::from(i) * u64::from(self.layout.chunk()),
            );
        }
        if n > 0 {
            self.fill
                .publish(p, u32::try_from(n).map_err(io::Error::other)?)?;
        }
        Ok(())
    }

    fn reap(&mut self) -> io::Result<()> {
        self.reap_returned_pins()?;
        let (p, n) = self.completion.readable(MAX_BURST)?;
        if n > 0 {
            let reap_qpc = qpc_now();
            let mark = self.next_batch()?;
            let tx_ts_ext = self.offloads.tx_timestamp_ext_offset;
            let mut indices = [0; MAX_BURST];
            for (k, i) in indices[..n].iter_mut().enumerate() {
                let c_idx = p.wrapping_add(u32::try_from(k).map_err(io::Error::other)?);
                *i = self.base_index(self.completion.read(c_idx))?;
                if let Some(off) = tx_ts_ext
                    && let Some(hw_ts) = self.completion.read_extension::<u64>(c_idx, off)
                    && hw_ts != 0
                {
                    self.last_hw_wire_tx_ts = Some(hw_ts);
                }
                let s = &mut self.slots[*i as usize];
                if s.owner != Owner::InFlight || s.batch == mark {
                    return Err(invalid("unexpected or duplicate TX completion"));
                }
                s.batch = mark;
                if s.tx_submit_qpc > 0 && reap_qpc >= s.tx_submit_qpc {
                    let delta =
                        u128::try_from(reap_qpc - s.tx_submit_qpc).map_err(io::Error::other)?;
                    let hz = u128::try_from(self.qpc_hz).map_err(io::Error::other)?;
                    let us = u64::try_from(delta * 1_000_000 / hz).unwrap_or(u64::MAX);
                    self.tx_completion_last_us = us;
                    if us > self.tx_completion_max_us {
                        self.tx_completion_max_us = us;
                    }
                }
            }
            for &i in &indices[..n] {
                let s = &mut self.slots[i as usize];
                if i < self.rx_count {
                    s.owner = Owner::Refill;
                    self.refill.push(i);
                } else {
                    s.owner = Owner::FreeTx;
                    self.free.push(i);
                }
            }
            self.flight -= n;
            self.completion
                .consume(p, u32::try_from(n).map_err(io::Error::other)?)?;
        }
        self.replenish()
    }

    fn alloc(&mut self, out: &mut [PacketFrame]) -> io::Result<usize> {
        self.reap()?;
        let n = out.len().min(self.free.len()).min(MAX_BURST);
        if n == 0 {
            return Ok(0);
        }
        let generation = self.next_batch()?;
        for f in &mut out[..n] {
            let i = self
                .free
                .pop()
                .ok_or_else(|| invalid("TX allocation over-reservation"))?;
            let s = &mut self.slots[i as usize];
            s.owner = Owner::UserTx;
            s.generation = generation;
            s.offset = self.layout.headroom();
            s.rx_len = 0;
            s.tx_submit_qpc = 0;
            *f = self.lease(i);
        }
        Ok(n)
    }

    fn release(&mut self, frames: &[PacketFrame], rx: bool) -> io::Result<usize> {
        self.reap_returned_pins()?;
        let n = frames.len().min(MAX_BURST);
        let frames = frames
            .get(..n)
            .ok_or_else(|| invalid("invalid release prefix"))?;
        self.validate_batch(frames, |s| {
            s == if rx { Owner::UserRx } else { Owner::UserTx }
        })?;
        for f in frames {
            let s = self
                .slots
                .get_mut(f.index as usize)
                .ok_or_else(|| invalid("invalid release slot"))?;
            if rx {
                // Return ownership even when the fill ring is saturated. The
                // existing bounded refill backlog owns the frame until room opens.
                s.owner = Owner::Refill;
                self.refill.push(f.index);
            } else {
                s.owner = Owner::FreeTx;
                self.free.push(f.index);
            }
        }
        if rx {
            self.replenish()?;
        }
        Ok(n)
    }

    fn submit_with_offload(
        &mut self,
        frames: &[PacketFrame],
        tx_offload_meta: Option<&[(FrameLayoutExtension, FrameChecksumExtension)]>,
    ) -> io::Result<usize> {
        if tx_offload_meta.is_some_and(|meta| meta.len() != frames.len()) {
            return Err(invalid("TX checksum metadata must match the frame batch"));
        }
        self.reap()?;
        let (start, n) = self.tx.writable(frames.len().min(MAX_BURST))?;
        if n == 0 {
            return Ok(0);
        }
        self.validate_batch(&frames[..n], |_| true)?;
        for &f in &frames[..n] {
            let bytes = self.payload(f)?;
            let l2 = ethernet_header(bytes)?;
            if bytes.len() - l2 > self.layout.mtu() as usize {
                return Err(invalid("TX exceeds MTU; segment before submission"));
            }
        }
        let submit_qpc = qpc_now();
        let layout_ext = self.offloads.tx_layout_ext_offset;
        let csum_ext = self.offloads.tx_checksum_ext_offset;

        for (k, &f) in frames[..n].iter().enumerate() {
            let ring_idx = start.wrapping_add(u32::try_from(k).map_err(io::Error::other)?);
            let address =
                (u64::from(f.index) * u64::from(self.layout.chunk())) | (u64::from(f.offset) << 48);
            self.tx.write(
                ring_idx,
                Descriptor {
                    address,
                    length: f.len,
                    reserved: 0,
                },
            );
            if let (Some(l_off), Some(c_off)) = (layout_ext, csum_ext) {
                // SDK XdpFrameTxChecksumActionPassthrough is zero. Write a
                // fresh extension even when no checksum offload is requested,
                // because a reused descriptor may contain stale Required bits.
                let (layout, checksum) = tx_offload_meta
                    .and_then(|meta| meta.get(k))
                    .copied()
                    .unwrap_or_default();
                if !self.tx.write_extension(ring_idx, l_off, layout)
                    || !self.tx.write_extension(ring_idx, c_off, checksum)
                {
                    return Err(invalid("TX checksum extension exceeds descriptor stride"));
                }
            }
            let s = &mut self.slots[f.index as usize];
            s.owner = Owner::InFlight;
            s.tx_submit_qpc = submit_qpc;
        }
        self.flight += n;
        self.tx
            .publish(start, u32::try_from(n).map_err(io::Error::other)?)?;
        Ok(n)
    }

    fn submit(&mut self, frames: &[PacketFrame]) -> io::Result<usize> {
        self.submit_with_offload(frames, None)
    }
}

///
/// # Errors
/// The Ethernet header is incomplete or unsupported.
pub fn ethernet_header(b: &[u8]) -> io::Result<usize> {
    let mut len = 14;
    loop {
        let t = b
            .get(len - 2..len)
            .ok_or_else(|| invalid("short Ethernet header"))?;
        if !matches!(t, [0x81 | 0x91, 0x00] | [0x88, 0xa8]) {
            return Ok(len);
        }
        if len >= 22 {
            return Err(invalid("unsupported VLAN tag depth"));
        }
        len += 4;
    }
}

struct AsyncNotifier {
    event: Handle,
    overlapped: NonNull<OVERLAPPED>,
    armed: bool,
}
// SAFETY: the queue owner exclusively controls submission and cancellation. The
// OVERLAPPED allocation has a stable address and its event remains live until
// Resources::close has observed completion or deliberately retained resources.
unsafe impl Send for AsyncNotifier {}

impl AsyncNotifier {
    fn new() -> io::Result<Self> {
        let ev = unsafe { CreateEventW(null_mut(), 0, 0, null_mut()) };
        let event = Handle::new(ev).map_err(|_| io::Error::last_os_error())?;
        let mut overlapped = Box::new(OVERLAPPED::default());
        overlapped.hEvent = event.raw();
        Ok(Self {
            event,
            overlapped: NonNull::from(Box::leak(overlapped)),
            armed: false,
        })
    }
}

impl Drop for AsyncNotifier {
    fn drop(&mut self) {
        if !self.armed {
            // SAFETY: this is the unique allocation from Box::leak. No pending
            // operation remains; Resources::close retains an armed notifier on error.
            unsafe {
                drop(Box::from_raw(self.overlapped.as_ptr()));
            }
        }
    }
}

struct Program {
    handle: Handle,
    _ports: Box<[u8; 8192]>,
}

struct Resources {
    async_notifier: Option<AsyncNotifier>,
    program: Option<Program>,
    socket: Option<Handle>,
    arena: Option<Arc<Arena>>,
    api: Option<Api>,
}

impl Resources {
    fn close(&mut self) -> io::Result<()> {
        if let (Some(api), Some(sock), Some(notifier)) = (
            self.api.as_ref(),
            self.socket.as_ref(),
            self.async_notifier.as_mut(),
        ) && notifier.armed
        {
            api.cancel_async(sock.raw(), notifier.overlapped)?;
            notifier.armed = false;
        }
        self.async_notifier.take();
        if let Some(p) = self.program.as_mut() {
            p.handle.close()?;
        }
        self.program.take();
        if let Some(h) = self.socket.as_mut() {
            h.close()?;
        }
        self.socket.take();
        self.arena.take();
        self.api.take();
        Ok(())
    }
}

impl Drop for Resources {
    fn drop(&mut self) {
        if let Err(e) = self.close() {
            cleanup_error("XSK close; retaining registered memory", &e);
            mem::forget(self.async_notifier.take());
            mem::forget(self.program.take());
            mem::forget(self.socket.take());
            mem::forget(self.arena.take());
            mem::forget(self.api.take());
        }
    }
}

/// Result of a queue probe. `FallbackRequired` is a handoff to orchestration.
pub enum QueueProbe {
    Active {
        socket: Box<XskBackend>,
        native_failure: Option<io::Error>,
    },
    FallbackRequired {
        native: io::Error,
        generic: io::Error,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AffinityPolicy {
    FailClosed,
    StableDispatch,
    Drifted,
}

pub struct XskBackend {
    q: Queue,
    r: Resources,
    config: XskConfig,
    mode: XdpMode,
    activated: bool,
    hooks_verified: bool,
    redirect_attached: bool,
    rx_hook: Option<HookId>,
    tx_hook: Option<HookId>,
    rx_affinity: Option<Cpu>,
    tx_affinity: Option<Cpu>,
    affinity_drift_events: u64,
    affinity_policy: AffinityPolicy,
    notify_error: Option<io::Error>,
}

fn negotiate_offloads(
    api: &Api,
    h: api::H,
    cfg: &XskConfig,
    large_pages: bool,
) -> NegotiatedOffloads {
    let mut out = NegotiatedOffloads {
        large_pages,
        ..Default::default()
    };
    if !api.is_v3() {
        return out;
    }

    // Checksum transmit offload: must be enabled AFTER XskBind and BEFORE TX ring size.
    if cfg.tx_checksum_offload != FeatureToggle::Disabled {
        let cur = api
            .get_initialized(
                h,
                option::TX_OFFLOAD_CURRENT_CHECKSUM,
                ChecksumConfiguration::initialized(),
            )
            .ok();
        let enable: u32 = 1;
        if api.set(h, option::TX_OFFLOAD_CHECKSUM, &enable).is_ok() {
            out.checksums.tx_checksum = true;
            out.checksums.tx_checksum_tcp_options = cur.is_some_and(|c| c.tcp_options != 0);
        } else if cur.is_some_and(|c| c.enabled != 0) {
            out.checksums.tx_checksum = true;
            out.checksums.tx_checksum_tcp_options = cur.is_some_and(|c| c.tcp_options != 0);
        }
    }

    // Checksum receive offload: must be enabled AFTER XskBind and BEFORE RX ring size.
    if cfg.rx_checksum_offload != FeatureToggle::Disabled {
        let cur = api
            .get_initialized(
                h,
                option::RX_OFFLOAD_CURRENT_CHECKSUM,
                ChecksumConfiguration::initialized(),
            )
            .ok();
        let enable: u32 = 1;
        if api.set(h, option::RX_OFFLOAD_CHECKSUM, &enable).is_ok()
            || cur.is_some_and(|c| c.enabled != 0)
        {
            out.checksums.rx_checksum = true;
        }
    }

    // Hardware RX / TX timestamps (optional; graceful fallback when unsupported).
    if cfg.hw_timestamps != FeatureToggle::Disabled {
        let enable: u32 = 1;
        if api.set(h, option::RX_OFFLOAD_TIMESTAMP, &enable).is_ok() {
            out.timestamps.rx_timestamp = true;
        }
        if api.set(h, option::TX_OFFLOAD_TIMESTAMP, &enable).is_ok() {
            out.timestamps.tx_timestamp = true;
        }
    }

    // Optional kernel poll mode hint (experimental sockopt; NOT_SUPPORTED on official retail xdp.sys is expected).
    let desired_poll: u32 = match cfg.poll_mode {
        PollMode::BusyPoll => 1,    // XSK_POLL_MODE_BUSY
        PollMode::EventDriven => 2, // XSK_POLL_MODE_SOCKET
        PollMode::Adaptive => 0,    // XSK_POLL_MODE_DEFAULT
    };
    if api.set(h, option::POLL_MODE, &desired_poll).is_ok() {
        out.kernel_poll_mode = Some(desired_poll);
    }

    out
}

fn query_extension_offsets(api: &Api, h: api::H, offloads: &mut NegotiatedOffloads) {
    if !api.is_v3() {
        return;
    }
    if offloads.checksums.tx_checksum {
        offloads.tx_layout_ext_offset = api.get::<u16>(h, option::TX_FRAME_LAYOUT_EXT).ok();
        offloads.tx_checksum_ext_offset = api.get::<u16>(h, option::TX_FRAME_CHECKSUM_EXT).ok();
        if offloads.tx_layout_ext_offset.is_none() || offloads.tx_checksum_ext_offset.is_none() {
            offloads.checksums.tx_checksum = false;
        }
    }
    if offloads.checksums.rx_checksum {
        offloads.rx_layout_ext_offset = api.get::<u16>(h, option::RX_FRAME_LAYOUT_EXT).ok();
        offloads.rx_checksum_ext_offset = api.get::<u16>(h, option::RX_FRAME_CHECKSUM_EXT).ok();
        if offloads.rx_checksum_ext_offset.is_none() {
            offloads.checksums.rx_checksum = false;
        }
    }
    if offloads.timestamps.rx_timestamp {
        offloads.rx_timestamp_ext_offset = api.get::<u16>(h, option::RX_FRAME_TIMESTAMP_EXT).ok();
        if offloads.rx_timestamp_ext_offset.is_none() {
            offloads.timestamps.rx_timestamp = false;
        }
    }
    if offloads.timestamps.tx_timestamp {
        offloads.tx_timestamp_ext_offset = api.get::<u16>(h, option::TX_FRAME_TIMESTAMP_EXT).ok();
        if offloads.tx_timestamp_ext_offset.is_none() {
            offloads.timestamps.tx_timestamp = false;
        }
    }
}

impl XskBackend {
    ///
    /// # Errors
    /// Opening, binding, configuring or activating the XSK fails.
    pub fn open(cfg: XskConfig, mode: XdpMode, dll: Option<&Path>) -> io::Result<Self> {
        let bytes = cfg.bytes()?;
        let (rx_n, fill_n, tx_n, comp_n, _) = cfg.effective_counts()?;
        let api = Api::load(dll)?;
        let async_notifier = if api.is_v3() {
            AsyncNotifier::new().ok()
        } else {
            None
        };
        let mut r = Resources {
            async_notifier,
            program: None,
            socket: None,
            arena: None,
            api: Some(api),
        };
        let api = r
            .api
            .as_ref()
            .ok_or_else(|| invalid("XDP API unavailable"))?;
        r.socket = Some(api.socket()?);
        let h = r
            .socket
            .as_ref()
            .ok_or_else(|| invalid("XSK socket unavailable"))?
            .raw();
        let arena = Arc::new(Arena::with_policy(bytes, cfg.numa_node, cfg.large_pages)?);
        let base = arena.base;
        let large_pages = arena.large_pages;
        r.arena = Some(Arc::clone(&arena));

        // Official XSK state machine ordering (`afxdp.h` & `afxdp_experimental.h`):
        // 1. Register UMEM
        api.set(
            h,
            option::UMEM,
            &Registration {
                size: bytes as u64,
                chunk: cfg.layout.chunk(),
                headroom: cfg.layout.headroom().into(),
                base: base.as_ptr(),
            },
        )?;
        // 2. Bind to (interface_index, queue_id) with explicit Native or Generic flags
        api.bind(h, cfg.interface_index, cfg.queue_id, mode.bind())?;
        // 3. Negotiate offloads BEFORE setting RX/TX ring sizes
        let mut offloads = negotiate_offloads(api, h, &cfg, large_pages);
        // 4. Configure RX, Fill, TX, and Completion ring sizes
        for (opt, sz) in [
            (option::RX_SIZE, rx_n),
            (option::FILL_SIZE, fill_n),
            (option::TX_SIZE, tx_n),
            (option::COMPLETION_SIZE, comp_n),
        ] {
            api.set(h, opt, &sz)?;
        }
        // 5. Query negotiated frame descriptor extension offsets
        query_extension_offsets(api, h, &mut offloads);
        // 6. Activate XSK datapath
        api.activate(h)?;

        // 7. Verify actual RX/TX hook IDs and query initial hardware RSS processor affinities
        let rx_hook = api.get::<HookId>(h, option::RX_HOOK_ID).ok();
        let tx_hook = api.get::<HookId>(h, option::TX_HOOK_ID).ok();
        let hooks_verified = match (rx_hook, tx_hook) {
            (Some(rx_h), Some(tx_h)) => rx_h.is_valid_rx_inspect() && tx_h.is_valid_tx_inject(),
            // Legacy v1/v2 table might not expose HOOK_ID sockopt; v3 always does.
            _ => !api.is_v3(),
        };
        let rx_affinity = api
            .get::<ProcessorNumber>(h, option::RX_PROCESSOR_AFFINITY)
            .ok()
            .map(Cpu::from);
        let tx_affinity = api
            .get::<ProcessorNumber>(h, option::TX_PROCESSOR_AFFINITY)
            .ok()
            .map(Cpu::from);

        let info = api.get::<InfoSet>(h, option::RING_INFO)?;
        let q = Queue::new(cfg, base, Some(arena), &info, offloads)?;
        let mut x = Self {
            q,
            r,
            config: cfg,
            mode,
            activated: true,
            hooks_verified,
            redirect_attached: false,
            rx_hook,
            tx_hook,
            rx_affinity,
            tx_affinity,
            affinity_drift_events: 0,
            affinity_policy: AffinityPolicy::FailClosed,
            notify_error: None,
        };
        x.kick()?;
        Ok(x)
    }

    #[must_use]
    pub fn probe(cfg: XskConfig, dll: Option<&Path>) -> QueueProbe {
        match Self::open(cfg, XdpMode::Native, dll) {
            Ok(socket) => QueueProbe::Active {
                socket: Box::new(socket),
                native_failure: None,
            },
            Err(native) => match Self::open(cfg, XdpMode::Generic, dll) {
                Ok(socket) => QueueProbe::Active {
                    socket: Box::new(socket),
                    native_failure: Some(native),
                },
                Err(generic) => QueueProbe::FallbackRequired { native, generic },
            },
        }
    }

    #[must_use]
    pub fn api_version(&self) -> Option<u32> {
        self.r.api.as_ref().map(|api| api.version)
    }

    #[must_use]
    pub const fn xdp_mode(&self) -> XdpMode {
        self.mode
    }

    #[must_use]
    pub const fn config(&self) -> XskConfig {
        self.config
    }

    #[must_use]
    pub const fn offloads(&self) -> NegotiatedOffloads {
        self.q.offloads
    }

    /// True ONLY when XSK is activated, L2 RX/TX hooks are verified, an RX redirect
    /// program/map is attached, and no ring/notify fault has occurred.
    /// Never returns `true` merely because `XskBackend::open` succeeded!
    #[must_use]
    pub const fn is_operational(&self) -> bool {
        self.activated
            && self.hooks_verified
            && self.redirect_attached
            && self.notify_error.is_none()
    }

    #[must_use]
    pub fn raw_socket_handle(&self) -> Option<HANDLE> {
        self.r.socket.as_ref().map(Handle::raw)
    }

    #[must_use]
    pub const fn rx_processor_affinity(&self) -> Option<Cpu> {
        self.rx_affinity
    }

    #[must_use]
    pub const fn tx_processor_affinity(&self) -> Option<Cpu> {
        self.tx_affinity
    }

    #[must_use]
    pub const fn hooks(&self) -> (Option<HookId>, Option<HookId>) {
        (self.rx_hook, self.tx_hook)
    }

    #[must_use]
    pub fn driver_statistics(&self) -> Option<XskStatistics> {
        let (api, h) = self.api().ok()?;
        api.get::<XskStatistics>(h, option::STATISTICS).ok()
    }

    #[must_use]
    pub fn snapshot(&self) -> QueueSnapshot {
        QueueSnapshot {
            interface_index: self.config.interface_index,
            queue_id: self.config.queue_id,
            numa_node: self.config.numa_node,
            operational: self.is_operational(),
            rx_ring_used: self.q.rx.used_slots(),
            rx_ring_capacity: self.q.rx.capacity(),
            tx_ring_used: self.q.tx.used_slots(),
            tx_ring_capacity: self.q.tx.capacity(),
            fill_ring_used: self.q.fill.used_slots(),
            fill_ring_capacity: self.q.fill.capacity(),
            completion_ring_used: self.q.completion.used_slots(),
            completion_ring_capacity: self.q.completion.capacity(),
            umem_total_frames: u32::try_from(self.q.slots.len()).unwrap_or(u32::MAX),
            umem_pinned_rx_frames: self.q.returns.pinned(),
            umem_in_flight_tx_frames: u32::try_from(self.q.flight).unwrap_or(u32::MAX),
            umem_free_tx_frames: u32::try_from(self.q.free.len()).unwrap_or(u32::MAX),
            tx_completion_latency_last_us: self.q.tx_completion_last_us,
            tx_completion_latency_max_us: self.q.tx_completion_max_us,
            last_hw_rx_timestamp: self.q.last_hw_rx_ts,
            last_hw_wire_tx_timestamp: self.q.last_hw_wire_tx_ts,
            affinity_drift_events: self.affinity_drift_events,
            rx_processor_affinity: self.rx_affinity,
            tx_processor_affinity: self.tx_affinity,
        }
    }

    fn api(&self) -> io::Result<(&Api, api::H)> {
        let api = self
            .r
            .api
            .as_ref()
            .ok_or_else(|| invalid("XDP API unavailable"))?;
        let socket = self
            .r
            .socket
            .as_ref()
            .ok_or_else(|| invalid("XSK socket unavailable"))?;
        Ok((api, socket.raw()))
    }

    /// Attach a NIC-wide redirect (`eBPF` / `XSKMAP` / per-queue) across a set of open
    /// queues on the same NIC, marking all participating `XskBackend` instances operational.
    ///
    /// # Errors
    /// The queue group is invalid or redirect attachment fails.
    pub fn attach_nic_group(
        queues: &mut [Self],
        mechanism: crate::config::XdpRedirectMechanism,
        ebpf_program_path: Option<&str>,
        profile: &RedirectProfile,
    ) -> io::Result<NicRedirectAttachment> {
        if queues.is_empty() {
            return Err(invalid("cannot attach NIC group with zero queues"));
        }
        let first = queues.first().ok_or_else(|| invalid("empty queue group"))?;
        let if_index = first.config.interface_index;
        let mode = first.mode;
        let mut pairs = Vec::with_capacity(queues.len());
        for q in queues.iter() {
            if q.config.interface_index != if_index || q.mode != mode {
                return Err(invalid(
                    "NIC group queues must share interface_index and XdpMode",
                ));
            }
            pairs.push((
                q.config.queue_id,
                q.raw_socket_handle()
                    .ok_or_else(|| invalid("XSK socket unavailable"))?,
            ));
        }
        let attachment = NicRedirectAttachment::attach(
            first
                .r
                .api
                .as_ref()
                .ok_or_else(|| invalid("XDP API unavailable"))?,
            if_index,
            mode,
            mechanism,
            ebpf_program_path,
            profile,
            &pairs,
        )?;
        for q in queues.iter_mut() {
            q.redirect_attached = true;
        }
        Ok(attachment)
    }

    /// Explicit per-queue RX policy. Unmatched frames continue on the OS path.
    ///
    /// # Errors
    /// The target or port set is invalid, or redirect attachment fails.
    pub fn attach_tcp_destination(&mut self, ip: IpAddr, ports: &[NonZeroU16]) -> io::Result<()> {
        if ports.is_empty() || ip.is_unspecified() || self.r.program.is_some() {
            return Err(invalid(
                "require a destination, ports and an unattached RX queue",
            ));
        }
        let mut bits = Box::new([0u8; 8192]);
        for p in ports {
            let index = p.get().to_be() as usize;
            bits[index / 8] |= 1 << (index % 8);
        }
        let (api, h) = self.api()?;
        let handle = api.attach(
            h,
            self.config.interface_index,
            self.config.queue_id,
            self.mode.program(),
            ip,
            &bits,
        )?;
        self.r.program = Some(Program {
            handle,
            _ports: bits,
        });
        self.redirect_attached = true;
        Ok(())
    }

    /// Extract `[sub_offset .. frame.len()]` as `Bytes`, zero-copy pinning the UMEM slot
    /// when within flow & queue watermarks or proactively spilling to the NUMA-local slab.
    ///
    /// # Errors
    /// The frame is stale, foreign, not RX-owned or out of bounds.
    pub fn extract_rx_bytes(
        &mut self,
        frame: PacketFrame,
        sub_offset: usize,
        flow_quota: Option<&Arc<FlowUmemQuota>>,
        cross_numa: bool,
        counters: Option<&CopyBoundaryCounters>,
    ) -> io::Result<(Bytes, RxPayloadOrigin)> {
        self.q
            .extract_rx_bytes(frame, sub_offset, flow_quota, cross_numa, counters)
    }

    ///
    /// # Errors
    /// The frame lease is stale, foreign or invalid.
    pub fn rx_frame_metadata(&self, frame: PacketFrame) -> io::Result<(Option<u64>, bool)> {
        let s = self.q.slot(frame)?;
        Ok((s.rx_hw_timestamp, s.rx_checksum_ok))
    }

    ///
    /// # Errors
    /// Frame lease, metadata or TX ring submission is invalid.
    pub fn tx_burst_with_offload(
        &mut self,
        frames: &[PacketFrame],
        metas: Option<&[(FrameLayoutExtension, FrameChecksumExtension)]>,
    ) -> io::Result<usize> {
        self.check()?;
        let n = self.q.submit_with_offload(frames, metas)?;
        self.notify_error = self.kick().err();
        Ok(n)
    }

    /// Arm an event-driven `XskNotifyAsync` wakeup handle for zero-CPU idle sleeping.
    /// Returns `Some(event_handle)` when pending asynchronously, or `None` if work is
    /// already ready immediately (synchronous completion).
    ///
    /// # Errors
    /// The socket has failed or async notification cannot be armed.
    pub fn arm_async_wake(&mut self) -> io::Result<Option<HANDLE>> {
        self.check()?;
        self.kick()?;
        let api = self
            .r
            .api
            .as_ref()
            .ok_or_else(|| invalid("XDP API unavailable"))?;
        let h = self
            .r
            .socket
            .as_ref()
            .ok_or_else(|| invalid("XSK socket unavailable"))?
            .raw();
        let Some(notifier) = self.r.async_notifier.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "async XSK notify unavailable",
            ));
        };
        if notifier.armed {
            return Ok(Some(notifier.event.raw()));
        }
        let _ = unsafe { ResetEvent(notifier.event.raw()) };
        let completed_now =
            api.notify_async(h, flags::WAIT_RX | flags::WAIT_TX, notifier.overlapped)?;
        if completed_now {
            let _ = api.async_result(notifier.overlapped)?;
            notifier.armed = false;
            Ok(None)
        } else {
            notifier.armed = true;
            Ok(Some(notifier.event.raw()))
        }
    }

    /// Complete a previously armed `XskNotifyAsync` once the event signals (or cancel on timeout).
    ///
    /// # Errors
    /// The XSK notification reports a driver error.
    pub fn complete_async_wake(&mut self, cancel_if_pending: bool) -> io::Result<u32> {
        let api = self
            .r
            .api
            .as_ref()
            .ok_or_else(|| invalid("XDP API unavailable"))?;
        let h = self
            .r
            .socket
            .as_ref()
            .ok_or_else(|| invalid("XSK socket unavailable"))?
            .raw();
        let Some(notifier) = self.r.async_notifier.as_mut() else {
            return Ok(0);
        };
        if !notifier.armed {
            return Ok(0);
        }
        if cancel_if_pending {
            api.cancel_async(h, notifier.overlapped)?;
            notifier.armed = false;
            return Ok(0);
        }
        match api.async_result(notifier.overlapped) {
            Ok(res) => {
                notifier.armed = false;
                Ok(res)
            }
            // ERROR_OPERATION_ABORTED (995 -> 0x800703E3) on CancelIoEx is benign.
            Err(e) if e.raw_os_error() == Some(995) => {
                notifier.armed = false;
                Ok(0)
            }
            Err(e) => Err(e),
        }
    }

    /// Allow RX affinity changes while the caller maintains stable software flow
    /// ownership independent of hardware RSS. Call before entering the worker loop.
    /// Consumers without cross-queue dispatch retain fail-closed behavior.
    pub const fn enable_affinity_drift_dispatch(&mut self) {
        if matches!(self.affinity_policy, AffinityPolicy::FailClosed) {
            self.affinity_policy = AffinityPolicy::StableDispatch;
        }
    }

    /// A drifted queue cannot reuse startup RSS steering predictions.
    #[must_use]
    pub const fn startup_affinity_valid(&self) -> bool {
        !matches!(self.affinity_policy, AffinityPolicy::Drifted)
    }

    fn check(&mut self) -> io::Result<()> {
        if let Some(e) = self.notify_error.take() {
            return Err(e);
        }
        let mut refresh_rx_aff = false;
        let mut refresh_egress_affinity = false;
        for (idx, (flag, opt)) in [
            (self.q.rx.read_flags(), option::RX_ERROR),
            (self.q.fill.read_flags(), option::FILL_ERROR),
            (self.q.tx.read_flags(), option::TX_ERROR),
            (self.q.completion.read_flags(), option::COMPLETION_ERROR),
        ]
        .into_iter()
        .enumerate()
        {
            if flag & flags::RING_ERROR != 0 {
                let (api, h) = self.api()?;
                let detail = api.get::<u32>(h, opt)?;
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("XSK ring {opt} error 0x{detail:08X}"),
                ));
            }
            if flag & flags::OFFLOAD_CHANGED != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "XSK offload configuration changed",
                ));
            }
            if flag & flags::AFFINITY_CHANGED != 0 {
                if idx <= 1 {
                    refresh_rx_aff = true;
                } else {
                    refresh_egress_affinity = true;
                }
            }
        }
        if refresh_rx_aff {
            let (api, h) = self.api()?;
            let next = api
                .get::<ProcessorNumber>(h, option::RX_PROCESSOR_AFFINITY)
                .ok()
                .map(Cpu::from);
            if next.is_none() || self.rx_affinity != next {
                self.rx_affinity = next;
                self.affinity_drift_events = self.affinity_drift_events.saturating_add(1);
                if self.affinity_policy == AffinityPolicy::FailClosed {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "RX queue affinity changed or became unknown; verified steering must be rebuilt",
                    ));
                }
                self.affinity_policy = AffinityPolicy::Drifted;
            }
        }
        if refresh_egress_affinity {
            let (api, h) = self.api()?;
            if let Ok(pn) = api.get::<ProcessorNumber>(h, option::TX_PROCESSOR_AFFINITY) {
                let next = Cpu::from(pn);
                if self.tx_affinity != Some(next) {
                    self.tx_affinity = Some(next);
                    self.affinity_drift_events = self.affinity_drift_events.saturating_add(1);
                }
            }
        }
        Ok(())
    }

    ///
    /// # Errors
    /// A ring notification or socket operation fails.
    pub fn kick(&mut self) -> io::Result<()> {
        fence(SeqCst);
        let mut notify = 0;
        if self.q.fill.read_flags() & flags::NEED_POKE != 0 {
            notify |= flags::POKE_RX;
        }
        if self.q.tx.read_flags() & flags::NEED_POKE != 0 {
            notify |= flags::POKE_TX;
        }
        if notify != 0 {
            let (api, h) = self.api()?;
            api.notify(h, notify, 0)?;
        }
        Ok(())
    }

    /// Block in the driver until RX or TX completion, or until the caller's
    /// bounded stop/timer deadline.
    ///
    /// # Errors
    /// The XSK wait or ring notification fails.
    pub fn wait(&mut self, timeout: Duration) -> io::Result<u32> {
        self.check()?;
        self.kick()?;
        let (api, h) = self.api()?;
        api.notify(
            h,
            flags::WAIT_RX | flags::WAIT_TX,
            u32::try_from(timeout.as_nanos().div_ceil(1_000_000))
                .unwrap_or(u32::MAX - 1)
                .min(u32::MAX - 1),
        )
    }

    fn finish(&mut self, timeout: Duration) -> io::Result<()> {
        if self.r.socket.is_none() {
            return Ok(());
        }
        let start = Instant::now();
        let drain = (|| {
            while self.q.flight > 0 {
                self.check()?;
                self.q.reap()?;
                if self.q.flight == 0 {
                    break;
                }
                let left = timeout.saturating_sub(start.elapsed());
                if left.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "outstanding XSK TX at close",
                    ));
                }
                self.kick()?;
                let (api, h) = self.api()?;
                api.notify(h, flags::WAIT_TX, left.as_millis().clamp(1, 10) as u32)?;
            }
            Ok(())
        })();
        self.activated = false;
        self.redirect_attached = false;
        self.r.close()?;
        drain
    }

    ///
    /// # Errors
    /// Outstanding operations cannot drain or cleanup fails.
    pub fn shutdown(mut self, timeout: Duration) -> io::Result<()> {
        self.finish(timeout)
    }
}

impl Drop for XskBackend {
    fn drop(&mut self) {
        if let Err(e) = self.finish(Duration::from_millis(150)) {
            cleanup_error("XSK shutdown", &e);
        }
    }
}

impl PacketIoBackend for XskBackend {
    fn mode(&self) -> BackendMode {
        match self.mode {
            XdpMode::Native => BackendMode::NativeXdp,
            XdpMode::Generic => BackendMode::GenericXdp,
        }
    }
    fn rx_burst(&mut self, out: &mut [PacketFrame]) -> io::Result<usize> {
        self.check()?;
        if self.q.flight > 0 || !self.q.refill.is_empty() || self.q.returns.pinned() > 0 {
            self.q.reap()?;
            self.kick()?;
        }
        self.q.rx(out)
    }
    fn release_rx(&mut self, frames: &[PacketFrame]) -> io::Result<usize> {
        self.check()?;
        let n = self.q.release(frames, true)?;
        self.notify_error = self.kick().err();
        Ok(n)
    }
    fn alloc_tx(&mut self, out: &mut [PacketFrame]) -> io::Result<usize> {
        self.check()?;
        self.q.alloc(out)
    }
    fn cancel_tx(&mut self, frames: &[PacketFrame]) -> io::Result<usize> {
        self.q.release(frames, false)
    }
    fn tx_burst(&mut self, frames: &[PacketFrame]) -> io::Result<usize> {
        self.check()?;
        let n = self.q.submit(frames)?;
        self.notify_error = self.kick().err();
        Ok(n)
    }
    fn payload(&self, f: PacketFrame) -> io::Result<&[u8]> {
        self.q.payload(f)
    }
    fn buffer_mut(&mut self, f: PacketFrame) -> io::Result<&mut [u8]> {
        self.q.buffer(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use api::RingInfo;

    struct Fixture {
        queue: Queue,
        _memory: Vec<u8>,
        _rings: Vec<Vec<u64>>,
    }

    fn config() -> XskConfig {
        let layout = FrameLayout::for_mtu(1500, 65536, 64).unwrap();
        XskConfig {
            interface_index: 7,
            queue_id: 0,
            numa_node: 0,
            layout,
            ring_size: 64,
            rx_ring_size: 64,
            fill_ring_size: 64,
            tx_ring_size: 64,
            completion_ring_size: 64,
            umem_frames: 128,
            max_umem_frames_per_flow: 4,
            spill_threshold_pct: 25,
            large_pages: LargePagesPolicy::Disabled,
            tx_checksum_offload: FeatureToggle::Disabled,
            rx_checksum_offload: FeatureToggle::Disabled,
            hw_timestamps: FeatureToggle::Disabled,
            poll_mode: PollMode::Adaptive,
        }
    }

    #[test]
    fn mock_rx_frame_remains_pinned_until_last_slice_and_enforces_quota() -> io::Result<()> {
        let mut fixture = fixture();
        let q = &mut fixture.queue;
        let arena = Arc::new(Arena::simulated(config().bytes()?)?);
        q.base = arena.base;
        q.arena = Some(arena);
        let quota = Arc::new(FlowUmemQuota::default());
        q.max_umem_per_flow = 1;
        post_rx(q, 100, 64);
        post_rx(q, 100, 64);
        let mut frames = [PacketFrame::default(); 2];
        assert_eq!(q.rx(&mut frames)?, 2);
        let first = *frames.first().expect("first RX");
        let second = *frames.last().expect("second RX");
        q.buffer(first)?.fill(0x5a);
        let expected = q.payload(first)?.as_ptr();
        let (owned, origin) = q.extract_rx_bytes(first, 0, Some(&quota), false, None)?;
        assert_eq!(origin, RxPayloadOrigin::ZeroCopyUmemPinned);
        assert_eq!(owned.as_ptr(), expected);
        assert!(q.release(&[first], true).is_err());
        let slice = owned.slice(8..64);
        drop(owned);
        let (spilled, second_origin) = q.extract_rx_bytes(second, 0, Some(&quota), false, None)?;
        assert_ne!(second_origin, RxPayloadOrigin::ZeroCopyUmemPinned);
        assert_eq!(quota.held(), 1);
        assert_eq!(q.release(&[second], true)?, 1);
        drop(spilled);
        assert_eq!(q.returns.pinned(), 1);
        assert!(slice.iter().all(|b| *b == 0x5a));
        drop(slice);
        assert_eq!(quota.held(), 0);
        q.reap_returned_pins()?;
        assert_eq!(q.returns.pinned(), 0);
        assert!(q.payload(first).is_err());
        Ok(())
    }

    fn mock_ack(
        local: std::net::SocketAddr,
        remote: std::net::SocketAddr,
        payload: &[u8],
        seq: u32,
        ack: u32,
        syn: bool,
    ) -> io::Result<Vec<u8>> {
        let mut ip = Vec::new();
        let builder = crate::interceptor::windivert_io::ip_builder(remote.ip(), local.ip())
            .ok_or_else(|| io::Error::other("IP family"))?
            .tcp(remote.port(), local.port(), seq, 65535)
            .ack(ack);
        if syn {
            builder
                .syn()
                .write(&mut ip, payload)
                .map_err(io::Error::other)?;
        } else {
            builder.write(&mut ip, payload).map_err(io::Error::other)?;
        }
        Ok(ip)
    }

    fn connected_mock_leg(
        local: std::net::SocketAddr,
        remote: std::net::SocketAddr,
        peer_seq: u32,
    ) -> io::Result<(crate::engine::tcp_bridge::Leg, tcpip::TcpStream, u32)> {
        use crate::{engine::tcp_bridge::Leg, interceptor::windivert_io as packet};
        let leg = Leg::new(local.ip(), tcpip::Instant::ZERO, [7; 32], 4 << 20, 1500)?;
        let stream = leg
            .stack
            .tcp_connect(Some(local), remote, tcpip::TcpOptions::default())
            .into_stream()?;
        let mut scratch = Vec::new();
        let mut local_seq = None;
        leg.output(tcpip::Instant::ZERO, &mut scratch, |ip| {
            let seg = packet::parse(ip).ok_or_else(|| io::Error::other("SYN parse"))?;
            if seg.tcp.syn() {
                local_seq = Some(seg.tcp.sequence_number());
            }
            Ok(())
        })?;
        let local_seq = local_seq
            .ok_or_else(|| io::Error::other("missing SYN"))?
            .wrapping_add(1);
        let synack = mock_ack(local, remote, &[], peer_seq - 1, local_seq, true)?;
        let handshake = tcpip::Instant::from_millis(10);
        leg.packet(handshake, &synack);
        leg.stack.advance(handshake);
        leg.output(handshake, &mut scratch, |_| Ok(()))?;

        Ok((leg, stream, local_seq))
    }

    #[test]
    fn mocked_umem_owner_survives_tcp_receive_send_retransmit_until_ack() -> io::Result<()> {
        use std::{collections::VecDeque, net::SocketAddr};
        let local = SocketAddr::from(([192, 0, 2, 1], 42000));
        let remote = SocketAddr::from(([198, 51, 100, 2], 443));
        let peer_seq = 334_u32;
        let (leg, stream, local_seq) = connected_mock_leg(local, remote, peer_seq)?;
        let build_ack =
            |payload: &[u8], seq, ack, syn| mock_ack(local, remote, payload, seq, ack, syn);
        let mut fixture = fixture();
        let q = &mut fixture.queue;
        let arena = Arc::new(Arena::simulated(config().bytes()?)?);
        q.base = arena.base;
        q.arena = Some(arena);
        let quota = Arc::new(FlowUmemQuota::default());
        let payload = [0x5b_u8; 512];
        let ip = build_ack(&payload, peer_seq, local_seq, false)?;
        post_rx(q, u32::try_from(ip.len()).map_err(io::Error::other)?, 64);
        let mut rx = [PacketFrame::default(); 1];
        assert_eq!(q.rx(&mut rx)?, 1);
        let frame = *rx
            .first()
            .ok_or_else(|| io::Error::other("missing RX frame"))?;
        q.buffer(frame)?
            .get_mut(..ip.len())
            .ok_or_else(|| io::Error::other("RX bounds"))?
            .copy_from_slice(&ip);
        let (owned, origin) = q.extract_rx_bytes(frame, 0, Some(&quota), false, None)?;
        assert_eq!(origin, RxPayloadOrigin::ZeroCopyUmemPinned);
        let payload_offset = ip.len() - payload.len();
        let original_ptr = owned
            .get(payload_offset..)
            .ok_or_else(|| io::Error::other("payload bounds"))?
            .as_ptr();
        let receive_at = tcpip::Instant::from_millis(20);
        leg.packet_owned(receive_at, owned);
        leg.stack.advance(receive_at);
        let received = stream
            .try_recv_up_to(payload.len())?
            .ok_or_else(|| io::Error::other("missing received bytes"))?;
        assert_eq!(
            received.as_ptr(),
            original_ptr,
            "TCP RX must keep the UMEM payload"
        );
        assert_eq!(received.as_ref(), payload);
        let mut pending = VecDeque::from([received]);
        assert_eq!(stream.try_send_many(&mut pending)?, payload.len());
        assert!(pending.is_empty());
        let mut transmissions = 0;
        for tick in (20..=5000).step_by(10) {
            let now = tcpip::Instant::from_millis(tick);
            leg.stack.advance(now);
            leg.output_direct(now, |tx| {
                for bytes in tx.body {
                    if !bytes.is_empty() {
                        assert_eq!(
                            bytes.as_ptr(),
                            original_ptr,
                            "TX/retransmit must keep the UMEM slice"
                        );
                        assert_eq!(bytes.as_ref(), payload);
                        transmissions += 1;
                    }
                }
                Ok(())
            })?;
            assert_eq!(
                quota.held(),
                1,
                "unacknowledged retransmission must pin the frame"
            );
            q.reap_returned_pins()?;
            assert_eq!(q.returns.pinned(), 1);
            if transmissions >= 2 {
                let count = u32::try_from(payload.len()).map_err(io::Error::other)?;
                let ack = build_ack(&[], peer_seq + count, local_seq + count, false)?;
                leg.packet(now, &ack);
                leg.stack.advance(now);
                break;
            }
        }
        assert!(
            transmissions >= 2,
            "the deterministic loss must trigger retransmission"
        );
        q.reap_returned_pins()?;
        assert_eq!(
            quota.held(),
            0,
            "ACK releases the final retransmission reference"
        );
        assert_eq!(q.returns.pinned(), 0);
        assert!(q.payload(frame).is_err());
        Ok(())
    }

    fn fixture() -> Fixture {
        fixture_with_tx_extensions(false)
    }

    fn fixture_with_tx_extensions(extensions: bool) -> Fixture {
        let cfg = config();
        let mut rings = Vec::new();
        let mut new_ring = |stride: u32| {
            let mut buffer = vec![0u64; (64 + cfg.ring_size * stride) as usize / 8];
            *buffer.first_mut().expect("mock ring indices") =
                u64::from(u32::MAX - 1) | (u64::from(u32::MAX - 1) << 32);
            let base = buffer.as_mut_ptr().cast::<u8>();
            rings.push(buffer);
            RingInfo {
                base,
                descriptors: 64,
                producer: 0,
                consumer: 4,
                flags: 8,
                count: cfg.ring_size,
                stride,
                reserved: 0,
            }
        };
        let info = InfoSet {
            fill: new_ring(8),
            completion: new_ring(8),
            rx: new_ring(16),
            tx: new_ring(if extensions { 24 } else { 16 }),
        };
        let offloads = if extensions {
            NegotiatedOffloads {
                checksums: ChecksumOffloads {
                    tx_checksum: true,
                    ..Default::default()
                },
                tx_layout_ext_offset: Some(16),
                tx_checksum_ext_offset: Some(21),
                ..Default::default()
            }
        } else {
            NegotiatedOffloads::default()
        };
        let mut memory = vec![0; cfg.bytes().unwrap()];
        let queue = Queue::new(
            cfg,
            NonNull::new(memory.as_mut_ptr()).unwrap(),
            None,
            &info,
            offloads,
        )
        .expect("valid simulated XSK rings");
        Fixture {
            queue,
            _memory: memory,
            _rings: rings,
        }
    }

    fn post_rx(q: &mut Queue, size: u32, offset: u16) {
        let (c, n) = q.fill.readable(1).unwrap();
        assert_eq!(n, 1);
        let base = q.fill.read(c);
        q.fill.consume(c, 1).expect("consume mock fill entry");
        let (p, n) = q.rx.writable(1).unwrap();
        assert_eq!(n, 1);
        q.rx.write(
            p,
            Descriptor {
                address: base | (u64::from(offset) << 48),
                length: size,
                reserved: 0,
            },
        );
        q.rx.publish(p, 1).expect("publish mock RX entry");
    }

    fn complete(queue: &mut Queue) {
        let (consumer, count) = queue.tx.readable(256).expect("read TX descriptors");
        let (producer, room) = queue.completion.writable(count).expect("completion room");
        assert_eq!(room, count);
        let count = u32::try_from(count).expect("bounded ring count");
        for offset in 0..count {
            let descriptor = queue.tx.read(consumer.wrapping_add(offset));
            queue.completion.write(
                producer.wrapping_add(offset),
                descriptor.address & 0x0000_ffff_ffff_ffff,
            );
        }
        queue
            .tx
            .consume(consumer, count)
            .expect("consume mock TX batch");
        queue
            .completion
            .publish(producer, count)
            .expect("publish mock completion batch");
        queue.reap().expect("reap completed TX");
    }
    #[test]
    fn tx_metadata_is_validated_and_cleared_on_descriptor_reuse() -> io::Result<()> {
        let mut fixture = fixture_with_tx_extensions(true);
        let q = &mut fixture.queue;
        let mut frames = [PacketFrame::default(); 64];
        assert_eq!(q.alloc(&mut frames)?, frames.len());
        for frame in &mut frames {
            frame.set_len(60);
            q.buffer(*frame)?
                .get_mut(12..14)
                .expect("Ethernet type field")
                .copy_from_slice(&[8, 0]);
        }
        assert!(q.submit_with_offload(&frames, Some(&[])).is_err());
        assert_eq!(q.tx.readable(64)?.1, 0);
        let required = FrameChecksumExtension::tx_require(true, true);
        let metas = [(FrameLayoutExtension::default(), required); 64];
        assert_eq!(q.submit_with_offload(&frames, Some(&metas))?, frames.len());
        let (first, _) = q.tx.readable(64)?;
        assert_eq!(
            q.tx.read_extension::<FrameChecksumExtension>(first, 21)
                .expect("checksum extension exists")
                .0,
            required.0
        );
        complete(q);
        let mut next = [PacketFrame::default(); 1];
        assert_eq!(q.alloc(&mut next)?, 1);
        let frame = next.first_mut().expect("one allocated frame");
        frame.set_len(60);
        q.buffer(*frame)?
            .get_mut(12..14)
            .expect("Ethernet type field")
            .copy_from_slice(&[8, 0]);
        assert_eq!(q.submit(&next)?, 1);
        let (reused, _) = q.tx.readable(1)?;
        assert_eq!(
            q.tx.read_extension::<FrameChecksumExtension>(reused, 21)
                .expect("reused checksum extension exists")
                .0,
            0
        );
        complete(q);
        Ok(())
    }

    #[test]
    fn wrapped_rings_rx_forward_and_recycle_without_copy() {
        let mut f = fixture();
        let q = &mut f.queue;
        for _ in 0..4 {
            post_rx(q, 100, 64);
        }
        let mut rx = [PacketFrame::default(); 4];
        assert_eq!(q.rx(&mut rx).unwrap(), 4);
        assert_eq!(rx[0].path().direction, Direction::Inbound);
        q.buffer(rx[0]).unwrap()[24] = 0xec;
        let data = q.payload(rx[0]).unwrap().as_ptr();
        assert_eq!(data, unsafe { q.base.as_ptr().add(64) });
        assert_eq!(q.payload(rx[0]).unwrap()[24], 0xec);
        assert!(q.release(&[rx[1], rx[1]], true).is_err());
        assert_eq!(q.submit(&rx[..2]).unwrap(), 2);
        assert!(q.payload(rx[0]).is_err());
        assert_eq!(q.release(&rx[2..], true).unwrap(), 2);
        complete(q);
        assert_eq!(q.flight, 0);
        assert_eq!(q.fill.readable(128).unwrap().1, 64);
    }

    #[test]
    fn full_tx_ring_abandoned_leases_mtu_and_stale_generations() {
        let mut fixture = fixture();
        let q = &mut fixture.queue;
        let mut tx = [PacketFrame::default(); 65];
        assert_eq!(q.alloc(&mut tx).unwrap(), 64);
        assert_eq!(q.alloc(&mut tx[64..]).unwrap(), 0);
        for f in &mut tx[..64] {
            f.set_len(1514);
            q.buffer(*f).unwrap()[12..14].copy_from_slice(&[8, 0]);
        }
        tx[1].set_len(1515);
        assert!(q.submit(&tx[..2]).is_err());
        assert_eq!(q.tx.readable(64).unwrap().1, 0);
        tx[1].set_len(1514);
        assert!(q.submit(&[tx[0], tx[0]]).is_err());
        assert_eq!(q.submit(&tx[..64]).unwrap(), 64);
        assert_eq!(q.submit(&tx[..1]).unwrap(), 0);
        complete(q);
        let stale = tx[63];
        assert_eq!(q.alloc(&mut tx[..1]).unwrap(), 1);
        assert!(q.buffer(stale).is_err());
        assert_eq!(q.release(&tx[..1], false).unwrap(), 1);
    }

    #[test]
    fn coalesced_input_and_foreign_descriptors() {
        let mut a = fixture();
        let mut b = fixture();
        let mut frames = [PacketFrame::default(); 1];
        post_rx(&mut a.queue, 65536, 64);
        assert_eq!(a.queue.rx(&mut frames).unwrap(), 1);
        assert_eq!(a.queue.payload(frames[0]).unwrap().len(), 65536);
        assert!(a.queue.submit(&frames).is_err());
        assert!(b.queue.buffer(frames[0]).is_err());
        post_rx(&mut b.queue, 100, 64);
        assert!(b.queue.release(&frames, true).is_err());
        assert_eq!(a.queue.release(&frames, true).unwrap(), 1);
        post_rx(&mut a.queue, 70000, 64);
        assert!(a.queue.rx(&mut frames).is_err());
    }

    #[test]
    fn proactive_spillback_and_cross_numa_copy_record_exact_boundaries() {
        let mut f = fixture();
        let q = &mut f.queue;
        post_rx(q, 128, 64);
        post_rx(q, 128, 64);
        let mut rx = [PacketFrame::default(); 2];
        assert_eq!(q.rx(&mut rx).unwrap(), 2);
        q.buffer(rx[0]).unwrap()[14..24].copy_from_slice(b"0123456789");
        q.buffer(rx[1]).unwrap()[14..24].copy_from_slice(b"abcdefghij");

        let counters = CopyBoundaryCounters::default();
        // Fixture has `arena: None` -> triggers proactive NUMA-slab spillback, leaving `rx[0]`
        // in `Owner::UserRx` so it can be immediately recycled back to `Fill`!
        let (b0, o0) = q
            .extract_rx_bytes(rx[0], 14, None, false, Some(&counters))
            .unwrap();
        assert_eq!(o0, RxPayloadOrigin::SpilledToNumaSlab);
        assert_eq!(&b0[..10], b"0123456789");
        assert_eq!(counters.rx_spillback_to_numa_slab.load(Relaxed), 1);
        assert_eq!(counters.rx_spillback_bytes.load(Relaxed), 114);

        let (b1, o1) = q
            .extract_rx_bytes(rx[1], 14, None, true, Some(&counters))
            .unwrap();
        assert_eq!(o1, RxPayloadOrigin::CrossNumaCopied);
        assert_eq!(&b1[..10], b"abcdefghij");
        assert_eq!(counters.rx_cross_numa_copy.load(Relaxed), 1);
        assert_eq!(counters.rx_cross_numa_bytes.load(Relaxed), 114);

        // Both UMEM frames remain `UserRx` and release cleanly even while `b0` and `b1` stay alive!
        assert_eq!(q.release(&rx, true).unwrap(), 2);
        assert_eq!(&b0[..10], b"0123456789");
        assert_eq!(&b1[..10], b"abcdefghij");
    }

    #[test]
    fn mock_ring_rejects_oversized_publish_without_advancing() -> io::Result<()> {
        let mut fixture = fixture();
        let q = &mut fixture.queue;
        let (producer, room) = q.tx.writable(1)?;
        assert_eq!(room, 1);
        let too_many = q.tx.capacity().checked_add(1).expect("test ring capacity");
        assert!(q.tx.publish(producer, too_many).is_err());
        assert_eq!(q.tx.writable(1)?, (producer, room));
        assert!(q.tx.consume(producer, too_many).is_err());
        Ok(())
    }

    #[test]
    fn heap_spillback_is_counted_separately() -> io::Result<()> {
        let mut fixture = fixture();
        let q = &mut fixture.queue;
        q.slab = None;
        post_rx(q, 128, 64);
        let mut frames = [PacketFrame::default(); 1];
        assert_eq!(q.rx(&mut frames)?, 1);
        let frame = *frames.first().expect("one mock RX frame");
        let counters = CopyBoundaryCounters::default();
        let (payload, origin) = q.extract_rx_bytes(frame, 14, None, false, Some(&counters))?;
        assert_eq!(origin, RxPayloadOrigin::SpilledToHeap);
        assert_eq!(payload.len(), 114);
        assert_eq!(counters.rx_spillback_to_numa_slab.load(Relaxed), 0);
        assert_eq!(counters.rx_heap_spill_packets.load(Relaxed), 1);
        assert_eq!(counters.rx_heap_spill_bytes.load(Relaxed), 114);
        assert_eq!(counters.rx_spillback_bytes.load(Relaxed), 114);
        q.release(&frames, true)?;
        Ok(())
    }

    #[test]
    fn absent_dll_probes_both_modes_and_returns_reasons() {
        let missing = std::env::temp_dir().join("bbr3-nonexistent-step1-xdpapi.dll");
        match XskBackend::probe(config(), Some(&missing)) {
            QueueProbe::FallbackRequired { native, generic } => {
                assert!(native.raw_os_error().is_some());
                assert!(generic.raw_os_error().is_some());
            }
            QueueProbe::Active { .. } => panic!("missing DLL activated"),
        }
    }

    #[test]
    fn single_registration_limit_checked_before_allocating() {
        let mut cfg = config();
        cfg.ring_size = 65536;
        cfg.rx_ring_size = 65536;
        cfg.fill_ring_size = 65536;
        cfg.tx_ring_size = 65536;
        cfg.completion_ring_size = 65536;
        cfg.umem_frames = 131_072;
        assert!(cfg.bytes().is_err());
        cfg.rx_ring_size = 63;
        assert!(cfg.bytes().is_err());
    }

    #[test]
    fn derives_chunk_node_and_valid_queue_ids_from_adapter() {
        use crate::interceptor::{NumaSource, Rss};
        let mut nic = Nic {
            index: 15,
            guid: String::new(),
            name: "Lab".into(),
            description: String::new(),
            mtu: 9000,
            up: true,
            hardware: true,
            interface_type: 6,
            numa_node: Some(2),
            numa_source: Some(NumaSource::DeviceProperty),
            rss: Some(Rss {
                enabled: true,
                configured_queues: 4,
            }),
            ..Default::default()
        };
        let cfg = XskConfig::for_queue(&nic, 3, 64, 0, 128).unwrap();
        assert_eq!(
            (
                cfg.interface_index,
                cfg.queue_id,
                cfg.numa_node,
                cfg.frame_layout().chunk()
            ),
            (15, 3, 2, 12288)
        );
        assert!(XskConfig::for_queue(&nic, 4, 64, 0, 0).is_err());
        nic.rss.as_mut().unwrap().enabled = false;
        assert!(XskConfig::for_queue(&nic, 1, 64, 0, 0).is_err());
        assert!(XskConfig::for_queue(&nic, 0, 64, 0, 0).is_ok());
        nic.numa_node = None;
        assert!(XskConfig::for_queue(&nic, 0, 64, 0, 0).is_err());
    }

    #[test]
    #[ignore = "requires BBR3_XDP_TEST_IFINDEX, BBR3_XDP_TEST_MODE and XSK device access"]
    fn live_queue_lifecycle() {
        let index: u32 = std::env::var("BBR3_XDP_TEST_IFINDEX")
            .expect("lab NIC ifIndex")
            .parse()
            .unwrap();
        let mode = match std::env::var("BBR3_XDP_TEST_MODE").as_deref() {
            Ok("native") => XdpMode::Native,
            Ok("generic") => XdpMode::Generic,
            _ => panic!("select native or generic"),
        };
        let topology = crate::interceptor::discover().unwrap();
        let nic = topology
            .nics
            .iter()
            .find(|n| n.index == index)
            .expect("lab NIC not found");
        let cfg = XskConfig::for_queue(nic, 0, 64, 0, 64).unwrap();
        let mut socket = XskBackend::open(cfg, mode, None).unwrap();
        // Open without program attachment MUST NOT report operational!
        assert!(!socket.is_operational());
        let mut frames = [PacketFrame::default(); 8];
        let count = socket.alloc_tx(&mut frames).unwrap();
        assert_eq!(count, 8);
        assert_eq!(socket.cancel_tx(&frames[..count]).unwrap(), count);
        assert_eq!(socket.wait(Duration::from_millis(10)).unwrap(), 0);
        socket.shutdown(Duration::from_secs(1)).unwrap();
    }

    #[test]
    fn inspect_installed_sdk_and_topology_without_attaching_a_program() {
        let t = crate::interceptor::discover().unwrap();
        assert!(!t.cores.is_empty());
        let rss = t.nics.iter().filter(|n| n.rss.is_some()).count();
        let nodes = t.nics.iter().filter(|n| n.numa_node.is_some()).count();
        let pnp = t
            .nics
            .iter()
            .filter(|n| n.numa_source == Some(crate::interceptor::NumaSource::DeviceProperty))
            .count();
        println!(
            "physical_cores={} interfaces={} rss_known={} numa_known={} numa_device_property={} diagnostics={}",
            t.cores.len(),
            t.nics.len(),
            rss,
            nodes,
            pnp,
            t.diagnostics.len()
        );
        for diagnostic in &t.diagnostics {
            println!("topology_diagnostic={diagnostic}");
        }
        if crate::interceptor::topology::system_dir()
            .unwrap()
            .join("xdpapi.dll")
            .is_file()
        {
            let api = Api::load(None).unwrap();
            assert!((1..=3).contains(&api.version));
            println!("installed_xdp_api_version={}", api.version);
            match api.socket() {
                Ok(mut socket) => {
                    socket.close().unwrap();
                    println!("unbound_xsk=create_and_close_ok");
                }
                Err(e) => println!("unbound_xsk_unavailable={e}"),
            }
        }
    }
}
