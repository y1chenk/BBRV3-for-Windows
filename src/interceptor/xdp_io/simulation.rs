//! Heap-backed deterministic XSK peer using the real queue and all four mapped rings.
//! No NIC, kernel redirect, driver, or simulated DMA claims.
use super::{
    Arc, Arena, Bytes, CopyBoundaryCounters, Descriptor, FeatureToggle, FlowUmemQuota, FrameLayout,
    InfoSet, LargePagesPolicy, NegotiatedOffloads, Owner, PacketFrame, PollMode, Queue,
    RxPayloadOrigin, XskConfig, api::RingInfo, invalid, io,
};

/// Four-ring mock driver with real generation-checked UMEM ownership.
pub struct MockXsk {
    queue: Queue,
    _rings: Vec<Vec<u64>>,
}

impl MockXsk {
    /// # Errors
    /// Ring geometry or memory allocation is invalid.
    pub fn new(interface_index: u32) -> io::Result<Self> {
        let cfg = XskConfig {
            interface_index: interface_index.max(1),
            queue_id: 0,
            numa_node: 0,
            layout: FrameLayout::for_mtu(1500, 1500, 64)?,
            ring_size: 64,
            rx_ring_size: 64,
            fill_ring_size: 64,
            tx_ring_size: 64,
            completion_ring_size: 64,
            umem_frames: 256,
            max_umem_frames_per_flow: 16,
            spill_threshold_pct: 25,
            large_pages: LargePagesPolicy::Disabled,
            tx_checksum_offload: FeatureToggle::Disabled,
            rx_checksum_offload: FeatureToggle::Disabled,
            hw_timestamps: FeatureToggle::Disabled,
            poll_mode: PollMode::Adaptive,
        };
        let mut rings = Vec::new();
        let mut new_ring = |stride: u32| {
            let mut words = vec![0u64; (64 + cfg.ring_size * stride) as usize / 8];
            let base = words.as_mut_ptr().cast::<u8>();
            rings.push(words);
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
            tx: new_ring(16),
        };
        let arena = Arc::new(Arena::simulated(cfg.bytes()?)?);
        let mut queue = Queue::new(
            cfg,
            arena.base,
            Some(arena),
            &info,
            NegotiatedOffloads::default(),
        )?;
        // Synthetic topology IDs may include zero; no OS adapter is opened.
        queue.nic = interface_index;
        Ok(Self {
            queue,
            _rings: rings,
        })
    }

    /// # Errors
    /// Oversized frame or no fill/RX descriptor capacity.
    pub fn post_rx(&mut self, payload: &[u8]) -> io::Result<()> {
        let q = &mut self.queue;
        q.replenish()?;
        let length = u32::try_from(payload.len()).map_err(io::Error::other)?;
        if length == 0 || length > q.layout.chunk() {
            return Err(invalid("mock RX length exceeds UMEM"));
        }
        let (c, available) = q.fill.readable(1)?;
        let (p, room) = q.rx.writable(1)?;
        if available == 0 || room == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let base = q.fill.read(c);
        let index = q.base_index(base)?;
        if q.slots
            .get(index as usize)
            .is_none_or(|s| s.owner != Owner::Fill)
        {
            return Err(invalid("mock RX frame is not fill-owned"));
        }
        let offset = usize::try_from(base).map_err(io::Error::other)?;
        // SAFETY: fill ownership excludes user or pinned references; base_index
        // verified the chunk and length is no greater than its capacity.
        unsafe {
            std::ptr::copy_nonoverlapping(
                payload.as_ptr(),
                q.base.as_ptr().add(offset),
                payload.len(),
            );
        }
        q.fill.consume(c, 1)?;
        q.rx.write(
            p,
            Descriptor {
                address: base,
                length,
                reserved: 0,
            },
        );
        q.rx.publish(p, 1)
    }

    /// # Errors
    /// Invalid RX descriptors.
    pub fn receive(&mut self, out: &mut [PacketFrame]) -> io::Result<usize> {
        self.queue.rx(out)
    }

    /// # Errors
    /// Invalid or stale frame.
    pub fn payload(&self, frame: PacketFrame) -> io::Result<&[u8]> {
        self.queue.payload(frame)
    }

    /// # Errors
    /// Stale or non-RX lease or invalid offset.
    pub fn extract(
        &mut self,
        frame: PacketFrame,
        offset: usize,
        quota: Option<&Arc<FlowUmemQuota>>,
        cross_numa: bool,
        counters: &CopyBoundaryCounters,
    ) -> io::Result<(Bytes, RxPayloadOrigin)> {
        self.queue
            .extract_rx_bytes(frame, offset, quota, cross_numa, Some(counters))
    }

    /// # Errors
    /// Invalid or duplicate release.
    pub fn release(&mut self, frames: &[PacketFrame]) -> io::Result<usize> {
        self.queue.release(frames, true)
    }

    /// # Errors
    /// Invalid TX length or no TX capacity.
    pub fn submit(&mut self, payload: &[u8]) -> io::Result<usize> {
        let len = u32::try_from(payload.len()).map_err(io::Error::other)?;
        let q = &mut self.queue;
        if len > q.layout.max_tx_frame() || len == 0 {
            return Err(invalid("mock TX length outside MTU"));
        }
        let mut frames = [PacketFrame::default(); 1];
        if q.alloc(&mut frames)? != 1 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let frame = frames
            .first_mut()
            .ok_or_else(|| invalid("missing mock TX frame"))?;
        frame.set_len(len);
        q.buffer(*frame)?
            .get_mut(..payload.len())
            .ok_or_else(|| invalid("mock TX bounds"))?
            .copy_from_slice(payload);
        if q.submit(&frames)? != 1 {
            q.release(&frames, false)?;
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(payload.len())
    }

    /// Emulate one wire departure and publish its independent completion.
    ///
    /// # Errors
    /// The TX descriptor or completion ring is invalid.
    pub fn depart(&mut self) -> io::Result<Option<Vec<u8>>> {
        let q = &mut self.queue;
        let (consumer, count) = q.tx.readable(1)?;
        if count == 0 {
            return Ok(None);
        }
        let (producer, room) = q.completion.writable(1)?;
        if room == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let d = q.tx.read(consumer);
        let base = d.address & 0x0000_ffff_ffff_ffff;
        let index = q.base_index(base)?;
        let sub = usize::try_from(d.address >> 48).map_err(io::Error::other)?;
        let len = d.length as usize;
        if sub
            .checked_add(len)
            .is_none_or(|end| end > q.layout.chunk() as usize)
            || q.slots
                .get(index as usize)
                .is_none_or(|s| s.owner != Owner::InFlight)
        {
            return Err(invalid("invalid mock TX descriptor"));
        }
        let offset = usize::try_from(base).map_err(io::Error::other)? + sub;
        // SAFETY: descriptor validated within an in-flight chunk, immutable until completion.
        let bytes =
            unsafe { std::slice::from_raw_parts(q.base.as_ptr().add(offset), len) }.to_vec();
        q.tx.consume(consumer, 1)?;
        q.completion.write(producer, base);
        q.completion.publish(producer, 1)?;
        q.reap()?;
        Ok(Some(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_rings_preserve_distinct_rx_leases_and_backpressure() -> io::Result<()> {
        let mut mock = MockXsk::new(7)?;
        let first = [0x12; 64];
        let second = [0x34; 64];
        mock.post_rx(&first)?;
        mock.post_rx(&second)?;
        let mut frames = [PacketFrame::default(); 2];
        assert_eq!(mock.receive(&mut frames)?, 2);
        let a = *frames.first().ok_or_else(|| invalid("first frame"))?;
        let b = *frames.last().ok_or_else(|| invalid("second frame"))?;
        assert_eq!(mock.payload(a)?, first);
        assert_eq!(mock.payload(b)?, second);
        let quota = Arc::new(FlowUmemQuota::default());
        let counters = CopyBoundaryCounters::default();
        let (owned, origin) = mock.extract(a, 0, Some(&quota), false, &counters)?;
        assert_eq!(origin, RxPayloadOrigin::ZeroCopyUmemPinned);
        assert!(mock.release(&[a]).is_err());
        assert_eq!(mock.release(&[b])?, 1);
        for _ in 0..64 {
            assert_eq!(mock.submit(&first)?, first.len());
        }
        assert_eq!(
            mock.submit(&second).map_err(|e| e.kind()),
            Err(io::ErrorKind::WouldBlock)
        );
        for _ in 0..64 {
            assert_eq!(mock.depart()?, Some(first.to_vec()));
        }
        assert_eq!(mock.depart()?, None);
        assert_eq!(owned.as_ref(), first);
        drop(owned);
        assert_eq!(quota.held(), 0);
        mock.post_rx(&second)?;
        assert!(mock.payload(a).is_err(), "stale RX generation is rejected");
        Ok(())
    }
}
