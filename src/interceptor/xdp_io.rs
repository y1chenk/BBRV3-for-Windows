//! Owned XSK queue. No NIC program is attached by opening a queue alone.
//! The worker creates and drops its queue on its own thread. Notifications
//! are synchronous, so there is no OVERLAPPED storage to cancel or retain.
mod api;
mod memory;
mod ring;
use super::{
    BackendMode, Direction, FrameLayout, LinkLayer, MAX_BURST, Nic, PacketFrame, PacketIoBackend,
    PacketPath, cleanup_error, invalid,
};
use api::{Api, Descriptor, Handle, InfoSet, Registration, flags, option};
use memory::Arena;
use ring::Ring;
use std::{
    io, mem,
    net::IpAddr,
    num::NonZeroU16,
    path::Path,
    ptr::NonNull,
    sync::atomic::{
        AtomicU64,
        Ordering::{Relaxed, SeqCst},
        fence,
    },
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug)]
pub enum XdpMode {
    Native,
    Generic,
}
impl XdpMode {
    fn bind(self) -> u32 {
        match self {
            Self::Native => flags::BIND_NATIVE,
            Self::Generic => flags::BIND_GENERIC,
        }
    }
    fn program(self) -> u32 {
        match self {
            Self::Native => flags::PROGRAM_NATIVE,
            Self::Generic => flags::PROGRAM_GENERIC,
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct XskConfig {
    interface_index: u32,
    queue_id: u32,
    numa_node: u32,
    layout: FrameLayout,
    ring_size: u32,
}
impl XskConfig {
    /// Derive locality and L3 MTU from one actual interface snapshot. When the
    /// RSS provider is unavailable, XskBind decides whether the requested queue exists.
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
        let config = Self {
            interface_index: nic.index,
            queue_id,
            numa_node: nic
                .numa_node
                .ok_or_else(|| invalid("adapter NUMA node unavailable"))?,
            layout: FrameLayout::for_mtu(nic.mtu, coalesced_l3, headroom)?,
            ring_size,
        };
        config.bytes()?;
        Ok(config)
    }
    pub fn frame_layout(self) -> FrameLayout {
        self.layout
    }
    fn bytes(self) -> io::Result<usize> {
        if self.interface_index == 0 || !self.ring_size.is_power_of_two() {
            return Err(invalid("invalid interface index or XSK ring size"));
        }
        let total = u64::from(self.layout.chunk()) * 2 * u64::from(self.ring_size);
        // Microsoft's v1.4.0 XSK UMEM registration rejects TotalSize > MAXULONG.
        if total > u64::from(u32::MAX) {
            return Err(invalid("XSK UMEM exceeds the single-registration limit"));
        }
        Ok(total as usize)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Owner {
    Fill,
    UserRx,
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
}
struct Queue {
    id: u64,
    nic: u32,
    layout: FrameLayout,
    base: NonNull<u8>,
    slots: Vec<Slot>,
    rx_count: u32,
    free: Vec<u32>,
    refill: Vec<u32>,
    serial: u64,
    flight: usize,
    fill: Ring<u64>,
    rx: Ring<Descriptor>,
    tx: Ring<Descriptor>,
    completion: Ring<u64>,
}
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
impl Queue {
    fn new(cfg: XskConfig, base: NonNull<u8>, info: InfoSet) -> io::Result<Self> {
        let n = cfg.ring_size;
        let fill = Ring::map(info.fill, n)?;
        let (p, room) = fill.writable(n as usize)?;
        if room != n as usize {
            return Err(invalid("new fill ring was not empty"));
        }
        let mut slots = vec![
            Slot {
                owner: Owner::Fill,
                generation: 0,
                batch: 0,
                offset: 0,
                rx_len: 0
            };
            n as usize * 2
        ];
        for s in &mut slots[n as usize..] {
            s.owner = Owner::FreeTx;
        }
        let mut q = Self {
            id: NEXT_ID
                .try_update(Relaxed, Relaxed, |x| x.checked_add(1))
                .map_err(|_| invalid("arena identity exhausted"))?,
            nic: cfg.interface_index,
            layout: cfg.layout,
            base,
            slots,
            rx_count: n,
            free: (n..2 * n).rev().collect(),
            refill: Vec::with_capacity(n as usize),
            serial: 0,
            flight: 0,
            fill,
            rx: Ring::map(info.rx, n)?,
            tx: Ring::map(info.tx, n)?,
            completion: Ring::map(info.completion, n)?,
        };
        for i in 0..n {
            q.fill.write(
                p.wrapping_add(i),
                u64::from(i) * u64::from(q.layout.chunk()),
            );
        }
        q.fill.publish(p, n as usize);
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
        if f.arena != self.id
            || s.generation != f.generation
            || s.offset != f.offset
            || !matches!(s.owner, Owner::UserRx | Owner::UserTx)
        {
            return Err(invalid("stale or foreign packet lease"));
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
        // The slot is CPU-owned and the borrow prevents a concurrent release.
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
        Ok((base / chunk) as u32)
    }
    fn rx(&mut self, out: &mut [PacketFrame]) -> io::Result<usize> {
        let (start, n) = self.rx.readable(out.len().min(MAX_BURST))?;
        if n == 0 {
            return Ok(0);
        }
        let generation = self.next_batch()?;
        // Validate the entire reserved prefix before transferring any ownership.
        for (k, f) in out[..n].iter_mut().enumerate() {
            let d = self.rx.read(start.wrapping_add(k as u32));
            let i = self.base_index(d.address & 0x0000_ffff_ffff_ffff)?;
            let offset = (d.address >> 48) as u16;
            let s = &mut self.slots[i as usize];
            if s.owner != Owner::Fill
                || s.batch == generation
                || d.length == 0
                || d.length > self.layout.chunk() - u32::from(offset).min(self.layout.chunk())
            {
                return Err(invalid("invalid or duplicate XSK RX descriptor"));
            }
            s.batch = generation;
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
        self.rx.consume(start, n);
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
            let i = self.refill.pop().unwrap();
            self.slots[i as usize].owner = Owner::Fill;
            self.fill.write(
                p.wrapping_add(k as u32),
                u64::from(i) * u64::from(self.layout.chunk()),
            );
        }
        if n > 0 {
            self.fill.publish(p, n);
        }
        Ok(())
    }
    fn reap(&mut self) -> io::Result<()> {
        let (p, n) = self.completion.readable(MAX_BURST)?;
        if n > 0 {
            let mark = self.next_batch()?;
            let mut indices = [0; MAX_BURST];
            for (k, i) in indices[..n].iter_mut().enumerate() {
                *i = self.base_index(self.completion.read(p.wrapping_add(k as u32)))?;
                let s = &mut self.slots[*i as usize];
                if s.owner != Owner::InFlight || s.batch == mark {
                    return Err(invalid("unexpected or duplicate TX completion"));
                }
                s.batch = mark;
            }
            for &i in &indices[..n] {
                let s = &mut self.slots[i as usize];
                if i < self.rx_count {
                    s.owner = Owner::Refill;
                    self.refill.push(i)
                } else {
                    s.owner = Owner::FreeTx;
                    self.free.push(i)
                }
            }
            self.flight -= n;
            self.completion.consume(p, n);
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
            let i = self.free.pop().unwrap();
            let s = &mut self.slots[i as usize];
            s.owner = Owner::UserTx;
            s.generation = generation;
            s.offset = self.layout.headroom();
            s.rx_len = 0;
            *f = self.lease(i);
        }
        Ok(n)
    }
    fn release(&mut self, frames: &[PacketFrame], rx: bool) -> io::Result<usize> {
        self.replenish()?;
        let max = frames.len().min(MAX_BURST);
        let (start, n) = if rx {
            self.fill.writable(max)?
        } else {
            (0, max)
        };
        if n == 0 {
            return Ok(0);
        }
        let frames = &frames[..n];
        self.validate_batch(frames, |s| {
            s == if rx { Owner::UserRx } else { Owner::UserTx }
        })?;
        for (k, f) in frames.iter().enumerate() {
            let s = &mut self.slots[f.index as usize];
            if rx {
                s.owner = Owner::Fill;
                self.fill.write(
                    start.wrapping_add(k as u32),
                    u64::from(f.index) * u64::from(self.layout.chunk()),
                );
            } else {
                s.owner = Owner::FreeTx;
                self.free.push(f.index)
            }
        }
        if rx && n > 0 {
            self.fill.publish(start, n);
        }
        Ok(n)
    }
    fn submit(&mut self, frames: &[PacketFrame]) -> io::Result<usize> {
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
        for (k, &f) in frames[..n].iter().enumerate() {
            let address =
                u64::from(f.index) * u64::from(self.layout.chunk()) | (u64::from(f.offset) << 48);
            self.tx.write(
                start.wrapping_add(k as u32),
                Descriptor {
                    address,
                    length: f.len,
                    reserved: 0,
                },
            );
            self.slots[f.index as usize].owner = Owner::InFlight;
        }
        self.flight += n;
        self.tx.publish(start, n);
        Ok(n)
    }
}
fn ethernet_header(b: &[u8]) -> io::Result<usize> {
    let mut len = 14;
    loop {
        let t = b
            .get(len - 2..len)
            .ok_or_else(|| invalid("short Ethernet header"))?;
        if !matches!(t, [0x81, 0x00] | [0x88, 0xa8] | [0x91, 0x00]) {
            return Ok(len);
        }
        if len >= 22 {
            return Err(invalid("unsupported VLAN tag depth"));
        }
        len += 4;
    }
}

struct Program {
    handle: Handle,
    _ports: Box<[u8; 8192]>,
}
struct Resources {
    program: Option<Program>,
    socket: Option<Handle>,
    arena: Option<Arena>,
    api: Option<Api>,
}
impl Resources {
    fn close(&mut self) -> io::Result<()> {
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
            // An unconfirmed handle close cannot vouch for DMA quiescence. Retain
            // every dependent mapping/handle until process teardown in this case.
            cleanup_error("XSK close; retaining registered memory", &e);
            mem::forget(self.program.take());
            mem::forget(self.socket.take());
            mem::forget(self.arena.take());
            mem::forget(self.api.take());
        }
    }
}

/// Result of a queue probe. FallbackRequired is a handoff to orchestration.
pub enum QueueProbe {
    Active {
        socket: XskBackend,
        native_failure: Option<io::Error>,
    },
    FallbackRequired {
        native: io::Error,
        generic: io::Error,
    },
}
pub struct XskBackend {
    q: Queue,
    r: Resources,
    config: XskConfig,
    mode: XdpMode,
    notify_error: Option<io::Error>,
}
impl XskBackend {
    pub fn open(cfg: XskConfig, mode: XdpMode, dll: Option<&Path>) -> io::Result<Self> {
        let bytes = cfg.bytes()?;
        let api = Api::load(dll)?;
        let mut r = Resources {
            program: None,
            socket: None,
            arena: None,
            api: Some(api),
        };
        let api = r.api.as_ref().unwrap();
        r.socket = Some(api.socket()?);
        let h = r.socket.as_ref().unwrap().raw();
        r.arena = Some(Arena::new(bytes, cfg.numa_node)?);
        let base = r.arena.as_ref().unwrap().base;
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
        for option in [
            option::RX_SIZE,
            option::FILL_SIZE,
            option::TX_SIZE,
            option::COMPLETION_SIZE,
        ] {
            api.set(h, option, &cfg.ring_size)?;
        }
        api.bind(h, cfg.interface_index, cfg.queue_id, mode.bind())?;
        api.activate(h)?;
        let info = api.get::<InfoSet>(h, option::RING_INFO)?;
        let q = Queue::new(cfg, base, info)?;
        let mut x = Self {
            q,
            r,
            config: cfg,
            mode,
            notify_error: None,
        };
        x.kick()?;
        Ok(x)
    }
    pub fn probe(cfg: XskConfig, dll: Option<&Path>) -> QueueProbe {
        match Self::open(cfg, XdpMode::Native, dll) {
            Ok(socket) => QueueProbe::Active {
                socket,
                native_failure: None,
            },
            Err(native) => match Self::open(cfg, XdpMode::Generic, dll) {
                Ok(socket) => QueueProbe::Active {
                    socket,
                    native_failure: Some(native),
                },
                Err(generic) => QueueProbe::FallbackRequired { native, generic },
            },
        }
    }
    pub fn api_version(&self) -> u32 {
        self.r.api.as_ref().unwrap().version
    }
    fn api(&self) -> (&Api, api::H) {
        (
            self.r.api.as_ref().unwrap(),
            self.r.socket.as_ref().unwrap().raw(),
        )
    }
    /// Explicit per-queue RX policy. Unmatched frames continue on the OS path.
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
        let (api, h) = self.api();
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
        Ok(())
    }
    fn check(&mut self) -> io::Result<()> {
        if let Some(e) = self.notify_error.take() {
            return Err(e);
        }
        for (flag, option) in [
            (self.q.rx.read_flags(), option::RX_ERROR),
            (self.q.fill.read_flags(), option::FILL_ERROR),
            (self.q.tx.read_flags(), option::TX_ERROR),
            (self.q.completion.read_flags(), option::COMPLETION_ERROR),
        ] {
            if flag & flags::RING_ERROR != 0 {
                let (api, h) = self.api();
                let detail = api.get::<u32>(h, option)?;
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    format!("XSK ring {option} error 0x{detail:08X}"),
                ));
            }
            if flag & flags::OFFLOAD_CHANGED != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "XSK offload configuration changed",
                ));
            }
        }
        Ok(())
    }
    fn kick(&mut self) -> io::Result<()> {
        fence(SeqCst);
        let mut notify = 0;
        if self.q.fill.read_flags() & flags::NEED_POKE != 0 {
            notify |= flags::POKE_RX;
        }
        if self.q.tx.read_flags() & flags::NEED_POKE != 0 {
            notify |= flags::POKE_TX;
        }
        if notify != 0 {
            let (api, h) = self.api();
            api.notify(h, notify, 0)?;
        }
        Ok(())
    }
    /// Block in the driver until RX or TX completion, or until the caller's
    /// bounded stop/timer deadline. No asynchronous request remains when this returns.
    pub fn wait(&mut self, timeout: Duration) -> io::Result<u32> {
        self.check()?;
        self.kick()?;
        let (api, h) = self.api();
        api.notify(
            h,
            flags::WAIT_RX | flags::WAIT_TX,
            timeout
                .as_nanos()
                .div_ceil(1_000_000)
                .min(u128::from(u32::MAX - 1)) as u32,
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
                let (api, h) = self.api();
                api.notify(h, flags::WAIT_TX, left.as_millis().clamp(1, 10) as u32)?;
            }
            Ok(())
        })();
        // On device removal/timeout the final close is the driver's cancellation boundary.
        self.r.close()?;
        drain
    }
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
        if self.q.flight > 0 || !self.q.refill.is_empty() {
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
        XskConfig {
            interface_index: 7,
            queue_id: 0,
            numa_node: 0,
            layout: FrameLayout::for_mtu(1500, 65536, 64).unwrap(),
            ring_size: 64,
        }
    }
    fn fixture() -> Fixture {
        let cfg = config();
        let mut rings = Vec::new();
        let mut new_ring = |stride: u32| {
            let mut buffer = vec![0u64; (64 + cfg.ring_size * stride) as usize / 8];
            let base = buffer.as_mut_ptr().cast::<u8>();
            rings.push(buffer);
            // Start near UINT32_MAX so fill, RX and TX all cross index wrap.
            unsafe {
                base.cast::<u32>().write(u32::MAX - 1);
                base.add(4).cast::<u32>().write(u32::MAX - 1);
            }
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
        let mut memory = vec![0; cfg.bytes().unwrap()];
        let queue = Queue::new(cfg, NonNull::new(memory.as_mut_ptr()).unwrap(), info).unwrap();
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
        q.fill.consume(c, 1);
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
        q.rx.publish(p, 1);
    }
    fn complete(q: &mut Queue) {
        let (c, n) = q.tx.readable(256).unwrap();
        let (p, room) = q.completion.writable(n).unwrap();
        assert_eq!(room, n);
        for k in 0..n {
            let d = q.tx.read(c.wrapping_add(k as u32));
            q.completion
                .write(p.wrapping_add(k as u32), d.address & 0x0000_ffff_ffff_ffff);
        }
        q.tx.consume(c, n);
        q.completion.publish(p, n);
        q.reap().unwrap();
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
        assert!(cfg.bytes().is_err());
        cfg.ring_size = 63;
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
        // No redirect program or TX submissions. Exercise the real driver mappings.
        let mut socket = XskBackend::open(cfg, mode, None).unwrap();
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
            assert!((1..=2).contains(&api.version));
            println!("installed_xdp_table_version={}", api.version);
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
