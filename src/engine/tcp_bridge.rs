use super::bbrv3::WanController;
use crate::interceptor::segmentation::WireEncoder;
use crate::telemetry::server::FlowStats;
use bytes::Bytes;
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tcpip::{
    Handshake, Instant, Interface, ListenOptions, Local, Offload, Port, Received, Route, Stack,
    TcpListener, TcpOptions, TcpStream,
    buffer::Pool,
    tcp::{Ecn, congestion::Algorithm},
};

pub struct Leg {
    pub stack: Stack,
    pub port: Port,
    encoder: Option<RefCell<WireEncoder>>,
    mtu: usize,
    #[cfg(test)]
    gso_packets: Cell<usize>,
}
impl Leg {
    pub fn new(
        address: IpAddr,
        now: Instant,
        seed: [u8; 32],
        budget: u64,
        mtu: usize,
    ) -> io::Result<Self> {
        Self::in_pool(address, now, seed, budget, mtu, Pool::new(), false)
    }

    fn in_pool(
        address: IpAddr,
        now: Instant,
        seed: [u8; 32],
        budget: u64,
        mtu: usize,
        pool: Pool,
        software_gso: bool,
    ) -> io::Result<Self> {
        let stack = Stack::builder(seed)
            .shards(1)
            .max_connections(2)
            .memory_limit(budget)
            .buffer_pool(pool)
            .bounded_tcp()
            .build(now);
        let offload = Offload {
            tcp_segments: software_gso,
            checksum: software_gso,
            ..Offload::default()
        };
        let iface = stack.add_interface(
            Interface::ip()
                .mtu(mtu)
                .offload(offload)
                .conflict_detection(false),
        )?;
        let (prefix, default_route) = if address.is_ipv4() {
            (32, "0.0.0.0/0")
        } else {
            (128, "::/0")
        };
        iface.add_address(
            format!("{address}/{prefix}")
                .parse()
                .map_err(io::Error::other)?,
        )?;
        // This is a route in this private Rust stack. No Windows route is edited.
        stack.add_route(
            default_route.parse().map_err(io::Error::other)?,
            Route::through(&iface),
        )?;
        Ok(Self {
            stack,
            port: iface.port(0),
            encoder: software_gso.then(|| RefCell::new(WireEncoder::new(mtu))),
            mtu,
            #[cfg(test)]
            gso_packets: Cell::new(0),
        })
    }
    pub fn packet(&self, now: Instant, data: &[u8]) {
        self.port.input(now, [Received::borrowed(data)]);
    }
    pub fn output(
        &self,
        now: Instant,
        scratch: &mut Vec<u8>,
        mut send: impl FnMut(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        while let Some(batch) = self.port.take(now) {
            for p in batch.iter_packets() {
                if let Some(encoder) = &self.encoder {
                    #[cfg(test)]
                    if p.gso.is_some() {
                        self.gso_packets.set(self.gso_packets.get() + 1);
                    }
                    encoder.borrow_mut().emit(p, scratch, &mut send)?;
                    continue;
                }
                let len = p.head.len() + p.body.iter().map(Bytes::len).sum::<usize>();
                if p.gso.is_some() || len > self.mtu {
                    return Err(io::Error::other("unexpected oversized raw IP segment"));
                }
                scratch.clear();
                scratch.extend_from_slice(p.head);
                for piece in p.body {
                    scratch.extend_from_slice(piece);
                }
                send(scratch)?;
            }
        }
        Ok(())
    }
}

type Accepted = Pin<Box<dyn Future<Output = tcpip::Result<TcpStream>> + Send>>;

// At most 64 KiB of ready stream data can be in transit between sockets in
// either direction. The rest of a lease is divided between the two TCP stacks.
const PENDING_BYTES: u64 = 2 * 65_536;
const MIN_LEASE: u64 = 512 << 10;
const QUANTUM: u64 = 64 << 10;
const SAMPLE_INTERVAL: Duration = Duration::from_millis(32);

struct WorkerMemory {
    limit: u64,
    slots: usize,
    per_flow: u64,
    leased: Cell<u64>,
    active: Cell<usize>,
    pool: Pool,
}

/// One worker owns the allocator, its TCP pools and all of its leases.
/// Idle pool blocks have a separate reservation within the worker budget.
pub struct TransportBudget(Rc<WorkerMemory>);
impl TransportBudget {
    pub fn new(bytes: u64, slots: usize, per_flow: u64) -> Self {
        let units = (bytes.saturating_sub((slots as u64).saturating_mul(MIN_LEASE)) / (256 << 10))
            .min(4) as usize;
        let keep = [32 * units, 4 * units, 2 * units];
        Self(Rc::new(WorkerMemory {
            limit: bytes - units as u64 * (256 << 10),
            slots,
            per_flow,
            leased: Cell::new(0),
            active: Cell::new(0),
            pool: Pool::keeping(keep),
        }))
    }

    fn admit(&self) -> io::Result<Lease> {
        let m = &self.0;
        if m.active.get() >= m.slots
            || m.per_flow < MIN_LEASE
            || m.limit.saturating_sub(m.leased.get()) < MIN_LEASE
        {
            return Err(io::Error::other("worker TCP buffer budget exhausted"));
        }
        m.active.set(m.active.get() + 1);
        m.leased.set(m.leased.get() + MIN_LEASE);
        Ok(Lease {
            worker: self.0.clone(),
            bytes: MIN_LEASE,
        })
    }

    pub fn leased_bytes(&self) -> u64 {
        self.0.leased.get()
    }
}

struct Lease {
    worker: Rc<WorkerMemory>,
    bytes: u64,
}
impl Lease {
    fn leg_limit(&self) -> u64 {
        (self.bytes - PENDING_BYTES) / 2
    }
    fn resize(&mut self, requested: u64) {
        let m = &self.worker;
        let others = m.leased.get() - self.bytes;
        let future = (m.slots.saturating_sub(m.active.get()) as u64).saturating_mul(MIN_LEASE);
        let available = m.limit.saturating_sub(others).saturating_sub(future);
        // A successful admission owns at least its original floor. Reserve
        // the same floor for the remaining slots before granting extra space.
        let grant = requested
            .clamp(MIN_LEASE, m.per_flow)
            .min(available.max(MIN_LEASE));
        m.leased.set(others + grant);
        self.bytes = grant;
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.worker
            .leased
            .set(self.worker.leased.get() - self.bytes);
        self.worker.active.set(self.worker.active.get() - 1);
    }
}

// Queue capacity is independent of the current peer window scaling factor.
// Large windows are negotiated during SYN, well before any enlarged buffer
// is charged to the worker.
fn queue_target(leg_budget: u64) -> u32 {
    (leg_budget.saturating_sub(QUANTUM) / 2).clamp(1, 65_535 << 14) as u32
}
struct Direction {
    pending: VecDeque<Bytes>,
    eof: bool,
}
impl Direction {
    fn pump(&mut self, from: &TcpStream, to: &TcpStream) -> io::Result<()> {
        if self.eof {
            return Ok(());
        }
        loop {
            if self.pending.is_empty() {
                // Take only what is ready now. Aggregating adjacent writes
                // allows the unpaced leg to build a software GSO transmission.
                let mut room = (PENDING_BYTES / 2) as usize;
                while room != 0 && self.pending.len() < 32 {
                    match from.try_recv_up_to(room) {
                        Ok(Some(bytes)) if !bytes.is_empty() => {
                            room -= bytes.len();
                            self.pending.push_back(bytes);
                        }
                        Ok(None) if self.pending.is_empty() => {
                            to.try_shutdown()?;
                            self.eof = true;
                            return Ok(());
                        }
                        Ok(_) | Err(tcpip::Error::WouldBlock) => break,
                        Err(e) => return Err(e.into()),
                    }
                }
                if self.pending.is_empty() {
                    return Ok(());
                }
            }
            match to.try_send_many(&mut self.pending) {
                Ok(0) | Err(tcpip::Error::WouldBlock) => return Ok(()),
                Ok(_) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}
pub struct TcpBridge {
    pub near: Leg,
    pub wan: Leg,
    listener: TcpListener,
    accepting: Option<Accepted>,
    local: Option<TcpStream>,
    remote: TcpStream,
    up: Direction,
    down: Direction,
    lease: Lease,
    sampled_at: Instant,
    rx_bytes: u64,
}
impl TcpBridge {
    pub fn new(
        target: SocketAddr,
        wire_local: SocketAddr,
        now: Instant,
        stats: Arc<FlowStats>,
        budget: u64,
        mtu: usize,
    ) -> io::Result<Self> {
        let total = budget.saturating_mul(2);
        Self::with_budget(
            target,
            wire_local,
            now,
            stats,
            &TransportBudget::new(total, 1, total),
            mtu,
        )
    }
    pub fn with_budget(
        target: SocketAddr,
        wire_local: SocketAddr,
        now: Instant,
        stats: Arc<FlowStats>,
        budget: &TransportBudget,
        mtu: usize,
    ) -> io::Result<Self> {
        let lease = budget.admit()?;
        let leg_limit = lease.leg_limit();
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(io::Error::other)?;
        let near = Leg::in_pool(
            target.ip(),
            now,
            seed,
            leg_limit,
            mtu,
            lease.worker.pool.clone(),
            true,
        )?;
        getrandom::fill(&mut seed).map_err(io::Error::other)?;
        let wan = Leg::in_pool(
            wire_local.ip(),
            now,
            seed,
            leg_limit,
            mtu,
            lease.worker.pool.clone(),
            false,
        )?;
        let max = queue_target(
            lease
                .worker
                .per_flow
                .min(lease.worker.limit)
                .saturating_sub(PENDING_BYTES)
                / 2,
        );
        let initial = queue_target(leg_limit);
        let opts = TcpOptions {
            send_buffer: (16 * 1024, initial),
            receive_buffer: (initial, max),
            ecn: Ecn::Off,
            fast_open: false,
            user_timeout: Some(Duration::from_secs(120)),
            ..Default::default()
        };
        let listener = near.stack.tcp_listen(
            Local::Addr(target.into()),
            ListenOptions {
                connection: TcpOptions {
                    pacing: false,
                    ..opts.clone()
                },
                // Own the stream before emitting SYN-ACK so abort can reset
                // the near leg even while the application's ACK is in flight.
                handshake: Handshake::OnAccept,
                backlog: 1,
            },
        )?;
        let cc_seed = u64::from_le_bytes(seed[..8].try_into().unwrap());
        let wan_opts = TcpOptions {
            congestion: Algorithm::Other(Arc::new(move |mss| {
                Box::new(WanController::new(mss, cc_seed, stats.clone()))
            })),
            quick_ack: true,
            pacing: true,
            ..opts
        };
        let remote = wan
            .stack
            .tcp_connect(Some(wire_local.into()), target.into(), wan_opts)
            .into_stream()?;
        remote.set_buffer_target(initial)?;
        Ok(Self {
            near,
            wan,
            listener,
            accepting: None,
            local: None,
            remote,
            lease,
            sampled_at: now,
            rx_bytes: 0,
            up: Direction {
                pending: VecDeque::with_capacity(32),
                eof: false,
            },
            down: Direction {
                pending: VecDeque::with_capacity(32),
                eof: false,
            },
        })
    }
    pub fn next_timer(&self) -> Option<Instant> {
        self.near
            .stack
            .next_timer()
            .into_iter()
            .chain(self.wan.stack.next_timer())
            .min()
    }

    fn tune(&mut self, now: Instant) -> io::Result<()> {
        let Some(local) = &self.local else {
            return Ok(());
        };
        let elapsed = now - self.sampled_at;
        if elapsed < SAMPLE_INTERVAL {
            return Ok(());
        }
        let wan = self.remote.info();
        self.sampled_at = now;
        let received = wan.bytes_received.saturating_sub(self.rx_bytes);
        self.rx_bytes = wan.bytes_received;
        let rtt = wan.smoothed_rtt.unwrap_or_default().as_nanos();
        let tx_bdp = u128::from(wan.delivery_rate.unwrap_or(0)) * rtt / 1_000_000_000;
        let rx_bdp = u128::from(received) * rtt / elapsed.as_nanos();
        let send_window = tx_bdp
            .max(u128::from(wan.congestion_window))
            .min(u128::from(wan.peer_window));
        let demand = send_window
            .max(rx_bdp)
            .saturating_mul(2)
            .saturating_add(16 * u128::from(wan.mss))
            .min(u128::from(u32::MAX)) as u64;
        let wanted_leg = 2 * demand + QUANTUM;
        // Do not reclaim space backing outstanding bytes or an advertised receive window.
        let near = local.info();
        let floor = (self.wan.stack.memory_used() + u64::from(wan.window))
            .max(self.near.stack.memory_used() + u64::from(near.window))
            + QUANTUM;
        let requested = (2 * wanted_leg.max(floor) + PENDING_BYTES).next_multiple_of(QUANTUM);
        let previous = self.lease.bytes;
        self.lease.resize(requested);
        if self.lease.bytes != previous {
            let limit = self.lease.leg_limit();
            self.near.stack.set_memory_limit(limit);
            self.wan.stack.set_memory_limit(limit);
            let target = queue_target(limit);
            self.remote.set_buffer_target(target)?;
            local.set_buffer_target(target)?;
        }
        Ok(())
    }
    pub fn advance(&mut self, now: Instant) -> io::Result<()> {
        self.near.stack.advance(now);
        self.wan.stack.advance(now);
        if self.local.is_none() {
            if self.accepting.is_none() {
                match self.listener.try_accept() {
                    Ok(incoming) => self.accepting = Some(Box::pin(incoming.accept())),
                    Err(tcpip::Error::WouldBlock) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            if let Some(f) = &mut self.accepting
                && let Poll::Ready(local) = f.as_mut().poll(&mut Context::from_waker(Waker::noop()))
            {
                let stream = local?;
                stream.set_buffer_target(queue_target(self.lease.leg_limit()))?;
                self.local = Some(stream);
                self.accepting = None;
            }
        }
        self.tune(now)?;
        if let Some(local) = &self.local {
            self.up.pump(local, &self.remote)?;
            self.down.pump(&self.remote, local)?;
        }
        Ok(())
    }
    pub fn finished(&self) -> bool {
        // Retain the reserved port until both TCP control blocks leave TIME_WAIT.
        self.local.as_ref().is_some_and(TcpStream::tuple_reusable) && self.remote.tuple_reusable()
    }
    pub fn abort(&mut self) {
        self.remote.abort();
        if let Some(local) = &self.local {
            local.abort();
        }
        // Dropping the pending accept queues a reset for its half-open stream.
        // The worker drains both legs immediately after this call.
        drop(self.accepting.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{interceptor::windivert_io::parse, telemetry::server::Metrics};
    use std::collections::{HashSet, VecDeque};

    #[test]
    fn elephant_cannot_consume_mouse_slots_and_leases_return_on_drop() {
        let budget = TransportBudget::new(8 << 20, 4, 5 << 20);
        let mut elephant = budget.admit().unwrap();
        elephant.resize(u64::MAX);
        assert_eq!(elephant.bytes, 5 << 20);
        let a = budget.admit().unwrap();
        let b = budget.admit().unwrap();
        let c = budget.admit().unwrap();
        assert!(budget.admit().is_err());
        assert_eq!(budget.leased_bytes(), elephant.bytes + 3 * MIN_LEASE);
        drop((a, b, c));
        elephant.resize(MIN_LEASE);
        assert_eq!(budget.leased_bytes(), MIN_LEASE);
        drop(elephant);
        assert_eq!(budget.leased_bytes(), 0);
    }

    #[test]
    fn growth_reserves_minimum_buffers_for_every_unoccupied_slot() {
        let budget = TransportBudget::new(4 << 20, 4, 64 << 20);
        let mut single = budget.admit().unwrap();
        single.resize(u64::MAX);
        assert_eq!(single.bytes + 3 * MIN_LEASE, budget.0.limit);
        let rest: Vec<_> = (0..3).map(|_| budget.admit().unwrap()).collect();
        assert_eq!(budget.leased_bytes(), budget.0.limit);
        drop((single, rest));
        assert_eq!(budget.leased_bytes(), 0);
    }

    #[test]
    fn abort_resets_near_handshake_before_final_ack() {
        let app: SocketAddr = "192.0.2.12:40090".parse().unwrap();
        let wire: SocketAddr = "192.0.2.12:45090".parse().unwrap();
        let target: SocketAddr = "198.51.100.30:443".parse().unwrap();
        let now = Instant::from_micros(200);
        let mut bridge = TcpBridge::new(target, wire, now, Arc::default(), 4 << 20, 1500).unwrap();
        let mut syn = Vec::new();
        crate::interceptor::windivert_io::ip_builder(app.ip(), target.ip())
            .unwrap()
            .tcp(app.port(), target.port(), 41, 65535)
            .syn()
            .write(&mut syn, &[])
            .unwrap();
        bridge.near.packet(now, &syn);
        bridge.advance(now).unwrap();
        assert!(bridge.local.is_none());

        let mut scratch = Vec::new();
        let mut synack_sequence = None;
        bridge
            .near
            .output(now, &mut scratch, |p| {
                let seg = parse(p).unwrap();
                assert!(seg.tcp.syn() && seg.tcp.ack());
                synack_sequence = Some(seg.tcp.sequence_number());
                Ok(())
            })
            .unwrap();

        bridge.abort();
        let mut reset_count = 0;
        bridge
            .near
            .output(now, &mut scratch, |p| {
                let seg = parse(p).unwrap();
                assert!(seg.tcp.rst() && seg.tcp.ack());
                assert_eq!((seg.src, seg.dst), (target, app));
                assert_eq!(
                    seg.tcp.sequence_number(),
                    synack_sequence.unwrap().wrapping_add(1)
                );
                assert_eq!(seg.tcp.acknowledgment_number(), 42);
                reset_count += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(reset_count, 1);
    }

    #[test]
    fn stack_wakes_for_the_actual_submillisecond_wan_deadline() {
        let local: SocketAddr = "192.0.2.12:40090".parse().unwrap();
        let target: SocketAddr = "198.51.100.30:443".parse().unwrap();
        let leg = Leg::new(local.ip(), Instant::ZERO, [7; 32], 4 << 20, 1500).unwrap();
        let opts = TcpOptions {
            pacing: true,
            congestion: Algorithm::Other(Arc::new(|mss| {
                Box::new(WanController::new(mss, 42, Arc::default()))
            })),
            ..Default::default()
        };
        let stream = leg
            .stack
            .tcp_connect(Some(local.into()), target.into(), opts)
            .into_stream()
            .unwrap();
        let mut scratch = Vec::new();
        let mut seq = None;
        leg.output(Instant::ZERO, &mut scratch, |p| {
            seq = Some(parse(p).unwrap().tcp.sequence_number());
            Ok(())
        })
        .unwrap();
        let mut synack = Vec::new();
        crate::interceptor::windivert_io::ip_builder(target.ip(), local.ip())
            .unwrap()
            .tcp(target.port(), local.port(), 333, 65535)
            .syn()
            .ack(seq.unwrap().wrapping_add(1))
            .write(&mut synack, &[])
            .unwrap();
        let base = Instant::from_micros(200);
        leg.packet(base, &synack);
        leg.stack.advance(base);
        stream.try_send(&mut Bytes::from(vec![0x4a; 8192])).unwrap();
        let rate = stream.info().pacing_rate.unwrap();
        let mut sizes = Vec::new();
        leg.output(base, &mut scratch, |p| {
            let n = parse(p).unwrap().payload.len();
            if n > 0 {
                sizes.push(n);
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(sizes.len(), 1, "one data segment per departure");
        let gap = (sizes[0] as u64 * 1_000_000_000).div_ceil(rate);
        assert!((1..1_000_000).contains(&gap));
        let expected = base + Duration::from_nanos(gap);
        for _ in 0..16 {
            let wake = leg.stack.next_timer().unwrap();
            assert!(wake <= expected, "next={wake:?}, expected={expected:?}");
            leg.stack.advance(wake);
            leg.output(wake, &mut scratch, |p| {
                let n = parse(p).unwrap().payload.len();
                if n > 0 {
                    sizes.push(n);
                    assert_eq!(wake, expected);
                }
                Ok(())
            })
            .unwrap();
            if sizes.len() > 1 {
                break;
            }
        }
        assert_eq!(sizes.len(), 2);
    }
    #[test]
    fn two_connections_deliver_both_byte_streams_across_loss_and_half_close() {
        exercise_streams(["192.0.2.1:40100", "192.0.2.1:45099", "198.51.100.2:443"]);
    }
    #[test]
    fn ipv6_delivers_both_streams_across_loss_and_half_close() {
        exercise_streams([
            "[2001:db8::1]:40100",
            "[2001:db8::1]:45099",
            "[2001:db8::2]:443",
        ]);
    }
    fn exercise_streams([app, source, target]: [&str; 3]) {
        let app_addr: SocketAddr = app.parse().unwrap();
        let source: SocketAddr = source.parse().unwrap();
        let target: SocketAddr = target.parse().unwrap();
        let budget = 16 << 20;
        let app = Leg::new(app_addr.ip(), Instant::ZERO, [9; 32], budget, 1500).unwrap();
        let peer = Leg::new(target.ip(), Instant::ZERO, [5; 32], budget, 1500).unwrap();
        let listener = peer
            .stack
            .tcp_listen(Local::Addr(target.into()), Default::default())
            .unwrap();
        let stats = Arc::new(FlowStats::default());
        let metrics = Metrics::default();
        metrics.flows.insert((app_addr, target), stats.clone());
        let mut bridge =
            TcpBridge::new(target, source, Instant::ZERO, stats, budget, 1500).unwrap();
        let client = app
            .stack
            .tcp_connect(Some(app_addr.into()), target.into(), Default::default())
            .into_stream()
            .unwrap();
        let data: Vec<_> = (0u32..256_000)
            .map(|n| (n.wrapping_mul(917) >> 3) as u8)
            .collect();
        let response = Bytes::from(
            (0..185_000u32)
                .map(|n| n.wrapping_mul(31) as u8)
                .collect::<Vec<_>>(),
        );
        let mut request = Bytes::copy_from_slice(&data);
        let mut reply = response.clone();
        let mut received = Vec::new();
        let mut returned = Vec::new();
        let mut scratch = Vec::new();
        let mut held = Vec::new();
        let mut remote = None::<TcpStream>;
        let mut accepting = None::<Accepted>;
        let mut outward = VecDeque::<(u64, Vec<u8>)>::new();
        let mut inward = VecDeque::<(u64, Vec<u8>)>::new();
        let mut original_packets = HashSet::new();
        let (mut admitted, mut sent_fin, mut peer_eof, mut replied, mut client_eof) =
            (false, false, false, false, false);
        let mut drops = 0;
        for tick in 0..20_000u64 {
            let now = Instant::from_millis(tick);
            app.stack.advance(now);
            peer.stack.advance(now);
            while outward.front().is_some_and(|(due, _)| *due <= tick) {
                peer.packet(now, &outward.pop_front().unwrap().1);
            }
            while inward.front().is_some_and(|(due, _)| *due <= tick) {
                let bytes = inward.pop_front().unwrap().1;
                let seg = parse(&bytes).unwrap();
                if !admitted {
                    assert!(seg.tcp.syn() && seg.tcp.ack());
                    assert!(!held.is_empty());
                    assert!(tick >= 100);
                    bridge.near.packet(now, &held);
                    admitted = true;
                }
                bridge.wan.packet(now, &bytes);
            }
            if remote.is_none() {
                if accepting.is_none()
                    && let Ok(incoming) = listener.try_accept()
                {
                    accepting = Some(Box::pin(incoming.accept()));
                }
                if let Some(f) = &mut accepting
                    && let Poll::Ready(stream) =
                        f.as_mut().poll(&mut Context::from_waker(Waker::noop()))
                {
                    remote = Some(stream.unwrap());
                    accepting = None;
                }
            }
            if admitted && client.info().state == tcpip::tcp::State::Established && !sent_fin {
                match client.try_send(&mut request) {
                    Ok(_) | Err(tcpip::Error::WouldBlock) => {}
                    Err(e) => panic!("{e}"),
                }
                if request.is_empty() {
                    client.try_shutdown().unwrap();
                    sent_fin = true;
                }
            }
            if let Some(remote) = &remote {
                while !peer_eof {
                    match remote.try_recv() {
                        Ok(Some(b)) if !b.is_empty() => received.extend_from_slice(&b),
                        Ok(None) => peer_eof = true,
                        Ok(Some(_)) | Err(tcpip::Error::WouldBlock) => break,
                        Err(e) => panic!("{e}"),
                    }
                }
                if peer_eof && !replied {
                    assert_eq!(received, data);
                    match remote.try_send(&mut reply) {
                        Ok(_) | Err(tcpip::Error::WouldBlock) => {}
                        Err(e) => panic!("{e}"),
                    }
                    if reply.is_empty() {
                        remote.try_shutdown().unwrap();
                        replied = true;
                    }
                }
            }
            if sent_fin {
                loop {
                    match client.try_recv() {
                        Ok(Some(b)) if !b.is_empty() => returned.extend_from_slice(&b),
                        Ok(None) => {
                            client_eof = true;
                            break;
                        }
                        Ok(Some(_)) | Err(tcpip::Error::WouldBlock) => break,
                        Err(e) => panic!("{e}"),
                    }
                }
            }
            if client_eof {
                break;
            }
            bridge.advance(now).unwrap();
            app.output(now, &mut scratch, |b| {
                if admitted {
                    bridge.near.packet(now, b)
                } else if held.is_empty() {
                    held.extend_from_slice(b);
                }
                Ok(())
            })
            .unwrap();
            bridge
                .near
                .output(now, &mut scratch, |b| {
                    assert!(b.len() <= 1500);
                    app.packet(now, b);
                    Ok(())
                })
                .unwrap();
            bridge
                .wan
                .output(now, &mut scratch, |b| {
                    let seg = parse(b).unwrap();
                    assert_eq!((seg.src, seg.dst), (source, target));
                    if !seg.payload.is_empty()
                        && original_packets.insert(seg.tcp.sequence_number())
                        && matches!(original_packets.len(), 23 | 73)
                    {
                        drops += 1;
                        return Ok(());
                    }
                    outward.push_back((tick + 50, b.to_vec()));
                    Ok(())
                })
                .unwrap();
            peer.output(now, &mut scratch, |b| {
                inward.push_back((tick + 50, b.to_vec()));
                Ok(())
            })
            .unwrap();
        }
        assert!(
            admitted && peer_eof && client_eof,
            "admitted={admitted} peer_eof={peer_eof} client_eof={client_eof} received={} returns={} drops={drops}",
            received.len(),
            returned.len()
        );
        assert_eq!(returned, response);
        assert!(
            bridge.near.gso_packets.get() > 0,
            "exercise the software segmentation path"
        );
        assert_eq!(drops, 2);
        let snapshot = metrics.json();
        let flow = &snapshot["flows"][0];
        assert_eq!(
            flow["acked_payload_bytes"].as_u64(),
            Some(data.len() as u64)
        );
        assert!(flow["btl_bw_bps"].as_u64().unwrap() > 0);
        assert!(flow["rtprop_us"].as_u64().unwrap() >= 100_000);
    }
}
