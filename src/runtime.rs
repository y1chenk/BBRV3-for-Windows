mod capture;
mod placement;
mod wake;
use bbr3_edge_relay::{
    config::Config,
    engine::{
        flow_table::{Flow, FlowTable},
        gate::handshake_rtt,
        pacer::{AdaptiveWait, Wake},
        tcp_bridge::{TcpBridge, TransportBudget},
    },
    interceptor::windivert_io::{
        self as packet,
        driver::{Address, CaptureBatch, Driver, TxBatch, wire_ports},
    },
    telemetry::server::{self, FlowKey, FlowStats, Metrics},
};
use capture::{Event, Reader};
use crossbeam_channel::{Receiver, Sender};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::{BTreeSet, HashMap},
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    rc::Rc,
    sync::{
        Arc,
        atomic::{
            AtomicBool,
            Ordering::{Acquire, Relaxed, Release},
        },
    },
    thread,
    time::{Duration, Instant},
};
use wake::{DeadlineWait, EventSender};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2},
    System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency},
};

const IDLE_LIMIT: Duration = Duration::from_secs(30 * 60);
const NATIVE_RETRY: Duration = Duration::from_secs(180);
const RELOAD: Duration = Duration::from_secs(1);

fn qpc() -> io::Result<i64> {
    let mut ticks = 0;
    // The Windows API initializes one signed 64-bit value on success.
    if unsafe { QueryPerformanceCounter(&mut ticks) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ticks)
}
fn qpc_frequency() -> io::Result<i64> {
    let mut hz = 0;
    if unsafe { QueryPerformanceFrequency(&mut hz) } == 0 || hz <= 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(hz)
}
fn mtu(index: u32) -> io::Result<usize> {
    // GetIfEntry2 requires a zeroed input row with InterfaceIndex set.
    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceIndex = index;
    let status = unsafe { GetIfEntry2(&mut row) };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if row.OperStatus != 1 || row.Mtu < 576 {
        return Err(io::Error::other("interface is down or has MTU below 576"));
    }
    Ok(row.Mtu.min(65535) as usize)
}

struct HeldSyn {
    bytes: Vec<u8>,
    seq: u32,
}
type Live = Flow<HeldSyn, Address>;
trait Egress {
    fn flush(&self) -> io::Result<()> {
        Ok(())
    }
    fn send(&self, bytes: &[u8], address: &Address) -> io::Result<()>;
    fn inject(&self, bytes: &mut [u8], address: &Address, outbound: bool) -> io::Result<()>;
}
struct WorkerShard {
    config: Config,
    id: usize,
    count: usize,
    next_port: u32,
    io_limit: usize,
    io_reserved: usize,
    wanted: Option<Arc<BTreeSet<IpAddr>>>,
    interfaces: HashMap<u32, usize>,
    metrics: Arc<Metrics>,
    stop: Arc<AtomicBool>,
    freq: i64,
    readers: HashMap<IpAddr, Reader>,
    events: EventSender,
    rx: Receiver<Event>,
    flows: FlowTable<HeldSyn, Address>,
    transport_budget: TransportBudget,
    native: HashMap<(FlowKey, u32), Instant>,
    native_full: Option<Instant>,
    retired_local: HashMap<FlowKey, Instant>,
    retired_wire: HashMap<FlowKey, (Instant, Socket)>,
    wire_slots: usize,
    scratch: Vec<u8>,
}
impl WorkerShard {
    fn time(&self, at: Instant) -> tcpip::Instant {
        tcpip::Instant::from_nanos(
            at.saturating_duration_since(self.metrics.epoch)
                .as_nanos()
                .min(u128::from(u64::MAX)) as u64,
        )
    }
    fn new(
        id: usize,
        count: usize,
        config: Config,
        metrics: Arc<Metrics>,
        stop: Arc<AtomicBool>,
        events: EventSender,
        rx: Receiver<Event>,
    ) -> io::Result<Self> {
        let slots = config.max_flows / count + usize::from(id < config.max_flows % count);
        let flows = FlowTable::new(slots);
        let transport_budget = TransportBudget::new(
            (u64::from(config.buffer_limit_mib) << 20) / count as u64,
            slots,
            u64::from(config.per_flow_limit_mib) << 20,
        );
        let mut random = [0; 4];
        getrandom::fill(&mut random).map_err(io::Error::other)?;
        Ok(Self {
            id,
            count,
            next_port: u32::from_ne_bytes(random),
            io_limit: ((config.runtime.io_limit_mib as usize) << 20) / count,
            io_reserved: 0,
            wanted: None,
            interfaces: Default::default(),
            freq: qpc_frequency()?,
            config,
            metrics,
            stop,
            readers: Default::default(),
            events,
            rx,
            flows,
            transport_budget,
            // Quarantined tuples and live flows have separate headroom. Reserve
            // space for every live flow to retire before admitting another.
            wire_slots: (slots + (slots * 4).clamp(16, 256)).min(wire_ports(id, count).count()),
            retired_local: Default::default(),
            retired_wire: Default::default(),
            native: Default::default(),
            native_full: None,
            scratch: Vec::with_capacity(65535),
        })
    }
    fn record_reservation(&self) {
        self.metrics.workers[self.id]
            .io_reserved_bytes
            .store(self.io_reserved as u64, Relaxed);
    }
    fn targets(&mut self, wanted: &BTreeSet<IpAddr>, initial: bool) -> io::Result<()> {
        for (&ip, r) in &mut self.readers {
            let enabled = wanted.contains(&ip);
            if r.enabled != enabled {
                r.enabled = enabled;
                self.metrics
                    .targets
                    .insert((ip, self.id), if enabled { "active" } else { "draining" });
            }
        }
        for &ip in wanted {
            if self.readers.contains_key(&ip) {
                continue;
            }
            match Reader::open(self, ip) {
                Ok(reader) => {
                    self.io_reserved += reader.reserved;
                    self.record_reservation();
                    self.readers.insert(ip, reader);
                    self.metrics.targets.insert((ip, self.id), "active");
                }
                Err(err) => {
                    self.metrics.targets.insert((ip, self.id), "open_failed");
                    if initial {
                        return Err(io::Error::other(format!("WinDivert {ip}: {err}")));
                    }
                }
            }
        }
        let mut retired: Vec<_> = self
            .readers
            .iter()
            .filter(|(ip, r)| !r.enabled && !self.flows.peer_busy(**ip))
            .map(|(ip, _)| *ip)
            .collect();
        if !retired.is_empty() && !self.retired_wire.is_empty() {
            let reserved_peers: BTreeSet<_> =
                self.retired_wire.keys().map(|key| key.1.ip()).collect();
            retired.retain(|ip| !reserved_peers.contains(ip));
        }
        for ip in retired {
            self.close_reader(ip)?;
        }
        self.metrics.targets.retain(|(ip, id), _| {
            *id != self.id || wanted.contains(ip) || self.readers.contains_key(ip)
        });
        Ok(())
    }
    fn close_reader(&mut self, peer: IpAddr) -> io::Result<()> {
        let Some(reader) = self.readers.remove(&peer) else {
            return Ok(());
        };
        let mut failure = reader.egress.driver.stop_receiving().err();
        let mut drain = |worker: &mut Self, ev| {
            let result = match ev {
                Event::Batch(ip, mut batch) if ip == peer => {
                    let r = worker.process_batch(&mut batch, false, reader.egress.as_ref());
                    let _ = reader.recycle.try_send(batch);
                    r
                }
                Event::Failed(ip, error) if ip == peer => {
                    use windows_sys::Win32::Foundation::{ERROR_NO_DATA, ERROR_OPERATION_ABORTED};
                    match error.raw_os_error().map(|code| code as u32) {
                        Some(ERROR_NO_DATA | ERROR_OPERATION_ABORTED) => Ok(()),
                        _ => Err(error),
                    }
                }
                event => worker.event(event),
            };
            if let Err(e) = result {
                failure.get_or_insert(e);
            }
        };
        while !reader.join.is_finished() {
            if let Ok(event) = self.rx.recv_timeout(Duration::from_millis(2)) {
                drain(self, event);
            }
        }
        // The sender has exited. All its messages precede this queue boundary.
        for _ in 0..self.rx.len() {
            if let Ok(event) = self.rx.try_recv() {
                drain(self, event);
            }
        }
        let joined = reader
            .join
            .join()
            .map_err(|_| io::Error::other("capture thread panicked"));
        let flushed = reader.egress.flush();
        self.io_reserved -= reader.reserved;
        self.record_reservation();
        failure.map_or(joined.and(flushed), Err)
    }
    fn remember(&mut self, key: FlowKey, seq: u32, now: Instant) {
        if self.native.len()
            < (self.config.max_flows / self.count)
                .saturating_mul(16)
                .max(64)
        {
            self.native.insert((key, seq), now + NATIVE_RETRY);
        } else {
            self.native_full = Some(now + NATIVE_RETRY);
        }
    }
    fn timer(&mut self, id: usize) {
        let f = self.flows.get(id);
        let limit = if f.original.is_some() {
            f.probe_deadline
        } else {
            f.last_activity + IDLE_LIMIT
        };
        let stack = f.bridge.next_timer().and_then(|t| {
            self.metrics
                .epoch
                .checked_add(Duration::from_nanos(t.as_nanos()))
        });
        self.flows
            .schedule(id, stack.map_or(limit, |t| t.min(limit)));
    }
    fn candidate(
        &mut self,
        key: FlowKey,
        data: &[u8],
        address: &Address,
        seq: u32,
        now: Instant,
    ) -> io::Result<Live> {
        let lease = Socket::new(
            Domain::for_address(key.0),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        if key.0.is_ipv6() {
            lease.set_only_v6(true)?;
        }
        let wire_local = if self.count == 1 {
            lease.bind(&SocketAddr::new(key.0.ip(), 0).into())?;
            lease
                .local_addr()?
                .as_socket()
                .ok_or_else(|| io::Error::other("missing socket address"))?
        } else {
            let range = wire_ports(self.id, self.count);
            let width = u32::from(*range.end()) + 1 - u32::from(*range.start());
            let mut bound = None;
            for _ in 0..width.min(32) {
                let port = u32::from(*range.start()) + self.next_port % width;
                self.next_port = self.next_port.wrapping_add(1);
                let addr = SocketAddr::new(key.0.ip(), port as u16);
                if addr != key.0 && lease.bind(&addr.into()).is_ok() {
                    bound = Some(addr);
                    break;
                }
            }
            bound.ok_or_else(|| io::Error::other("no available source port in this shard"))?
        };
        let index = address.interface_index();
        let interface_mtu = match self.interfaces.entry(index) {
            std::collections::hash_map::Entry::Occupied(e) => *e.get(),
            std::collections::hash_map::Entry::Vacant(e) => *e.insert(mtu(index)?),
        };
        if key.0.is_ipv6() && interface_mtu < 1280 {
            return Err(io::Error::other("interface MTU below the IPv6 minimum"));
        }
        let stats = Arc::new(FlowStats::default());
        let bridge = TcpBridge::with_budget(
            key.1,
            wire_local,
            self.time(now),
            stats.clone(),
            &self.transport_budget,
            interface_mtu,
        )?;
        Ok(Flow {
            template: address.clone(),
            key,
            wire_local,
            bridge,
            original: Some(HeldSyn {
                seq,
                bytes: data.to_vec(),
            }),
            wire_syn: None,
            probe_deadline: now + Duration::from_millis(u64::from(self.config.probe_timeout_ms)),
            last_activity: now,
            metrics: stats,
            timer: None,
            port_reservation: lease,
        })
    }
    fn end(&mut self, id: usize, d: &impl Egress, now: Instant, abort: bool) -> io::Result<()> {
        let mut f = self.flows.remove(id);
        self.metrics.flows.remove(&f.key);
        if let Some(syn) = f.original.take() {
            if f.wire_syn.is_some() {
                self.retire_wire((f.wire_local, f.key.1), f.port_reservation, now);
            }
            self.remember(f.key, syn.seq, now);
            self.metrics.bypassed.fetch_add(1, Relaxed);
            let sent = d.send(&syn.bytes, &f.template);
            return if abort { sent.and(d.flush()) } else { sent };
        }
        if abort {
            // Late segments for an aborted split must never be sent to the
            // unrelated native tuple. Keep the WAN source port out of reuse.
            let expires = now + NATIVE_RETRY;
            self.retired_local.insert(f.key, expires);
            self.retire_wire((f.wire_local, f.key.1), f.port_reservation, now);
            let ts = self.time(now);
            f.bridge.abort();
            let near = f
                .bridge
                .near
                .output(ts, &mut self.scratch, |b| d.inject(b, &f.template, false));
            let wan = f
                .bridge
                .wan
                .output(ts, &mut self.scratch, |b| d.inject(b, &f.template, true));
            let flushed = d.flush();
            return near.and(wan).and(flushed);
        }
        Ok(())
    }
    fn retire_wire(&mut self, key: FlowKey, reservation: Socket, now: Instant) {
        self.retired_wire
            .insert(key, (now + NATIVE_RETRY, reservation));
    }
    fn drive(&mut self, id: usize, d: &impl Egress, now: Instant) -> io::Result<()> {
        if self.flows.get(id).original.is_some() && now >= self.flows.get(id).probe_deadline {
            self.metrics.probe_timeouts.fetch_add(1, Relaxed);
            return self.end(id, d, now, false);
        }
        if now >= self.flows.get(id).last_activity + IDLE_LIMIT {
            return self.end(id, d, now, true);
        }
        let ts = self.time(now);
        let f = self.flows.get_mut(id);
        let result = (|| {
            f.bridge.advance(ts)?;
            f.bridge
                .near
                .output(ts, &mut self.scratch, |b| d.inject(b, &f.template, false))?;
            f.bridge.wan.output(ts, &mut self.scratch, |b| {
                if f.original.is_some() {
                    let seg = packet::parse(b).ok_or_else(|| io::Error::other("invalid probe"))?;
                    if !seg.tcp.syn() || f.wire_syn.is_some() {
                        return Err(io::Error::other("probe retransmission"));
                    }
                    d.flush()?;
                    f.wire_syn = Some((seg.tcp.sequence_number(), qpc()?));
                }
                d.inject(b, &f.template, true)
            })
        })();
        if result.is_err() {
            self.metrics.injection_errors.fetch_add(1, Relaxed);
            return self.end(id, d, now, true);
        }
        if f.bridge.finished() {
            return self.end(id, d, now, false);
        }
        self.timer(id);
        Ok(())
    }
    fn event(&mut self, ev: Event) -> io::Result<()> {
        match ev {
            Event::Targets(wanted) => self.wanted = Some(wanted),
            Event::Stop => self.stop.store(true, Release),
            Event::Failed(ip, why) => return Err(io::Error::other(format!("capture {ip}: {why}"))),
            Event::Batch(ip, mut batch) => {
                let reader = self
                    .readers
                    .get(&ip)
                    .ok_or_else(|| io::Error::other("missing batch owner"))?;
                let tx = Rc::clone(&reader.egress);
                let enabled = reader.enabled && !self.stop.load(Acquire);
                let result = self.process_batch(&mut batch, enabled, tx.as_ref());
                let _ = self.readers[&ip].recycle.try_send(batch);
                result?;
            }
        }
        Ok(())
    }
    fn process_batch(
        &mut self,
        batch: &mut CaptureBatch,
        enabled: bool,
        d: &impl Egress,
    ) -> io::Result<()> {
        let queued = self.rx.len();
        let admitting =
            enabled && queued < self.config.runtime.queue_batches.saturating_sub(1).max(1);
        let mut n = 0;
        for (data, address) in batch.iter_mut() {
            if n != 0
                && n % 8 == 0
                && self
                    .flows
                    .next()
                    .is_some_and(|(at, _)| at <= Instant::now())
            {
                d.flush()?;
                self.expired(8)?;
            }
            self.packet(data, address, admitting, d, Instant::now())?;
            n += 1;
        }
        let w = &self.metrics.workers[self.id];
        w.rx_batches.fetch_add(1, Relaxed);
        w.rx_packets.fetch_add(n, Relaxed);
        w.tcp_leased_bytes
            .store(self.transport_budget.leased_bytes(), Relaxed);
        w.queue_high_water.fetch_max(
            (queued + 1).min(self.config.runtime.queue_batches) as u64,
            Relaxed,
        );
        d.flush()
    }
    fn packet(
        &mut self,
        data: &mut [u8],
        address: &Address,
        enabled: bool,
        d: &impl Egress,
        now: Instant,
    ) -> io::Result<()> {
        let outbound = address.outbound();
        let ts = self.time(now);
        let Some(seg) = packet::parse(data) else {
            return d.send(data, address);
        };
        let key = if outbound {
            (seg.src, seg.dst)
        } else {
            (seg.dst, seg.src)
        };
        if outbound {
            if self.retired_local.contains_key(&key) {
                if !packet::candidate(&seg) {
                    return Ok(());
                }
                self.retired_local.remove(&key);
            }
            if let Some(id) = self.flows.local(&key) {
                let f = self.flows.get_mut(id);
                if let Some(syn) = &f.original {
                    if seg.tcp.syn() && syn.seq == seg.tcp.sequence_number() {
                        return Ok(());
                    }
                    if seg.tcp.rst() {
                        let f = self.flows.remove(id);
                        if f.wire_syn.is_some() {
                            self.retire_wire((f.wire_local, f.key.1), f.port_reservation, now);
                        }
                        return Ok(());
                    }
                    return d.send(data, address);
                }
                if !packet::checksums(data) {
                    return Ok(());
                }
                f.last_activity = now;
                f.bridge.near.packet(ts, data);
                return self.drive(id, d, now);
            }
            if packet::candidate(&seg) {
                let seq = seg.tcp.sequence_number();
                if self.native.contains_key(&(key, seq)) {
                    return d.send(data, address);
                }
                if enabled
                    && self.flows.room()
                    && self.retired_wire.len() + self.flows.len() < self.wire_slots
                    && self.native_full.is_none()
                    && let Ok(f) = self.candidate(key, data, address, seq, now)
                {
                    let id = self.flows.insert(f);
                    return self.drive(id, d, now);
                }
                self.remember(key, seq, now);
                self.metrics.bypassed.fetch_add(1, Relaxed);
            }
        } else if self.retired_wire.contains_key(&key) {
            return Ok(());
        } else if let Some(id) = self.flows.wire(&key) {
            if !(address.tcp_checksum() && (key.0.is_ipv6() || address.ip_checksum())
                || packet::valid_checksums(&seg))
            {
                return Ok(());
            }
            let f = self.flows.get_mut(id);
            if f.original.is_some() {
                let Some((seq, sent)) = f.wire_syn else {
                    return Ok(());
                };
                if !seg.tcp.ack() || seg.tcp.acknowledgment_number() != seq.wrapping_add(1) {
                    return Ok(());
                }
                if seg.tcp.rst() {
                    return self.end(id, d, now, false);
                }
                if !seg.tcp.syn() {
                    return Ok(());
                }
                let ack = seg.tcp.acknowledgment_number();
                let timing = handshake_rtt(
                    sent,
                    address.event_timestamp(),
                    self.freq,
                    self.config.rtt_gate_ms,
                );
                if let Some((true, us)) = timing
                    && now < f.probe_deadline
                {
                    f.metrics.gate_rtt_us.store(us, Relaxed);
                    let mut syn = f.original.take().expect("pending handshake");
                    packet::checksums(&mut syn.bytes);
                    f.bridge.wan.packet(ts, data);
                    f.bridge.near.packet(ts, &syn.bytes);
                    f.last_activity = now;
                    self.metrics.flows.insert(f.key, f.metrics.clone());
                    self.metrics.accelerated.fetch_add(1, Relaxed);
                } else {
                    self.scratch.clear();
                    let rst = packet::ip_builder(key.0.ip(), key.1.ip())
                        .unwrap()
                        .tcp(key.0.port(), key.1.port(), ack, 0)
                        .rst();
                    rst.write(&mut self.scratch, &[])
                        .map_err(io::Error::other)?;
                    if d.inject(&mut self.scratch, &f.template, true).is_err() {
                        self.metrics.injection_errors.fetch_add(1, Relaxed);
                    }
                    return self.end(id, d, now, false);
                }
            } else {
                f.last_activity = now;
                f.bridge.wan.packet(ts, data);
            }
            return self.drive(id, d, now);
        }
        d.send(data, address)
    }
    fn run(&mut self, ready: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let mut deadline_wait = DeadlineWait::new()?;
        let mut wanted = Arc::new(self.config.target_ips.clone());
        self.targets(&wanted, true)?;
        ready()?;
        let mut next_maintenance = Instant::now() + RELOAD;
        while !self.stop.load(Acquire) {
            let changed = self.wanted.is_some();
            if let Some(update) = self.wanted.take() {
                wanted = update;
            }
            let now = Instant::now();
            let maintenance_due = self
                .maintenance_deadline(&wanted, next_maintenance)
                .is_some_and(|at| at <= now);
            if maintenance_due {
                self.maintain(now)?;
                next_maintenance = now + RELOAD;
            }
            if changed || maintenance_due {
                self.targets(&wanted, false)?;
                if self.readers.values().any(|r| r.join.is_finished()) {
                    return Err(io::Error::other("capture thread stopped unexpectedly"));
                }
            }
            self.expired(32)?;
            let timer = self
                .flows
                .next()
                .map(|v| v.0)
                .into_iter()
                .chain(self.maintenance_deadline(&wanted, next_maintenance))
                .min();
            let spin = Duration::from_micros(u64::from(self.config.pacer.spin_window_us));
            match deadline_wait.wait(&self.rx, &self.events, timer, spin)? {
                Wake::Input(e) => self.event(e)?,
                Wake::Closed => break,
                Wake::Deadline => {}
            }
        }
        Ok(())
    }
    fn expired(&mut self, limit: usize) -> io::Result<()> {
        for _ in 0..limit {
            let Some((at, id)) = self.flows.next() else {
                break;
            };
            if at > Instant::now() {
                break;
            }
            let ip = self.flows.get(id).key.1.ip();
            let driver = Rc::clone(&self.readers[&ip].egress);
            self.metrics.workers[self.id].observe_deadline(at.elapsed());
            self.drive(id, driver.as_ref(), Instant::now())?;
            driver.flush()?;
            self.metrics.workers[self.id]
                .tcp_leased_bytes
                .store(self.transport_budget.leased_bytes(), Relaxed);
        }
        Ok(())
    }
    fn refresh_interfaces(&mut self) -> io::Result<()> {
        let changed: Vec<_> = self
            .interfaces
            .iter()
            .filter_map(|(&idx, &size)| (mtu(idx).ok() != Some(size)).then_some(idx))
            .collect();
        if changed.is_empty() {
            return Ok(());
        }
        for id in self.flows.ids() {
            let f = self.flows.get(id);
            if changed.contains(&f.template.interface_index()) {
                let tx = Rc::clone(&self.readers[&f.key.1.ip()].egress);
                self.end(id, tx.as_ref(), Instant::now(), true)?;
            }
        }
        self.interfaces.retain(|i, _| !changed.contains(i));
        Ok(())
    }
    fn shutdown(&mut self) -> io::Result<()> {
        let mut failure = None;
        self.stop.store(true, Release);
        for id in self.flows.ids() {
            let ip = self.flows.get(id).key.1.ip();
            if let Some(r) = self.readers.get(&ip) {
                let d = Rc::clone(&r.egress);
                if let Err(e) = self.end(id, d.as_ref(), Instant::now(), true) {
                    failure.get_or_insert(e);
                }
            }
        }
        let peers: Vec<_> = self.readers.keys().copied().collect();
        for ip in peers {
            if let Err(e) = self.close_reader(ip) {
                failure.get_or_insert(e);
            }
        }
        failure.map_or(Ok(()), Err)
    }
}
pub fn run(
    path: PathBuf,
    stop: Arc<AtomicBool>,
    ready: impl FnOnce() -> io::Result<()> + Send + 'static,
) -> io::Result<()> {
    let config = Config::load(&path)?;
    supervisor::run(path, config, stop, ready)
}

mod maintenance;
mod supervisor;

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    #[derive(Default)]
    struct Recorder {
        native: RefCell<Vec<Vec<u8>>>,
        generated: RefCell<Vec<(bool, Vec<u8>)>>,
    }
    impl Egress for Recorder {
        fn send(&self, b: &[u8], _: &Address) -> io::Result<()> {
            self.native.borrow_mut().push(b.to_vec());
            Ok(())
        }
        fn inject(&self, b: &mut [u8], _: &Address, outbound: bool) -> io::Result<()> {
            assert!(packet::checksums(b));
            self.generated.borrow_mut().push((outbound, b.to_vec()));
            Ok(())
        }
    }
    struct Probe {
        relay: WorkerShard,
        id: usize,
        wire: SocketAddr,
        key: FlowKey,
        original: Vec<u8>,
        io: Recorder,
        now: Instant,
        seq: u32,
        probe_qpc: i64,
    }
    impl Probe {
        fn new() -> Self {
            Self::with_addresses(["192.0.2.1:40001", "198.51.100.1:443", "192.0.2.1:45002"])
        }
        fn with_addresses([local, peer, wire]: [&str; 3]) -> Self {
            let metrics = Arc::new(Metrics::default());
            let now = metrics.epoch;
            let (events, rx) = EventSender::channel(2).unwrap();
            let mut relay = WorkerShard::new(
                0,
                1,
                Config::default(),
                metrics,
                Arc::new(false.into()),
                events,
                rx,
            )
            .unwrap();
            relay.freq = 1_000_000;
            let local: SocketAddr = local.parse().unwrap();
            let peer: SocketAddr = peer.parse().unwrap();
            let wire: SocketAddr = wire.parse().unwrap();
            let mut original = Vec::new();
            packet::ip_builder(local.ip(), peer.ip())
                .unwrap()
                .tcp(local.port(), peer.port(), 117, 65535)
                .syn()
                .write(&mut original, &[])
                .unwrap();
            // Match the checksum placeholder an offloading NIC can leave on an outbound SYN.
            let checksum = if local.is_ipv4() { 36 } else { 56 };
            original[checksum..checksum + 2].fill(0);
            let stats = Arc::new(FlowStats::default());
            let bridge = TcpBridge::new(
                peer,
                wire,
                tcpip::Instant::ZERO,
                stats.clone(),
                4 << 20,
                1500,
            )
            .unwrap();
            let mut template = unsafe { Address::new() };
            template.set_outbound(true);
            let id = relay.flows.insert(Flow {
                key: (local, peer),
                wire_local: wire,
                template,
                bridge,
                original: Some(HeldSyn {
                    seq: 117,
                    bytes: original.clone(),
                }),
                wire_syn: None,
                probe_deadline: now + Duration::from_secs(1),
                last_activity: now,
                metrics: stats,
                timer: None,
                port_reservation: Socket::new(
                    Domain::for_address(wire),
                    Type::STREAM,
                    Some(Protocol::TCP),
                )
                .unwrap(),
            });
            let io = Recorder::default();
            relay.drive(id, &io, now).unwrap();
            let (seq, probe_qpc) = relay.flows.get(id).wire_syn.unwrap();
            Self {
                relay,
                id,
                wire,
                key: (local, peer),
                original,
                io,
                now,
                seq,
                probe_qpc,
            }
        }
        fn reply(&mut self, rtt: u64, ack: u32) {
            let mut bytes = Vec::new();
            let target = self.key.1;
            packet::ip_builder(target.ip(), self.wire.ip())
                .unwrap()
                .tcp(target.port(), self.wire.port(), 551, 65535)
                .syn()
                .ack(ack)
                .write(&mut bytes, &[])
                .unwrap();
            // This synthetic address never reaches a driver.
            let mut address = unsafe { Address::new() };
            address.as_mut().timestamp = self.probe_qpc + rtt as i64;
            self.relay
                .packet(
                    &mut bytes,
                    &address,
                    true,
                    &self.io,
                    self.now + Duration::from_micros(rtt),
                )
                .unwrap();
        }
    }
    #[test]
    fn native_retry_and_timeout_restore_the_exact_offloaded_syn() {
        let mut p = Probe::new();
        let at = p.now + Duration::from_secs(1);
        p.relay.drive(p.id, &p.io, at).unwrap();
        assert_eq!(p.io.native.borrow().as_slice(), [p.original.clone()]);
        let mut address = unsafe { Address::new() };
        address.set_outbound(true);
        p.relay
            .packet(&mut p.original.clone(), &address, true, &p.io, at)
            .unwrap();
        assert_eq!(p.io.native.borrow().len(), 2);
        assert_eq!(p.relay.metrics.probe_timeouts.load(Relaxed), 1);
        assert!(p.relay.flows.local(&p.key).is_none());
        assert_eq!(
            p.relay.retired_wire[&(p.wire, p.key.1)].0,
            at + NATIVE_RETRY
        );
        p.reply(1_100_000, p.seq.wrapping_add(1));
        assert_eq!(p.io.native.borrow().len(), 2);
        assert_eq!(p.io.generated.borrow().len(), 1);
    }
    #[test]
    fn local_reset_cancels_probe_without_releasing_the_held_syn() {
        let mut p = Probe::new();
        let mut rst = Vec::new();
        packet::ip_builder(p.key.0.ip(), p.key.1.ip())
            .unwrap()
            .tcp(p.key.0.port(), p.key.1.port(), 118, 0)
            .rst()
            .write(&mut rst, &[])
            .unwrap();
        let mut address = unsafe { Address::new() };
        address.set_outbound(true);
        let at = p.now + Duration::from_millis(10);
        p.relay.packet(&mut rst, &address, true, &p.io, at).unwrap();
        assert!(p.relay.flows.local(&p.key).is_none());
        assert!(p.relay.retired_wire.contains_key(&(p.wire, p.key.1)));
        p.reply(80_000, p.seq.wrapping_add(1));
        assert!(p.io.native.borrow().is_empty());
        assert_eq!(p.io.generated.borrow().len(), 1);
    }
    #[test]
    fn low_rtt_resets_only_the_probe_then_releases_original() {
        let mut p = Probe::new();
        p.reply(50_000, p.seq.wrapping_add(1));
        assert_eq!(p.io.native.borrow().as_slice(), [p.original.clone()]);
        let packets = p.io.generated.borrow();
        let (out, b) = packets.last().unwrap();
        let seg = packet::parse(b).unwrap();
        assert!(*out && seg.tcp.rst());
        assert_eq!((seg.src, seg.dst), (p.wire, p.key.1));
        assert_eq!(seg.tcp.sequence_number(), p.seq.wrapping_add(1));
    }
    #[test]
    fn ipv6_rtt_gate_bypasses_low_rtt_and_commits_high_rtt() {
        let peers = [
            "[2001:db8::1]:40001",
            "[2001:db8::2]:443",
            "[2001:db8::1]:45002",
        ];
        let mut low = Probe::with_addresses(peers);
        low.reply(50_000, low.seq.wrapping_add(1));
        assert_eq!(low.io.native.borrow().as_slice(), [low.original.clone()]);
        assert!(
            low.io
                .generated
                .borrow()
                .iter()
                .any(|(out, bytes)| { *out && packet::parse(bytes).unwrap().tcp.rst() })
        );
        let mut high = Probe::with_addresses(peers);
        high.reply(80_000, high.seq.wrapping_add(1));
        assert_eq!(high.relay.metrics.accelerated.load(Relaxed), 1);
        assert!(high.io.native.borrow().is_empty());
        assert!(high.io.generated.borrow().iter().any(|(out, bytes)| {
            let seg = packet::parse(bytes).unwrap();
            !*out
                && seg.src == high.key.1
                && seg.dst == high.key.0
                && seg.tcp.syn()
                && seg.tcp.ack()
        }));
    }
    #[test]
    fn wrong_ack_cannot_commit_valid_high_rtt_reply_creates_local_synack() {
        let mut p = Probe::new();
        p.reply(80_000, p.seq);
        assert!(p.relay.flows.get(p.id).original.is_some());
        p.reply(80_001, p.seq.wrapping_add(1));
        assert!(p.relay.flows.get(p.id).original.is_none());
        assert!(p.io.native.borrow().is_empty());
        assert_eq!(p.relay.metrics.accelerated.load(Relaxed), 1);
        assert!(p.io.generated.borrow().iter().any(|(out, b)| {
            let s = packet::parse(b).unwrap();
            !*out && s.tcp.syn() && s.tcp.ack() && (s.src, s.dst) == (p.key.1, p.key.0)
        }));
    }

    #[test]
    fn committed_abort_attempts_both_resets_and_flush_after_an_egress_error() {
        #[derive(Default)]
        struct FailingEgress(RefCell<Vec<&'static str>>);

        impl Egress for FailingEgress {
            fn send(&self, _: &[u8], _: &Address) -> io::Result<()> {
                panic!("a committed flow must not release the original SYN");
            }

            fn inject(&self, bytes: &mut [u8], _: &Address, outbound: bool) -> io::Result<()> {
                assert!(packet::parse(bytes).unwrap().tcp.rst());
                let leg = if outbound { "wan" } else { "near" };
                self.0.borrow_mut().push(leg);
                Err(io::Error::other(leg))
            }

            fn flush(&self) -> io::Result<()> {
                self.0.borrow_mut().push("flush");
                Err(io::Error::other("flush"))
            }
        }

        let mut probe = Probe::new();
        probe.reply(80_000, probe.seq.wrapping_add(1));
        let egress = FailingEgress::default();
        let error = probe
            .relay
            .end(
                probe.id,
                &egress,
                probe.now + Duration::from_millis(80),
                true,
            )
            .unwrap_err();
        assert_eq!(error.to_string(), "near");
        assert_eq!(*egress.0.borrow(), ["near", "wan", "flush"]);
        assert!(probe.relay.flows.local(&probe.key).is_none());
    }
}
