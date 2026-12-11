//! Bounded software dispatch. Hardware queue identity is never a TCP flow identity.
//! Only the owning worker mutates a TCP stack or its XSK; channels carry owned bytes.

use bbr3_edge_relay::{
    config::{Config, RelayMode},
    interceptor::{HardwareQueueBinding, toeplitz_tcp_ipv4, toeplitz_tcp_ipv6},
};
use bytes::Bytes;
use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::{IpAddr, SocketAddr},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
};

use windows_sys::Win32::{
    Foundation::HANDLE,
    System::Threading::{CreateEventW, SetEvent},
};

const MAX_FRAME_BYTES: usize = 65_536 + 22;

pub(super) struct WakeSignal {
    event: OwnedHandle,
    parked: AtomicBool,
    pending: AtomicBool,
}
impl WakeSignal {
    fn new() -> io::Result<Self> {
        // SAFETY: null security attributes/name; a fresh owned auto-reset event.
        let raw = unsafe { CreateEventW(null(), 0, 0, null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateEventW returned a valid, uniquely owned event handle.
        let event = unsafe { OwnedHandle::from_raw_handle(raw) };
        Ok(Self {
            event,
            parked: AtomicBool::new(false),
            pending: AtomicBool::new(false),
        })
    }
    pub(super) fn notify(&self) -> io::Result<()> {
        self.pending.store(true, SeqCst);
        // SAFETY: the event stays live for the duration of this borrow.
        if self.parked.swap(false, SeqCst) && unsafe { SetEvent(self.event.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    pub(super) fn park(&self) -> bool {
        self.parked.store(true, SeqCst);
        if self.pending.swap(false, SeqCst) {
            self.unpark();
            false
        } else {
            true
        }
    }
    pub(super) fn unpark(&self) {
        self.parked.store(false, SeqCst);
    }
    pub(super) fn handle(&self) -> HANDLE {
        self.event.as_raw_handle()
    }
}

pub(super) struct ForwardedRx {
    pub(super) bytes: Bytes,
    pub(super) interface_index: u32,
}

struct SendQueues {
    rx: Sender<ForwardedRx>,
    tx: Sender<Bytes>,
    wake: Arc<WakeSignal>,
    nic_index: u32,
    producing: AtomicBool,
}

pub(super) struct Mailbox {
    pub(super) rx: Receiver<ForwardedRx>,
    pub(super) tx: Receiver<Bytes>,
    pub(super) wake: Arc<WakeSignal>,
}

pub(super) struct Dispatch {
    queues: Vec<SendQueues>,
    nic_workers: BTreeMap<u32, Vec<usize>>,
    steering: BTreeMap<u32, AtomicBool>,
    key: [u8; 40],
    frame_limit: usize,
}

impl Dispatch {
    pub(super) fn new(
        bindings: &[HardwareQueueBinding],
        config: &Config,
        frame_limit: usize,
    ) -> io::Result<(Arc<Self>, Vec<Mailbox>)> {
        let mut key = [0; 40];
        getrandom::fill(&mut key).map_err(io::Error::other)?;
        Self::with_key(bindings, config, key, frame_limit)
    }

    pub(super) fn with_key(
        bindings: &[HardwareQueueBinding],
        config: &Config,
        key: [u8; 40],
        frame_limit: usize,
    ) -> io::Result<(Arc<Self>, Vec<Mailbox>)> {
        let frame_limit = frame_limit.min(MAX_FRAME_BYTES);
        if frame_limit == 0 {
            return Err(io::Error::other("zero dispatch frame limit"));
        }
        let count = bindings.len();
        if config.backend.mode == RelayMode::LocalHost && count > 65_536 {
            return Err(io::Error::other(
                "worker count exceeds host TCP port partition",
            ));
        }
        // Two independently bounded queues per worker. Budget their worst-case
        // packet storage against 1/8 of the configured transport memory budget.
        let budget = (u64::from(config.buffer_limit_mib) << 20) / 8;
        let denominator = u64::try_from(count)
            .ok()
            .and_then(|n| n.checked_mul(2 * frame_limit as u64))
            .filter(|&n| n != 0)
            .ok_or_else(|| io::Error::other("invalid dispatch worker count"))?;
        // One additional transient/pending frame per queue is reserved outside
        // the bounded inbox slots.
        let capacity = usize::try_from((budget / denominator).saturating_sub(1))
            .unwrap_or(usize::MAX)
            .min(
                config
                    .runtime
                    .queue_batches
                    .saturating_mul(config.effective_batch_packets()),
            );
        if capacity == 0 {
            return Err(io::Error::other(
                "dispatch memory budget cannot hold one frame per queue",
            ));
        }
        let mut queues = Vec::with_capacity(count);
        let mut inboxes = Vec::with_capacity(count);
        let mut nic_workers: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        let mut seen_queues = BTreeSet::new();
        for (id, binding) in bindings.iter().enumerate() {
            if id != binding.exclusive_worker_id
                || !seen_queues.insert((binding.nic_index, binding.queue_id))
            {
                return Err(io::Error::other(
                    "dispatch requires one unique hardware queue per worker",
                ));
            }
            let wake = Arc::new(WakeSignal::new()?);
            let (rx_send, rx) = bounded(capacity);
            let (tx_send, tx) = bounded(capacity);
            queues.push(SendQueues {
                rx: rx_send,
                tx: tx_send,
                wake: Arc::clone(&wake),
                nic_index: binding.nic_index,
                producing: AtomicBool::new(true),
            });
            inboxes.push(Mailbox { rx, tx, wake });
            nic_workers.entry(binding.nic_index).or_default().push(id);
        }
        let steering = nic_workers
            .keys()
            .map(|&nic| (nic, AtomicBool::new(true)))
            .collect();
        Ok((
            Arc::new(Self {
                queues,
                nic_workers,
                steering,
                key,
                frame_limit,
            }),
            inboxes,
        ))
    }

    // Invert the exact contiguous [floor(i*65536/n), floor((i+1)*65536/n))
    // WFP destination-port partition, including non-power-of-two worker counts.
    fn wfp_shard(&self, port: u16) -> usize {
        ((usize::from(port) + 1) * self.queues.len() - 1) / 65_536
    }

    pub(super) fn rx_owner(
        &self,
        config: &Config,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Option<usize> {
        match config.backend.mode {
            RelayMode::LocalHost => {
                if (config.backend.wire_port_start..=config.backend.wire_port_end)
                    .contains(&dst.port())
                {
                    return Some(usize::from(dst.port()) % self.queues.len());
                }
                if config.inbound.enabled && config.inbound.ports.contains(&dst.port()) {
                    return Some(self.wfp_shard(src.port()));
                }
                None
            }
            RelayMode::Gateway => {
                // Canonical Toeplitz flow identity is independent of NIC RSS
                // tables / affinity. Both TCP legs retain the same owner.
                let (a, b) = if src <= dst { (src, dst) } else { (dst, src) };
                let hash = match (a.ip(), b.ip()) {
                    (IpAddr::V4(a_ip), IpAddr::V4(b_ip)) => {
                        toeplitz_tcp_ipv4(&self.key, a_ip, b_ip, a.port(), b.port())
                    }
                    (IpAddr::V6(a_ip), IpAddr::V6(b_ip)) => {
                        toeplitz_tcp_ipv6(&self.key, a_ip, b_ip, a.port(), b.port())
                    }
                    _ => None,
                }?;
                Some(hash as usize % self.queues.len())
            }
        }
    }

    pub(super) fn steering_valid(&self, nic: u32) -> bool {
        self.steering
            .get(&nic)
            .is_some_and(|valid| valid.load(SeqCst))
    }

    pub(super) fn invalidate_steering(&self, nic: u32) {
        if let Some(valid) = self.steering.get(&nic) {
            valid.store(false, SeqCst);
        }
    }

    pub(super) fn tx_owner(&self, source: usize, nic: u32) -> io::Result<usize> {
        let workers = self.nic_workers.get(&nic).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "egress NIC has no active XSK queue",
            )
        })?;
        let origin = self
            .queues
            .get(source)
            .ok_or_else(|| io::Error::other("invalid TX source worker"))?;
        if origin.nic_index == nic {
            return Ok(source);
        }
        workers
            .get(source % workers.len())
            .copied()
            .ok_or_else(|| io::Error::other("empty NIC queue set"))
    }

    // Shutdown is a bounded two-phase drain: no worker closes its TX inbox
    // while a healthy peer can still enqueue its final RST/FIN traffic.
    pub(super) fn close_producer(&self, id: usize) {
        if let Some(queue) = self.queues.get(id) {
            queue.producing.store(false, SeqCst);
        }
    }

    pub(super) fn producers_closed(&self) -> bool {
        self.queues
            .iter()
            .all(|queue| !queue.producing.load(SeqCst))
    }

    pub(super) fn rx(&self, owner: usize, packet: ForwardedRx) -> io::Result<()> {
        check_size(packet.bytes.len(), self.frame_limit)?;
        let queue = self
            .queues
            .get(owner)
            .ok_or_else(|| io::Error::other("invalid RX worker"))?;
        queue.rx.try_send(packet).map_err(|e| send_error(&e))?;
        queue.wake.notify()
    }

    pub(super) fn tx(&self, owner: usize, packet: Bytes) -> io::Result<()> {
        check_size(packet.len(), self.frame_limit)?;
        let queue = self
            .queues
            .get(owner)
            .ok_or_else(|| io::Error::other("invalid TX worker"))?;
        queue.tx.try_send(packet).map_err(|e| send_error(&e))?;
        queue.wake.notify()
    }
}

fn check_size(size: usize, limit: usize) -> io::Result<()> {
    if size == 0 || size > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid dispatched frame length",
        ));
    }
    Ok(())
}

fn send_error<T>(error: &TrySendError<T>) -> io::Error {
    match error {
        TrySendError::Full(_) => io::Error::new(io::ErrorKind::WouldBlock, "dispatch mailbox full"),
        TrySendError::Disconnected(_) => {
            io::Error::new(io::ErrorKind::BrokenPipe, "dispatch worker disconnected")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbr3_edge_relay::interceptor::Cpu;
    use std::{thread, time::Duration};
    use windows_sys::Win32::{Foundation::WAIT_OBJECT_0, System::Threading::WaitForSingleObject};

    fn binding(id: usize, nic: u32, queue: u32) -> HardwareQueueBinding {
        let cpu = Cpu {
            group: 0,
            number: u8::try_from(id).expect("test worker fits processor number"),
        };
        HardwareQueueBinding {
            nic_index: nic,
            queue_id: queue,
            rss_processor: Some(cpu),
            worker_cpu: cpu,
            processor_group: 0,
            cpu_numa_node: Some(0),
            nic_numa_node: Some(0),
            numa_local: true,
            l3_cache_domain: Some(0),
            exclusive_worker_id: id,
        }
    }

    fn topology() -> [HardwareQueueBinding; 3] {
        [binding(0, 7, 9), binding(1, 20, 42), binding(2, 20, 17)]
    }

    #[test]
    fn canonical_owner_survives_nic_rss_invalidation() -> io::Result<()> {
        let mut cfg = Config::default();
        cfg.backend.mode = RelayMode::Gateway;
        let (dispatch, _inboxes) = Dispatch::with_key(&topology(), &cfg, [0x6d; 40], 4096)?;
        let mut owners = Vec::new();
        for port in 1024..2048 {
            let a = SocketAddr::from(([10, 0, 0, 5], port));
            let b = SocketAddr::from(([198, 51, 100, 7], 443));
            let owner = dispatch.rx_owner(&cfg, a, b);
            assert_eq!(
                owner,
                dispatch.rx_owner(&cfg, b, a),
                "direction must not change owner"
            );
            owners.push((a, b, owner));
        }
        let ipv6_a: SocketAddr = "[2001:db8::1]:12345".parse().map_err(io::Error::other)?;
        let ipv6_b: SocketAddr = "[2001:db8::2]:443".parse().map_err(io::Error::other)?;
        let ipv6_owner = dispatch.rx_owner(&cfg, ipv6_a, ipv6_b);
        assert_eq!(
            ipv6_owner,
            dispatch.rx_owner(&cfg, ipv6_b, ipv6_a),
            "IPv6 directions must match"
        );
        dispatch.invalidate_steering(20);
        assert_eq!(
            ipv6_owner,
            dispatch.rx_owner(&cfg, ipv6_a, ipv6_b),
            "IPv6 owner must survive drift"
        );
        assert!(
            !dispatch.steering_valid(20),
            "changed NIC must disable steering"
        );
        assert!(
            dispatch.steering_valid(7),
            "independent NIC remains verified"
        );
        for (a, b, owner) in owners {
            assert_eq!(
                dispatch.rx_owner(&cfg, a, b),
                owner,
                "RSS drift must not move flow state"
            );
        }
        Ok(())
    }

    #[test]
    fn host_owner_matches_wfp_shards_and_reserved_wire_ports() -> io::Result<()> {
        let mut cfg = Config::default();
        cfg.backend.mode = RelayMode::LocalHost;
        cfg.inbound.enabled = true;
        cfg.inbound.ports.insert(443);
        let (dispatch, _inboxes) = Dispatch::with_key(&topology(), &cfg, [0; 40], 4096)?;
        for i in 0..3 {
            let lo = i * 65_536 / 3;
            let hi = (i + 1) * 65_536 / 3;
            for port in lo..hi {
                let port = u16::try_from(port).map_err(io::Error::other)?;
                let client = SocketAddr::from(([198, 51, 100, 7], port));
                let server = SocketAddr::from(([10, 0, 0, 5], 443));
                assert_eq!(
                    dispatch.rx_owner(&cfg, client, server),
                    Some(i),
                    "WFP boundary disagreement"
                );
            }
        }
        for port in cfg.backend.wire_port_start..=cfg.backend.wire_port_end {
            let server = SocketAddr::from(([198, 51, 100, 7], 443));
            let wire = SocketAddr::from(([10, 0, 0, 5], port));
            assert_eq!(
                dispatch.rx_owner(&cfg, server, wire),
                Some(usize::from(port) % 3),
                "wire reservation mismatch"
            );
        }
        Ok(())
    }

    #[test]
    fn bounded_mailboxes_reject_full_and_disconnected_peers() -> io::Result<()> {
        let mut cfg = Config::default();
        cfg.runtime.queue_batches = 1;
        cfg.runtime.batch_packets = 1;
        cfg.xdp.batch_packets = 1;
        let (dispatch, mut inboxes) = Dispatch::with_key(&topology(), &cfg, [0; 40], 128)?;
        let owner = dispatch.tx_owner(0, 20)?;
        assert_eq!(
            owner, 1,
            "TX must be sent to the selected NIC's real queue owner"
        );
        assert_eq!(dispatch.tx_owner(2, 20)?, 2, "same-NIC TX stays local");
        assert!(
            dispatch.tx_owner(0, 99).is_err(),
            "unknown NIC must not be sent on source queue"
        );
        let mailbox = inboxes
            .get(owner)
            .ok_or_else(|| io::Error::other("missing test mailbox"))?;
        dispatch.tx(owner, Bytes::from_static(b"first"))?;
        let full = dispatch
            .tx(owner, Bytes::from_static(b"second"))
            .expect_err("bounded queue must reject overflow");
        assert_eq!(full.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(
            mailbox.tx.try_recv().map_err(io::Error::other)?,
            Bytes::from_static(b"first")
        );
        let too_large = dispatch
            .tx(owner, Bytes::from(vec![0; 129]))
            .expect_err("invalid frame must be rejected");
        assert_eq!(too_large.kind(), io::ErrorKind::InvalidData);
        drop(inboxes.remove(owner));
        let closed = dispatch
            .tx(owner, Bytes::from_static(b"x"))
            .expect_err("disconnected receiver must be rejected");
        assert_eq!(closed.kind(), io::ErrorKind::BrokenPipe);
        Ok(())
    }

    #[test]
    fn concurrent_dispatch_keeps_each_producer_fifo_and_worker_isolation() -> io::Result<()> {
        let cfg = Config::default();
        let (dispatch, inboxes) = Dispatch::with_key(&topology(), &cfg, [0; 40], 4096)?;
        let mut readers = inboxes.into_iter();
        let source = readers
            .next()
            .ok_or_else(|| io::Error::other("missing source mailbox"))?;
        let dest = readers
            .next()
            .ok_or_else(|| io::Error::other("missing destination mailbox"))?;
        let other = readers
            .next()
            .ok_or_else(|| io::Error::other("missing other mailbox"))?;
        thread::scope(|scope| -> io::Result<()> {
            let mut handles = Vec::new();
            for producer in 0..4u8 {
                let dispatch = Arc::clone(&dispatch);
                handles.push(scope.spawn(move || -> io::Result<()> {
                    for seq in 0..128u8 {
                        let packet = Bytes::copy_from_slice(&[producer, seq]);
                        dispatch.tx(1, packet)?;
                    }
                    Ok(())
                }));
            }
            for handle in handles {
                handle
                    .join()
                    .map_err(|_| io::Error::other("producer panicked"))??;
            }
            Ok(())
        })?;
        let mut expected = [0u16; 4];
        for packet in dest.tx.try_iter() {
            let [producer, seq] = packet.as_ref() else {
                return Err(io::Error::other("invalid test payload"));
            };
            let next = expected
                .get_mut(usize::from(*producer))
                .ok_or_else(|| io::Error::other("bad producer id"))?;
            assert_eq!(u16::from(*seq), *next, "per-producer packet order changed");
            *next += 1;
        }
        assert_eq!(expected, [128; 4], "packet loss or cross-queue duplication");
        assert!(
            source.tx.is_empty() && other.tx.is_empty(),
            "wrong NIC queue received traffic"
        );
        Ok(())
    }

    #[test]
    fn mailbox_event_wakes_parked_worker_and_preserves_pending_latch() -> io::Result<()> {
        let cfg = Config::default();
        let (dispatch, inboxes) = Dispatch::with_key(&topology(), &cfg, [0; 40], 4096)?;
        let mailbox = inboxes
            .get(1)
            .ok_or_else(|| io::Error::other("missing worker mailbox"))?;
        assert!(mailbox.wake.park(), "empty mailbox should park");
        thread::scope(|scope| -> io::Result<()> {
            let sender = scope.spawn(|| {
                thread::sleep(Duration::from_millis(2));
                dispatch.rx(
                    1,
                    ForwardedRx {
                        bytes: Bytes::from_static(b"packet"),
                        interface_index: 7,
                    },
                )
            });
            // SAFETY: mailbox owns this event until all scoped threads finish.
            let result = unsafe { WaitForSingleObject(mailbox.wake.handle(), 1000) };
            assert_eq!(
                result, WAIT_OBJECT_0,
                "cross-queue arrival did not wake worker"
            );
            sender
                .join()
                .map_err(|_| io::Error::other("sender panicked"))??;
            Ok(())
        })?;
        let forwarded = mailbox.rx.try_recv().map_err(io::Error::other)?;
        assert_eq!(
            forwarded.interface_index, 7,
            "ingress identity must survive dispatch"
        );
        assert!(!mailbox.wake.park(), "pending latch must prevent lost wake");
        dispatch.close_producer(0);
        dispatch.close_producer(1);
        assert!(
            !dispatch.producers_closed(),
            "live peer may still emit shutdown packets"
        );
        dispatch.close_producer(2);
        assert!(
            dispatch.producers_closed(),
            "all producer shutdown markers must be visible"
        );
        Ok(())
    }
}
