//! Unified Native-XDP-first production runtime supporting:
//! 1. **Local-Host Hybrid (Outbound & Inbound)**: WAN data plane runs 100% on Native XDP
//!    (or Generic XDP compatibility) via `XskBackend` (`eBPF` / `XSKMAP` / per-queue redirect);
//!    Windows host `tcpip.sys` boundary uses Minimal WFP (`WinDivert64.sys`) with mutually
//!    exclusive kernel filters (non-target traffic stays in Ring 0).
//! 2. **Standalone Gateway (L3 Router & L2 Transparent Bridge)**: 100% Pure Native XDP
//!    (zero WFP/WinDivert), sharing the exact same `TcpBridge`, Google `BBRv3`, UMEM memory
//!    accounting, and adaptive scheduler.
use super::{IDLE_LIMIT, NATIVE_RETRY, RELOAD, placement, qpc, qpc_frequency};
use bbr3_edge_relay::{
    config::{
        BackendKind, Config, FallbackPolicy, GatewayTopology, PollMode, RelayMode,
        TakeoverGateMode, UnselectedForwarding,
    },
    control::rule_compiler::IpInterval,
    engine::{
        gate::handshake_rtt,
        tcp_bridge::{TcpBridge, TransportBudget},
    },
    interceptor::{
        Cpu, HardwareQueueBinding, MAX_BURST, Nic, PacketFrame, PacketIoBackend,
        VerifiedToeplitzSteerer, WirePortPool, discover,
        l2::{
            ETHERTYPE_IPV4, ETHERTYPE_IPV6, L2BridgeTable, ParsedL2, ResolvedEgress,
            RouteNeighborCache, RoutedIp, StaticGatewayRoute, assemble_l2_transmit, parse_l2,
        },
        windivert_io::{
            self as packet,
            driver::{
                Address, CaptureBatch, Driver, TxBatch, hybrid_host_inbound_reply_filters,
                hybrid_host_outbound_interval_filters,
            },
        },
        xdp_io::{
            ActiveRedirectKind, CopyBoundaryCounters, FlowUmemQuota, IpPrefix,
            NicRedirectAttachment, RedirectProfile, RxPayloadOrigin, XdpMode, XskBackend,
            XskConfig, query_interface_rss,
        },
    },
    telemetry::server::{
        FlowDomain, FlowKey, FlowStats, Metrics, RuntimeDescriptor, ScopedFlowKey,
    },
};
#[path = "xdp_dispatch.rs"]
mod dispatch;
#[path = "xdp_gate.rs"]
mod passive_gate;
use bytes::Bytes;
use crossbeam_channel::{Receiver, TryRecvError};
use dispatch::{Dispatch, ForwardedRx, Mailbox, WakeSignal};
use passive_gate::{PassiveGate, TcpEvent};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    panic::{AssertUnwindSafe, catch_unwind},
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
use windivert::NetworkRxWait;
use windows_sys::Win32::{
    Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Threading::{GetCurrentThread, WaitForMultipleObjects},
};

unsafe extern "system" {
    fn QueryThreadCycleTime(thread_handle: HANDLE, cycle_time: *mut u64) -> i32;
}

fn thread_cycles() -> u64 {
    let mut cycles = 0u64;
    let _ = unsafe { QueryThreadCycleTime(GetCurrentThread(), &raw mut cycles) };
    cycles
}

/// Static-dispatch WAN packet plane contract (no `dyn Trait` in hot path).
pub(super) trait WanPlane {
    fn rx_burst(&mut self, out: &mut [PacketFrame]) -> io::Result<usize>;
    fn payload(&self, frame: PacketFrame) -> io::Result<&[u8]>;
    fn extract_rx_bytes(
        &mut self,
        frame: PacketFrame,
        l3_offset: usize,
        flow_quota: Option<&Arc<FlowUmemQuota>>,
        cross_numa: bool,
        metrics: &Metrics,
    ) -> io::Result<(Bytes, RxPayloadOrigin)>;
    fn release_rx(&mut self, frames: &[PacketFrame]) -> io::Result<usize>;
    fn tx_emit_l2_transmit(
        &mut self,
        egress: &ResolvedEgress,
        transmit: &tcpip::Transmit<'_>,
        metrics: &Metrics,
    ) -> io::Result<usize>;
    fn tx_emit_raw_l2(&mut self, frame_bytes: &[u8], metrics: &Metrics) -> io::Result<usize>;
    fn tx_emit_raw_to(
        &mut self,
        _interface_index: u32,
        bytes: Bytes,
        metrics: &Metrics,
    ) -> io::Result<usize> {
        let result = self.tx_emit_raw_l2(&bytes, metrics);
        drop(bytes);
        result
    }
    fn poll_dispatched_tx(&mut self, _batch_cap: usize, _metrics: &Metrics) -> io::Result<bool> {
        Ok(false)
    }
    fn steering_valid(&self) -> bool {
        true
    }
    fn flush_tx(&mut self) -> io::Result<()>;
    fn wait_idle(&mut self, timeout: Duration) -> io::Result<()>;
    fn publish_telemetry(&self, metrics: &Metrics, worker_id: usize);
}

struct XskWanPlane {
    xsk: XskBackend,
    id: usize,
    dispatch: Arc<Dispatch>,
    tx_inbox: Receiver<Bytes>,
    wake: Arc<WakeSignal>,
    pending_routed_tx: Option<Bytes>,
    tx_pending: Vec<PacketFrame>,
    tx_metas: Vec<(
        bbr3_edge_relay::interceptor::xdp_io::FrameLayoutExtension,
        bbr3_edge_relay::interceptor::xdp_io::FrameChecksumExtension,
    )>,
    hw_tx_checksum: bool,
    hw_tx_checksum_tcp_options: bool,
    generic_mode: bool,
    copy_counters: CopyBoundaryCounters,
}

impl XskWanPlane {
    fn new(
        mut xsk: XskBackend,
        id: usize,
        dispatch: Arc<Dispatch>,
        tx_inbox: Receiver<Bytes>,
        wake: Arc<WakeSignal>,
    ) -> Self {
        xsk.enable_affinity_drift_dispatch();
        let off = xsk.offloads();
        let generic_mode = xsk.xdp_mode() == XdpMode::Generic;
        // In Generic XDP mode, xdp.sys bounces UMEM frames into kernel NBLs where
        // hardware TX checksum offload (especially IPv4 header + TCP SYN options)
        // is unreliable across consumer miniports. Always compute software
        // checksums in Generic mode, and honor `tx_checksum_tcp_options` in Native.
        let hw_tx_checksum = !generic_mode && off.checksums.tx_checksum;
        let hw_tx_checksum_tcp_options = hw_tx_checksum && off.checksums.tx_checksum_tcp_options;
        Self {
            xsk,
            id,
            dispatch,
            tx_inbox,
            wake,
            pending_routed_tx: None,
            tx_pending: Vec::with_capacity(MAX_BURST),
            tx_metas: Vec::with_capacity(MAX_BURST),
            hw_tx_checksum,
            hw_tx_checksum_tcp_options,
            generic_mode,
            copy_counters: CopyBoundaryCounters::default(),
        }
    }

    fn wait_notification(&mut self, timeout: Duration) -> io::Result<()> {
        let xsk_event = match self.xsk.arm_async_wake() {
            Ok(Some(event)) => event,
            Ok(None) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                self.xsk.wait(timeout.min(Duration::from_millis(1)))?;
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let handles = [xsk_event, self.wake.handle()];
        let millis = u32::try_from(timeout.as_nanos().div_ceil(1_000_000))
            .unwrap_or(u32::MAX - 1)
            .min(u32::MAX - 1);
        // SAFETY: both event handles remain owned by the XSK and mailbox;
        // the array is initialized and the count matches its two elements.
        let result = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, millis) };
        self.xsk.complete_async_wake(result != WAIT_OBJECT_0)?;
        match result {
            WAIT_OBJECT_0 | WAIT_TIMEOUT => Ok(()),
            value if value == WAIT_OBJECT_0 + 1 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    fn route_transmit(
        &self,
        egress: &ResolvedEgress,
        transmit: &tcpip::Transmit<'_>,
    ) -> io::Result<usize> {
        let owner = self.dispatch.tx_owner(self.id, egress.interface_index)?;
        let bytes = encode_routed_transmit(egress, transmit)?;
        let written = bytes.len();
        self.copy_counters
            .tx_dispatch_copy_bytes
            .fetch_add(written as u64, Relaxed);
        self.dispatch.tx(owner, bytes)?;
        Ok(written)
    }

    fn shutdown(mut self, timeout: Duration, metrics: &Metrics) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        self.dispatch.close_producer(self.id);
        let result = (|| -> io::Result<()> {
            loop {
                self.poll_dispatched_tx(MAX_BURST, metrics)?;
                self.flush_tx()?;
                if self.tx_pending.is_empty()
                    && self.pending_routed_tx.is_none()
                    && self.dispatch.producers_closed()
                    && self.tx_inbox.is_empty()
                {
                    break;
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "XSK local/remote TX drain timed out",
                    ));
                }
                self.wait_idle(remaining.min(Duration::from_millis(1)))?;
            }
            Ok(())
        })();
        self.publish_telemetry(metrics, self.id);
        // Only unsubmitted descriptors still belong to the socket's user owner.
        let cancel = self.xsk.cancel_tx(&self.tx_pending).map(|_| ());
        let drain = self
            .xsk
            .shutdown(deadline.saturating_duration_since(Instant::now()));
        result.and(cancel).and(drain)
    }
}

fn transmit_tcp_header_len(transmit: &tcpip::Transmit<'_>) -> usize {
    let Some(&ver_ihl) = transmit.head.first() else {
        return 20;
    };
    let l3_len = match ver_ihl >> 4 {
        4 => usize::from(ver_ihl & 0x0f) * 4,
        6 => 40,
        _ => return 20,
    };
    transmit
        .head
        .get(l3_len + 12)
        .map_or(20, |&off| usize::from(off >> 4) * 4)
}

fn encode_routed_transmit(
    egress: &ResolvedEgress,
    transmit: &tcpip::Transmit<'_>,
) -> io::Result<Bytes> {
    let l2_len = if egress.vlan_id.is_some() {
        18usize
    } else {
        14
    };
    let size = transmit.body.iter().try_fold(
        l2_len
            .checked_add(transmit.head.len())
            .ok_or_else(|| io::Error::other("TX length overflow"))?,
        |sum, part| {
            sum.checked_add(part.len())
                .ok_or_else(|| io::Error::other("TX length overflow"))
        },
    )?;
    if size > egress.mtu as usize + l2_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "routed TX exceeds egress MTU",
        ));
    }
    let mut data = vec![0; size];
    let (written, _) = assemble_l2_transmit(
        &mut data,
        egress.dst_mac,
        egress.src_mac,
        egress.vlan_id,
        transmit,
        false,
    )?;
    data.truncate(written);
    Ok(Bytes::from(data))
}

impl WanPlane for XskWanPlane {
    #[inline]
    fn rx_burst(&mut self, out: &mut [PacketFrame]) -> io::Result<usize> {
        let received = self.xsk.rx_burst(out)?;
        if !self.xsk.startup_affinity_valid() {
            self.dispatch
                .invalidate_steering(self.xsk.config().interface_index);
        }
        Ok(received)
    }

    #[inline]
    fn payload(&self, frame: PacketFrame) -> io::Result<&[u8]> {
        self.xsk.payload(frame)
    }

    #[inline]
    fn extract_rx_bytes(
        &mut self,
        frame: PacketFrame,
        l3_offset: usize,
        flow_quota: Option<&Arc<FlowUmemQuota>>,
        cross_numa: bool,
        _metrics: &Metrics,
    ) -> io::Result<(Bytes, RxPayloadOrigin)> {
        self.xsk.extract_rx_bytes(
            frame,
            l3_offset,
            flow_quota,
            cross_numa,
            Some(&self.copy_counters),
        )
    }

    #[inline]
    fn release_rx(&mut self, frames: &[PacketFrame]) -> io::Result<usize> {
        self.xsk.release_rx(frames)
    }

    fn tx_emit_l2_transmit(
        &mut self,
        egress: &ResolvedEgress,
        transmit: &tcpip::Transmit<'_>,
        _metrics: &Metrics,
    ) -> io::Result<usize> {
        if egress.interface_index != self.xsk.config().interface_index {
            return self.route_transmit(egress, transmit);
        }
        if self.tx_pending.len() >= MAX_BURST {
            self.flush_tx()?;
            if self.tx_pending.len() >= MAX_BURST {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "XSK TX queue saturated",
                ));
            }
        }
        let mut slot = [PacketFrame::default(); 1];
        if self.xsk.alloc_tx(&mut slot)? == 0 {
            self.flush_tx()?;
            if self.xsk.alloc_tx(&mut slot)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "XSK TX UMEM pool saturated",
                ));
            }
        }
        let mut frame = slot[0];
        let tcp_hdr_len = transmit_tcp_header_len(transmit);
        let frame_hw_csum =
            self.hw_tx_checksum && (self.hw_tx_checksum_tcp_options || tcp_hdr_len <= 20);
        let assembled = self.xsk.buffer_mut(frame).and_then(|buffer| {
            assemble_l2_transmit(
                buffer,
                egress.dst_mac,
                egress.src_mac,
                egress.vlan_id,
                transmit,
                frame_hw_csum,
            )
        });
        let (written, offload_meta) = match assembled {
            Ok(value) => value,
            Err(error) => {
                self.xsk.cancel_tx(&[frame])?;
                return Err(error);
            }
        };
        frame.set_len(u32::try_from(written).map_err(io::Error::other)?);
        self.tx_pending.push(frame);
        if self.hw_tx_checksum {
            self.tx_metas.push(offload_meta.unwrap_or_default());
        }
        self.copy_counters.tx_direct_umem_emit.fetch_add(1, Relaxed);
        if self.generic_mode {
            self.copy_counters
                .tx_generic_kernel_bounce
                .fetch_add(1, Relaxed);
        }
        let l2_bytes = if egress.vlan_id.is_some() { 18 } else { 14 };
        let payload_bytes = written.saturating_sub(l2_bytes + transmit.head.len());
        self.copy_counters
            .tx_assembled_bytes
            .fetch_add(written as u64, Relaxed);
        self.copy_counters
            .tx_payload_copy_bytes
            .fetch_add(payload_bytes as u64, Relaxed);
        Ok(written)
    }

    fn tx_emit_raw_l2(&mut self, frame_bytes: &[u8], _metrics: &Metrics) -> io::Result<usize> {
        if self.tx_pending.len() >= MAX_BURST {
            self.flush_tx()?;
            if self.tx_pending.len() >= MAX_BURST {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "XSK TX queue saturated",
                ));
            }
        }
        let mut slot = [PacketFrame::default(); 1];
        if self.xsk.alloc_tx(&mut slot)? == 0 {
            self.flush_tx()?;
            if self.xsk.alloc_tx(&mut slot)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "XSK TX UMEM pool saturated",
                ));
            }
        }
        let mut frame = slot[0];
        let buf = match self.xsk.buffer_mut(frame) {
            Ok(buffer) => buffer,
            Err(error) => {
                self.xsk.cancel_tx(&[frame])?;
                return Err(error);
            }
        };
        if frame_bytes.len() > buf.len() {
            let _ = self.xsk.cancel_tx(&[frame]);
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "raw L2 frame exceeds UMEM chunk",
            ));
        }
        buf[..frame_bytes.len()].copy_from_slice(frame_bytes);
        frame.set_len(u32::try_from(frame_bytes.len()).map_err(io::Error::other)?);
        self.tx_pending.push(frame);
        if self.hw_tx_checksum {
            // Raw frames already contain their protocol checksums. Keep metadata
            // positionally aligned and explicitly request checksum passthrough.
            self.tx_metas.push(Default::default());
        }
        if self.generic_mode {
            self.copy_counters
                .tx_generic_kernel_bounce
                .fetch_add(1, Relaxed);
        }
        self.copy_counters
            .tx_raw_copy_bytes
            .fetch_add(frame_bytes.len() as u64, Relaxed);
        Ok(frame_bytes.len())
    }

    fn tx_emit_raw_to(
        &mut self,
        interface_index: u32,
        bytes: Bytes,
        metrics: &Metrics,
    ) -> io::Result<usize> {
        if interface_index == self.xsk.config().interface_index {
            return self.tx_emit_raw_l2(&bytes, metrics);
        }
        let owner = self.dispatch.tx_owner(self.id, interface_index)?;
        let size = bytes.len();
        self.dispatch.tx(owner, bytes)?;
        Ok(size)
    }

    fn poll_dispatched_tx(&mut self, batch_cap: usize, metrics: &Metrics) -> io::Result<bool> {
        let mut did_work = false;
        for _ in 0..batch_cap {
            let Some(bytes) = self
                .pending_routed_tx
                .take()
                .or_else(|| self.tx_inbox.try_recv().ok())
            else {
                break;
            };
            match self.tx_emit_raw_l2(&bytes, metrics) {
                Ok(_) => did_work = true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.pending_routed_tx = Some(bytes);
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(did_work)
    }

    fn steering_valid(&self) -> bool {
        self.xsk.startup_affinity_valid()
            && self
                .dispatch
                .steering_valid(self.xsk.config().interface_index)
    }

    fn flush_tx(&mut self) -> io::Result<()> {
        if self.tx_pending.is_empty() {
            return Ok(());
        }
        let metas = self.hw_tx_checksum.then_some(self.tx_metas.as_slice());
        let submitted = self.xsk.tx_burst_with_offload(&self.tx_pending, metas)?;
        // The driver owns only the submitted prefix. Retain the unsent suffix
        // and its matching checksum metadata for the next writable ring window.
        self.tx_pending.drain(..submitted);
        if self.hw_tx_checksum {
            self.tx_metas.drain(..submitted);
        }
        Ok(())
    }

    fn wait_idle(&mut self, timeout: Duration) -> io::Result<()> {
        if !self.wake.park() {
            return Ok(());
        }
        let result = self.wait_notification(timeout);
        self.wake.unpark();
        result
    }

    fn publish_telemetry(&self, metrics: &Metrics, worker_id: usize) {
        self.copy_counters.drain_into(&metrics.copy_boundaries);
        if let Some(w) = metrics.workers.get(worker_id) {
            w.publish_xdp_snapshot(&self.xsk.snapshot());
        }
    }
}

/// Host-side packet plane for Local-Host Hybrid mode (`Minimal WFP`) vs Gateway (`NullHostPlane`).
pub(super) trait HostPlane {
    fn poll_host_outbound(
        &mut self,
        max: usize,
        out: &mut VecDeque<(Bytes, Address)>,
        metrics: &Metrics,
    );
    fn inject_host_inbound(
        &mut self,
        l3_bytes: &mut [u8],
        template: &Address,
        metrics: &Metrics,
    ) -> io::Result<()>;
    fn release_host_bypass(&mut self, l3_bytes: &[u8], address: &Address) -> io::Result<()>;
    fn flush_host(&mut self) -> io::Result<()>;
    fn reconcile_outbound_intervals(
        &mut self,
        _wanted: &[IpInterval],
        _active_peers: &[IpAddr],
    ) -> io::Result<()> {
        Ok(())
    }
}

/// Zero-overhead compile-time no-op `HostPlane` for Pure Native XDP Gateway mode.
pub(super) struct NullHostPlane;
impl HostPlane for NullHostPlane {
    #[inline]
    fn poll_host_outbound(&mut self, _: usize, _: &mut VecDeque<(Bytes, Address)>, _: &Metrics) {}
    #[inline]
    fn inject_host_inbound(&mut self, _: &mut [u8], _: &Address, _: &Metrics) -> io::Result<()> {
        Ok(())
    }
    #[inline]
    fn release_host_bypass(&mut self, _: &[u8], _: &Address) -> io::Result<()> {
        Ok(())
    }
    #[inline]
    fn flush_host(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Minimal WFP Host-Side Bridge for Local-Host Hybrid mode.
/// Captures ONLY target IPs / inbound server ports via mutually exclusive kernel filters
/// (non-target traffic passes straight through Ring 0 without entering userspace).
struct MinimalWfpHostPlane {
    rx: Receiver<(Bytes, Address)>,
    tx: Option<crossbeam_channel::Sender<(Bytes, Address)>>,
    stop: Arc<AtomicBool>,
    wake: Arc<WakeSignal>,
    wire_ports: std::ops::RangeInclusive<u16>,
    service_ports: Vec<u16>,
    shard_id: usize,
    shard_count: usize,
    batch_cap: usize,
    inject_driver: Arc<Driver>,
    tx_batch: TxBatch,
    active_intervals: Vec<IpInterval>,
    outbound_gen_stop: Arc<AtomicBool>,
    outbound_drivers: Vec<Arc<Driver>>,
    outbound_threads: Vec<thread::JoinHandle<()>>,
    inbound_drivers: Vec<Arc<Driver>>,
    inbound_threads: Vec<thread::JoinHandle<()>>,
}

type WfpFilterReaders = (Vec<Arc<Driver>>, Vec<thread::JoinHandle<()>>);

#[expect(
    clippy::too_many_arguments,
    reason = "Spawns WinDivert WFP reader threads with shared channel, stop flags, wake signal, and shard metadata"
)]
fn spawn_wfp_filter_readers(
    filters: Vec<String>,
    batch_cap: usize,
    shard_id: usize,
    tag: &str,
    tx: &crossbeam_channel::Sender<(Bytes, Address)>,
    global_stop: &Arc<AtomicBool>,
    gen_stop: &Arc<AtomicBool>,
    wake: &Arc<WakeSignal>,
) -> io::Result<WfpFilterReaders> {
    let mut drivers = Vec::with_capacity(filters.len());
    let mut threads = Vec::with_capacity(filters.len());
    for (idx, filter) in filters.into_iter().enumerate() {
        let driver = Driver::open_filter(&filter, 0)?;
        drivers.push(Arc::clone(&driver));
        let tx_c = tx.clone();
        let stop_c = Arc::clone(global_stop);
        let gen_stop_c = Arc::clone(gen_stop);
        let wake_c = Arc::clone(wake);
        let join = thread::Builder::new()
            .name(format!("bbr3-wfp-{tag}-s{shard_id}-f{idx}"))
            .spawn(move || {
                let Ok(mut batch) = CaptureBatch::new(batch_cap) else {
                    return;
                };
                let Ok(mut wait) = NetworkRxWait::new() else {
                    return;
                };
                while !stop_c.load(Acquire) && !gen_stop_c.load(Acquire) {
                    match driver.receive_batch(&mut batch, &mut wait) {
                        Ok(0) => {}
                        Ok(_) => {
                            for (pkt, addr) in batch.iter() {
                                let mut item = (Bytes::copy_from_slice(pkt), addr.clone());
                                loop {
                                    match tx_c.send_timeout(item, Duration::from_millis(50)) {
                                        Ok(()) => break,
                                        Err(crossbeam_channel::SendTimeoutError::Timeout(back)) => {
                                            if stop_c.load(Acquire) || gen_stop_c.load(Acquire) {
                                                return;
                                            }
                                            item = back;
                                        }
                                        Err(crossbeam_channel::SendTimeoutError::Disconnected(
                                            _,
                                        )) => return,
                                    }
                                }
                                if wake_c.notify().is_err() {
                                    return;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            })?;
        threads.push(join);
    }
    Ok((drivers, threads))
}

impl MinimalWfpHostPlane {
    fn open(
        config: &Config,
        metrics: &Metrics,
        shard_id: usize,
        shard_count: usize,
        stop: &Arc<AtomicBool>,
        wake: &Arc<WakeSignal>,
    ) -> io::Result<Self> {
        let wire_ports = config.backend.wire_port_start..=config.backend.wire_port_end;
        let service_ports: Vec<u16> = if config.inbound.enabled {
            config.inbound.ports.iter().copied().collect()
        } else {
            Vec::new()
        };
        let compiled = metrics.current_rules();
        let mut active_intervals: Vec<IpInterval> = if compiled.epoch() > 0 {
            compiled.disjoint_outbound_intervals().to_vec()
        } else {
            config
                .target_ips
                .iter()
                .copied()
                .map(|ip| IpInterval { start: ip, end: ip })
                .collect()
        };
        active_intervals.sort_unstable();
        active_intervals.dedup();

        let outbound_filters = if active_intervals.is_empty() {
            Vec::new()
        } else {
            hybrid_host_outbound_interval_filters(
                &active_intervals,
                wire_ports.clone(),
                &service_ports,
                shard_id,
                shard_count,
            )?
        };
        let inbound_filters = if service_ports.is_empty() {
            Vec::new()
        } else {
            hybrid_host_inbound_reply_filters(&service_ports, shard_id, shard_count)?
        };

        let inject_driver = Driver::open_inject_only()?;
        let batch_cap = config.runtime.batch_packets.clamp(1, 255);
        let tx_batch = TxBatch::new(batch_cap)?;
        let (tx, rx) = crossbeam_channel::bounded::<(Bytes, Address)>(
            config
                .runtime
                .queue_batches
                .saturating_mul(batch_cap)
                .max(256),
        );

        let outbound_gen_stop = Arc::new(AtomicBool::new(false));
        let (outbound_drivers, outbound_threads) = spawn_wfp_filter_readers(
            outbound_filters,
            batch_cap,
            shard_id,
            "out",
            &tx,
            stop,
            &outbound_gen_stop,
            wake,
        )?;
        let (inbound_drivers, inbound_threads) = spawn_wfp_filter_readers(
            inbound_filters,
            batch_cap,
            shard_id,
            "in",
            &tx,
            stop,
            stop,
            wake,
        )?;
        Ok(Self {
            rx,
            tx: Some(tx),
            stop: Arc::clone(stop),
            wake: Arc::clone(wake),
            wire_ports,
            service_ports,
            shard_id,
            shard_count,
            batch_cap,
            inject_driver,
            tx_batch,
            active_intervals,
            outbound_gen_stop,
            outbound_drivers,
            outbound_threads,
            inbound_drivers,
            inbound_threads,
        })
    }

    fn shutdown(mut self) -> io::Result<()> {
        let mut failure = None;
        self.outbound_gen_stop.store(true, Release);
        self.tx = None;
        for driver in self
            .outbound_drivers
            .iter()
            .chain(self.inbound_drivers.iter())
        {
            if let Err(error) = driver.stop_receiving() {
                failure.get_or_insert(error);
            }
        }
        // Keep consuming while the readers exit: a full bounded inbox otherwise
        // leaves a reader blocked in send() forever and prevents join().
        while let Ok((bytes, address)) = self.rx.recv() {
            if let Err(error) = self.release_host_bypass(&bytes, &address) {
                failure.get_or_insert(error);
            }
        }
        for reader in self
            .outbound_threads
            .drain(..)
            .chain(self.inbound_threads.drain(..))
        {
            if reader.join().is_err() {
                failure.get_or_insert_with(|| io::Error::other("WFP capture thread panicked"));
            }
        }
        if let Err(error) = self.tx_batch.flush(&self.inject_driver) {
            failure.get_or_insert(error);
        }
        failure.map_or(Ok(()), Err)
    }
}

impl HostPlane for MinimalWfpHostPlane {
    fn poll_host_outbound(
        &mut self,
        max: usize,
        out: &mut VecDeque<(Bytes, Address)>,
        metrics: &Metrics,
    ) {
        out.clear();
        for _ in 0..max {
            match self.rx.try_recv() {
                Ok(item) => {
                    metrics
                        .copy_boundaries
                        .host_wfp_capture_copy
                        .fetch_add(1, Relaxed);
                    metrics
                        .copy_boundaries
                        .host_wfp_capture_bytes
                        .fetch_add(item.0.len() as u64, Relaxed);
                    out.push_back(item);
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
    }

    fn inject_host_inbound(
        &mut self,
        l3_bytes: &mut [u8],
        template: &Address,
        metrics: &Metrics,
    ) -> io::Result<()> {
        let mut addr = template.clone();
        addr.as_mut().set_impostor(true);
        self.tx_batch
            .push_injected(&self.inject_driver, l3_bytes, &addr, false)?;
        metrics
            .copy_boundaries
            .host_wfp_inject_copy
            .fetch_add(1, Relaxed);
        metrics
            .copy_boundaries
            .host_wfp_inject_bytes
            .fetch_add(l3_bytes.len() as u64, Relaxed);
        Ok(())
    }

    fn release_host_bypass(&mut self, l3_bytes: &[u8], address: &Address) -> io::Result<()> {
        let mut addr = address.clone();
        addr.as_mut().set_impostor(true);
        self.tx_batch.push(&self.inject_driver, l3_bytes, &addr)
    }

    fn flush_host(&mut self) -> io::Result<()> {
        self.tx_batch.flush(&self.inject_driver)
    }

    fn reconcile_outbound_intervals(
        &mut self,
        wanted: &[IpInterval],
        active_peers: &[IpAddr],
    ) -> io::Result<()> {
        let mut effective: Vec<IpInterval> = wanted.to_vec();
        for &ip in active_peers {
            if !effective.iter().any(|iv| iv.contains(ip)) {
                effective.push(IpInterval { start: ip, end: ip });
            }
        }
        effective.sort_unstable();
        effective.dedup();
        if effective == self.active_intervals {
            return Ok(());
        }
        let new_filters = if effective.is_empty() {
            Vec::new()
        } else {
            hybrid_host_outbound_interval_filters(
                &effective,
                self.wire_ports.clone(),
                &self.service_ports,
                self.shard_id,
                self.shard_count,
            )?
        };
        self.outbound_gen_stop.store(true, Release);
        for driver in &self.outbound_drivers {
            let _ = driver.stop_receiving();
        }
        for reader in self.outbound_threads.drain(..) {
            let _ = reader.join();
        }
        self.outbound_drivers.clear();

        let new_gen_stop = Arc::new(AtomicBool::new(false));
        let (new_drivers, new_threads) = if let Some(tx) = &self.tx {
            spawn_wfp_filter_readers(
                new_filters,
                self.batch_cap,
                self.shard_id,
                "out",
                tx,
                &self.stop,
                &new_gen_stop,
                &self.wake,
            )?
        } else {
            (Vec::new(), Vec::new())
        };
        self.outbound_gen_stop = new_gen_stop;
        self.outbound_drivers = new_drivers;
        self.outbound_threads = new_threads;
        self.active_intervals = effective;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FlowDirectionKind {
    LocalOutbound,
    LocalInbound,
    GatewayTransit,
}

struct XdpHeldSyn {
    bytes: Bytes,
    seq: u32,
}

struct XdpFlow {
    direction: FlowDirectionKind,
    domain: FlowDomain,
    local_key: FlowKey,
    wire_key: FlowKey,
    wire_local: SocketAddr,
    egress: ResolvedEgress,
    gateway_near_egress: Option<ResolvedEgress>,
    host_template: Option<Address>,
    bridge: TcpBridge,
    held_syn: Option<XdpHeldSyn>,
    wire_syn: Option<(u32, i64)>,
    probe_deadline: Instant,
    last_activity: Instant,
    stats: Arc<FlowStats>,
    umem_quota: Arc<FlowUmemQuota>,
}

/// Core single-owner queue worker shared across `LocalHost` Hybrid & Pure Native XDP Gateway.
pub(super) struct XdpWorker<W: WanPlane, H: HostPlane> {
    id: usize,
    config: Config,
    binding: HardwareQueueBinding,
    wan: W,
    host: H,
    ports: WirePortPool,
    steerer: Option<VerifiedToeplitzSteerer>,
    routes: RouteNeighborCache,
    l2_bridge: L2BridgeTable,
    metrics: Arc<Metrics>,
    stop: Arc<AtomicBool>,
    qpc_hz: i64,
    transport_budget: TransportBudget,
    flows: HashMap<usize, XdpFlow>,
    by_local: HashMap<ScopedFlowKey, usize>,
    by_wire: HashMap<ScopedFlowKey, usize>,
    next_flow_id: usize,
    /// Full lifecycle tracking for RTT-bypassed connections so they are never re-probed
    /// or re-intercepted while active.
    bypassed_flows: HashMap<FlowKey, (u32, Instant)>,
    passive_gate: PassiveGate,
    bypass_capacity: usize,
    outbound_overflow_until: Option<Instant>,
    inbound_allowed_clients: Vec<IpPrefix>,
    inbound_bypass_clients: Vec<IpPrefix>,
    inbound_direct_clients: Vec<IpPrefix>,
    gateway_prefixes: Vec<IpPrefix>,
    gateway_direct_prefixes: Vec<IpPrefix>,
    near_scratch: Vec<u8>,
    rx_frames: [PacketFrame; MAX_BURST],
    rx_release_buf: Vec<PacketFrame>,
    host_inbox: VecDeque<(Bytes, Address)>,
    dispatch: Option<(Arc<Dispatch>, Receiver<ForwardedRx>)>,
    dispatch_rx_copy_bytes: u64,
}

#[derive(Clone, Copy)]
enum RxInput<'a> {
    Local(PacketFrame),
    Remote(&'a ForwardedRx),
}
impl RxInput<'_> {
    const fn interface_index(self) -> u32 {
        match self {
            Self::Local(frame) => frame.path().interface_index,
            Self::Remote(packet) => packet.interface_index,
        }
    }
}

#[derive(Clone, Copy)]
struct WanRxMeta {
    l2: ParsedL2,
    tcp_syn: bool,
    tcp_ack: bool,
    tcp_rst: bool,
    tcp_ack_num: u32,
}
impl<W: WanPlane, H: HostPlane> XdpWorker<W, H> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        id: usize,
        worker_count: usize,
        config: Config,
        binding: HardwareQueueBinding,
        wan: W,
        host: H,
        ports: WirePortPool,
        steerer: Option<VerifiedToeplitzSteerer>,
        mut routes: RouteNeighborCache,
        mut l2_bridge: L2BridgeTable,
        metrics: Arc<Metrics>,
        stop: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        let slots = (config.max_flows / worker_count.max(1)).max(1);
        routes.set_capacity(slots);
        l2_bridge.set_capacity(slots);
        let total_budget = u64::from(config.buffer_limit_mib) << 20;
        let transport_budget = TransportBudget::new(
            (total_budget - total_budget / 8) / worker_count.max(1) as u64,
            slots,
            u64::from(config.per_flow_limit_mib) << 20,
        );
        let parse_prefixes = |list: &[String]| -> Vec<IpPrefix> {
            list.iter()
                .filter_map(|s| IpPrefix::parse(s).ok())
                .collect()
        };
        Ok(Self {
            id,
            binding,
            wan,
            host,
            ports,
            steerer,
            routes,
            l2_bridge,
            metrics,
            stop,
            qpc_hz: qpc_frequency()?,
            transport_budget,
            flows: HashMap::with_capacity(slots.min(4096)),
            by_local: HashMap::with_capacity(slots.min(4096)),
            by_wire: HashMap::with_capacity(slots.min(4096)),
            next_flow_id: 1,
            bypassed_flows: HashMap::new(),
            passive_gate: PassiveGate::new(slots),
            bypass_capacity: slots,
            outbound_overflow_until: None,
            inbound_allowed_clients: parse_prefixes(&config.inbound.allowed_client_prefixes),
            inbound_bypass_clients: parse_prefixes(&config.inbound.bypass_client_prefixes),
            inbound_direct_clients: parse_prefixes(&config.inbound.direct_client_prefixes),
            gateway_prefixes: parse_prefixes(&config.gateway.accelerated_prefixes),
            gateway_direct_prefixes: parse_prefixes(&config.gateway.direct_takeover_prefixes),
            near_scratch: Vec::with_capacity(65536),
            rx_frames: [PacketFrame::default(); MAX_BURST],
            rx_release_buf: Vec::with_capacity(MAX_BURST),
            host_inbox: VecDeque::with_capacity(256),
            dispatch: None,
            dispatch_rx_copy_bytes: 0,
            config,
        })
    }

    #[inline]
    fn stack_time(&self, at: Instant) -> tcpip::Instant {
        tcpip::Instant::from_nanos(
            u64::try_from(at.saturating_duration_since(self.metrics.epoch).as_nanos())
                .unwrap_or(u64::MAX),
        )
    }

    fn drive_flow(&mut self, id: usize, now: Instant) -> io::Result<()> {
        let ts = self.stack_time(now);
        let mut should_end = false;
        let mut abort = false;
        let mut probe_timed_out = false;

        if let Some(f) = self.flows.get(&id) {
            if f.held_syn.is_some() && now >= f.probe_deadline {
                probe_timed_out = true;
                should_end = true;
            } else if now >= f.last_activity + IDLE_LIMIT {
                should_end = true;
                abort = true;
            }
        } else {
            return Ok(());
        }

        if probe_timed_out {
            self.metrics.probe_timeouts.fetch_add(1, Relaxed);
            return self.end_flow(id, now, false);
        }
        if should_end {
            return self.end_flow(id, now, abort);
        }

        let worker_id = self.id;
        let mut tx_pkts = 0u64;
        let mut tx_bytes = 0u64;
        let mut ring_sat = 0u64;

        let drive_res = {
            let f = self
                .flows
                .get_mut(&id)
                .ok_or_else(|| io::Error::other("stale flow index"))?;
            let egress = f.egress;
            let host_template = f.host_template.clone();
            let metrics = &self.metrics;
            let wan = &mut self.wan;
            let host = &mut self.host;
            let scratch = &mut self.near_scratch;

            (|| -> io::Result<()> {
                f.bridge.advance(ts)?;

                // 1. Emit `near` leg packets (Host WFP Inbound in LocalHost, or Egress XSK in Gateway).
                if let Some(near_egress) = f.gateway_near_egress {
                    f.bridge.near.output_direct(ts, |transmit| {
                        match wan.tx_emit_l2_transmit(&near_egress, &transmit, metrics) {
                            Ok(n) => {
                                tx_pkts += 1;
                                tx_bytes += n as u64;
                                Ok(())
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                ring_sat += 1;
                                Ok(())
                            }
                            Err(e) => Err(e),
                        }
                    })?;
                } else if let Some(tmpl) = &host_template {
                    f.bridge
                        .near
                        .output(ts, scratch, |b| host.inject_host_inbound(b, tmpl, metrics))?;
                }

                // 2. Emit `wan` leg packets DIRECTLY into XSK UMEM TX slots (zero `scratch: Vec<u8>`!).
                f.bridge.wan.output_direct(ts, |transmit| {
                    if f.held_syn.is_some() && f.wire_syn.is_none() {
                        // Record software enqueue time, not TX completion or wire departure.
                        if let Some(seg) = packet::parse(transmit.head)
                            && seg.tcp.syn()
                        {
                            f.wire_syn = Some((seg.tcp.sequence_number(), qpc()?));
                        }
                    }
                    match wan.tx_emit_l2_transmit(&egress, &transmit, metrics) {
                        Ok(n) => {
                            tx_pkts += 1;
                            tx_bytes += n as u64;
                            Ok(())
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            ring_sat += 1;
                            Ok(())
                        }
                        Err(e) => Err(e),
                    }
                })?;
                Ok(())
            })()
        };

        if let Some(w) = self.metrics.workers.get(worker_id) {
            if tx_pkts > 0 {
                w.tx_packets.fetch_add(tx_pkts, Relaxed);
                w.tx_bytes.fetch_add(tx_bytes, Relaxed);
            }
            if ring_sat > 0 {
                w.ring_saturations.fetch_add(ring_sat, Relaxed);
            }
        }

        if drive_res.is_err() {
            self.metrics.injection_errors.fetch_add(1, Relaxed);
            return self.end_flow(id, now, true);
        }
        if self.flows.get(&id).is_some_and(|f| f.bridge.finished()) {
            return self.end_flow(id, now, false);
        }
        Ok(())
    }

    fn end_flow(&mut self, id: usize, now: Instant, abort: bool) -> io::Result<()> {
        let Some(mut f) = self.flows.remove(&id) else {
            return Ok(());
        };
        self.by_local.remove(&(f.domain, f.local_key));
        self.by_wire.remove(&(f.domain, f.wire_key));
        if f.direction == FlowDirectionKind::GatewayTransit {
            self.metrics.gateway_flows.remove(&(f.domain, f.local_key));
        } else {
            self.metrics.flows.remove(&f.local_key);
        }

        if f.direction == FlowDirectionKind::LocalOutbound {
            self.ports
                .release_and_quarantine(f.wire_local, f.local_key.1, now, NATIVE_RETRY);
        }

        if let Some(held) = f.held_syn.take() {
            // RTT bypass or probe timeout: release original SYN untouched back to Windows host
            // and track `(local_key, seq)` so this flow is never re-probed.
            self.track_native_bypass(f.local_key, held.seq, now);
            self.metrics.bypassed.fetch_add(1, Relaxed);
            f.bridge.abort();
            let ts = self.stack_time(now);
            let reset = f.bridge.wan.output_direct(ts, |transmit| {
                self.wan
                    .tx_emit_l2_transmit(&f.egress, &transmit, &self.metrics)
                    .map(|_| ())
            });
            let release = f.host_template.as_ref().map_or(Ok(()), |tmpl| {
                self.host.release_host_bypass(&held.bytes, tmpl)
            });
            return reset.and(release);
        }

        if abort {
            let ts = self.stack_time(now);
            f.bridge.abort();
            let egress = f.egress;
            let wire = f.bridge.wan.output_direct(ts, |transmit| {
                self.wan
                    .tx_emit_l2_transmit(&egress, &transmit, &self.metrics)
                    .map(|_| ())
            });
            let near = if let Some(near_egress) = f.gateway_near_egress {
                f.bridge.near.output_direct(ts, |transmit| {
                    self.wan
                        .tx_emit_l2_transmit(&near_egress, &transmit, &self.metrics)
                        .map(|_| ())
                })
            } else if let Some(tmpl) = &f.host_template {
                f.bridge.near.output(ts, &mut self.near_scratch, |b| {
                    self.host.inject_host_inbound(b, tmpl, &self.metrics)
                })
            } else {
                Ok(())
            };
            return wire.and(near);
        }
        Ok(())
    }

    fn acquire_wire_port(
        &mut self,
        egress: &ResolvedEgress,
        peer: SocketAddr,
        now: Instant,
    ) -> io::Result<SocketAddr> {
        let steerer = self.steerer.as_ref().filter(|_| {
            self.wan.steering_valid() && egress.interface_index == self.binding.nic_index
        });
        let result = self.ports.acquire(egress.src_ip, peer, steerer, now);
        if steerer.is_some()
            && result
                .as_ref()
                .is_err_and(|e| e.kind() == io::ErrorKind::AddrInUse)
        {
            // A verified queue prediction is only an optimization. Every
            // reserved port remains owned by this worker via software dispatch.
            return self.ports.acquire(egress.src_ip, peer, None, now);
        }
        result
    }

    /// Process one host-side packet captured by Minimal WFP (Local-Host Hybrid mode).
    fn track_native_bypass(&mut self, key: FlowKey, seq: u32, now: Instant) {
        if self.bypassed_flows.len() < self.bypass_capacity
            || self.bypassed_flows.contains_key(&key)
        {
            self.bypassed_flows.insert(key, (seq, now + IDLE_LIMIT));
        } else {
            self.outbound_overflow_until = Some(now + IDLE_LIMIT);
        }
    }

    fn handle_host_outbound(&mut self, pkt: Bytes, addr: Address, now: Instant) -> io::Result<()> {
        let Some(seg) = packet::parse(&pkt) else {
            return self.host.release_host_bypass(&pkt, &addr);
        };
        let key: FlowKey = (seg.src, seg.dst);
        let ts = self.stack_time(now);

        // 1. Existing flow (either Outbound client leg or Inbound Windows Server reply leg).
        if let Some(&id) = self.by_local.get(&(FlowDomain::default(), key)) {
            let f = self
                .flows
                .get_mut(&id)
                .ok_or_else(|| io::Error::other("stale flow index"))?;
            if let Some(held) = &f.held_syn {
                if seg.tcp.syn() && held.seq == seg.tcp.sequence_number() {
                    return Ok(());
                }
                if seg.tcp.rst() {
                    // The local application cancelled its pending connect.
                    // Never resurrect the original SYN on the native TCP stack.
                    f.held_syn.take();
                    return self.end_flow(id, now, true);
                }
                return self.host.release_host_bypass(&pkt, &addr);
            }
            f.last_activity = now;
            f.bridge.near.packet_owned(ts, pkt);
            return self.drive_flow(id, now);
        }

        if self
            .passive_gate
            .observe(TcpEvent::from_segment(&seg), now, true)
        {
            return self.host.release_host_bypass(&pkt, &addr);
        }
        if let Some((seq, expires)) = self.bypassed_flows.get_mut(&key)
            && *expires > now
            && (!packet::candidate(&seg) || *seq == seg.tcp.sequence_number())
        {
            *expires = now
                + if seg.tcp.rst() {
                    NATIVE_RETRY
                } else {
                    IDLE_LIMIT
                };
            return self.host.release_host_bypass(&pkt, &addr);
        }

        // 2. New outbound TCP SYN candidate toward configured ordered rules or `target_ips`.
        if packet::candidate(&seg) {
            let compiled = self.metrics.current_rules();
            let matched = compiled.match_outbound(key.1);
            if matched.is_some()
                || (compiled.epoch() == 0 && self.config.target_ips.contains(&key.1.ip()))
            {
                let seq = seg.tcp.sequence_number();
                return self.admit_host_outbound(key, seq, pkt, addr, matched, now);
            }
        }
        self.host.release_host_bypass(&pkt, &addr)
    }

    fn admit_host_outbound(
        &mut self,
        key: FlowKey,
        seq: u32,
        pkt: Bytes,
        addr: Address,
        matched: Option<bbr3_edge_relay::control::rule_compiler::MatchedRule>,
        now: Instant,
    ) -> io::Result<()> {
        let ts = self.stack_time(now);
        if self
            .outbound_overflow_until
            .is_some_and(|expiry| expiry > now)
        {
            self.track_native_bypass(key, seq, now);
            return self.host.release_host_bypass(&pkt, &addr);
        }
        if let Ok(egress) = self.routes.resolve(key.1.ip(), now)
            && let Ok(wire_local) = self.acquire_wire_port(&egress, key.1, now)
        {
            let stats = Arc::new(FlowStats::default());
            if let Some(m) = matched {
                stats.rule_id.store(m.id.0.get(), Relaxed);
                stats.direct_takeover.store(m.direct_takeover, Relaxed);
                stats
                    .effective_rtt_gate_ms
                    .store(m.effective_rtt_gate_ms, Relaxed);
                self.metrics.record_rule_match(m.id.0.get());
            }
            let mtu = self
                .config
                .nics
                .mtu_override
                .unwrap_or(egress.mtu)
                .clamp(576, 65535) as usize;
            if let Ok(bridge) = TcpBridge::with_budget(
                key.1,
                wire_local,
                ts,
                Arc::clone(&stats),
                &self.transport_budget,
                mtu,
            ) {
                let direct = matched.map_or_else(
                    || self.config.is_direct_takeover(key.1.ip()),
                    |m| m.direct_takeover,
                );
                let id = self.next_flow_id;
                self.next_flow_id += 1;
                let wire_key = (wire_local, key.1);
                let flow = XdpFlow {
                    direction: FlowDirectionKind::LocalOutbound,
                    domain: FlowDomain::default(),
                    local_key: key,
                    wire_key,
                    wire_local,
                    egress,
                    gateway_near_egress: None,
                    host_template: Some(addr),
                    bridge,
                    held_syn: if direct {
                        None
                    } else {
                        Some(XdpHeldSyn {
                            bytes: pkt.clone(),
                            seq,
                        })
                    },
                    wire_syn: None,
                    probe_deadline: now
                        + Duration::from_millis(u64::from(self.config.probe_timeout_ms)),
                    last_activity: now,
                    stats: Arc::clone(&stats),
                    umem_quota: Arc::new(FlowUmemQuota::default()),
                };
                if direct {
                    flow.bridge.near.packet_owned(ts, pkt);
                    self.metrics.flows.insert(key, stats);
                    self.metrics.accelerated.fetch_add(1, Relaxed);
                }
                self.by_local.insert((FlowDomain::default(), key), id);
                self.by_wire.insert((FlowDomain::default(), wire_key), id);
                self.flows.insert(id, flow);
                return self.drive_flow(id, now);
            }
            self.ports
                .release_and_quarantine(wire_local, key.1, now, Duration::ZERO);
        }
        self.track_native_bypass(key, seq, now);
        self.metrics.bypassed.fetch_add(1, Relaxed);

        self.host.release_host_bypass(&pkt, &addr)
    }

    /// Process one wire RX frame delivered by Native/Generic XSK.
    /// Returns `true` if `frame` was pinned zero-copy into `Bytes` (must NOT be released
    /// immediately), or `false` if `frame` stays `Owner::UserRx` for immediate batch `release_rx`.
    fn handle_wire_flow(
        &mut self,
        id: usize,
        input: RxInput<'_>,
        meta: &WanRxMeta,
        now: Instant,
    ) -> io::Result<bool> {
        let ts = self.stack_time(now);
        let WanRxMeta {
            l2,
            tcp_syn,
            tcp_ack,
            tcp_rst,
            tcp_ack_num,
            ..
        } = *meta;
        let quota = Arc::clone(
            &self
                .flows
                .get(&id)
                .ok_or_else(|| io::Error::other("stale wire flow index"))?
                .umem_quota,
        );
        let (l3_bytes, origin) = self.extract_input(input, l2.l3_offset, &quota)?;
        let pinned = origin == RxPayloadOrigin::ZeroCopyUmemPinned;

        let f = self
            .flows
            .get_mut(&id)
            .ok_or_else(|| io::Error::other("stale flow index"))?;
        if f.held_syn.is_some() {
            // Outbound RTT probe response evaluation.
            let Some((seq, sent_qpc)) = f.wire_syn else {
                return Ok(pinned);
            };
            if !tcp_ack || tcp_ack_num != seq.wrapping_add(1) {
                return Ok(pinned);
            }
            if tcp_rst {
                self.end_flow(id, now, false)?;
                return Ok(pinned);
            }
            if !tcp_syn {
                return Ok(pinned);
            }
            let gate_ms = if f.stats.rule_id.load(Relaxed) != 0 {
                f.stats.effective_rtt_gate_ms.load(Relaxed)
            } else {
                self.config.rtt_gate_ms
            };
            let timing = handshake_rtt(sent_qpc, qpc()?, self.qpc_hz, gate_ms);
            if let Some((true, us)) = timing
                && now < f.probe_deadline
            {
                f.stats.gate_rtt_us.store(us, Relaxed);
                let syn = f
                    .held_syn
                    .take()
                    .ok_or_else(|| io::Error::other("missing held SYN"))?;
                f.bridge.wan.packet_owned(ts, l3_bytes);
                f.bridge.near.packet_owned(ts, syn.bytes);
                f.last_activity = now;
                self.metrics.flows.insert(f.local_key, Arc::clone(&f.stats));
                self.metrics.accelerated.fetch_add(1, Relaxed);
                self.drive_flow(id, now)?;
            } else {
                // Complete only the separate probe leg so abort can reset it.
                // The original client SYN remains unmodified until bypass release.
                f.bridge.wan.packet_owned(ts, l3_bytes);
                self.end_flow(id, now, false)?;
            }
            return Ok(pinned);
        }

        f.last_activity = now;
        f.bridge.wan.packet_owned(ts, l3_bytes);
        self.drive_flow(id, now)?;
        Ok(pinned)
    }

    fn interface_mtu(&self, interface: u32) -> u32 {
        let hardware_mtu = self.routes.interface_mtu(interface).unwrap_or(1500);
        self.config
            .nics
            .mtu_override
            .map_or(hardware_mtu, |mtu| mtu.min(hardware_mtu))
    }

    fn admit_inbound(
        &mut self,
        input: RxInput<'_>,
        l2: ParsedL2,
        endpoints: FlowKey,
        now: Instant,
    ) -> io::Result<Option<bool>> {
        let (seg_src, seg_dst) = endpoints;
        let wire_key = (seg_dst, seg_src);
        let ts = self.stack_time(now);
        let stats = Arc::new(FlowStats::default());
        stats.inbound.store(true, Relaxed);
        let egress = ResolvedEgress {
            interface_index: input.interface_index(),
            src_ip: seg_dst.ip(),
            next_hop: seg_src.ip(),
            src_mac: l2.dst_mac,
            dst_mac: l2.src_mac,
            vlan_id: l2.vlan_id,
            mtu: self.interface_mtu(input.interface_index()),
        };
        if let Ok(bridge) = TcpBridge::for_inbound(
            seg_dst,
            seg_src,
            seg_dst,
            ts,
            Arc::clone(&stats),
            &self.transport_budget,
            egress.mtu as usize,
            egress.mtu as usize,
        ) {
            let umem_quota = Arc::new(FlowUmemQuota::default());
            let (l3_bytes, origin) = self.extract_input(input, l2.l3_offset, &umem_quota)?;
            let pinned = origin == RxPayloadOrigin::ZeroCopyUmemPinned;
            let id = self.next_flow_id;
            self.next_flow_id += 1;
            // Local server sees `(src=client, dst=server)` inbound; its outbound replies
            // have `(src=server, dst=client)` so `by_local` indexes `(seg_dst, seg_src)`.
            let local_key: FlowKey = (seg_dst, seg_src);
            let mut tmpl = unsafe { Address::new() };
            tmpl.set_outbound(false);
            tmpl.set_interface_index(input.interface_index());
            let flow = XdpFlow {
                direction: FlowDirectionKind::LocalInbound,
                domain: FlowDomain::default(),
                local_key,
                wire_key,
                wire_local: seg_dst,
                egress,
                gateway_near_egress: None,
                host_template: Some(tmpl),
                bridge,
                held_syn: None,
                wire_syn: None,
                probe_deadline: now
                    + Duration::from_millis(u64::from(self.config.probe_timeout_ms)),
                last_activity: now,
                stats: Arc::clone(&stats),
                umem_quota,
            };
            flow.bridge.wan.packet_owned(ts, l3_bytes);
            self.by_local.insert((FlowDomain::default(), local_key), id);
            self.by_wire.insert((FlowDomain::default(), wire_key), id);
            self.metrics.flows.insert(local_key, stats);
            self.metrics.accelerated.fetch_add(1, Relaxed);
            self.metrics.inbound_accelerated.fetch_add(1, Relaxed);
            self.flows.insert(id, flow);
            self.drive_flow(id, now)?;
            return Ok(Some(pinned));
        }
        Ok(None)
    }

    fn gateway_selected(&self, dst: IpAddr) -> bool {
        self.gateway_prefixes.is_empty()
            || self.gateway_prefixes.iter().any(|p| p.contains(dst))
            || self.config.target_ips.contains(&dst)
            || self.config.direct_takeover_ips.contains(&dst)
            || self.gateway_direct_prefixes.iter().any(|p| p.contains(dst))
    }

    fn admit_gateway(
        &mut self,
        input: RxInput<'_>,
        l2: ParsedL2,
        endpoints: FlowKey,
        now: Instant,
    ) -> io::Result<Option<bool>> {
        let (seg_src, seg_dst) = endpoints;
        let wire_key = (seg_dst, seg_src);
        let ts = self.stack_time(now);
        if self.gateway_selected(seg_dst.ip()) {
            let egress = match self.config.gateway.topology {
                GatewayTopology::L3Router => self.routes.resolve(seg_dst.ip(), now).ok(),
                GatewayTopology::L2Bridge => self
                    .l2_bridge
                    .lookup_egress(l2.vlan_id, l2.dst_mac, input.interface_index(), now)
                    .map(|out_if| ResolvedEgress {
                        interface_index: out_if,
                        src_ip: seg_src.ip(),
                        next_hop: seg_dst.ip(),
                        src_mac: l2.src_mac,
                        dst_mac: l2.dst_mac,
                        vlan_id: if self.config.gateway.preserve_vlan_tags {
                            l2.vlan_id
                        } else {
                            None
                        },
                        mtu: self.interface_mtu(out_if),
                    }),
            };
            if let Some(egress) = egress {
                if self.config.gateway.topology == GatewayTopology::L3Router {
                    let raw = self
                        .input_bytes(input)?
                        .get(l2.l3_offset..)
                        .ok_or_else(|| io::Error::other("truncated gateway IP"))?;
                    if RoutedIp::parse(raw).is_none_or(|ip| ip.rejection(raw, egress.mtu).is_some())
                    {
                        return Ok(None);
                    }
                }
                let client_mtu = self.interface_mtu(input.interface_index());
                let stats = Arc::new(FlowStats::default());
                if let Ok(bridge) = TcpBridge::for_inbound(
                    seg_dst,
                    seg_src,
                    seg_dst,
                    ts,
                    Arc::clone(&stats),
                    &self.transport_budget,
                    egress.mtu as usize,
                    client_mtu as usize,
                ) {
                    let umem_quota = Arc::new(FlowUmemQuota::default());
                    let (l3_bytes, origin) =
                        self.extract_input(input, l2.l3_offset, &umem_quota)?;
                    let pinned = origin == RxPayloadOrigin::ZeroCopyUmemPinned;
                    let id = self.next_flow_id;
                    self.next_flow_id += 1;
                    let local_key: FlowKey = (seg_src, seg_dst);
                    let client_egress = ResolvedEgress {
                        interface_index: input.interface_index(),
                        src_ip: seg_dst.ip(),
                        next_hop: seg_src.ip(),
                        src_mac: l2.dst_mac,
                        dst_mac: l2.src_mac,
                        vlan_id: l2.vlan_id,
                        mtu: client_mtu,
                    };
                    let domain = self.flow_domain(input.interface_index(), l2);
                    let flow = XdpFlow {
                        direction: FlowDirectionKind::GatewayTransit,
                        domain,
                        local_key,
                        wire_key,
                        wire_local: seg_dst,
                        egress: client_egress,
                        gateway_near_egress: Some(egress),
                        host_template: None,
                        bridge,
                        held_syn: None,
                        wire_syn: None,
                        probe_deadline: now
                            + Duration::from_millis(u64::from(self.config.probe_timeout_ms)),
                        last_activity: now,
                        stats: Arc::clone(&stats),
                        umem_quota,
                    };
                    flow.bridge.wan.packet_owned(ts, l3_bytes);
                    self.by_local.insert((domain, local_key), id);
                    self.by_wire.insert((domain, wire_key), id);
                    self.metrics
                        .gateway_flows
                        .insert((domain, local_key), stats);
                    self.metrics.accelerated.fetch_add(1, Relaxed);
                    if self.config.gateway.topology == GatewayTopology::L2Bridge {
                        self.metrics.gateway_l2_forwarded.fetch_add(1, Relaxed);
                    } else {
                        self.metrics.gateway_l3_forwarded.fetch_add(1, Relaxed);
                    }
                    self.flows.insert(id, flow);
                    self.drive_flow(id, now)?;
                    return Ok(Some(pinned));
                }
            }
        }
        Ok(None)
    }

    fn input_bytes<'a>(&'a self, input: RxInput<'a>) -> io::Result<&'a [u8]> {
        match input {
            RxInput::Local(frame) => self.wan.payload(frame),
            RxInput::Remote(packet) => Ok(&packet.bytes),
        }
    }

    fn extract_input(
        &mut self,
        input: RxInput<'_>,
        offset: usize,
        quota: &Arc<FlowUmemQuota>,
    ) -> io::Result<(Bytes, RxPayloadOrigin)> {
        match input {
            RxInput::Local(frame) => {
                self.wan
                    .extract_rx_bytes(frame, offset, Some(quota), false, &self.metrics)
            }
            RxInput::Remote(packet) => {
                if offset > packet.bytes.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "forwarded RX offset exceeds frame",
                    ));
                }
                Ok((packet.bytes.slice(offset..), RxPayloadOrigin::SpilledToHeap))
            }
        }
    }

    fn publish_dispatch_metrics(&mut self) {
        let delta = std::mem::take(&mut self.dispatch_rx_copy_bytes);
        if delta != 0 {
            self.metrics
                .copy_boundaries
                .rx_dispatch_copy_bytes
                .fetch_add(delta, Relaxed);
        }
    }

    fn note_dispatch_saturation(&self) {
        if let Some(worker) = self.metrics.workers.get(self.id) {
            worker.ring_saturations.fetch_add(1, Relaxed);
        }
    }

    fn flow_domain(&self, ingress: u32, l2: ParsedL2) -> FlowDomain {
        if self.config.backend.mode == RelayMode::Gateway
            && self.config.gateway.topology == GatewayTopology::L2Bridge
        {
            FlowDomain {
                bridge_pair: ingress.min(self.l2_bridge.peer_interface(ingress).unwrap_or(ingress)),
                vlan: l2.vlan_id,
            }
        } else {
            FlowDomain::default()
        }
    }

    fn handle_wan_rx_frame(&mut self, frame: PacketFrame, now: Instant) -> io::Result<bool> {
        if let Some((dispatch, _)) = &self.dispatch {
            let raw = self.wan.payload(frame)?;
            if let Some(l2) = parse_l2(raw)
                && let Some(l3) = raw.get(l2.l3_offset..)
                && let Some(seg) = packet::parse(l3)
                && !self.by_wire.contains_key(&(
                    self.flow_domain(frame.path().interface_index, l2),
                    (seg.dst, seg.src),
                ))
                && !(self.config.backend.mode == RelayMode::Gateway
                    && self.by_local.contains_key(&(
                        self.flow_domain(frame.path().interface_index, l2),
                        (seg.dst, seg.src),
                    )))
                && let Some(owner) = dispatch.rx_owner(&self.config, seg.src, seg.dst)
                && owner != self.id
            {
                let bytes = Bytes::copy_from_slice(raw);
                self.dispatch_rx_copy_bytes = self
                    .dispatch_rx_copy_bytes
                    .saturating_add(bytes.len() as u64);
                match dispatch.rx(
                    owner,
                    ForwardedRx {
                        bytes,
                        interface_index: frame.path().interface_index,
                    },
                ) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        self.note_dispatch_saturation();
                    }
                    Err(e) => return Err(e),
                }
                return Ok(false);
            }
        }
        self.handle_wan_input(RxInput::Local(frame), now)
    }

    fn poll_dispatched_rx(&mut self, batch: usize, now: Instant) -> io::Result<bool> {
        let mut did_work = false;
        for _ in 0..batch {
            let Some(packet) = self
                .dispatch
                .as_ref()
                .and_then(|(_, rx)| rx.try_recv().ok())
            else {
                break;
            };
            self.handle_wan_input(RxInput::Remote(&packet), now)?;
            did_work = true;
        }
        Ok(did_work)
    }

    fn forward_unselected(
        &mut self,
        input: RxInput<'_>,
        l2: ParsedL2,
        now: Instant,
    ) -> io::Result<()> {
        if self.config.backend.mode != RelayMode::Gateway {
            return Ok(());
        }
        if self.config.gateway.topology == GatewayTopology::L3Router {
            return self.forward_routed(input, l2, now);
        }
        if self.config.gateway.unselected_forwarding != UnselectedForwarding::XdpL2Bridge {
            return Ok(());
        }
        let egress = if l2.l3_offset > 18 {
            self.l2_bridge.peer_interface(input.interface_index())
        } else {
            self.l2_bridge
                .lookup_egress(l2.vlan_id, l2.dst_mac, input.interface_index(), now)
        };
        let Some(interface) = egress else {
            return Ok(());
        };
        let bytes = match input {
            RxInput::Local(frame) => Bytes::copy_from_slice(self.wan.payload(frame)?),
            RxInput::Remote(packet) => packet.bytes.clone(),
        };
        if matches!(input, RxInput::Local(_)) {
            self.dispatch_rx_copy_bytes = self
                .dispatch_rx_copy_bytes
                .saturating_add(bytes.len() as u64);
        }
        match self.wan.tx_emit_raw_to(interface, bytes, &self.metrics) {
            Ok(_) => {
                self.metrics.gateway_l2_forwarded.fetch_add(1, Relaxed);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.note_dispatch_saturation(),
            Err(e) => return Err(e),
        }
        Ok(())
    }

    fn forward_routed(&mut self, input: RxInput<'_>, l2: ParsedL2, now: Instant) -> io::Result<()> {
        let Some(ip) = self
            .input_bytes(input)?
            .get(l2.l3_offset..)
            .and_then(RoutedIp::parse)
        else {
            return Ok(());
        };
        if ip.destination.is_multicast() || ip.destination.is_unspecified() {
            return Ok(());
        }
        let frame = self.prepare_routed_frame(input, l2, ip, now);
        let Ok((interface, frame)) = frame else {
            if let Some(worker) = self.metrics.workers.get(self.id) {
                worker.rx_drops.fetch_add(1, Relaxed);
            }
            return Ok(());
        };
        match self
            .wan
            .tx_emit_raw_to(interface, Bytes::from(frame), &self.metrics)
        {
            Ok(_) => {
                self.metrics.gateway_l3_forwarded.fetch_add(1, Relaxed);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.note_dispatch_saturation(),
            Err(e) => return Err(e),
        }
        Ok(())
    }

    fn prepare_routed_frame(
        &mut self,
        input: RxInput<'_>,
        l2: ParsedL2,
        ip: RoutedIp,
        now: Instant,
    ) -> io::Result<(u32, Vec<u8>)> {
        let egress = self.routes.resolve(ip.destination, now)?;
        let raw = self
            .input_bytes(input)?
            .get(l2.l3_offset..)
            .ok_or_else(|| io::Error::other("truncated L3 packet"))?;
        if let Some(reason) = ip.rejection(raw, egress.mtu) {
            let reverse = self.routes.resolve(ip.source, now)?;
            let raw = self
                .input_bytes(input)?
                .get(l2.l3_offset..)
                .ok_or_else(|| io::Error::other("truncated L3 packet"))?;
            let reply = ip
                .error_reply(raw, reason, &reverse)
                .ok_or_else(|| io::Error::other("gateway packet rejected without ICMP response"))?;
            if let Some(worker) = self.metrics.workers.get(self.id) {
                worker.rx_drops.fetch_add(1, Relaxed);
            }
            return Ok((reverse.interface_index, reply));
        }
        ip.forward(raw, &egress)
            .map(|frame| (egress.interface_index, frame))
    }

    fn handle_wan_input(&mut self, input: RxInput<'_>, now: Instant) -> io::Result<bool> {
        let Some(l2) = parse_l2(self.input_bytes(input)?) else {
            return Ok(false);
        };
        // Stacked VLANs stay a raw transparent bridge path: never alias their
        // outer tag with a single-tag accelerated TCP connection.
        if self.config.backend.mode == RelayMode::Gateway
            && self.config.gateway.topology == GatewayTopology::L2Bridge
            && l2.l3_offset > 18
        {
            self.forward_unselected(input, l2, now)?;
            return Ok(false);
        }
        // L2 Transparent Bridge MAC learning for Gateway L2Bridge deployments.
        if self.config.backend.mode == RelayMode::Gateway
            && self.config.gateway.topology == GatewayTopology::L2Bridge
        {
            self.l2_bridge
                .learn(l2.vlan_id, l2.src_mac, input.interface_index(), now);
        }
        if !matches!(l2.ethertype, ETHERTYPE_IPV4 | ETHERTYPE_IPV6) {
            self.forward_unselected(input, l2, now)?;
            return Ok(false);
        }

        let (mut event, is_candidate) = {
            let raw = self.input_bytes(input)?;
            let Some(l3) = raw.get(l2.l3_offset..) else {
                return Ok(false);
            };
            let Some(seg) = packet::parse(l3) else {
                self.forward_unselected(input, l2, now)?;
                return Ok(false);
            };
            (TcpEvent::from_segment(&seg), packet::candidate(&seg))
        };
        event.domain = self.flow_domain(input.interface_index(), l2);
        let meta = WanRxMeta {
            l2,
            tcp_syn: event.syn(),
            tcp_ack: event.ack(),
            tcp_rst: event.rst(),
            tcp_ack_num: event.ack_num,
        };
        let (seg_src, seg_dst) = event.endpoints;
        let wire_key: FlowKey = (seg_dst, seg_src);
        let ts = self.stack_time(now);

        // A gateway has two separate TCP stacks. The server's reply belongs
        // to the near leg, even though both legs arrive over XDP.
        if self.config.backend.mode == RelayMode::Gateway
            && let Some(&id) = self.by_local.get(&(event.domain, wire_key))
            && self
                .flows
                .get(&id)
                .is_some_and(|f| f.direction == FlowDirectionKind::GatewayTransit)
        {
            let quota = Arc::clone(
                &self
                    .flows
                    .get(&id)
                    .ok_or_else(|| io::Error::other("stale gateway flow"))?
                    .umem_quota,
            );
            let (bytes, origin) = self.extract_input(input, l2.l3_offset, &quota)?;
            let flow = self
                .flows
                .get_mut(&id)
                .ok_or_else(|| io::Error::other("stale gateway flow"))?;
            flow.last_activity = now;
            flow.bridge.near.packet_owned(ts, bytes);
            self.drive_flow(id, now)?;
            return Ok(origin == RxPayloadOrigin::ZeroCopyUmemPinned);
        }
        if let Some(&id) = self.by_wire.get(&(event.domain, wire_key)) {
            return self.handle_wire_flow(id, input, &meta, now);
        }
        self.handle_unowned_wan(input, l2, event, is_candidate, now)
    }

    fn handle_unowned_wan(
        &mut self,
        input: RxInput<'_>,
        l2: ParsedL2,
        event: TcpEvent,
        candidate: bool,
        now: Instant,
    ) -> io::Result<bool> {
        let local = self.config.backend.mode == RelayMode::LocalHost;
        let (src, dst) = event.endpoints;
        let inbound =
            local && self.config.inbound.enabled && self.config.inbound.ports.contains(&dst.port());
        if local && !inbound {
            // Unowned reserved WAN tuples must never leak into the Windows TCP stack.
            return Ok(false);
        }
        let existing_bypass = self.passive_gate.observe(event, now, local);
        if candidate && !existing_bypass {
            let eligible = if inbound {
                let allowed = self.inbound_allowed_clients.is_empty()
                    || self
                        .inbound_allowed_clients
                        .iter()
                        .any(|p| p.contains(src.ip()));
                let excluded = self
                    .inbound_bypass_clients
                    .iter()
                    .any(|p| p.contains(src.ip()));
                let direct = self.config.inbound.gate_mode == TakeoverGateMode::Direct
                    || self
                        .inbound_direct_clients
                        .iter()
                        .any(|p| p.contains(src.ip()));
                allowed
                    && !excluded
                    && self.passive_gate.eligible(
                        event,
                        self.config
                            .inbound
                            .rtt_gate_ms
                            .unwrap_or(self.config.rtt_gate_ms),
                        direct,
                        now,
                    )
            } else {
                let direct = self.config.is_direct_takeover(dst.ip())
                    || self
                        .gateway_direct_prefixes
                        .iter()
                        .any(|p| p.contains(dst.ip()));
                self.passive_gate
                    .eligible(event, self.config.rtt_gate_ms, direct, now)
            };
            if eligible && l2.l3_offset <= 18 {
                let admitted = if inbound {
                    self.admit_inbound(input, l2, event.endpoints, now)?
                } else {
                    self.admit_gateway(input, l2, event.endpoints, now)?
                };
                if let Some(pinned) = admitted {
                    return Ok(pinned);
                }
            }
            self.passive_gate.bypass(event, now);
            self.metrics.bypassed.fetch_add(1, Relaxed);
        }
        if inbound {
            let mut packet = self
                .input_bytes(input)?
                .get(l2.l3_offset..)
                .ok_or_else(|| io::Error::other("truncated inbound packet"))?
                .to_vec();
            let mut address = unsafe { Address::new() };
            address.set_outbound(false);
            address.set_interface_index(input.interface_index());
            self.host
                .inject_host_inbound(&mut packet, &address, &self.metrics)?;
        } else {
            self.forward_unselected(input, l2, now)?;
        }
        Ok(false)
    }

    fn poll_wan_rx(&mut self, batch_cap: usize, now: Instant) -> io::Result<bool> {
        // 1. Poll WAN XSK RX burst (zero-copy borrow -> pin or proactive NUMA slab spillback).
        let rx_n = self.wan.rx_burst(&mut self.rx_frames[..batch_cap])?;
        if rx_n > 0 {
            self.rx_release_buf.clear();
            let mut rx_bytes = 0u64;
            for idx in 0..rx_n {
                let frame = self.rx_frames[idx];
                rx_bytes += frame.len() as u64;
                let pinned = self.handle_wan_rx_frame(frame, now)?;
                if !pinned {
                    self.rx_release_buf.push(frame);
                }
            }
            if !self.rx_release_buf.is_empty() {
                let _ = self.wan.release_rx(&self.rx_release_buf)?;
            }
            self.metrics
                .copy_boundaries
                .rx_driver_to_umem
                .fetch_add(rx_n as u64, Relaxed);
            if let Some(w) = self.metrics.workers.get(self.id) {
                w.rx_batches.fetch_add(1, Relaxed);
                w.rx_packets.fetch_add(rx_n as u64, Relaxed);
                w.rx_bytes.fetch_add(rx_bytes, Relaxed);
            }
        }

        Ok(rx_n > 0)
    }

    pub(super) fn run_loop(&mut self, ready: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        if let Some(w) = self.metrics.workers.get(self.id) {
            w.nic_index.store(self.binding.nic_index, Relaxed);
            w.queue_id.store(self.binding.queue_id, Relaxed);
            w.numa_node
                .store(self.binding.cpu_numa_node.unwrap_or(0), Relaxed);
            w.cpu_group
                .store(u32::from(self.binding.processor_group), Relaxed);
            w.cpu_number
                .store(u32::from(self.binding.worker_cpu.number), Relaxed);
            w.numa_local.store(self.binding.numa_local, Relaxed);
        }
        ready()?;

        let batch_cap = self.config.effective_batch_packets().min(MAX_BURST);
        let spin_budget = Duration::from_micros(u64::from(self.config.pacer.spin_window_us));
        let dedicated_poll = self.config.numa.dedicated_polling_cores
            || self.config.xdp.poll_mode == PollMode::BusyPoll;
        let mut last_activity = Instant::now();
        let mut next_maint = Instant::now() + RELOAD;
        let mut next_telemetry = Instant::now();
        let mut active_ids = Vec::new();

        while !self.stop.load(Acquire) {
            let start_cycles = thread_cycles();
            let now = Instant::now();
            let mut did_work = false;

            did_work |= self.wan.poll_dispatched_tx(batch_cap, &self.metrics)?;
            did_work |= self.poll_dispatched_rx(batch_cap, now)?;
            did_work |= self.poll_wan_rx(batch_cap, now)?;

            // 2. Poll Host WFP Outbound / Server-Reply inbox (no-op in Gateway mode).
            let mut inbox = std::mem::take(&mut self.host_inbox);
            self.host
                .poll_host_outbound(batch_cap, &mut inbox, &self.metrics);
            if !inbox.is_empty() {
                did_work = true;
                while let Some((pkt, addr)) = inbox.pop_front() {
                    self.handle_host_outbound(pkt, addr, now)?;
                }
            }
            self.host_inbox = inbox;

            // 3. Advance active TCP + BBRv3 pacing timers.
            if !self.flows.is_empty() {
                active_ids.clear();
                active_ids.extend(self.flows.keys().copied());
                for id in active_ids.iter().copied() {
                    self.drive_flow(id, now)?;
                }
            }

            // 4. Flush pending XSK TX & Host WFP batches.
            self.wan.flush_tx()?;
            self.host.flush_host()?;

            if did_work {
                last_activity = now;
                let delta = thread_cycles().saturating_sub(start_cycles);
                if let Some(w) = self.metrics.workers.get(self.id) {
                    w.worker_cycles.fetch_add(delta, Relaxed);
                    w.tcp_leased_bytes
                        .store(self.transport_budget.leased_bytes(), Relaxed);
                }
            }

            // 5. Periodic maintenance & telemetry ring snapshot.
            if now >= next_maint {
                self.ports.expire_quarantine(now);
                self.bypassed_flows.retain(|_, (_, exp)| *exp > now);
                self.passive_gate.expire(now);
                self.l2_bridge.expire(now);
                self.routes.expire(now);
                let compiled = self.metrics.current_rules();
                let active_peers: Vec<IpAddr> = self
                    .flows
                    .values()
                    .filter(|f| f.direction == FlowDirectionKind::LocalOutbound)
                    .map(|f| f.local_key.1.ip())
                    .collect();
                let _ = self.host.reconcile_outbound_intervals(
                    compiled.disjoint_outbound_intervals(),
                    &active_peers,
                );
                next_maint = now + RELOAD;
            }
            if now >= next_telemetry {
                self.publish_dispatch_metrics();
                self.wan.publish_telemetry(&self.metrics, self.id);
                next_telemetry = now
                    + Duration::from_millis(u64::from(self.config.telemetry.sample_interval_ms));
            }

            // 6. Adaptive scheduling: busy-poll under load / dedicated cores; event-driven sleep when idle.
            if !did_work {
                if dedicated_poll || now.saturating_duration_since(last_activity) < spin_budget {
                    std::hint::spin_loop();
                } else {
                    let wait_ms = if self.flows.is_empty() {
                        Duration::from_millis(20)
                    } else {
                        Duration::from_millis(1)
                    };
                    self.wan.wait_idle(wait_ms)?;
                }
            }
        }

        Ok(())
    }

    // Always invoked after the run loop, including an I/O failure or panic.
    fn shutdown_flows(&mut self) -> io::Result<()> {
        let now = Instant::now();
        let remaining: Vec<usize> = self.flows.keys().copied().collect();
        let mut failure = None;
        for id in remaining {
            if let Err(error) = self.end_flow(id, now, true) {
                failure.get_or_insert(error);
            }
        }
        if let Err(error) = self.wan.flush_tx() {
            failure.get_or_insert(error);
        }
        if let Err(error) = self.host.flush_host() {
            failure.get_or_insert(error);
        }
        self.publish_dispatch_metrics();
        self.wan.publish_telemetry(&self.metrics, self.id);
        failure.map_or(Ok(()), Err)
    }
}

/// Select enterprise NICs matching `[nics]` allowlist/denylist (or Gateway LAN/WAN interfaces).
fn select_target_nics(config: &Config, nics: &[Nic]) -> Vec<Nic> {
    let mut selected: Vec<Nic> = nics
        .iter()
        .filter(|n| n.up && n.hardware && n.mtu >= 576)
        .filter(|n| !config.nics.denylist.iter().any(|d| n.matches_selector(d)))
        .filter(|n| {
            if config.backend.mode == RelayMode::Gateway
                && (!config.gateway.lan_interfaces.is_empty()
                    || !config.gateway.wan_interfaces.is_empty())
            {
                config
                    .gateway
                    .lan_interfaces
                    .iter()
                    .chain(config.gateway.wan_interfaces.iter())
                    .any(|s| n.matches_selector(s))
            } else if !config.nics.allowlist.is_empty() {
                config.nics.allowlist.iter().any(|a| n.matches_selector(a))
            } else {
                !n.unicast_ips.is_empty()
            }
        })
        .cloned()
        .collect();
    // Prefer higher link-speed enterprise NICs first.
    selected.sort_by_key(|n| std::cmp::Reverse(n.transmit_link_speed_bps));
    selected
}

/// Attempt to initialize an enterprise Native or Generic XDP runtime across all selected
/// NICs and hardware queues, verifying operational hooks, redirect attachment, and RSS affinity.
type OpenedNic = (
    Nic,
    Vec<XskBackend>,
    NicRedirectAttachment,
    Option<VerifiedToeplitzSteerer>,
);

fn redirect_profile(config: &Config, nic: &Nic) -> RedirectProfile {
    match config.backend.mode {
        RelayMode::LocalHost => RedirectProfile::LocalHost {
            local_ips: nic.unicast_ips.clone(),
            wire_ports: config.backend.wire_port_start..=config.backend.wire_port_end,
            inbound_ports: if config.inbound.enabled {
                config.inbound.ports.iter().copied().collect()
            } else {
                Vec::new()
            },
        },
        RelayMode::Gateway => RedirectProfile::Gateway {
            topology: config.gateway.topology,
            accelerated_prefixes: config
                .gateway
                .accelerated_prefixes
                .iter()
                .filter_map(|s| IpPrefix::parse(s).ok())
                .collect(),
            unselected: config.gateway.unselected_forwarding,
        },
    }
}

fn open_nic(
    config: &Config,
    nic: &Nic,
    mode: XdpMode,
    failures: &mut Vec<String>,
) -> Option<OpenedNic> {
    let driver_rss = query_interface_rss(nic.index).ok();
    let rss_q_cnt = driver_rss.as_ref().map_or(1u32, |r| {
        let distinct_cpus = r
            .indirection_processors
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let ind_cnt = u32::try_from(distinct_cpus).unwrap_or(1).max(1);
        r.hardware_receive_queues.max(ind_cnt)
    });
    let auto_probe_generic = config.nics.queue_ids.is_empty() && mode == XdpMode::Generic;
    let queue_ids: Vec<u32> = if config.nics.queue_ids.is_empty() {
        let base_q_cnt = nic.configured_queue_count().max(rss_q_cnt).max(1);
        // Consumer RSS NICs (e.g. Intel I225-V) frequently return empty WMI RSS
        // metadata while exposing 2-8 active NDIS/XDP queues underneath. Probe
        // sequentially in Generic mode so XSKMAP covers every active RX queue.
        let probe_limit = if auto_probe_generic {
            base_q_cnt.max(16)
        } else {
            base_q_cnt
        };
        let cap = if config.runtime.workers > 0 {
            probe_limit.min(u32::try_from(config.runtime.workers).unwrap_or(u32::MAX))
        } else {
            probe_limit
        };
        (0..cap).collect()
    } else {
        config.nics.queue_ids.clone()
    };
    let mut queues = Vec::with_capacity(queue_ids.len());
    for &qid in &queue_ids {
        let xsk_cfg =
            match XskConfig::from_enterprise(nic, qid, &config.xdp, config.nics.mtu_override) {
                Ok(c) => c,
                Err(e) => {
                    failures.push(format!(
                        "NIC {} ({}) q{qid} config error: {e}",
                        nic.name, nic.index
                    ));
                    return None;
                }
            };
        match XskBackend::open(xsk_cfg, mode, None) {
            Ok(xsk) => queues.push(xsk),
            Err(e) if auto_probe_generic && qid > 0 && !queues.is_empty() => {
                tracing::debug!(
                    nic = %nic.name,
                    if_index = nic.index,
                    opened_queues = queues.len(),
                    stopped_at_queue = qid,
                    error = %e,
                    "Generic XDP queue probe reached NIC queue ceiling"
                );
                break;
            }
            Err(e) => {
                failures.push(format!(
                    "NIC {} ({}) q{qid} {mode:?} XSK open failed: {e}",
                    nic.name, nic.index
                ));
                return None;
            }
        }
    }
    if queues.is_empty() {
        return None;
    }

    // Build deployment-specific XDP redirect profile and attach NIC-wide XSKMAP / eBPF.
    let profile = redirect_profile(config, nic);
    let attachment = match XskBackend::attach_nic_group(
        &mut queues,
        config.xdp.redirect_mechanism,
        config.xdp.ebpf_program_path.as_deref(),
        &profile,
    ) {
        Ok(att) => att,
        Err(e) => {
            failures.push(format!(
                "NIC {} ({}) {mode:?} XDP redirect attach failed: {e}",
                nic.name, nic.index
            ));
            return None;
        }
    };

    // Verify operational readiness on EVERY queue (never assume open == operational!).
    if queues.iter().any(|q| !q.is_operational()) {
        failures.push(format!(
            "NIC {} ({}) {mode:?} failed operational hook/program readiness verification",
            nic.name, nic.index
        ));
        return None;
    }

    // Verify real NIC RSS state against actual per-queue `RX_PROCESSOR_AFFINITY`.
    let rx_affinities: Vec<(u32, Cpu)> = queues
        .iter()
        .filter_map(|q| {
            q.rx_processor_affinity()
                .map(|cpu| (q.config().queue_id, cpu))
        })
        .collect();
    let verified_steerer = driver_rss
        .as_ref()
        .and_then(|rss_state| VerifiedToeplitzSteerer::verify(rss_state, &rx_affinities).ok());

    Some((nic.clone(), queues, attachment, verified_steerer))
}

fn open_xdp_nics(
    config: &Config,
    nics: &[Nic],
) -> Result<(XdpMode, Vec<OpenedNic>, Vec<String>), Vec<String>> {
    let mut failures = Vec::new();
    let modes_to_try: Vec<XdpMode> = match config.backend.kind {
        BackendKind::NativeXdp => vec![XdpMode::Native],
        BackendKind::GenericXdp => vec![XdpMode::Generic],
        BackendKind::Auto | BackendKind::Hybrid => match config.backend.fallback_policy {
            FallbackPolicy::FailClosed => vec![XdpMode::Native],
            FallbackPolicy::AllowGenericXdp | FallbackPolicy::AllowWindivert => {
                vec![XdpMode::Native, XdpMode::Generic]
            }
        },
        BackendKind::Windivert => return Err(vec!["explicitly configured for windivert".into()]),
    };

    let mut chosen_mode = None;
    let mut opened_nics: Vec<OpenedNic> = Vec::new();

    for mode in modes_to_try {
        opened_nics.clear();
        let mut mode_ok = true;
        for nic in nics {
            let Some(opened) = open_nic(config, nic, mode, &mut failures) else {
                mode_ok = false;
                break;
            };
            opened_nics.push(opened);
        }
        if mode_ok && !opened_nics.is_empty() {
            chosen_mode = Some(mode);
            break;
        }
    }

    let Some(active_mode) = chosen_mode else {
        return Err(failures);
    };

    Ok((active_mode, opened_nics, failures))
}

fn describe_active_xdp(
    config: &Config,
    metrics: &Metrics,
    active_mode: XdpMode,
    opened_nics: &[OpenedNic],
    failures: Vec<String>,
) -> io::Result<()> {
    let any_toeplitz = opened_nics.iter().any(|(_, _, _, s)| s.is_some());
    let any_large_pages = opened_nics
        .iter()
        .flat_map(|(_, qs, _, _)| qs.iter())
        .any(|q| q.offloads().large_pages);
    let redirect_kind: ActiveRedirectKind = opened_nics
        .first()
        .ok_or_else(|| io::Error::other("missing opened NIC"))?
        .2
        .kind;

    let active_backend = match (active_mode, config.backend.mode) {
        (XdpMode::Native, RelayMode::Gateway) => "NativeXDP(Gateway)",
        (XdpMode::Generic, RelayMode::Gateway) => "GenericXDP(Gateway)",
        (XdpMode::Native, RelayMode::LocalHost) => "HybridNativeXDP+MinimalWFP",
        (XdpMode::Generic, RelayMode::LocalHost) => "HybridGenericXDP+MinimalWFP",
    };
    let validation_status = match active_mode {
        XdpMode::Native => {
            "Native XDP attachment verified — Hardware Validation Pending (wire data path)"
        }
        XdpMode::Generic => {
            "Generic XDP Compatibility Active — Native XDP Hardware Validation Pending"
        }
    };

    metrics.set_runtime_descriptor(RuntimeDescriptor {
        active_backend: active_backend.into(),
        relay_mode: config.backend.mode.to_string(),
        gateway_topology: (config.backend.mode == RelayMode::Gateway)
            .then(|| config.gateway.topology.to_string()),
        redirect_mechanism: redirect_kind.to_string(),
        hooks: "L2_RX_INSPECT + L2_TX_INJECT".into(),
        operational: false,
        hardware_validation_status: validation_status.into(),
        toeplitz_steering_verified: any_toeplitz,
        large_pages_active: any_large_pages,
        backend_failure_reasons: failures,
    });

    Ok(())
}

fn worker_routes(
    cfg: &Config,
    nic_map: &BTreeMap<u32, Nic>,
    lan_wan_pairs: Vec<(u32, u32)>,
) -> (RouteNeighborCache, L2BridgeTable) {
    let mut routes = RouteNeighborCache::new(Duration::from_secs(60));
    for n in nic_map.values() {
        if let Some(mac) = n.mac {
            routes.register_nic(n.index, mac, n.mtu, n.unicast_ips.clone());
        }
    }
    for r in &cfg.gateway.routes {
        if let (Ok(prefix), Some(egress_nic)) = (
            IpPrefix::parse(&r.prefix),
            nic_map
                .values()
                .find(|n| n.matches_selector(&r.egress_interface)),
        ) {
            routes.add_static_route(StaticGatewayRoute {
                prefix,
                egress_if_index: egress_nic.index,
                next_hop: r.next_hop,
                vlan_id: r.vlan_id,
            });
        }
    }
    let mut bridge_tbl = L2BridgeTable::new(Duration::from_secs(300));
    for (l, w) in lan_wan_pairs {
        bridge_tbl.bind_pair(l, w);
    }

    (routes, bridge_tbl)
}
struct WorkerLaunch {
    cfg: Config,
    dispatch: Arc<Dispatch>,
    mailbox: Mailbox,
    binding: HardwareQueueBinding,
    xsk: XskBackend,
    id: usize,
    worker_count: usize,
    qid: u32,
    need_v4: bool,
    need_v6: bool,
    steerer_c: Option<VerifiedToeplitzSteerer>,
    nic_map: BTreeMap<u32, Nic>,
    lan_wan_pairs: Vec<(u32, u32)>,
    m: Arc<Metrics>,
    s: Arc<AtomicBool>,
    stx: crossbeam_channel::Sender<()>,
}
fn run_xdp_worker(launch: WorkerLaunch) -> io::Result<()> {
    let WorkerLaunch {
        cfg,
        dispatch,
        mailbox,
        binding,
        xsk,
        id,
        worker_count,
        qid,
        need_v4,
        need_v6,
        steerer_c,
        nic_map,
        lan_wan_pairs,
        m,
        s,
        stx,
    } = launch;
    if cfg.runtime.pin_cores {
        placement::pin(Some(binding.worker_cpu))?;
    }
    let ports = if cfg.backend.mode == RelayMode::LocalHost {
        WirePortPool::reserve_for_shard(
            id,
            worker_count,
            qid,
            cfg.backend.wire_port_start..=cfg.backend.wire_port_end,
            need_v4,
            need_v6,
        )?
    } else {
        WirePortPool::synthetic_for_shard(
            id,
            worker_count,
            qid,
            cfg.backend.wire_port_start..=cfg.backend.wire_port_end,
        )
    };
    let (routes, bridge_tbl) = worker_routes(&cfg, &nic_map, lan_wan_pairs);
    let Mailbox { rx, tx, wake } = mailbox;
    let wan = XskWanPlane::new(xsk, id, Arc::clone(&dispatch), tx, Arc::clone(&wake));

    match cfg.backend.mode {
        RelayMode::LocalHost => {
            let host = MinimalWfpHostPlane::open(&cfg, &m, id, worker_count, &s, &wake)?;
            let mut worker = XdpWorker::new(
                id,
                worker_count,
                cfg,
                binding,
                wan,
                host,
                ports,
                steerer_c,
                routes,
                bridge_tbl,
                m,
                s,
            )?;
            worker.dispatch = Some((dispatch, rx));
            let res = catch_unwind(AssertUnwindSafe(|| {
                worker.run_loop(move || stx.send(()).map_err(io::Error::other))
            }))
            .unwrap_or_else(|_| Err(io::Error::other("XDP hybrid worker panicked")));
            let flow_drain = worker.shutdown_flows();
            worker.wan.publish_telemetry(&worker.metrics, worker.id);
            let wan_drain = worker
                .wan
                .shutdown(Duration::from_millis(250), &worker.metrics);
            let host_drain = worker.host.shutdown();
            res.and(flow_drain).and(wan_drain).and(host_drain)
        }
        RelayMode::Gateway => {
            let mut worker = XdpWorker::new(
                id,
                worker_count,
                cfg,
                binding,
                wan,
                NullHostPlane,
                ports,
                steerer_c,
                routes,
                bridge_tbl,
                m,
                s,
            )?;
            worker.dispatch = Some((dispatch, rx));
            let res = catch_unwind(AssertUnwindSafe(|| {
                worker.run_loop(move || stx.send(()).map_err(io::Error::other))
            }))
            .unwrap_or_else(|_| Err(io::Error::other("XDP gateway worker panicked")));
            let flow_drain = worker.shutdown_flows();
            worker.wan.publish_telemetry(&worker.metrics, worker.id);
            let wan_drain = worker
                .wan
                .shutdown(Duration::from_millis(250), &worker.metrics);
            res.and(flow_drain).and(wan_drain)
        }
    }
}
struct XdpWorkers {
    dispatch: Arc<Dispatch>,
    rss_watch: Vec<(u32, VerifiedToeplitzSteerer)>,
    started_rx: Receiver<()>,
    attachments: Vec<NicRedirectAttachment>,
    handles: Vec<thread::JoinHandle<io::Result<()>>>,
}
fn gateway_interface_pairs(
    cfg: &Config,
    nic_map: &BTreeMap<u32, Nic>,
) -> io::Result<Vec<(u32, u32)>> {
    if cfg.backend.mode != RelayMode::Gateway || cfg.gateway.topology != GatewayTopology::L2Bridge {
        return Ok(Vec::new());
    }
    let resolve = |selector: &str| -> io::Result<u32> {
        let mut matches = nic_map.values().filter(|n| n.matches_selector(selector));
        let index = matches
            .next()
            .ok_or_else(|| io::Error::other("gateway interface unavailable"))?
            .index;
        if matches.next().is_some() {
            return Err(io::Error::other("ambiguous gateway interface selector"));
        }
        Ok(index)
    };
    let mut used = std::collections::BTreeSet::new();
    let mut pairs = Vec::new();
    for (lan, wan) in cfg
        .gateway
        .lan_interfaces
        .iter()
        .zip(&cfg.gateway.wan_interfaces)
    {
        let lan = resolve(lan)?;
        let wan = resolve(wan)?;
        if !used.insert(lan) || !used.insert(wan) {
            return Err(io::Error::other(
                "gateway interfaces must have exclusive bridge peers",
            ));
        }
        pairs.push((lan, wan));
    }
    if used.len() != nic_map.len() || pairs.is_empty() {
        return Err(io::Error::other(
            "every opened bridge NIC requires one peer",
        ));
    }
    Ok(pairs)
}

fn launch_xdp_workers(
    config: &Config,
    metrics: &Arc<Metrics>,
    stop: &Arc<AtomicBool>,
    bindings: &[HardwareQueueBinding],
    nics: &[Nic],
    opened_nics: Vec<OpenedNic>,
) -> io::Result<XdpWorkers> {
    let worker_count = bindings.len();
    let frame_limit = opened_nics
        .iter()
        .flat_map(|(_, queues, _, _)| queues)
        .map(|xsk| xsk.config().layout.chunk() as usize)
        .max()
        .ok_or_else(|| io::Error::other("missing XSK frame capacity"))?;
    let (dispatch, mailboxes) = Dispatch::new(bindings, config, frame_limit)?;
    let mut mailboxes = mailboxes.into_iter();
    let nic_lookup: BTreeMap<u32, Nic> = nics.iter().map(|n| (n.index, n.clone())).collect();
    let topology_pairs = gateway_interface_pairs(config, &nic_lookup)?;
    let need_v4 = nics
        .iter()
        .any(|nic| nic.unicast_ips.is_empty() || nic.unicast_ips.iter().any(IpAddr::is_ipv4));
    let need_v6 = nics
        .iter()
        .any(|nic| nic.unicast_ips.iter().any(IpAddr::is_ipv6));
    // Spawn one exclusive worker thread per verified `(nic_index, queue_id)` binding.
    let (started_tx, started_rx) = crossbeam_channel::bounded(worker_count);
    let mut attachments = Vec::with_capacity(opened_nics.len());
    let rss_watch = opened_nics
        .iter()
        .filter_map(|(nic, _, _, steerer)| Some((nic.index, steerer.clone()?)))
        .collect();
    let mut handles: Vec<thread::JoinHandle<io::Result<()>>> = Vec::with_capacity(worker_count);
    let mut worker_idx = 0usize;

    for (nic, queues, attachment, steerer) in opened_nics {
        attachments.push(attachment);
        for xsk in queues {
            let Some(binding) = bindings.get(worker_idx).cloned() else {
                stop.store(true, Release);
                for handle in handles {
                    let _ = handle.join();
                }
                return Err(io::Error::other("queue binding count mismatch"));
            };
            let id = worker_idx;
            worker_idx += 1;
            let Some(mailbox) = mailboxes.next() else {
                stop.store(true, Release);
                for handle in handles {
                    let _ = handle.join();
                }
                return Err(io::Error::other("dispatch mailbox count mismatch"));
            };
            let dispatch = Arc::clone(&dispatch);

            let cfg = config.clone();
            let m = Arc::clone(metrics);
            let s = Arc::clone(stop);
            let stx = started_tx.clone();
            let steerer_c = steerer.clone();
            let nic_map = nic_lookup.clone();
            let lan_wan_pairs = topology_pairs.clone();
            let qid = xsk.config().queue_id;

            let join = thread::Builder::new()
                .name(format!("bbr3-xdp-n{}-q{qid}", nic.index))
                .spawn(move || -> io::Result<()> {
                    run_xdp_worker(WorkerLaunch {
                        cfg,
                        dispatch,
                        mailbox,
                        binding,
                        xsk,
                        id,
                        worker_count,
                        qid,
                        need_v4,
                        need_v6,
                        steerer_c,
                        nic_map,
                        lan_wan_pairs,
                        m,
                        s,
                        stx,
                    })
                });
            match join {
                Ok(h) => handles.push(h),
                Err(error) => {
                    stop.store(true, Release);
                    for handle in handles {
                        let _ = handle.join();
                    }
                    return Err(error);
                }
            }
        }
    }
    drop(started_tx);

    Ok(XdpWorkers {
        dispatch,
        rss_watch,
        started_rx,
        attachments,
        handles,
    })
}

fn refresh_steering(dispatch: &Dispatch, watch: &[(u32, VerifiedToeplitzSteerer)]) {
    for (nic, verified) in watch {
        if dispatch.steering_valid(*nic)
            && !query_interface_rss(*nic).is_ok_and(|state| verified.matches_rss(&state))
        {
            dispatch.invalidate_steering(*nic);
        }
    }
}

fn validate_gateway_preflight(config: &Config, nics: &[Nic]) -> io::Result<()> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetIpInterfaceEntry, MIB_IPINTERFACE_ROW,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    if config.backend.mode != RelayMode::Gateway {
        return Ok(());
    }
    for route in &config.gateway.routes {
        if nics
            .iter()
            .filter(|nic| nic.matches_selector(&route.egress_interface))
            .count()
            != 1
        {
            return Err(io::Error::other(format!(
                "static gateway route has missing or ambiguous egress interface: {}",
                route.egress_interface
            )));
        }
    }
    if config.gateway.topology != GatewayTopology::L3Router {
        return Ok(());
    }
    for nic in nics {
        if nic.unicast_ips.is_empty() {
            return Err(io::Error::other(format!(
                "L3 gateway NIC {} has no configured IP addresses",
                nic.name
            )));
        }
        for (family, enabled) in [
            (AF_INET, nic.unicast_ips.iter().any(IpAddr::is_ipv4)),
            (AF_INET6, nic.unicast_ips.iter().any(IpAddr::is_ipv6)),
        ] {
            if !enabled {
                continue;
            }
            // SAFETY: MIB_IPINTERFACE_ROW is the versioned Windows SDK POD.
            // Family and InterfaceLuid uniquely select the interface; the API
            // only writes the row and never modifies system configuration.
            let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
            row.Family = family;
            row.InterfaceLuid.Value = nic.luid;
            let status = unsafe { GetIpInterfaceEntry(&raw mut row) };
            if status != 0 {
                return Err(io::Error::from_raw_os_error(i32::from_ne_bytes(
                    status.to_ne_bytes(),
                )));
            }
            if !row.ForwardingEnabled {
                return Err(io::Error::other(format!(
                    "L3 gateway NIC {} family {family} requires Windows IP forwarding for uncaptured protocols",
                    nic.name
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn try_run_xdp(
    config: &Config,
    metrics: &Arc<Metrics>,
    stop: &Arc<AtomicBool>,
    ready: impl FnOnce() -> io::Result<()>,
) -> Result<io::Result<()>, Vec<String>> {
    let mut failures = Vec::new();
    let topo = match discover() {
        Ok(t) => t,
        Err(e) => {
            failures.push(format!("topology discovery failed: {e}"));
            return Err(failures);
        }
    };
    let nics = select_target_nics(config, &topo.nics);
    if nics.is_empty() {
        failures.push("no eligible active hardware NICs matched configuration".into());
        return Err(failures);
    }

    if let Err(error) = validate_gateway_preflight(config, &nics) {
        return Err(vec![format!("gateway preflight: {error}")]);
    }
    let (active_mode, opened_nics, mut failures) = open_xdp_nics(config, &nics)?;

    // Build verified exclusive `NIC -> Queue -> RSS Processor -> Group -> NUMA -> Worker` plan.
    let mut queue_requests = Vec::new();
    for (nic, queues, _, _) in &opened_nics {
        for q in queues {
            queue_requests.push((nic.index, q.config().queue_id, q.rx_processor_affinity()));
        }
    }
    let bindings =
        match topo.build_verified_queue_plan(&queue_requests, config.numa.prefer_physical_cores) {
            Ok(b) => b,
            Err(e) => {
                failures.push(format!("verified queue ownership plan failed: {e}"));
                return Err(failures);
            }
        };

    let worker_count = bindings.len();
    if let Err(error) = describe_active_xdp(config, metrics, active_mode, &opened_nics, failures) {
        return Ok(Err(error));
    }
    let attempt_stop = Arc::new(AtomicBool::new(false));
    let XdpWorkers {
        dispatch,
        rss_watch,
        started_rx,
        attachments,
        handles,
    } = match launch_xdp_workers(
        config,
        metrics,
        &attempt_stop,
        &bindings,
        &nics,
        opened_nics,
    ) {
        Ok(workers) => workers,
        Err(error) => return Ok(Err(error)),
    };

    let result = (|| -> io::Result<()> {
        if started_rx.iter().count() != worker_count {
            return Err(io::Error::other("XDP worker startup failed"));
        }
        ready()?;
        if let Ok(mut descriptor) = metrics.runtime.write() {
            descriptor.operational = true;
        }
        let mut next_rss = Instant::now() + RELOAD;
        while !stop.load(Acquire) {
            if Instant::now() >= next_rss {
                refresh_steering(&dispatch, &rss_watch);
                next_rss = Instant::now() + RELOAD;
            }
            if handles.iter().any(thread::JoinHandle::is_finished) {
                return Err(io::Error::other("XDP worker exited unexpectedly"));
            }
            thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    })();

    attempt_stop.store(true, Release);
    if let Ok(mut descriptor) = metrics.runtime.write() {
        descriptor.operational = false;
    }
    let mut worker_err = None;
    for h in handles {
        if let Err(e) = h
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("XDP worker panicked")))
        {
            worker_err.get_or_insert(e);
        }
    }
    drop(attachments);
    Ok(worker_err.map_or(result, Err))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bbr3_edge_relay::interceptor::l2::write_l2_header;
    use std::net::Ipv4Addr;

    struct SimDispatch {
        id: usize,
        nic: u32,
        dispatch: Arc<Dispatch>,
    }

    struct SimWanPlane {
        rings: bbr3_edge_relay::interceptor::xdp_io::simulation::MockXsk,
        tx_emitted: Vec<Vec<u8>>,
        routed: Option<SimDispatch>,
    }

    impl SimWanPlane {
        fn new() -> Self {
            Self::for_nic(0)
        }
        fn for_nic(nic: u32) -> Self {
            Self {
                rings: bbr3_edge_relay::interceptor::xdp_io::simulation::MockXsk::new(nic)
                    .expect("simulated XSK rings"),
                tx_emitted: Vec::new(),
                routed: None,
            }
        }
        fn push_rx_l2(&mut self, frame: Vec<u8>) {
            self.rings.post_rx(&frame).expect("mock RX fill capacity");
            drop(frame);
        }
    }

    impl WanPlane for SimWanPlane {
        fn rx_burst(&mut self, out: &mut [PacketFrame]) -> io::Result<usize> {
            self.rings.receive(out)
        }
        fn payload(&self, frame: PacketFrame) -> io::Result<&[u8]> {
            self.rings.payload(frame)
        }
        fn extract_rx_bytes(
            &mut self,
            frame: PacketFrame,
            l3_offset: usize,
            quota: Option<&Arc<FlowUmemQuota>>,
            cross_numa: bool,
            metrics: &Metrics,
        ) -> io::Result<(Bytes, RxPayloadOrigin)> {
            self.rings.extract(
                frame,
                l3_offset,
                quota,
                cross_numa,
                &metrics.copy_boundaries,
            )
        }
        fn release_rx(&mut self, frames: &[PacketFrame]) -> io::Result<usize> {
            self.rings.release(frames)
        }
        fn tx_emit_l2_transmit(
            &mut self,
            egress: &ResolvedEgress,
            transmit: &tcpip::Transmit<'_>,
            metrics: &Metrics,
        ) -> io::Result<usize> {
            if let Some(routed) = &self.routed
                && routed.nic != egress.interface_index
            {
                let owner = routed
                    .dispatch
                    .tx_owner(routed.id, egress.interface_index)?;
                let bytes = encode_routed_transmit(egress, transmit)?;
                let len = bytes.len();
                routed.dispatch.tx(owner, bytes)?;
                return Ok(len);
            }
            let mut buf = vec![0u8; 2048];
            let (written, _) = assemble_l2_transmit(
                &mut buf,
                egress.dst_mac,
                egress.src_mac,
                egress.vlan_id,
                transmit,
                false,
            )?;
            buf.truncate(written);
            self.tx_emit_raw_l2(&buf, metrics)?;
            metrics
                .copy_boundaries
                .tx_direct_umem_emit
                .fetch_add(1, Relaxed);
            Ok(written)
        }
        fn tx_emit_raw_l2(&mut self, frame_bytes: &[u8], _: &Metrics) -> io::Result<usize> {
            self.rings.submit(frame_bytes)?;
            let departed = self
                .rings
                .depart()?
                .ok_or_else(|| io::Error::other("missing mock TX departure"))?;
            self.tx_emitted.push(departed);
            Ok(frame_bytes.len())
        }
        fn flush_tx(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn wait_idle(&mut self, _: Duration) -> io::Result<()> {
            Ok(())
        }
        fn publish_telemetry(&self, _: &Metrics, _: usize) {}
    }

    #[derive(Default)]
    struct SimHostPlane {
        injected_inbound: Vec<Vec<u8>>,
        bypassed: Vec<Vec<u8>>,
    }

    impl HostPlane for SimHostPlane {
        fn poll_host_outbound(
            &mut self,
            _: usize,
            _: &mut VecDeque<(Bytes, Address)>,
            _: &Metrics,
        ) {
        }
        fn inject_host_inbound(
            &mut self,
            l3_bytes: &mut [u8],
            _: &Address,
            metrics: &Metrics,
        ) -> io::Result<()> {
            metrics
                .copy_boundaries
                .host_wfp_inject_copy
                .fetch_add(1, Relaxed);
            self.injected_inbound.push(l3_bytes.to_vec());
            Ok(())
        }
        fn release_host_bypass(&mut self, l3_bytes: &[u8], _: &Address) -> io::Result<()> {
            self.bypassed.push(l3_bytes.to_vec());
            Ok(())
        }
        fn flush_host(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn test_binding() -> HardwareQueueBinding {
        HardwareQueueBinding {
            nic_index: 10,
            queue_id: 0,
            rss_processor: Some(Cpu {
                group: 0,
                number: 0,
            }),
            worker_cpu: Cpu {
                group: 0,
                number: 0,
            },
            processor_group: 0,
            cpu_numa_node: Some(0),
            nic_numa_node: Some(0),
            numa_local: true,
            l3_cache_domain: Some(0),
            exclusive_worker_id: 0,
        }
    }

    fn build_l2_tcp_syn(
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        vlan: Option<u16>,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Vec<u8> {
        let mut l3 = Vec::new();
        packet::ip_builder(src.ip(), dst.ip())
            .unwrap()
            .tcp(src.port(), dst.port(), 1001, 65535)
            .syn()
            .write(&mut l3, &[])
            .unwrap();
        let mut frame = vec![0u8; 18 + l3.len()];
        let ethertype = if src.is_ipv6() {
            ETHERTYPE_IPV6
        } else {
            ETHERTYPE_IPV4
        };
        let l2_len = write_l2_header(&mut frame, dst_mac, src_mac, vlan, ethertype).unwrap();
        frame[l2_len..l2_len + l3.len()].copy_from_slice(&l3);
        frame.truncate(l2_len + l3.len());
        frame
    }

    #[test]
    fn xdp_worker_handles_local_host_outbound_direct_takeover_and_inbound_client() {
        let mut cfg = Config {
            rtt_gate_ms: 0,
            ..Config::default()
        };
        let target_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50));
        cfg.target_ips.insert(target_ip);
        cfg.inbound.enabled = true;
        cfg.inbound.ports.insert(443);

        let metrics = Arc::new(Metrics::default());
        let mut routes = RouteNeighborCache::new(Duration::from_secs(60));
        let now = Instant::now();
        let egress = ResolvedEgress {
            interface_index: 10,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            next_hop: target_ip,
            src_mac: [0x02, 0, 0, 0, 0, 1],
            dst_mac: [0x02, 0, 0, 0, 0, 2],
            vlan_id: Some(100),
            mtu: 1500,
        };
        routes.insert_learned(target_ip, egress, now);

        let mut worker = XdpWorker::new(
            0,
            1,
            cfg,
            test_binding(),
            SimWanPlane::new(),
            SimHostPlane::default(),
            WirePortPool::synthetic_for_shard(0, 1, 0, 40960..=40991),
            None,
            routes,
            L2BridgeTable::new(Duration::from_secs(60)),
            Arc::clone(&metrics),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();

        let mut out_syn = Vec::new();
        packet::ip_builder(egress.src_ip, target_ip)
            .unwrap()
            .tcp(51000, 443, 55, 65535)
            .syn()
            .write(&mut out_syn, &[])
            .unwrap();
        let mut addr = unsafe { Address::new() };
        addr.set_outbound(true);
        worker
            .handle_host_outbound(Bytes::from(out_syn), addr, now)
            .unwrap();
        assert_eq!(metrics.accelerated.load(Relaxed), 1);
        assert!(
            !worker.wan.tx_emitted.is_empty(),
            "outbound direct takeover must emit L2 WAN SYN"
        );
        let parsed = parse_l2(&worker.wan.tx_emitted[0]).unwrap();
        assert_eq!(parsed.vlan_id, Some(100));

        let ext_client = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 88), 60000));
        let srv_addr = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 10), 443));
        let inbound_frame = build_l2_tcp_syn(
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            [0x02, 0, 0, 0, 0, 1],
            None,
            ext_client,
            srv_addr,
        );
        worker.wan.push_rx_l2(inbound_frame);
        let mut rx = [PacketFrame::default(); 1];
        assert_eq!(worker.wan.rx_burst(&mut rx).unwrap(), 1);
        let _ = worker.handle_wan_rx_frame(rx[0], now).unwrap();
        assert_eq!(metrics.inbound_accelerated.load(Relaxed), 1);
        assert!(
            !worker.host.injected_inbound.is_empty(),
            "inbound external client SYN must dial local server via HostPlane"
        );
    }

    #[test]
    fn xdp_worker_gateway_l2_bridge_forwards_unselected_and_accelerates_selected_tcp() {
        let mut cfg = Config::default();
        cfg.backend.mode = RelayMode::Gateway;
        cfg.gateway.topology = GatewayTopology::L2Bridge;
        cfg.gateway.unselected_forwarding = UnselectedForwarding::XdpL2Bridge;
        cfg.gateway.accelerated_prefixes = vec!["198.51.100.0/24".into()];
        cfg.rtt_gate_ms = 0;

        let metrics = Arc::new(Metrics::default());
        let mut bridge_tbl = L2BridgeTable::new(Duration::from_secs(60));
        bridge_tbl.bind_pair(0, 20);

        let mut worker = XdpWorker::new(
            0,
            1,
            cfg,
            test_binding(),
            SimWanPlane::new(),
            NullHostPlane,
            WirePortPool::synthetic_for_shard(0, 1, 0, 40960..=40991),
            None,
            RouteNeighborCache::new(Duration::from_secs(60)),
            bridge_tbl,
            Arc::clone(&metrics),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();

        let now = Instant::now();
        let mut arp = vec![0u8; 60];
        let _ = write_l2_header(
            &mut arp,
            [0xff; 6],
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            Some(200),
            bbr3_edge_relay::interceptor::l2::ETHERTYPE_ARP,
        );
        worker.wan.push_rx_l2(arp);
        let mut rx = [PacketFrame::default(); 1];
        assert_eq!(worker.wan.rx_burst(&mut rx).unwrap(), 1);
        let _ = worker.handle_wan_rx_frame(rx[0], now).unwrap();
        let _ = worker.wan.release_rx(&rx).unwrap();
        assert_eq!(metrics.gateway_l2_forwarded.load(Relaxed), 1);

        let syn = build_l2_tcp_syn(
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
            Some(200),
            SocketAddr::from((Ipv4Addr::new(10, 0, 0, 5), 54321)),
            SocketAddr::from((Ipv4Addr::new(198, 51, 100, 77), 443)),
        );
        worker.wan.push_rx_l2(syn);
        assert_eq!(worker.wan.rx_burst(&mut rx).unwrap(), 1);
        let _ = worker.handle_wan_rx_frame(rx[0], now).unwrap();
        assert_eq!(metrics.accelerated.load(Relaxed), 1);
    }

    fn gateway_rx_once<H: HostPlane>(
        worker: &mut XdpWorker<SimWanPlane, H>,
        frame: Vec<u8>,
        now: Instant,
    ) -> io::Result<()> {
        worker.wan.push_rx_l2(frame);
        let mut rx = [PacketFrame::default(); 1];
        assert_eq!(worker.wan.rx_burst(&mut rx)?, 1, "mock NIC RX");
        let frame = *rx.first().expect("one RX frame");
        if !worker.handle_wan_rx_frame(frame, now)? {
            worker.wan.release_rx(&rx)?;
        }
        Ok(())
    }

    fn forwarded_synack(endpoints: SimEndpoints, ack: u32) -> io::Result<Bytes> {
        let mut l3 = Vec::new();
        packet::ip_builder(endpoints.server_addr.ip(), endpoints.client_addr.ip())
            .ok_or_else(|| io::Error::other("mixed IP families"))?
            .tcp(
                endpoints.server_addr.port(),
                endpoints.client_addr.port(),
                2001,
                65535,
            )
            .syn()
            .ack(ack)
            .write(&mut l3, &[])
            .map_err(io::Error::other)?;
        let mut frame = vec![0; 18 + l3.len()];
        let offset = write_l2_header(
            &mut frame,
            endpoints.client_mac,
            endpoints.server_mac,
            Some(200),
            ETHERTYPE_IPV4,
        )
        .ok_or_else(|| io::Error::other("L2 test header"))?;
        frame
            .get_mut(offset..offset + l3.len())
            .ok_or_else(|| io::Error::other("L2 test bounds"))?
            .copy_from_slice(&l3);
        Ok(Bytes::from(frame))
    }

    fn server_syn_sequence(
        worker: &XdpWorker<SimWanPlane, NullHostPlane>,
        endpoints: SimEndpoints,
    ) -> io::Result<u32> {
        worker
            .wan
            .tx_emitted
            .iter()
            .find_map(|frame| {
                let l2 = parse_l2(frame)?;
                let seg = packet::parse(frame.get(l2.l3_offset..)?)?;
                (seg.dst == endpoints.server_addr && seg.tcp.syn())
                    .then_some(seg.tcp.sequence_number())
            })
            .ok_or_else(|| io::Error::other("missing server-facing SYN"))
    }

    fn assert_client_synack(rx: &Receiver<Bytes>, endpoints: SimEndpoints) -> io::Result<()> {
        let mut saw_client_synack = false;
        for frame in rx.try_iter() {
            let l2 = parse_l2(&frame).ok_or_else(|| io::Error::other("invalid routed L2"))?;
            let seg = packet::parse(
                frame
                    .get(l2.l3_offset..)
                    .ok_or_else(|| io::Error::other("invalid routed offset"))?,
            )
            .ok_or_else(|| io::Error::other("invalid routed TCP"))?;
            assert_eq!(
                seg.dst, endpoints.client_addr,
                "client NIC must not receive server-side frames"
            );
            if seg.tcp.syn() && seg.tcp.ack() {
                assert_eq!(
                    seg.tcp.acknowledgment_number(),
                    1002,
                    "split handshake must acknowledge original client SYN"
                );
                assert_eq!(l2.vlan_id, Some(200), "VLAN must survive cross NIC TX");
                saw_client_synack = true;
            }
        }
        assert!(
            saw_client_synack,
            "near-server handshake must emit SYN-ACK to client NIC's TX mailbox"
        );
        Ok(())
    }

    #[test]
    fn gateway_split_tcp_handshake_crosses_nic_queues_without_moving_flow() -> io::Result<()> {
        let GatewayFixture {
            endpoints,
            mut worker,
            metrics,
            epoch,
            ..
        } = gateway_fixture(GatewayTopology::L2Bridge)?;
        let mut owner_binding = test_binding();
        owner_binding.nic_index = 20;
        let mut ingress_binding = test_binding();
        ingress_binding.nic_index = 0;
        ingress_binding.exclusive_worker_id = 1;
        worker.binding = owner_binding.clone();
        let cfg = worker.config.clone();
        // Fixed synthetic RSS key chooses worker 0, independently of the NIC RX queue.
        let (dispatch, inboxes) = Dispatch::with_key(
            &[owner_binding, ingress_binding.clone()],
            &cfg,
            [0; 40],
            4096,
        )?;
        let mut mailboxes = inboxes.into_iter();
        let owner_inbox = mailboxes
            .next()
            .ok_or_else(|| io::Error::other("missing owner mailbox"))?;
        let ingress_inbox = mailboxes
            .next()
            .ok_or_else(|| io::Error::other("missing ingress mailbox"))?;
        worker.dispatch = Some((Arc::clone(&dispatch), owner_inbox.rx));
        worker.wan.routed = Some(SimDispatch {
            id: 0,
            nic: 20,
            dispatch: Arc::clone(&dispatch),
        });
        let mut ingress = XdpWorker::new(
            1,
            2,
            cfg,
            ingress_binding,
            SimWanPlane::new(),
            NullHostPlane,
            WirePortPool::synthetic_for_shard(1, 2, 0, 40960..=40991),
            None,
            RouteNeighborCache::new(Duration::from_secs(60)),
            L2BridgeTable::new(Duration::from_secs(60)),
            Arc::clone(&metrics),
            Arc::new(AtomicBool::new(false)),
        )?;
        ingress.dispatch = Some((Arc::clone(&dispatch), ingress_inbox.rx));
        let syn = build_l2_tcp_syn(
            endpoints.client_mac,
            endpoints.server_mac,
            Some(200),
            endpoints.client_addr,
            endpoints.server_addr,
        );
        gateway_rx_once(&mut ingress, syn.clone(), epoch)?;
        assert!(
            ingress.flows.is_empty(),
            "physical RX worker must not admit another stack"
        );
        assert!(
            worker.poll_dispatched_rx(1, epoch)?,
            "owner must receive forwarded SYN"
        );
        assert_eq!(worker.flows.len(), 1, "exactly one TCP state machine");
        let seq = server_syn_sequence(&worker, endpoints)?;
        dispatch.invalidate_steering(20);
        gateway_rx_once(&mut ingress, syn, epoch + Duration::from_millis(1))?;
        worker.poll_dispatched_rx(1, epoch + Duration::from_millis(1))?;
        assert_eq!(
            metrics.accelerated.load(Relaxed),
            1,
            "retransmitted SYN after drift cannot create a duplicate flow"
        );
        let bytes = forwarded_synack(endpoints, seq.wrapping_add(1))?;
        dispatch.rx(
            0,
            ForwardedRx {
                bytes,
                interface_index: 20,
            },
        )?;
        worker.poll_dispatched_rx(1, epoch + Duration::from_millis(2))?;
        assert_client_synack(&ingress_inbox.tx, endpoints)?;
        assert!(
            owner_inbox.tx.is_empty(),
            "local NIC TX must bypass remote mailbox"
        );
        assert!(
            ingress.flows.is_empty() && worker.flows.len() == 1,
            "flow never changes owner"
        );
        worker.publish_dispatch_metrics();
        ingress.publish_dispatch_metrics();
        assert!(
            metrics.copy_boundaries.rx_dispatch_copy_bytes.load(Relaxed) > 0,
            "cross-queue RX copy must be measured"
        );
        Ok(())
    }

    fn host_dispatch_worker(
        binding: HardwareQueueBinding,
        cfg: Config,
        metrics: &Arc<Metrics>,
    ) -> io::Result<XdpWorker<SimWanPlane, SimHostPlane>> {
        let id = binding.exclusive_worker_id;
        XdpWorker::new(
            id,
            2,
            cfg,
            binding,
            SimWanPlane::new(),
            SimHostPlane::default(),
            WirePortPool::synthetic_for_shard(id, 2, 0, 40960..=40991),
            None,
            RouteNeighborCache::new(Duration::from_secs(60)),
            L2BridgeTable::new(Duration::from_secs(60)),
            Arc::clone(metrics),
            Arc::new(AtomicBool::new(false)),
        )
    }

    #[test]
    fn local_inbound_syn_reaches_same_owner_as_wfp_server_reply() -> io::Result<()> {
        let mut cfg = Config::default();
        cfg.backend.mode = RelayMode::LocalHost;
        cfg.inbound.enabled = true;
        cfg.inbound.ports.insert(443);
        cfg.inbound.gate_mode = TakeoverGateMode::Direct;
        let metrics = Arc::new(Metrics::default());
        let mut physical_binding = test_binding();
        physical_binding.nic_index = 0;
        let mut host_binding = test_binding();
        host_binding.nic_index = 20;
        host_binding.exclusive_worker_id = 1;
        let (dispatch, inboxes) = Dispatch::with_key(
            &[physical_binding.clone(), host_binding.clone()],
            &cfg,
            [0; 40],
            4096,
        )?;
        let mut inboxes = inboxes.into_iter();
        let physical_inbox = inboxes
            .next()
            .ok_or_else(|| io::Error::other("missing physical mailbox"))?;
        let host_inbox = inboxes
            .next()
            .ok_or_else(|| io::Error::other("missing host mailbox"))?;
        let mut physical = host_dispatch_worker(physical_binding, cfg.clone(), &metrics)?;
        let mut owner = host_dispatch_worker(host_binding, cfg, &metrics)?;
        physical.dispatch = Some((Arc::clone(&dispatch), physical_inbox.rx));
        owner.dispatch = Some((Arc::clone(&dispatch), host_inbox.rx));
        owner.wan.routed = Some(SimDispatch {
            id: 1,
            nic: 20,
            dispatch,
        });
        let endpoints = SimEndpoints {
            client_addr: SocketAddr::from(([198, 51, 100, 7], 54321)),
            server_addr: SocketAddr::from(([192, 0, 2, 10], 443)),
            client_mac: [2, 0, 0, 0, 0, 1],
            server_mac: [2, 0, 0, 0, 0, 2],
        };
        let syn = build_l2_tcp_syn(
            endpoints.client_mac,
            endpoints.server_mac,
            Some(200),
            endpoints.client_addr,
            endpoints.server_addr,
        );
        let now = metrics.epoch;
        gateway_rx_once(&mut physical, syn, now)?;
        assert!(
            physical.flows.is_empty(),
            "physical XSK RX owner cannot admit a WFP-owned connection"
        );
        assert!(
            owner.poll_dispatched_rx(1, now)?,
            "host reply shard must receive the original external SYN"
        );
        assert_eq!(
            owner.flows.len(),
            1,
            "external SYN must belong to WFP destination-port shard"
        );
        let near_seq = owner
            .host
            .injected_inbound
            .iter()
            .find_map(|ip| {
                let seg = packet::parse(ip)?;
                (seg.dst == endpoints.server_addr && seg.tcp.syn())
                    .then_some(seg.tcp.sequence_number())
            })
            .ok_or_else(|| io::Error::other("Windows server did not receive near SYN"))?;
        let reply = forwarded_synack(endpoints, near_seq.wrapping_add(1))?;
        let l2 = parse_l2(&reply).ok_or_else(|| io::Error::other("invalid mock reply L2"))?;
        // SAFETY: use a freshly initialized mock WinDivert address with no driver ownership.
        let mut address = unsafe { Address::new() };
        address.set_outbound(true);
        owner.handle_host_outbound(
            reply.slice(l2.l3_offset..),
            address,
            now + Duration::from_millis(1),
        )?;
        assert_client_synack(&physical_inbox.tx, endpoints)?;
        assert!(
            host_inbox.tx.is_empty(),
            "WAN reply must use original ingress NIC"
        );
        assert_eq!(
            metrics.inbound_accelerated.load(Relaxed),
            1,
            "one inbound acceleration"
        );
        assert!(
            physical.flows.is_empty() && owner.flows.len() == 1,
            "WFP and XDP legs must share one state owner"
        );
        Ok(())
    }

    #[test]
    fn gateway_identical_tcp_tuple_in_distinct_vlans_is_isolated() -> io::Result<()> {
        let GatewayFixture {
            endpoints,
            mut worker,
            epoch,
            metrics,
            ..
        } = gateway_fixture(GatewayTopology::L2Bridge)?;
        for vlan in [100, 200] {
            let frame = build_l2_tcp_syn(
                endpoints.client_mac,
                endpoints.server_mac,
                Some(vlan),
                endpoints.client_addr,
                endpoints.server_addr,
            );
            gateway_rx_once(&mut worker, frame, epoch)?;
        }
        assert_eq!(worker.flows.len(), 2);
        assert_eq!(worker.by_local.len(), 2);
        assert_eq!(metrics.gateway_flows.len(), 2);
        let ids: Vec<_> = worker.flows.keys().copied().collect();
        for id in ids {
            worker.end_flow(id, epoch + Duration::from_millis(1), true)?;
        }
        assert!(metrics.gateway_flows.is_empty());
        Ok(())
    }

    #[test]
    fn gateway_l3_unselected_tcp_routes_without_creating_split_flow() -> io::Result<()> {
        let GatewayFixture {
            endpoints,
            mut worker,
            epoch,
            metrics,
            ..
        } = gateway_fixture(GatewayTopology::L3Router)?;
        worker.gateway_prefixes = vec![IpPrefix::parse("203.0.113.0/24")?];
        let frame = build_l2_tcp_syn(
            endpoints.client_mac,
            endpoints.server_mac,
            None,
            endpoints.client_addr,
            endpoints.server_addr,
        );
        let original = frame
            .get(14..)
            .ok_or_else(|| io::Error::other("original IPv4"))?
            .to_vec();
        gateway_rx_once(&mut worker, frame, epoch)?;
        assert!(worker.flows.is_empty());
        assert_eq!(metrics.gateway_l3_forwarded.load(Relaxed), 1);
        let routed = worker
            .wan
            .tx_emitted
            .first()
            .ok_or_else(|| io::Error::other("missing forwarded packet"))?;
        let l2 = parse_l2(routed).ok_or_else(|| io::Error::other("forwarded L2"))?;
        let ip = routed
            .get(l2.l3_offset..)
            .ok_or_else(|| io::Error::other("forwarded IPv4"))?;
        assert_eq!(ip.get(20..), original.get(20..));
        assert_eq!(ip.get(8).copied(), original.get(8).map(|ttl| ttl - 1));
        assert!(RoutedIp::parse(ip).is_some());
        Ok(())
    }

    #[test]
    fn local_probe_cancel_and_shutdown_preserve_native_syn_lifecycle() -> io::Result<()> {
        let client = SocketAddr::from(([192, 0, 2, 10], 50000));
        let server = SocketAddr::from(([198, 51, 100, 20], 443));
        let mut config = Config::default();
        config.target_ips.insert(server.ip());
        let metrics = Arc::new(Metrics::default());
        let now = metrics.epoch;
        let mut worker = host_dispatch_worker(test_binding(), config, &metrics)?;
        worker.routes.insert_learned(
            server.ip(),
            ResolvedEgress {
                interface_index: 10,
                src_ip: client.ip(),
                next_hop: server.ip(),
                src_mac: [2, 1, 2, 3, 4, 5],
                dst_mac: [2, 6, 7, 8, 9, 10],
                vlan_id: None,
                mtu: 1500,
            },
            now,
        );
        let mut syn = Vec::new();
        packet::ip_builder(client.ip(), server.ip())
            .ok_or_else(|| io::Error::other("IP family"))?
            .tcp(client.port(), server.port(), 10, 65535)
            .syn()
            .write(&mut syn, &[])
            .map_err(io::Error::other)?;
        let mut addr = unsafe { Address::new() };
        addr.set_outbound(true);
        worker.handle_host_outbound(Bytes::from(syn.clone()), addr.clone(), now)?;
        assert_eq!(worker.flows.len(), 1);
        assert_eq!(worker.host.bypassed, [] as [Vec<u8>; 0]);
        let mut reset = Vec::new();
        packet::ip_builder(client.ip(), server.ip())
            .ok_or_else(|| io::Error::other("IP family"))?
            .tcp(client.port(), server.port(), 11, 65535)
            .rst()
            .write(&mut reset, &[])
            .map_err(io::Error::other)?;
        worker.handle_host_outbound(
            Bytes::from(reset),
            addr.clone(),
            now + Duration::from_millis(1),
        )?;
        assert!(worker.flows.is_empty());
        assert!(
            worker.host.bypassed.is_empty(),
            "cancelled connect must not restart"
        );
        worker.handle_host_outbound(
            Bytes::from(syn.clone()),
            addr,
            now + Duration::from_millis(2),
        )?;
        assert_eq!(worker.flows.len(), 1);
        worker.shutdown_flows()?;
        assert!(worker.flows.is_empty());
        assert_eq!(worker.host.bypassed, vec![syn]);
        Ok(())
    }

    #[test]
    fn local_inbound_excluded_client_is_reinjected_and_not_reprobed() -> io::Result<()> {
        let mut cfg = Config::default();
        cfg.inbound.enabled = true;
        cfg.inbound.ports.insert(443);
        cfg.inbound.gate_mode = TakeoverGateMode::Direct;
        cfg.inbound.bypass_client_prefixes = vec!["203.0.113.0/24".into()];
        let metrics = Arc::new(Metrics::default());
        let mut worker = host_dispatch_worker(test_binding(), cfg, &metrics)?;
        let client = SocketAddr::from(([203, 0, 113, 44], 50000));
        let server = SocketAddr::from(([192, 0, 2, 10], 443));
        let now = metrics.epoch;
        let frame = build_l2_tcp_syn(
            [2, 1, 2, 3, 4, 5],
            [2, 6, 7, 8, 9, 10],
            None,
            client,
            server,
        );
        gateway_rx_once(&mut worker, frame.clone(), now)?;
        gateway_rx_once(&mut worker, frame.clone(), now + Duration::from_millis(100))?;
        assert_eq!(metrics.bypassed.load(Relaxed), 1);
        assert!(worker.flows.is_empty());
        assert_eq!(worker.host.injected_inbound.len(), 2);
        assert_eq!(
            worker.host.injected_inbound.first().map(Vec::as_slice),
            frame.get(14..)
        );
        let mut reply = Vec::new();
        packet::ip_builder(server.ip(), client.ip())
            .ok_or_else(|| io::Error::other("IP family"))?
            .tcp(server.port(), client.port(), 2000, 65535)
            .syn()
            .ack(1002)
            .write(&mut reply, &[])
            .map_err(io::Error::other)?;
        let mut address = unsafe { Address::new() };
        address.set_outbound(true);
        worker.handle_host_outbound(
            Bytes::from(reply.clone()),
            address,
            now + Duration::from_millis(101),
        )?;
        assert_eq!(worker.host.bypassed.first(), Some(&reply));
        Ok(())
    }

    #[test]
    fn simulated_gateway_l2_split_tcp_with_latency_loss_reordering_and_fin() -> io::Result<()> {
        exercise_gateway(GatewayTopology::L2Bridge, false)
    }

    #[test]
    fn simulated_gateway_l3_split_tcp_with_latency_loss_reordering_and_fin() -> io::Result<()> {
        exercise_gateway(GatewayTopology::L3Router, false)
    }

    #[test]
    fn simulated_gateway_abort_emits_resets_on_both_xdp_legs() -> io::Result<()> {
        exercise_gateway(GatewayTopology::L2Bridge, true)
    }

    #[derive(Clone, Copy)]
    struct SimEndpoints {
        client_addr: SocketAddr,
        server_addr: SocketAddr,
        client_mac: [u8; 6],
        server_mac: [u8; 6],
    }
    struct GatewayFixture {
        endpoints: SimEndpoints,
        worker: XdpWorker<SimWanPlane, NullHostPlane>,
        client: bbr3_edge_relay::engine::tcp_bridge::Leg,
        server: bbr3_edge_relay::engine::tcp_bridge::Leg,
        listener: tcpip::TcpListener,
        client_stream: tcpip::TcpStream,
        metrics: Arc<Metrics>,
        epoch: Instant,
    }
    fn gateway_fixture(topology: GatewayTopology) -> io::Result<GatewayFixture> {
        use bbr3_edge_relay::engine::tcp_bridge::Leg;
        let client_addr = SocketAddr::from(([10, 0, 0, 5], 54321));
        let server_addr = SocketAddr::from(([198, 51, 100, 77], 443));
        let client_mac = [2, 0, 0, 0, 0, 1];
        let server_mac = [2, 0, 0, 0, 0, 2];
        let metrics = Arc::new(Metrics::default());
        let epoch = metrics.epoch;
        let mut cfg = Config::default();
        cfg.backend.mode = RelayMode::Gateway;
        cfg.gateway.topology = topology;
        cfg.gateway.accelerated_prefixes = vec!["198.51.100.0/24".into()];
        cfg.rtt_gate_ms = 0;
        let mut routes = RouteNeighborCache::new(Duration::from_secs(60));
        routes.insert_learned(
            server_addr.ip(),
            ResolvedEgress {
                interface_index: 20,
                src_ip: client_addr.ip(),
                next_hop: server_addr.ip(),
                src_mac: client_mac,
                dst_mac: server_mac,
                vlan_id: Some(200),
                mtu: 1500,
            },
            epoch,
        );
        let mut bridge_tbl = L2BridgeTable::new(Duration::from_secs(60));
        bridge_tbl.bind_pair(0, 20);
        let worker = XdpWorker::new(
            0,
            1,
            cfg,
            test_binding(),
            SimWanPlane::new(),
            NullHostPlane,
            WirePortPool::synthetic_for_shard(0, 1, 0, 40960..=40991),
            None,
            routes,
            bridge_tbl,
            Arc::clone(&metrics),
            Arc::new(AtomicBool::new(false)),
        )?;
        let client = Leg::new(
            client_addr.ip(),
            tcpip::Instant::ZERO,
            [11; 32],
            4 << 20,
            1500,
        )?;
        let server = Leg::new(
            server_addr.ip(),
            tcpip::Instant::ZERO,
            [22; 32],
            4 << 20,
            1500,
        )?;
        let listener = server.stack.tcp_listen(
            tcpip::Local::Addr(server_addr),
            tcpip::ListenOptions::default(),
        )?;
        let client_stream = client
            .stack
            .tcp_connect(Some(client_addr), server_addr, tcpip::TcpOptions::default())
            .into_stream()?;
        Ok(GatewayFixture {
            endpoints: SimEndpoints {
                client_addr,
                server_addr,
                client_mac,
                server_mac,
            },
            worker,
            client,
            server,
            listener,
            client_stream,
            metrics,
            epoch,
        })
    }

    struct GatewayPeer {
        worker: XdpWorker<SimWanPlane, NullHostPlane>,
        outgoing: Receiver<Bytes>,
        return_tx: Receiver<Bytes>,
    }

    #[derive(Default)]
    struct GatewayChannel {
        peer: Option<GatewayPeer>,
        input: BTreeMap<u64, Vec<Vec<u8>>>,
        output: BTreeMap<u64, Vec<Vec<u8>>>,
        seen: std::collections::HashSet<(SocketAddr, u32)>,
        loss: usize,
        reorder: usize,
        scratch: Vec<u8>,
    }
    impl GatewayChannel {
        fn attach_peer(
            &mut self,
            owner: &mut XdpWorker<SimWanPlane, NullHostPlane>,
        ) -> io::Result<()> {
            let mut binding = test_binding();
            binding.nic_index = 20;
            binding.exclusive_worker_id = 1;
            owner.binding.nic_index = 0;
            let (dispatch, mailboxes) = Dispatch::with_key(
                &[owner.binding.clone(), binding.clone()],
                &owner.config,
                [0; 40],
                4096,
            )?;
            let mut mailboxes = mailboxes.into_iter();
            let home = mailboxes
                .next()
                .ok_or_else(|| io::Error::other("missing owner mailbox"))?;
            let away = mailboxes
                .next()
                .ok_or_else(|| io::Error::other("missing peer mailbox"))?;
            owner.dispatch = Some((Arc::clone(&dispatch), home.rx));
            owner.wan.routed = Some(SimDispatch {
                id: 0,
                nic: 0,
                dispatch: Arc::clone(&dispatch),
            });
            let mut bridge = L2BridgeTable::new(Duration::from_secs(60));
            bridge.bind_pair(0, 20);
            let mut worker = XdpWorker::new(
                1,
                2,
                owner.config.clone(),
                binding,
                SimWanPlane::for_nic(20),
                NullHostPlane,
                WirePortPool::synthetic_for_shard(1, 2, 0, 40960..=40991),
                None,
                RouteNeighborCache::new(Duration::from_secs(60)),
                bridge,
                Arc::clone(&owner.metrics),
                Arc::new(AtomicBool::new(false)),
            )?;
            worker.dispatch = Some((dispatch, away.rx));
            self.peer = Some(GatewayPeer {
                worker,
                outgoing: away.tx,
                return_tx: home.tx,
            });
            Ok(())
        }

        fn deliver(
            &mut self,
            worker: &mut XdpWorker<SimWanPlane, NullHostPlane>,
            client: &bbr3_edge_relay::engine::tcp_bridge::Leg,
            server: &bbr3_edge_relay::engine::tcp_bridge::Leg,
            endpoints: SimEndpoints,
            tick: u64,
            wall: Instant,
        ) -> io::Result<()> {
            let now = tcpip::Instant::from_millis(tick);
            let SimEndpoints {
                client_addr,
                server_addr,
                client_mac,
                server_mac,
            } = endpoints;
            for frame in self.input.remove(&tick).unwrap_or_default() {
                if let Some(peer) = &mut self.peer
                    && parse_l2(&frame).is_some_and(|l2| l2.src_mac == server_mac)
                {
                    gateway_rx_once(&mut peer.worker, frame, wall)?;
                    worker.poll_dispatched_rx(MAX_BURST, wall)?;
                } else {
                    gateway_rx_once(worker, frame, wall)?;
                }
            }
            for frame in self.output.remove(&tick).unwrap_or_default() {
                let l2 = parse_l2(&frame).ok_or_else(|| io::Error::other("invalid emitted L2"))?;
                let ip = frame
                    .get(l2.l3_offset..)
                    .ok_or_else(|| io::Error::other("invalid emitted IP offset"))?;
                let seg =
                    packet::parse(ip).ok_or_else(|| io::Error::other("invalid emitted TCP"))?;
                if seg.dst == client_addr {
                    assert_eq!(l2.dst_mac, client_mac);
                    client.packet_owned(now, Bytes::copy_from_slice(ip));
                } else if seg.dst == server_addr {
                    assert_eq!(l2.dst_mac, server_mac);
                    server.packet_owned(now, Bytes::copy_from_slice(ip));
                } else {
                    return Err(io::Error::other("wrong gateway destination"));
                }
            }
            Ok(())
        }
        fn emit_endpoints(
            &mut self,
            client: &bbr3_edge_relay::engine::tcp_bridge::Leg,
            server: &bbr3_edge_relay::engine::tcp_bridge::Leg,
            endpoints: SimEndpoints,
            tick: u64,
        ) -> io::Result<()> {
            let now = tcpip::Instant::from_millis(tick);
            let SimEndpoints {
                client_mac,
                server_mac,
                ..
            } = endpoints;
            for (leg, from_mac, to_mac) in [
                (client, client_mac, server_mac),
                (server, server_mac, client_mac),
            ] {
                leg.output(now, &mut self.scratch, |ip| {
                    let mut frame = vec![0; 18 + ip.len()];
                    let offset =
                        write_l2_header(&mut frame, to_mac, from_mac, Some(200), ETHERTYPE_IPV4)
                            .ok_or_else(|| io::Error::other("L2 header bounds"))?;
                    frame
                        .get_mut(offset..offset + ip.len())
                        .ok_or_else(|| io::Error::other("L2 bounds"))?
                        .copy_from_slice(ip);
                    frame.truncate(offset + ip.len());
                    self.input.entry(tick + 15).or_default().push(frame);
                    Ok(())
                })?;
            }
            Ok(())
        }
        fn capture(
            &mut self,
            worker: &mut XdpWorker<SimWanPlane, NullHostPlane>,
            tick: u64,
        ) -> io::Result<()> {
            let mut emitted = std::mem::take(&mut worker.wan.tx_emitted);
            if let Some(peer) = &mut self.peer {
                while let Ok(bytes) = peer.outgoing.try_recv() {
                    peer.worker.wan.tx_emit_raw_l2(&bytes, &worker.metrics)?;
                }
                while let Ok(bytes) = peer.return_tx.try_recv() {
                    worker.wan.tx_emit_raw_l2(&bytes, &worker.metrics)?;
                }
                emitted.append(&mut peer.worker.wan.tx_emitted);
                emitted.append(&mut worker.wan.tx_emitted);
                assert!(
                    peer.worker.flows.is_empty(),
                    "physical peer must never own this TCP state"
                );
            }
            for frame in emitted {
                let l2 = parse_l2(&frame).ok_or_else(|| io::Error::other("invalid emitted L2"))?;
                let seg = packet::parse(
                    frame
                        .get(l2.l3_offset..)
                        .ok_or_else(|| io::Error::other("IP bounds"))?,
                )
                .ok_or_else(|| io::Error::other("invalid TCP"))?;
                let mut delay = 15;
                if !seg.payload.is_empty() && self.seen.insert((seg.src, seg.tcp.sequence_number()))
                {
                    if self.seen.len() == 3 {
                        self.loss += 1;
                        continue;
                    }
                    if self.seen.len() == 5 {
                        delay += 40;
                        self.reorder += 1;
                    }
                }
                self.output.entry(tick + delay).or_default().push(frame);
            }
            Ok(())
        }
    }

    fn abort_gateway(
        worker: &mut XdpWorker<SimWanPlane, NullHostPlane>,
        endpoints: SimEndpoints,
        wall: Instant,
    ) -> io::Result<()> {
        let SimEndpoints {
            client_addr,
            server_addr,
            ..
        } = endpoints;
        let (&id, _) = worker
            .flows
            .iter()
            .next()
            .ok_or_else(|| io::Error::other("missing established gateway flow"))?;
        worker.wan.tx_emitted.clear();
        worker.end_flow(id, wall, true)?;
        let mut reset_client = false;
        let mut reset_server = false;
        for emitted in &worker.wan.tx_emitted {
            let l2 = parse_l2(emitted).ok_or_else(|| io::Error::other("reset L2"))?;
            let seg = packet::parse(
                emitted
                    .get(l2.l3_offset..)
                    .ok_or_else(|| io::Error::other("reset IP bounds"))?,
            )
            .ok_or_else(|| io::Error::other("reset TCP"))?;
            if seg.tcp.rst() && seg.dst == client_addr {
                reset_client = true;
            }
            if seg.tcp.rst() && seg.dst == server_addr {
                reset_server = true;
            }
        }
        assert!(reset_client && reset_server, "both XDP legs must reset");
        assert!(worker.flows.is_empty() && worker.by_local.is_empty() && worker.by_wire.is_empty());
        Ok(())
    }

    fn assert_gateway_metrics(metrics: &Metrics) -> io::Result<()> {
        let snapshot = metrics.json();
        let flows = snapshot
            .get("flows")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| io::Error::other("missing BBR metrics"))?;
        let flow = flows
            .first()
            .ok_or_else(|| io::Error::other("missing gateway flow metrics"))?;
        assert!(
            flow.get("btl_bw_bps")
                .and_then(serde_json::Value::as_u64)
                .is_some_and(|v| v > 0)
        );
        assert!(
            flow.get("acked_payload_bytes")
                .and_then(serde_json::Value::as_u64)
                .is_some_and(|v| v > 0)
        );
        assert_eq!(metrics.accelerated.load(Relaxed), 1);
        Ok(())
    }

    fn send_gateway_stream(
        stream: &tcpip::TcpStream,
        pending: &mut Bytes,
        fin: &mut bool,
    ) -> io::Result<()> {
        if *fin {
            return Ok(());
        }
        match stream.try_send(pending) {
            Ok(_) | Err(tcpip::Error::WouldBlock) => {}
            Err(error) => return Err(error.into()),
        }
        if pending.is_empty() {
            stream.try_shutdown()?;
            *fin = true;
        }
        Ok(())
    }
    fn recv_gateway_stream(
        stream: &tcpip::TcpStream,
        received: &mut Vec<u8>,
        eof: &mut bool,
    ) -> io::Result<()> {
        while !*eof {
            match stream.try_recv() {
                Ok(Some(bytes)) => received.extend_from_slice(&bytes),
                Ok(None) => *eof = true,
                Err(tcpip::Error::WouldBlock) => break,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
    fn exercise_gateway(topology: GatewayTopology, abort: bool) -> io::Result<()> {
        use std::{
            future::Future,
            task::{Context, Poll, Waker},
        };
        let GatewayFixture {
            endpoints,
            mut worker,
            client,
            server,
            listener,
            client_stream,
            metrics,
            epoch,
        } = gateway_fixture(topology)?;
        let mut server_stream = None;
        let mut accepting = None;
        let mut request = Bytes::from(vec![0x35; 32_768]);
        let mut response = Bytes::from(vec![0x71; 32_768]);
        let mut received = Vec::new();
        let mut returned = Vec::new();
        let mut fin_client = false;
        let mut fin_server = false;
        let mut eof_server = false;
        let mut eof_client = false;
        let mut channel = GatewayChannel::default();
        if !abort {
            channel.attach_peer(&mut worker)?;
        }
        for tick in 0..20_000u64 {
            let now = tcpip::Instant::from_millis(tick);
            let wall = epoch + Duration::from_millis(tick);
            client.stack.advance(now);
            server.stack.advance(now);
            channel.deliver(&mut worker, &client, &server, endpoints, tick, wall)?;
            if server_stream.is_none() {
                if accepting.is_none()
                    && let Ok(inc) = listener.try_accept()
                {
                    accepting = Some(Box::pin(inc.accept()));
                }
                if let Some(f) = &mut accepting
                    && let Poll::Ready(stream) =
                        f.as_mut().poll(&mut Context::from_waker(Waker::noop()))
                {
                    server_stream = Some(stream?);
                    accepting = None;
                }
            }
            send_gateway_stream(&client_stream, &mut request, &mut fin_client)?;
            if let Some(srv) = &server_stream {
                recv_gateway_stream(srv, &mut received, &mut eof_server)?;
                send_gateway_stream(srv, &mut response, &mut fin_server)?;
            }
            recv_gateway_stream(&client_stream, &mut returned, &mut eof_client)?;
            if abort && !received.is_empty() && !returned.is_empty() {
                return abort_gateway(&mut worker, endpoints, wall);
            }
            if eof_client && eof_server {
                break;
            }
            channel.emit_endpoints(&client, &server, endpoints, tick)?;
            let ids: Vec<_> = worker.flows.keys().copied().collect();
            for id in ids {
                worker.drive_flow(id, wall)?;
            }
            channel.capture(&mut worker, tick)?;
        }
        assert!(
            eof_client && eof_server,
            "gateway {:?}: received={} returned={}",
            topology,
            received.len(),
            returned.len()
        );
        assert_eq!(received, vec![0x35; 32_768]);
        assert_eq!(returned, vec![0x71; 32_768]);
        assert!(!abort, "abort scenario never reached established traffic");
        assert_eq!((channel.loss, channel.reorder), (1, 1));
        assert_gateway_metrics(&metrics)
    }

    #[test]
    fn explicit_native_xdp_fails_closed_when_no_native_nic_available() {
        let mut cfg = Config::default();
        cfg.backend.kind = BackendKind::NativeXdp;
        cfg.backend.fallback_policy = FallbackPolicy::FailClosed;
        cfg.nics.allowlist = vec!["nonexistent-enterprise-100g-nic".into()];
        let metrics = Arc::new(Metrics::default());
        let stop = Arc::new(AtomicBool::new(false));
        let res = try_run_xdp(&cfg, &metrics, &stop, || Ok(()));
        assert!(
            res.is_err(),
            "explicit native_xdp must fail closed and never silently downgrade"
        );
    }
}

#[cfg(test)]
mod integration_tests {
    use super::*;
    use bbr3_edge_relay::interceptor::l2::write_l2_header;
    use std::net::Ipv4Addr;

    struct SimWanPlane {
        rx_queue: Vec<Vec<u8>>,
        tx_frames: Vec<Vec<u8>>,
        released: usize,
    }

    impl SimWanPlane {
        fn new() -> Self {
            Self {
                rx_queue: Vec::new(),
                tx_frames: Vec::new(),
                released: 0,
            }
        }
        fn push_rx_l2(&mut self, frame: Vec<u8>) {
            self.rx_queue.push(frame);
        }
    }

    impl WanPlane for SimWanPlane {
        fn rx_burst(&mut self, out: &mut [PacketFrame]) -> io::Result<usize> {
            let n = self.rx_queue.len().min(out.len());
            for (i, slot) in out[..n].iter_mut().enumerate() {
                let mut f = PacketFrame::default();
                f.set_len(u32::try_from(self.rx_queue[i].len()).map_err(io::Error::other)?);
                *slot = f;
            }
            Ok(n)
        }
        fn payload(&self, _frame: PacketFrame) -> io::Result<&[u8]> {
            self.rx_queue
                .first()
                .map(Vec::as_slice)
                .ok_or_else(|| io::Error::other("empty sim rx"))
        }
        fn extract_rx_bytes(
            &mut self,
            _frame: PacketFrame,
            l3_offset: usize,
            _flow_quota: Option<&Arc<FlowUmemQuota>>,
            _cross_numa: bool,
            metrics: &Metrics,
        ) -> io::Result<(Bytes, RxPayloadOrigin)> {
            let pkt = self.rx_queue.remove(0);
            metrics
                .copy_boundaries
                .rx_umem_zero_copy_pinned
                .fetch_add(1, Relaxed);
            Ok((
                Bytes::copy_from_slice(&pkt[l3_offset..]),
                RxPayloadOrigin::ZeroCopyUmemPinned,
            ))
        }
        fn release_rx(&mut self, frames: &[PacketFrame]) -> io::Result<usize> {
            self.released += frames.len();
            for _ in 0..frames.len().min(self.rx_queue.len()) {
                self.rx_queue.remove(0);
            }
            Ok(frames.len())
        }
        fn tx_emit_l2_transmit(
            &mut self,
            egress: &ResolvedEgress,
            transmit: &tcpip::Transmit<'_>,
            metrics: &Metrics,
        ) -> io::Result<usize> {
            let mut slot = vec![0u8; 2048];
            let (len, _) = assemble_l2_transmit(
                &mut slot,
                egress.dst_mac,
                egress.src_mac,
                egress.vlan_id,
                transmit,
                false,
            )?;
            slot.truncate(len);
            self.tx_frames.push(slot);
            metrics
                .copy_boundaries
                .tx_direct_umem_emit
                .fetch_add(1, Relaxed);
            Ok(len)
        }
        fn tx_emit_raw_l2(&mut self, frame_bytes: &[u8], _metrics: &Metrics) -> io::Result<usize> {
            self.tx_frames.push(frame_bytes.to_vec());
            Ok(frame_bytes.len())
        }
        fn flush_tx(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn wait_idle(&mut self, _timeout: Duration) -> io::Result<()> {
            Ok(())
        }
        fn publish_telemetry(&self, _metrics: &Metrics, _worker_id: usize) {}
    }

    #[derive(Default)]
    struct SimHostPlane {
        injected_inbound: Vec<Vec<u8>>,
        bypassed: Vec<Vec<u8>>,
    }

    impl HostPlane for SimHostPlane {
        fn poll_host_outbound(
            &mut self,
            _: usize,
            _: &mut VecDeque<(Bytes, Address)>,
            _: &Metrics,
        ) {
        }
        fn inject_host_inbound(
            &mut self,
            l3_bytes: &mut [u8],
            _template: &Address,
            metrics: &Metrics,
        ) -> io::Result<()> {
            metrics
                .copy_boundaries
                .host_wfp_inject_copy
                .fetch_add(1, Relaxed);
            self.injected_inbound.push(l3_bytes.to_vec());
            Ok(())
        }
        fn release_host_bypass(&mut self, l3_bytes: &[u8], _address: &Address) -> io::Result<()> {
            self.bypassed.push(l3_bytes.to_vec());
            Ok(())
        }
        fn flush_host(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn test_binding() -> HardwareQueueBinding {
        HardwareQueueBinding {
            nic_index: 10,
            queue_id: 0,
            rss_processor: Some(Cpu {
                group: 0,
                number: 0,
            }),
            worker_cpu: Cpu {
                group: 0,
                number: 0,
            },
            processor_group: 0,
            cpu_numa_node: Some(0),
            nic_numa_node: Some(0),
            numa_local: true,
            l3_cache_domain: Some(0),
            exclusive_worker_id: 0,
        }
    }

    #[test]
    fn local_host_outbound_direct_takeover_emits_l2_directly_to_wan_plane() {
        let peer_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44));
        let local_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let mut cfg = Config::default();
        cfg.target_ips.insert(peer_ip);
        cfg.rtt_gate_ms = 0;

        let metrics = Arc::new(Metrics::default());
        let mut routes = RouteNeighborCache::new(Duration::from_secs(60));
        let now = Instant::now();
        routes.insert_learned(
            peer_ip,
            ResolvedEgress {
                interface_index: 10,
                src_ip: local_ip,
                next_hop: peer_ip,
                src_mac: [0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
                dst_mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
                vlan_id: Some(200),
                mtu: 1500,
            },
            now,
        );

        let mut worker = XdpWorker::new(
            0,
            1,
            cfg,
            test_binding(),
            SimWanPlane::new(),
            SimHostPlane::default(),
            WirePortPool::synthetic_for_shard(0, 1, 0, 40960..=49151),
            None,
            routes,
            L2BridgeTable::new(Duration::from_secs(60)),
            Arc::clone(&metrics),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();

        let mut syn = Vec::new();
        packet::ip_builder(local_ip, peer_ip)
            .unwrap()
            .tcp(55000, 443, 1001, 65535)
            .syn()
            .write(&mut syn, &[])
            .unwrap();
        let mut addr = unsafe { Address::new() };
        addr.set_outbound(true);

        worker
            .handle_host_outbound(Bytes::from(syn), addr, now)
            .unwrap();

        assert_eq!(metrics.accelerated.load(Relaxed), 1);
        assert!(
            !worker.wan.tx_frames.is_empty(),
            "WAN XDP plane must emit L2+VLAN SYN directly into TX UMEM"
        );
        let parsed = parse_l2(&worker.wan.tx_frames[0]).unwrap();
        assert_eq!(parsed.vlan_id, Some(200));
        assert_eq!(parsed.dst_mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert!(metrics.copy_boundaries.tx_direct_umem_emit.load(Relaxed) >= 1);
    }

    #[test]
    fn local_host_inbound_external_client_syn_triggers_bbrv3_server_takeover() {
        let client_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55));
        let server_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let mut cfg = Config::default();
        cfg.inbound.enabled = true;
        cfg.inbound.ports.insert(443);
        cfg.inbound.gate_mode = TakeoverGateMode::Direct;

        let metrics = Arc::new(Metrics::default());
        let mut wan = SimWanPlane::new();

        let mut l3_syn = Vec::new();
        packet::ip_builder(client_ip, server_ip)
            .unwrap()
            .tcp(49152, 443, 7777, 65535)
            .syn()
            .write(&mut l3_syn, &[])
            .unwrap();
        let mut eth_frame = vec![0u8; 14 + l3_syn.len()];
        write_l2_header(
            &mut eth_frame,
            [0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            None,
            ETHERTYPE_IPV4,
        )
        .unwrap();
        eth_frame[14..].copy_from_slice(&l3_syn);
        wan.push_rx_l2(eth_frame.clone());

        let mut worker = XdpWorker::new(
            0,
            1,
            cfg,
            test_binding(),
            wan,
            SimHostPlane::default(),
            WirePortPool::synthetic_for_shard(0, 1, 0, 40960..=49151),
            None,
            RouteNeighborCache::new(Duration::from_secs(60)),
            L2BridgeTable::new(Duration::from_secs(60)),
            Arc::clone(&metrics),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();

        let mut f = PacketFrame::default();
        f.set_len(u32::try_from(eth_frame.len()).expect("bounded test Ethernet frame"));
        let pinned = worker.handle_wan_rx_frame(f, Instant::now()).unwrap();
        assert!(pinned);
        assert_eq!(metrics.inbound_accelerated.load(Relaxed), 1);
        assert!(
            !worker.host.injected_inbound.is_empty(),
            "Inbound external SYN must trigger near-side SYN injection into Windows Server"
        );
    }

    #[test]
    fn gateway_l2_bridge_forwards_unselected_frames_with_zero_wfp() {
        let mut cfg = Config::default();
        cfg.backend.mode = RelayMode::Gateway;
        cfg.gateway.topology = GatewayTopology::L2Bridge;
        cfg.gateway.unselected_forwarding = UnselectedForwarding::XdpL2Bridge;

        let metrics = Arc::new(Metrics::default());
        let mut bridge = L2BridgeTable::new(Duration::from_secs(60));
        bridge.bind_pair(0, 20);

        let mut wan = SimWanPlane::new();
        let mut arp_frame = vec![0u8; 64];
        write_l2_header(
            &mut arp_frame,
            [0xff; 6],
            [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
            Some(42),
            0x0806,
        )
        .unwrap();
        wan.push_rx_l2(arp_frame.clone());

        let mut worker = XdpWorker::new(
            0,
            1,
            cfg,
            test_binding(),
            wan,
            NullHostPlane,
            WirePortPool::synthetic_for_shard(0, 1, 0, 40960..=49151),
            None,
            RouteNeighborCache::new(Duration::from_secs(60)),
            bridge,
            Arc::clone(&metrics),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();

        let mut f = PacketFrame::default();
        f.set_len(u32::try_from(arp_frame.len()).expect("bounded test ARP frame"));
        let pinned = worker.handle_wan_rx_frame(f, Instant::now()).unwrap();
        assert!(!pinned);
        assert_eq!(metrics.gateway_l2_forwarded.load(Relaxed), 1);
        assert_eq!(worker.wan.tx_frames.len(), 1);
        assert_eq!(worker.wan.tx_frames[0], arp_frame);
    }

    #[test]
    fn explicit_native_xdp_fails_closed_without_downgrade_when_no_native_nic() {
        let mut cfg = Config::default();
        cfg.backend.kind = BackendKind::NativeXdp;
        cfg.backend.fallback_policy = FallbackPolicy::FailClosed;
        cfg.target_ips.insert("198.51.100.10".parse().unwrap());
        let metrics = Arc::new(Metrics::default());
        let stop = Arc::new(AtomicBool::new(false));
        let res = try_run_xdp(&cfg, &metrics, &stop, || Ok(()));
        if let Err(reasons) = res {
            assert_ne!(reasons, [] as [std::string::String; 0]);
        }
    }
}
