//! Packed NETWORK-layer I/O. Each handle owns disjoint local ports in both
//! directions. The worker borrows individual packets from the capture slab.
use super::checksums;
use std::{collections::BTreeSet, io, mem::size_of, net::IpAddr, ops::RangeInclusive, sync::Arc};
use windivert::{address::WinDivertAddress, prelude::*};

pub type Address = WinDivertAddress<NetworkLayer>;

const DYNAMIC_PORT_START: usize = 49_152;
const IPV4_MAX: usize = u16::MAX as usize;
const TYPICAL_PACKET: usize = 1536;

fn port_range(
    start: usize,
    end: usize,
    shard: usize,
    count: usize,
) -> io::Result<RangeInclusive<u16>> {
    if count == 0 || shard >= count || end <= start || end > 65_536 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid port range parameters",
        ));
    }
    let width = end - start;
    let lo_usize = start
        .checked_add(shard.checked_mul(width).ok_or_else(invalid_frame)? / count)
        .ok_or_else(invalid_frame)?;
    let hi_excl = start
        .checked_add((shard + 1).checked_mul(width).ok_or_else(invalid_frame)? / count)
        .ok_or_else(invalid_frame)?;
    let hi_usize = hi_excl
        .checked_sub(1)
        .filter(|&hi| hi >= lo_usize)
        .ok_or_else(invalid_frame)?;
    let lo = u16::try_from(lo_usize).map_err(|_| invalid_frame())?;
    let hi = u16::try_from(hi_usize).map_err(|_| invalid_frame())?;
    Ok(lo..=hi)
}

/// Source ports available to the WAN leg of a worker, for 1..=256 workers.
///
/// # Errors
/// The shard index is out of bounds or worker count is invalid.
pub fn wire_ports(shard: usize, count: usize) -> io::Result<RangeInclusive<u16>> {
    if shard >= count || count > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid port shard",
        ));
    }
    port_range(DYNAMIC_PORT_START, 65_536, shard, count)
}

fn shard_filter(peer: IpAddr, shard: usize, count: usize) -> io::Result<String> {
    if shard >= count || count > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid capture shard",
        ));
    }
    if count == 1 {
        return Ok(super::filter_for(&[peer].into()));
    }
    let low = port_range(0, DYNAMIC_PORT_START, shard, count)?;
    let high = wire_ports(shard, count)?;
    let ports = |field: &str| {
        format!(
            "(({field} >= {} and {field} <= {}) or ({field} >= {} and {field} <= {}))",
            low.start(),
            low.end(),
            high.start(),
            high.end()
        )
    };
    let family = super::ip_field(peer);
    Ok(format!(
        "{family} and tcp and !loopback and ((outbound and {family}.DstAddr == {peer} and {}) or (inbound and {family}.SrcAddr == {peer} and {}))",
        ports("tcp.SrcPort"),
        ports("tcp.DstPort")
    ))
}

/// Maximum target IPs grouped into a single `WinDivert` kernel filter so the
/// compiled bytecode always fits safely below `WINDIVERT_FILTER_MAXLEN` (256).
const HYBRID_PEERS_PER_FILTER: usize = 12;
const HYBRID_INTERVALS_PER_FILTER: usize = 8;
const HYBRID_PORTS_PER_FILTER: usize = 16;

/// Mutually exclusive kernel-level WFP filter(s) for **Local-Host Hybrid Outbound**
/// acceleration when WAN runs on Native/Generic XDP:
/// - Non-target IPs pass straight through Ring 0 (zero Ring 3 capture).
/// - Excludes `!impostor`, `!loopback`, and the relay's reserved `wire_ports`.
/// - Disjoint `tcp.SrcPort` ranges across `shard in 0..count` prevent duplicate capture.
///
/// # Errors
/// The filter inputs or shard are invalid.
pub fn hybrid_host_outbound_filters(
    peers: &[IpAddr],
    wire_ports: RangeInclusive<u16>,
    inbound_ports: &[u16],
    shard: usize,
    count: usize,
) -> io::Result<Vec<String>> {
    if shard >= count || count == 0 || count > 65_536 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid hybrid WFP shard specification",
        ));
    }
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut seen = BTreeSet::new();
    for &p in peers {
        if !seen.insert(p) {
            continue;
        }
        match p {
            IpAddr::V4(_) => v4.push(p),
            IpAddr::V6(_) => v6.push(p),
        }
    }
    let slice = port_range(0, 65_536, shard, count)?;
    let port_clause = if count == 1 {
        format!(
            "(tcp.SrcPort < {} or tcp.SrcPort > {})",
            wire_ports.start(),
            wire_ports.end()
        )
    } else {
        format!(
            "(tcp.SrcPort >= {} and tcp.SrcPort <= {} and (tcp.SrcPort < {} or tcp.SrcPort > {}))",
            slice.start(),
            slice.end(),
            wire_ports.start(),
            wire_ports.end()
        )
    };
    // Server reply filters own all configured service source ports; exclude
    // them from outbound target filters even when the remote is also a target.
    let inbound_clause = if inbound_ports.is_empty() {
        String::new()
    } else {
        let ports = inbound_ports
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|p| format!("tcp.SrcPort != {p}"))
            .collect::<Vec<_>>()
            .join(" and ");
        format!(" and ({ports})")
    };
    let mut out = Vec::new();
    for (family, list) in [("ip", &v4), ("ipv6", &v6)] {
        for chunk in list.chunks(HYBRID_PEERS_PER_FILTER) {
            let addrs = chunk
                .iter()
                .map(|ip| format!("{family}.DstAddr == {ip}"))
                .collect::<Vec<_>>()
                .join(" or ");
            out.push(format!(
                "{family} and tcp and outbound and !loopback and !impostor and {port_clause}{inbound_clause} and ({addrs})"
            ));
        }
    }
    Ok(out)
}

/// Mutually exclusive kernel-level WFP filter(s) for **Local-Host Hybrid Outbound**
/// acceleration over disjoint `IpInterval` ranges (single IPs, CIDRs, resolved domains,
/// and Full-Auto WAN ranges).
///
/// # Errors
/// The filter inputs, address family, or shard specification are invalid.
pub fn hybrid_host_outbound_interval_filters(
    intervals: &[crate::control::rule_compiler::IpInterval],
    wire_ports: RangeInclusive<u16>,
    inbound_ports: &[u16],
    shard: usize,
    count: usize,
) -> io::Result<Vec<String>> {
    if shard >= count || count == 0 || count > 65_536 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid hybrid WFP shard specification",
        ));
    }
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut seen = BTreeSet::new();
    for &iv in intervals {
        if iv.start.is_ipv4() != iv.end.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mixed address family in IP interval",
            ));
        }
        if !seen.insert(iv) {
            continue;
        }
        if iv.start.is_ipv4() {
            v4.push(iv);
        } else {
            v6.push(iv);
        }
    }
    let slice = port_range(0, 65_536, shard, count)?;
    let port_clause = if count == 1 {
        format!(
            "(tcp.SrcPort < {} or tcp.SrcPort > {})",
            wire_ports.start(),
            wire_ports.end()
        )
    } else {
        format!(
            "(tcp.SrcPort >= {} and tcp.SrcPort <= {} and (tcp.SrcPort < {} or tcp.SrcPort > {}))",
            slice.start(),
            slice.end(),
            wire_ports.start(),
            wire_ports.end()
        )
    };
    let inbound_clause = if inbound_ports.is_empty() {
        String::new()
    } else {
        let ports = inbound_ports
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|p| format!("tcp.SrcPort != {p}"))
            .collect::<Vec<_>>()
            .join(" and ");
        format!(" and ({ports})")
    };
    let mut out = Vec::new();
    for (family, list) in [("ip", &v4), ("ipv6", &v6)] {
        for chunk in list.chunks(HYBRID_INTERVALS_PER_FILTER) {
            let addrs = chunk
                .iter()
                .map(|iv| {
                    if iv.start == iv.end {
                        format!("{family}.DstAddr == {}", iv.start)
                    } else {
                        format!(
                            "({family}.DstAddr >= {} and {family}.DstAddr <= {})",
                            iv.start, iv.end
                        )
                    }
                })
                .collect::<Vec<_>>()
                .join(" or ");
            out.push(format!(
                "{family} and tcp and outbound and !loopback and !impostor and {port_clause}{inbound_clause} and ({addrs})"
            ));
        }
    }
    Ok(out)
}

/// Mutually exclusive kernel-level WFP filter(s) for **Local-Host Hybrid Inbound** replies.
///
/// Captures Windows Server outbound replies on `inbound_ports` to external clients
/// whose WAN leg is handled by Native/Generic XDP.
///
/// # Errors
/// The filter inputs or shard are invalid.
pub fn hybrid_host_inbound_reply_filters(
    inbound_ports: &[u16],
    shard: usize,
    count: usize,
) -> io::Result<Vec<String>> {
    if shard >= count || count == 0 || count > 65_536 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid hybrid inbound WFP shard specification",
        ));
    }
    let dst_slice = port_range(0, 65_536, shard, count)?;
    let dst_clause = if count == 1 {
        String::new()
    } else {
        format!(
            " and tcp.DstPort >= {} and tcp.DstPort <= {}",
            dst_slice.start(),
            dst_slice.end()
        )
    };
    let mut out = Vec::new();
    let unique: Vec<_> = inbound_ports
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    for chunk in unique.chunks(HYBRID_PORTS_PER_FILTER) {
        let ports = chunk
            .iter()
            .map(|p| format!("tcp.SrcPort == {p}"))
            .collect::<Vec<_>>()
            .join(" or ");
        out.push(format!(
            "tcp and outbound and !loopback and !impostor{dst_clause} and ({ports})"
        ));
    }
    Ok(out)
}

fn packed_capacity(count: usize) -> io::Result<usize> {
    if !(1..=NETWORK_BATCH_MAX).contains(&count) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "batch size must be 1..=255",
        ));
    }
    // The first IP datagram must always fit. RecvEx leaves later packets in
    // the driver queue when they don't fit the remaining contiguous space.
    Ok(IPV4_MAX + 40 + (count - 1) * TYPICAL_PACKET)
}

fn reserved<T>(len: usize) -> io::Result<Vec<T>> {
    let mut out = Vec::new();
    out.try_reserve_exact(len).map_err(io::Error::other)?;
    Ok(out)
}

fn invalid_frame() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid packed IP datagram length",
    )
}

fn ip_len(bytes: &[u8]) -> io::Result<usize> {
    if let [first, _, _, _, high, low, ..] = *bytes
        && first >> 4 == 6
    {
        let len = 40 + usize::from(u16::from_be_bytes([high, low]));
        return (len <= bytes.len())
            .then_some(len)
            .ok_or_else(invalid_frame);
    }
    let [first, _, high, low, ..] = *bytes else {
        return Err(invalid_frame());
    };
    let header = usize::from(first & 15) * 4;
    let len = usize::from(u16::from_be_bytes([high, low]));
    if first >> 4 != 4 || header < 20 || len < header || len > bytes.len() {
        return Err(invalid_frame());
    }
    Ok(len)
}

fn index_packets(mut bytes: &[u8], count: usize, lengths: &mut Vec<usize>) -> io::Result<()> {
    lengths.clear();
    for _ in 0..count {
        let len = ip_len(bytes)?;
        lengths.push(len);
        bytes = &bytes[len..];
    }
    if !bytes.is_empty() {
        return Err(invalid_frame());
    }
    Ok(())
}

pub struct CaptureBatch {
    bytes: Vec<u8>,
    addresses: NetworkRxAddresses,
    lengths: Vec<usize>,
    limit: usize,
    max: usize,
}

impl CaptureBatch {
    ///
    /// # Errors
    /// Capture capacity overflows the bounded allocation.
    pub fn reserved_bytes(max: usize) -> io::Result<usize> {
        Ok(size_of::<Self>()
            + packed_capacity(max)?
            + max * (size_of::<Address>() + size_of::<usize>()))
    }

    ///
    /// # Errors
    /// The capture batch capacity is invalid.
    pub fn new(max: usize) -> io::Result<Self> {
        let capacity = packed_capacity(max)?;
        let mut bytes = reserved(capacity)?;
        bytes.resize(capacity, 0);
        Ok(Self {
            bytes,
            addresses: NetworkRxAddresses::new(max)?,
            lengths: reserved(max)?,
            limit: max.min(8),
            max,
        })
    }

    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &Address)> {
        self.lengths.iter().zip(self.addresses.received()).scan(
            self.bytes.as_slice(),
            |tail, (&len, address)| {
                let (packet, rest) = tail.split_at(len);
                *tail = rest;
                Some((packet, address))
            },
        )
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&mut [u8], &Address)> {
        self.lengths.iter().zip(self.addresses.received()).scan(
            self.bytes.as_mut_slice(),
            |tail, (&len, address)| {
                let (packet, rest) = std::mem::take(tail).split_at_mut(len);
                *tail = rest;
                Some((packet, address))
            },
        )
    }
}

pub struct Driver {
    handle: WinDivert<NetworkLayer>,
    abort_rx: NetworkRxAbort,
}

impl Driver {
    ///
    /// # Errors
    /// Build a shard-scoped WFP filter for a single IP or CIDR range `[start..=end]`.
    ///
    /// # Errors
    /// Returns an error if the shard specification or address family is invalid.
    pub fn interval_shard_filter(
        interval: crate::control::rule_compiler::IpInterval,
        shard: usize,
        count: usize,
    ) -> io::Result<String> {
        if shard >= count || count == 0 || count > 256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid capture shard",
            ));
        }
        if interval.start.is_ipv4() != interval.end.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mixed address family in IP interval",
            ));
        }
        if interval.start == interval.end {
            return shard_filter(interval.start, shard, count);
        }
        let family = super::ip_field(interval.start);
        let dst_pred = format!(
            "({family}.DstAddr >= {} and {family}.DstAddr <= {})",
            interval.start, interval.end
        );
        let src_pred = format!(
            "({family}.SrcAddr >= {} and {family}.SrcAddr <= {})",
            interval.start, interval.end
        );
        if count == 1 {
            return Ok(format!(
                "{family} and tcp and !loopback and ((outbound and {dst_pred}) or (inbound and {src_pred}))"
            ));
        }
        let low = port_range(0, DYNAMIC_PORT_START, shard, count)?;
        let high = wire_ports(shard, count)?;
        let ports = |field: &str| {
            format!(
                "(({field} >= {} and {field} <= {}) or ({field} >= {} and {field} <= {}))",
                low.start(),
                low.end(),
                high.start(),
                high.end()
            )
        };
        Ok(format!(
            "{family} and tcp and !loopback and ((outbound and {dst_pred} and {}) or (inbound and {src_pred} and {}))",
            ports("tcp.SrcPort"),
            ports("tcp.DstPort")
        ))
    }

    /// Filter creation or opening the driver handle for an IP interval fails.
    ///
    /// # Errors
    /// Filter creation or opening the driver handle fails.
    pub fn open_interval_shard(
        interval: crate::control::rule_compiler::IpInterval,
        shard: usize,
        count: usize,
    ) -> io::Result<Arc<Self>> {
        let filter = Self::interval_shard_filter(interval, shard, count)?;
        Self::open_filter(&filter, 0)
    }

    /// Filter creation or opening the driver handle fails.
    pub fn open_shard(peer: IpAddr, shard: usize, count: usize) -> io::Result<Arc<Self>> {
        let filter = shard_filter(peer, shard, count)?;
        Self::open_filter(&filter, 0)
    }

    ///
    /// # Errors
    /// The driver rejects the filter or handle creation fails.
    pub fn open_filter(filter: &str, priority: i16) -> io::Result<Arc<Self>> {
        let abort_rx = NetworkRxAbort::new()?;
        let handle = WinDivert::network(filter, priority, WinDivertFlags::default())
            .map_err(io::Error::other)?;
        Ok(Arc::new(Self { handle, abort_rx }))
    }

    ///
    /// # Errors
    /// The injection-only handle cannot be opened.
    pub fn open_inject_only() -> io::Result<Arc<Self>> {
        let abort_rx = NetworkRxAbort::new()?;
        let handle = WinDivert::network("false", 0, WinDivertFlags::new().set_send_only())
            .map_err(io::Error::other)?;
        Ok(Arc::new(Self { handle, abort_rx }))
    }

    ///
    /// # Errors
    /// Receiving or decoding a packet batch fails.
    pub fn receive_batch(
        &self,
        batch: &mut CaptureBatch,
        wait: &mut NetworkRxWait,
    ) -> io::Result<usize> {
        batch.lengths.clear();
        let len = self.handle.recv_ex_into_cancellable(
            &mut batch.bytes,
            &mut batch.addresses,
            batch.limit,
            wait,
            &self.abort_rx,
        )?;
        let count = batch.addresses.received().len();
        if let Err(error) = index_packets(&batch.bytes[..len], count, &mut batch.lengths) {
            batch.lengths.clear();
            return Err(error);
        }
        if count == batch.limit {
            batch.limit = batch.max.min(count * 2);
        } else if count <= batch.limit / 4 {
            batch.limit = (batch.limit / 2).max(2).min(batch.max);
        }
        Ok(count)
    }

    ///
    /// # Errors
    /// The driver rejects receive shutdown.
    pub fn stop_receiving(&self) -> io::Result<()> {
        let Err(shutdown) = self.handle.shutdown(WinDivertShutdownMode::Recv) else {
            return Ok(());
        };
        // A failed graceful shutdown does not stop the driver from blocking.
        // The receive thread cancels only its pending operation and reaps it.
        let detail = match self.abort_rx.request() {
            Ok(()) => format!("WinDivertShutdown(RECV): {shutdown}"),
            Err(signal) => format!(
                "WinDivertShutdown(RECV): {shutdown}; receive cancellation signal: {signal}"
            ),
        };
        Err(io::Error::other(detail))
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        let _ = self.handle.close(CloseAction::Nothing);
    }
}

pub struct TxBatch {
    bytes: Vec<u8>,
    addresses: Vec<Address>,
    ends: Vec<usize>,
    max: usize,
    byte_limit: usize,
}

impl TxBatch {
    ///
    /// # Errors
    /// Transmit capacity overflows the bounded allocation.
    pub fn reserved_bytes(max: usize) -> io::Result<usize> {
        Ok(size_of::<Self>()
            + packed_capacity(max)?
            + max * (size_of::<Address>() + size_of::<usize>()))
    }

    ///
    /// # Errors
    /// Transmit batch capacity is invalid.
    pub fn new(max: usize) -> io::Result<Self> {
        let byte_limit = packed_capacity(max)?;
        Ok(Self {
            bytes: reserved(byte_limit)?,
            addresses: reserved(max)?,
            ends: reserved(max)?,
            max,
            byte_limit,
        })
    }

    ///
    /// # Errors
    /// The packet exceeds available capacity or a batch cannot be flushed.
    pub fn push(&mut self, driver: &Driver, bytes: &[u8], address: &Address) -> io::Result<()> {
        // SendEx derives each boundary from the IP total length. Never allow
        // trailing padding on one packet to become the start of the next.
        if ip_len(bytes)? != bytes.len() {
            return Err(invalid_frame());
        }
        if self.addresses.len() == self.max || self.bytes.len() + bytes.len() > self.byte_limit {
            self.flush(driver)?;
        }
        self.bytes.extend_from_slice(bytes);
        self.addresses.push(address.clone());
        self.ends.push(self.bytes.len());
        Ok(())
    }

    ///
    /// # Errors
    /// Checksum preparation or transmit queue submission fails.
    pub fn push_injected(
        &mut self,
        driver: &Driver,
        bytes: &mut [u8],
        template: &Address,
        outbound: bool,
    ) -> io::Result<()> {
        if !checksums(bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stack emitted invalid IP/TCP",
            ));
        }
        let mut address = template.clone();
        address.set_outbound(outbound);
        let ipv6 = bytes[0] >> 4 == 6;
        address.as_mut().set_ipv6(ipv6);
        address.set_ip_checksum(!ipv6);
        address.set_tcp_checksum(true);
        self.push(driver, bytes, &address)
    }

    ///
    /// # Errors
    /// The driver fails to send all queued packets.
    pub fn flush(&mut self, driver: &Driver) -> io::Result<()> {
        let result = send_prefixes(&self.ends, |offset, index| {
            driver
                .handle
                .send_ex_packed(&self.bytes[offset..], &self.addresses[index..])
        });
        // WinDivert can report a hard error after injecting a prefix or a
        // soft error after processing the entire request. Never replay it.
        self.bytes.clear();
        self.addresses.clear();
        self.ends.clear();
        result
    }
}

fn send_prefixes(
    ends: &[usize],
    mut send: impl FnMut(usize, usize) -> io::Result<usize>,
) -> io::Result<()> {
    let mut index = 0;
    let mut offset = 0usize;
    while index < ends.len() {
        let written = send(offset, index)?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "SendEx made no progress",
            ));
        }
        offset = offset.checked_add(written).ok_or_else(invalid_frame)?;
        if Some(&offset) == ends.last() {
            return Ok(());
        }
        let completed = ends[index..].binary_search(&offset).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "SendEx returned a non-packet boundary",
            )
        })?;
        index += completed + 1;
    }
    Ok(())
}

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;
    use std::ffi::{CString, c_char};
    use std::ptr::null_mut;

    unsafe extern "C" {
        fn WinDivertHelperCompileFilter(
            filter: *const c_char,
            layer: u32,
            object: *mut c_char,
            object_len: u32,
            error: *mut *const c_char,
            error_position: *mut u32,
        ) -> i32;
    }

    #[test]
    fn windivert_compiles_ipv4_and_ipv6_shards_without_opening_driver() {
        for peer in ["192.0.2.2", "2001:db8::2"] {
            for (shard, workers) in [(0, 1), (1, 4), (255, 256)] {
                let filter =
                    CString::new(shard_filter(peer.parse().unwrap(), shard, workers).unwrap())
                        .unwrap();
                // NETWORK is layer 0. The optional output pointers can be null for syntax validation.
                let ok = unsafe {
                    WinDivertHelperCompileFilter(
                        filter.as_ptr(),
                        0,
                        null_mut(),
                        0,
                        null_mut(),
                        null_mut(),
                    )
                };
                assert_ne!(ok, 0, "{filter:?}");
            }
        }
    }

    #[test]
    fn windivert_compiles_hybrid_wfp_filters_mutually_exclusively() {
        let peers: Vec<IpAddr> = (1..=20)
            .map(|i| format!("198.51.100.{i}").parse().unwrap())
            .chain((1..=5).map(|i| format!("2001:db8::{i}").parse().unwrap()))
            .collect();
        for shard in 0..4 {
            let filters =
                hybrid_host_outbound_filters(&peers, 40960..=49151, &[80, 443, 8443], shard, 4)
                    .unwrap();
            assert_eq!(filters.len(), 3);
            for f in filters {
                let c = CString::new(f.clone()).unwrap();
                let ok = unsafe {
                    WinDivertHelperCompileFilter(
                        c.as_ptr(),
                        0,
                        null_mut(),
                        0,
                        null_mut(),
                        null_mut(),
                    )
                };
                assert_ne!(ok, 0, "hybrid outbound filter failed to compile: {f}");
            }
            let inbound_filters =
                hybrid_host_inbound_reply_filters(&[80, 443, 8443], shard, 4).unwrap();
            for f in inbound_filters {
                let c = CString::new(f.clone()).unwrap();
                let ok = unsafe {
                    WinDivertHelperCompileFilter(
                        c.as_ptr(),
                        0,
                        null_mut(),
                        0,
                        null_mut(),
                        null_mut(),
                    )
                };
                assert_ne!(ok, 0, "hybrid inbound filter failed to compile: {f}");
            }
        }
    }

    #[test]
    fn indexes_mixed_ipv4_and_ipv6_packed_datagrams() {
        let mut bytes = vec![0; 40 + 61];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&40_u16.to_be_bytes());
        bytes[40] = 0x60;
        bytes[44..46].copy_from_slice(&21_u16.to_be_bytes());
        let mut lengths = Vec::with_capacity(2);
        index_packets(&bytes, 2, &mut lengths).unwrap();
        assert_eq!(lengths, [40, 61]);
        assert!(index_packets(&bytes[..100], 2, &mut lengths).is_err());
        assert!(packed_capacity(1).unwrap() >= 40 + IPV4_MAX);
    }

    #[test]
    fn every_local_port_has_one_owner_even_across_processor_groups() {
        for count in [1, 2, 3, 64, 65, 128, 256] {
            let mut next_low = 0;
            let mut next_high = DYNAMIC_PORT_START;
            for shard in 0..count {
                let low =
                    port_range(0, DYNAMIC_PORT_START, shard, count).expect("valid low port shard");
                let high = wire_ports(shard, count).expect("valid shard");
                assert_eq!(usize::from(*low.start()), next_low);
                assert_eq!(usize::from(*high.start()), next_high);
                next_low = usize::from(*low.end()) + 1;
                next_high = usize::from(*high.end()) + 1;
            }
            assert_eq!(next_low, DYNAMIC_PORT_START);
            assert_eq!(next_high, 65_536);
        }
    }

    #[test]
    fn packed_receive_indexes_jumbo_prefix_and_rejects_extra_or_missing_bytes() {
        let mut bytes = vec![0; IPV4_MAX + 40];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&u16::MAX.to_be_bytes());
        bytes[IPV4_MAX] = 0x45;
        bytes[IPV4_MAX + 2..IPV4_MAX + 4].copy_from_slice(&40_u16.to_be_bytes());
        let mut lengths = Vec::with_capacity(2);
        index_packets(&bytes, 2, &mut lengths).unwrap();
        assert_eq!(lengths, [IPV4_MAX, 40]);
        assert!(index_packets(&bytes, 1, &mut lengths).is_err());
        assert!(index_packets(&bytes[..bytes.len() - 1], 2, &mut lengths).is_err());
    }

    #[test]
    fn successful_partial_injection_retries_only_the_unsent_packet_suffix() {
        let mut submissions = Vec::new();
        send_prefixes(&[40, 100, 180], |offset, index| {
            submissions.push((offset, index));
            Ok(if offset == 0 { 100 } else { 80 })
        })
        .unwrap();
        assert_eq!(submissions, [(0, 0), (100, 2)]);
    }

    #[test]
    fn failed_or_inconsistent_injection_is_not_replayed() {
        for (reply, kind) in [
            (Ok(0), io::ErrorKind::WriteZero),
            (Ok(41), io::ErrorKind::InvalidData),
            (Err(io::Error::other("driver error")), io::ErrorKind::Other),
        ] {
            let mut reply = Some(reply);
            let error = send_prefixes(&[40, 100], |_, _| reply.take().unwrap()).unwrap_err();
            assert_eq!(error.kind(), kind);
        }
    }

    #[test]
    fn windivert_compiles_cidr_interval_shard_filters_within_bytecode_limit() {
        use crate::control::rule_compiler::IpInterval;
        for (lo, hi) in [
            ("198.51.100.0", "198.51.100.255"),
            ("203.0.113.10", "203.0.113.10"),
            ("2001:db8:abcd::", "2001:db8:abcd::ffff:ffff:ffff:ffff"),
        ] {
            let interval = IpInterval {
                start: lo.parse().expect("lo"),
                end: hi.parse().expect("hi"),
            };
            for workers in [1, 4, 16] {
                for shard in 0..workers {
                    let filter =
                        Driver::interval_shard_filter(interval, shard, workers).expect("filter");
                    let cstr = CString::new(filter.clone()).expect("cstring");
                    let mut err_str = std::ptr::null();
                    let mut err_pos = 0u32;
                    let mut obj = [0u8; 8192];
                    let ok = unsafe {
                        WinDivertHelperCompileFilter(
                            cstr.as_ptr(),
                            0,
                            obj.as_mut_ptr().cast(),
                            u32::try_from(obj.len()).expect("len"),
                            &raw mut err_str,
                            &raw mut err_pos,
                        )
                    };
                    assert_ne!(ok, 0, "interval filter failed to compile: {filter}");
                }
            }
        }
    }

    #[test]
    fn windivert_compiles_hybrid_host_outbound_interval_filters_for_auto_and_cidr() {
        use crate::control::rule_compiler::IpInterval;
        let auto_intervals = [
            IpInterval {
                start: "1.0.0.0".parse().expect("v4 lo"),
                end: "223.255.255.255".parse().expect("v4 hi"),
            },
            IpInterval {
                start: "2000::".parse().expect("v6 lo"),
                end: "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
                    .parse()
                    .expect("v6 hi"),
            },
        ];
        let mut mixed = Vec::new();
        for i in 1u8..=16u8 {
            if i % 2 == 0 {
                mixed.push(IpInterval {
                    start: format!("198.51.{i}.0").parse().expect("cidr lo"),
                    end: format!("198.51.{i}.255").parse().expect("cidr hi"),
                });
            } else {
                let ip: IpAddr = format!("203.0.113.{i}").parse().expect("ip");
                mixed.push(IpInterval { start: ip, end: ip });
            }
        }
        for intervals in [&auto_intervals[..], &mixed[..]] {
            for workers in [1usize, 4, 20] {
                for shard in 0..workers {
                    let filters = hybrid_host_outbound_interval_filters(
                        intervals,
                        40960..=49151,
                        &[443],
                        shard,
                        workers,
                    )
                    .expect("filters");
                    assert!(!filters.is_empty());
                    for filter in filters {
                        let cstr = CString::new(filter.clone()).expect("cstring");
                        let mut err_str = std::ptr::null();
                        let mut err_pos = 0u32;
                        let mut obj = [0u8; 8192];
                        let ok = unsafe {
                            WinDivertHelperCompileFilter(
                                cstr.as_ptr(),
                                0,
                                obj.as_mut_ptr().cast(),
                                u32::try_from(obj.len()).expect("len"),
                                &raw mut err_str,
                                &raw mut err_pos,
                            )
                        };
                        assert_ne!(ok, 0, "hybrid interval filter failed to compile: {filter}");
                    }
                }
            }
        }
    }
}
