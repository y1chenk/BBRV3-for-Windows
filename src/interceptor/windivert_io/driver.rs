//! Packed NETWORK-layer I/O. Each handle owns disjoint local ports in both
//! directions. The worker borrows individual packets from the capture slab.
use super::checksums;
use std::{io, mem::size_of, net::IpAddr, ops::RangeInclusive, sync::Arc};
use windivert::{address::WinDivertAddress, prelude::*};

pub type Address = WinDivertAddress<NetworkLayer>;

const DYNAMIC_PORT_START: usize = 49_152;
const IPV4_MAX: usize = u16::MAX as usize;
const TYPICAL_PACKET: usize = 1536;

fn port_range(start: usize, end: usize, shard: usize, count: usize) -> RangeInclusive<u16> {
    let width = end - start;
    (start + shard * width / count) as u16..=(start + (shard + 1) * width / count - 1) as u16
}

/// Source ports available to the WAN leg of a worker, for 1..=256 workers.
pub fn wire_ports(shard: usize, count: usize) -> RangeInclusive<u16> {
    assert!(shard < count && count <= 256);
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
    let low = port_range(0, DYNAMIC_PORT_START, shard, count);
    let high = wire_ports(shard, count);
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
    pub fn reserved_bytes(max: usize) -> io::Result<usize> {
        Ok(size_of::<Self>()
            + packed_capacity(max)?
            + max * (size_of::<Address>() + size_of::<usize>()))
    }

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
    pub fn open_shard(peer: IpAddr, shard: usize, count: usize) -> io::Result<Arc<Self>> {
        let filter = shard_filter(peer, shard, count)?;
        let abort_rx = NetworkRxAbort::new()?;
        let handle =
            WinDivert::network(filter, 0, WinDivertFlags::default()).map_err(io::Error::other)?;
        Ok(Arc::new(Self { handle, abort_rx }))
    }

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
    pub fn reserved_bytes(max: usize) -> io::Result<usize> {
        Ok(size_of::<Self>()
            + packed_capacity(max)?
            + max * (size_of::<Address>() + size_of::<usize>()))
    }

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
        let sent = send(offset, index)?;
        if sent == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "SendEx made no progress",
            ));
        }
        offset = offset.checked_add(sent).ok_or_else(invalid_frame)?;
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
                let low = port_range(0, DYNAMIC_PORT_START, shard, count);
                let high = wire_ports(shard, count);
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
}
