//! Query the local `NetAdapter` CIM provider through COM (startup control-plane I/O)
//! and provide verified Microsoft NDIS Toeplitz RSS calculation and queue steering.
//!
//! IMPORTANT ARCHITECTURAL INVARIANT:
//! An RSS indirection table maps hash buckets to `PROCESSOR_NUMBER` (group, number),
//! NEVER directly to a hardware queue ID. Toeplitz port steering is activated ONLY
//! after each hardware queue's actual `XSK_SOCKOPT_RX_PROCESSOR_AFFINITY` has been
//! queried from the bound/activated XSK and verified to form an unambiguous
//! `RSS Processor -> Hardware Queue ID` mapping.
use super::{Cpu, Rss};
use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::RangeInclusive,
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::RPC_E_CHANGED_MODE,
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
                CoSetProxyBlanket, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                RPC_C_IMP_LEVEL_IMPERSONATE, VARIANT, VARIANT_0_0, VT_BOOL, VT_BSTR, VT_I4, VT_UI4,
            },
            Ole::VariantClear,
            Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE},
            Wmi::{
                IWbemClassObject, IWbemLocator, WBEM_FLAG_CONNECT_USE_MAX_WAIT,
                WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_S_FALSE,
                WBEM_S_NO_MORE_DATA, WBEM_S_TIMEDOUT, WbemLocator,
            },
        },
    },
    core::{BSTR, Error, PCWSTR, w},
};

#[allow(dead_code)]
pub const XDP_RSS_HASH_TYPE_IPV4: u32 = 0x001;
pub const XDP_RSS_HASH_TYPE_TCP_IPV4: u32 = 0x002;
#[allow(dead_code)]
pub const XDP_RSS_HASH_TYPE_IPV6: u32 = 0x008;
pub const XDP_RSS_HASH_TYPE_TCP_IPV6: u32 = 0x010;
#[allow(dead_code)]
pub const XDP_RSS_HASH_TYPE_IPV6_EX: u32 = 0x040;
pub const XDP_RSS_HASH_TYPE_TCP_IPV6_EX: u32 = 0x080;
pub const XDP_RSS_FLAG_DISABLED: u32 = 0x0008;

/// Standard NDIS 6.0 `NdisHashFunctionToeplitz` bit-serial shift-register hash.
/// Requires `key.len() >= input.len() + 4` (40 bytes covers IPv6 + TCP 36-byte input).
#[must_use]
pub fn toeplitz_hash(key: &[u8], input: &[u8]) -> Option<u32> {
    if key.len().checked_sub(4)? < input.len() {
        return None;
    }
    let mut hash = 0u32;
    for (window, &byte) in key.windows(5).zip(input) {
        let mut shift = u32::from_be_bytes(*window.first_chunk::<4>()?);
        let tail = *window.last()?;
        for bit in 0..8 {
            if (byte & (0x80 >> bit)) != 0 {
                hash ^= shift;
            }
            shift = (shift << 1) | u32::from((tail >> (7 - bit)) & 1);
        }
    }
    Some(hash)
}

#[must_use]
pub fn toeplitz_ipv4(key: &[u8], src: Ipv4Addr, dst: Ipv4Addr) -> Option<u32> {
    let mut buf = [0u8; 8];
    buf[..4].copy_from_slice(&src.octets());
    buf[4..8].copy_from_slice(&dst.octets());
    toeplitz_hash(key, &buf)
}

#[must_use]
pub fn toeplitz_tcp_ipv4(
    key: &[u8],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
) -> Option<u32> {
    let mut buf = [0u8; 12];
    buf[..4].copy_from_slice(&src.octets());
    buf[4..8].copy_from_slice(&dst.octets());
    buf[8..10].copy_from_slice(&src_port.to_be_bytes());
    buf[10..12].copy_from_slice(&dst_port.to_be_bytes());
    toeplitz_hash(key, &buf)
}

#[must_use]
pub fn toeplitz_tcp_ipv6(
    key: &[u8],
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
) -> Option<u32> {
    let mut buf = [0u8; 36];
    buf[..16].copy_from_slice(&src.octets());
    buf[16..32].copy_from_slice(&dst.octets());
    buf[32..34].copy_from_slice(&src_port.to_be_bytes());
    buf[34..36].copy_from_slice(&dst_port.to_be_bytes());
    toeplitz_hash(key, &buf)
}

/// Canonical TCP tuple inside a routing domain. Reverse-direction packets
/// resolve to the same key; hardware queue IDs are intentionally absent.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SoftwareFlowKey {
    domain: u32,
    endpoints: (SocketAddr, SocketAddr),
}

impl SoftwareFlowKey {
    /// # Errors
    /// Mixed IP address families are not a valid TCP tuple.
    pub fn new(domain: u32, src: SocketAddr, dst: SocketAddr) -> io::Result<Self> {
        if src.is_ipv4() != dst.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mixed TCP address families",
            ));
        }
        let endpoints = if src <= dst { (src, dst) } else { (dst, src) };
        Ok(Self { domain, endpoints })
    }
}

/// Software-only flow admission and RSS dispatch directory.
///
/// Own this directory on a single dispatcher; each admitted flow is owned by
/// one worker until release. Updating the indirection table affects new flows,
/// not in-flight TCP state, and does not prove NIC hardware RSS or XSK queue mapping.
pub struct SoftwareRssRouter {
    key: [u8; 40],
    workers: usize,
    buckets: Vec<usize>,
    active: std::collections::HashMap<SoftwareFlowKey, usize>,
    limit: usize,
}

impl SoftwareRssRouter {
    /// # Errors
    /// Zero workers, zero flow limit, invalid bucket count or worker index.
    pub fn new(
        key: [u8; 40],
        workers: usize,
        buckets: Vec<usize>,
        limit: usize,
    ) -> io::Result<Self> {
        if limit == 0 || workers == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty software RSS capacity",
            ));
        }
        let mut router = Self {
            key,
            workers,
            buckets: Vec::new(),
            active: std::collections::HashMap::new(),
            limit,
        };
        router.reconfigure(buckets)?;
        Ok(router)
    }

    /// # Errors
    /// Indirection table is empty, not power-of-two or names an invalid worker.
    pub fn reconfigure(&mut self, buckets: Vec<usize>) -> io::Result<()> {
        if !buckets.len().is_power_of_two() || buckets.iter().any(|&worker| worker >= self.workers)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid software RSS indirection",
            ));
        }
        self.buckets = buckets;
        Ok(())
    }

    /// # Errors
    /// Flow quota exhausted or the canonical tuple cannot be hashed.
    pub fn owner_for(&mut self, flow: SoftwareFlowKey) -> io::Result<usize> {
        if let Some(&owner) = self.active.get(&flow) {
            return Ok(owner);
        }
        if self.active.len() >= self.limit {
            return Err(io::Error::other("software RSS flow capacity exhausted"));
        }
        let (src, dst) = flow.endpoints;
        let hash = match (src.ip(), dst.ip()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                toeplitz_tcp_ipv4(&self.key, a, b, src.port(), dst.port())
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                toeplitz_tcp_ipv6(&self.key, a, b, src.port(), dst.port())
            }
            _ => None,
        }
        .ok_or_else(|| io::Error::other("invalid software RSS tuple"))?;
        let mask = self.buckets.len() - 1;
        let worker = self
            .buckets
            .get(hash as usize & mask)
            .copied()
            .ok_or_else(|| io::Error::other("invalid software RSS bucket"))?;
        self.active.insert(flow, worker);
        Ok(worker)
    }

    pub fn release(&mut self, flow: SoftwareFlowKey) -> Option<usize> {
        self.active.remove(&flow)
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DriverRssState {
    pub flags: u32,
    pub hash_type: u32,
    pub secret_key: Vec<u8>,
    pub indirection_processors: Vec<Cpu>,
    pub hardware_receive_queues: u32,
}

/// Verified Toeplitz queue steerer. Created ONLY after actual XSK per-queue
/// `RX_PROCESSOR_AFFINITY` values confirm an unambiguous `Cpu -> QueueId` bijection
/// across active indirection entries.
#[derive(Clone, Debug)]
pub struct VerifiedToeplitzSteerer {
    source_rss: DriverRssState,
    secret_key: Vec<u8>,
    indirection_mask: usize,
    /// Maps each indirection slot (`hash & indirection_mask`) to `Some(queue_id)`
    /// ONLY when that slot's `Cpu` uniquely identifies one bound hardware queue.
    bucket_to_queue: Vec<Option<u32>>,
    tcp_ipv4_enabled: bool,
    tcp_ipv6_enabled: bool,
    /// Precomputed 16-bit GF(2) port basis for IPv4 (`offset = 10`) and IPv6 (`offset = 34`)
    /// so `hash(prefix || dst_port_be) == hash(prefix || 0) ^ port_delta(dst_port)`.
    ipv4_dst_port_basis: [u32; 16],
    ipv6_dst_port_basis: [u32; 16],
}

fn precompute_port_basis(key: &[u8], port_offset: usize) -> [u32; 16] {
    let Some(suffix) = key.get(port_offset..) else {
        return [0; 16];
    };
    std::array::from_fn(|bit| {
        let port = 1u16 << (15 - bit);
        toeplitz_hash(suffix, &port.to_be_bytes()).unwrap_or_default()
    })
}

#[inline]
const fn port_xor(basis: &[u32; 16], port: u16) -> u32 {
    let mut x = 0u32;
    let mut bits = port;
    while bits != 0 {
        let tz = bits.trailing_zeros() as usize;
        // bit 0 (LSB) corresponds to basis[15], bit 15 (MSB) to basis[0].
        x ^= basis[15 - tz];
        bits &= bits - 1;
    }
    x
}

impl VerifiedToeplitzSteerer {
    /// Validate actual NIC RSS state against live `QueueId -> RX_PROCESSOR_AFFINITY`
    /// bindings. Returns `Err(reason)` whenever steering cannot be proven deterministic.
    ///
    /// # Errors
    /// The RSS key, hash types, indirection entries or processor mapping are invalid.
    pub fn verify(
        rss: &DriverRssState,
        queue_rx_processors: &[(u32, Cpu)],
    ) -> Result<Self, String> {
        if rss.flags & XDP_RSS_FLAG_DISABLED != 0 || rss.hash_type == 0 {
            return Err("NIC RSS is disabled".into());
        }
        let tcp_v4 = rss.hash_type & XDP_RSS_HASH_TYPE_TCP_IPV4 != 0;
        let tcp_v6 =
            rss.hash_type & (XDP_RSS_HASH_TYPE_TCP_IPV6 | XDP_RSS_HASH_TYPE_TCP_IPV6_EX) != 0;
        if !tcp_v4 && !tcp_v6 {
            return Err(format!(
                "NIC RSS hash_type 0x{:x} does not hash TCP 4-tuples",
                rss.hash_type
            ));
        }
        let min_key = if tcp_v6 { 40 } else { 16 };
        if rss.secret_key.len() < min_key {
            return Err(format!(
                "RSS Toeplitz key length {} < required {min_key}",
                rss.secret_key.len()
            ));
        }
        let table_len = rss.indirection_processors.len();
        if table_len == 0 || !table_len.is_power_of_two() {
            return Err(format!(
                "RSS indirection table size {table_len} is empty or non-power-of-two"
            ));
        }
        if queue_rx_processors.is_empty() {
            return Err("no verified XSK RX processor affinities available".into());
        }
        // Build `Cpu -> Option<u32>`; mark ambiguous (`None`) if two distinct hardware
        // queues report the exact same RX processor.
        let mut cpu_to_queue: BTreeMap<Cpu, Option<u32>> = BTreeMap::new();
        for &(qid, cpu) in queue_rx_processors {
            cpu_to_queue
                .entry(cpu)
                .and_modify(|slot| {
                    if *slot != Some(qid) {
                        *slot = None;
                    }
                })
                .or_insert(Some(qid));
        }
        let bucket_to_queue: Vec<Option<u32>> = rss
            .indirection_processors
            .iter()
            .map(|cpu| cpu_to_queue.get(cpu).copied().flatten())
            .collect();
        if bucket_to_queue.iter().all(Option::is_none) {
            return Err(
                "no RSS indirection entries map unambiguously to an active XSK queue".into(),
            );
        }
        let ipv4_dst_port_basis = precompute_port_basis(&rss.secret_key, 10);
        let ipv6_dst_port_basis = if rss.secret_key.len() >= 40 {
            precompute_port_basis(&rss.secret_key, 34)
        } else {
            [0; 16]
        };
        Ok(Self {
            source_rss: rss.clone(),
            secret_key: rss.secret_key.clone(),
            indirection_mask: table_len - 1,
            bucket_to_queue,
            tcp_ipv4_enabled: tcp_v4,
            tcp_ipv6_enabled: tcp_v6,
            ipv4_dst_port_basis,
            ipv6_dst_port_basis,
        })
    }

    /// Check the startup verification snapshot against a fresh NIC RSS query.
    /// Changes invalidate the optimization; software ownership remains independent.
    #[must_use]
    pub fn matches_rss(&self, rss: &DriverRssState) -> bool {
        self.source_rss == *rss
    }

    #[must_use]
    pub const fn supports_family(&self, ipv6: bool) -> bool {
        if ipv6 {
            self.tcp_ipv6_enabled
        } else {
            self.tcp_ipv4_enabled
        }
    }

    #[must_use]
    pub fn has_buckets_for_queue(&self, queue_id: u32) -> bool {
        self.bucket_to_queue.contains(&Some(queue_id))
    }

    /// Predict which hardware queue will receive an inbound reply packet
    /// `(src = remote, dst = (local_ip, wire_local_port))`.
    #[must_use]
    pub fn inbound_queue_for(
        &self,
        remote: SocketAddr,
        local_ip: IpAddr,
        wire_local_port: u16,
    ) -> Option<u32> {
        let hash = match (remote.ip(), local_ip) {
            (IpAddr::V4(src), IpAddr::V4(dst)) if self.tcp_ipv4_enabled => {
                toeplitz_tcp_ipv4(&self.secret_key, src, dst, remote.port(), wire_local_port)?
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) if self.tcp_ipv6_enabled => {
                toeplitz_tcp_ipv6(&self.secret_key, src, dst, remote.port(), wire_local_port)?
            }
            _ => return None,
        };
        self.bucket_to_queue[hash as usize & self.indirection_mask]
    }

    /// Select a `wire_local_port` inside `ports` whose inbound reply `(remote -> local)`
    /// deterministically lands on `target_queue`, using GF(2) basis evaluation for O(1)
    /// per-candidate cost (~2 ns per port check).
    pub fn select_port_for_queue(
        &self,
        remote: SocketAddr,
        local_ip: IpAddr,
        target_queue: u32,
        ports: RangeInclusive<u16>,
        cursor: &mut u32,
        mut accept: impl FnMut(u16) -> bool,
    ) -> Option<u16> {
        if !self.has_buckets_for_queue(target_queue) {
            return None;
        }
        let (base_hash, basis) = match (remote.ip(), local_ip) {
            (IpAddr::V4(src), IpAddr::V4(dst)) if self.tcp_ipv4_enabled => (
                toeplitz_tcp_ipv4(&self.secret_key, src, dst, remote.port(), 0)?,
                &self.ipv4_dst_port_basis,
            ),
            (IpAddr::V6(src), IpAddr::V6(dst)) if self.tcp_ipv6_enabled => (
                toeplitz_tcp_ipv6(&self.secret_key, src, dst, remote.port(), 0)?,
                &self.ipv6_dst_port_basis,
            ),
            _ => return None,
        };
        let start = u32::from(*ports.start());
        let width = u32::from(*ports.end()).saturating_sub(start) + 1;
        for _ in 0..width {
            let candidate = u16::try_from(start + (*cursor % width)).ok()?;
            *cursor = cursor.wrapping_add(1);
            let h = base_hash ^ port_xor(basis, candidate);
            if self.bucket_to_queue[h as usize & self.indirection_mask] == Some(target_queue)
                && accept(candidate)
            {
                return Some(candidate);
            }
        }
        None
    }
}

fn com_error(operation: &str, error: &Error) -> io::Error {
    io::Error::other(format!(
        "{operation}: HRESULT 0x{:08X} ({error})",
        u32::from_ne_bytes(error.code().0.to_ne_bytes())
    ))
}

struct Apartment;
impl Apartment {
    fn enter() -> io::Result<Option<Self>> {
        match unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) } {
            Ok(()) => Ok(Some(Self)),
            // The caller already owns an STA. Reuse it without altering its reference count.
            Err(e) if e.code() == RPC_E_CHANGED_MODE => Ok(None),
            Err(e) => Err(com_error("CoInitializeEx", &e)),
        }
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() }
    }
}

struct Property(VARIANT);
impl Property {
    fn get(row: &IWbemClassObject, name: PCWSTR) -> io::Result<Self> {
        let mut field = Self(VARIANT::default());
        unsafe { row.Get(name, 0, &raw mut field.0, None, None) }
            .map_err(|e| com_error("IWbemClassObject::Get", &e))?;
        Ok(field)
    }
    fn value(&self) -> &VARIANT_0_0 {
        // IWbemClassObject::Get initialized the VARIANT; the tag gates each union read.
        unsafe { &self.0.Anonymous.Anonymous }
    }
    fn string(&self) -> Option<String> {
        let v = self.value();
        (v.vt == VT_BSTR)
            .then(|| unsafe { String::from_utf16_lossy(v.Anonymous.bstrVal.as_wide()) })
    }
    fn boolean(&self) -> Option<bool> {
        let v = self.value();
        (v.vt == VT_BOOL).then_some(unsafe { v.Anonymous.boolVal.0 != 0 })
    }
    fn unsigned(&self) -> Option<u32> {
        let v = self.value();
        // CIM_UINT32 can be marshalled as the bit pattern of a VT_I4.
        match v.vt {
            VT_I4 => Some(u32::from_ne_bytes(
                unsafe { v.Anonymous.lVal }.to_ne_bytes(),
            )),
            VT_UI4 => Some(unsafe { v.Anonymous.ulVal }),
            _ => None,
        }
    }
}
impl Drop for Property {
    fn drop(&mut self) {
        if let Err(e) = unsafe { VariantClear(&raw mut self.0) } {
            super::super::cleanup_error("VariantClear", &com_error("RSS property", &e));
        }
    }
}

fn read_row(row: &IWbemClassObject) -> io::Result<(String, Rss)> {
    let name = Property::get(row, w!("Name"))?
        .string()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| io::Error::other("RSS provider returned an empty adapter name"))?;
    let failure = || io::Error::other(format!("incomplete RSS settings for {name}"));
    let enabled = Property::get(row, w!("Enabled"))?
        .boolean()
        .ok_or_else(&failure)?;
    let configured_queues = Property::get(row, w!("NumberOfReceiveQueues"))?
        .unsigned()
        .ok_or_else(failure)?;
    Ok((
        name.to_lowercase(),
        Rss {
            enabled,
            configured_queues,
        },
    ))
}

pub(super) fn settings(diagnostics: &mut Vec<String>) -> io::Result<BTreeMap<String, Rss>> {
    let _apartment = Apartment::enter()?;
    let locator: IWbemLocator =
        unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| com_error("CoCreateInstance(WbemLocator)", &e))?;
    let empty = BSTR::new();
    let services = unsafe {
        locator.ConnectServer(
            &BSTR::from(r"ROOT\StandardCimv2"),
            &empty,
            &empty,
            &empty,
            WBEM_FLAG_CONNECT_USE_MAX_WAIT.0,
            &empty,
            None,
        )
    }
    .map_err(|e| com_error("IWbemLocator::ConnectServer", &e))?;
    unsafe {
        CoSetProxyBlanket(
            &services,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
    }
    .map_err(|e| com_error("CoSetProxyBlanket", &e))?;
    let rows = unsafe {
        services.ExecQuery(
            &BSTR::from("WQL"),
            &BSTR::from(
                "SELECT Name, Enabled, NumberOfReceiveQueues FROM MSFT_NetAdapterRssSettingData",
            ),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        )
    }
    .map_err(|e| com_error("IWbemServices::ExecQuery", &e))?;
    let mut result = BTreeMap::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            diagnostics.push("RSS inventory timed out".into());
            break;
        }
        let mut objects = [None];
        let mut returned = 0;
        let hr = unsafe {
            rows.Next(
                i32::try_from(remaining.as_millis().max(1)).unwrap_or(i32::MAX),
                &mut objects,
                &raw mut returned,
            )
        };
        if let Err(e) = hr.ok() {
            diagnostics.push(com_error("IEnumWbemClassObject::Next", &e).to_string());
            break;
        }
        if let Some(row) = objects[0].take() {
            if returned != 1 {
                return Err(io::Error::other("invalid WMI result count"));
            }
            match read_row(&row) {
                Ok((name, rss)) => {
                    result.insert(name, rss);
                }
                Err(e) => diagnostics.push(e.to_string()),
            }
        } else if returned != 0 {
            return Err(io::Error::other("missing WMI result row"));
        }
        if hr.0 == WBEM_S_FALSE.0 || hr.0 == WBEM_S_NO_MORE_DATA.0 {
            break;
        }
        if returned == 0 && hr.0 != WBEM_S_TIMEDOUT.0 {
            return Err(io::Error::other(format!(
                "unexpected WMI enumeration status 0x{:08X}",
                u32::from_ne_bytes(hr.0.to_ne_bytes())
            )));
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS_TEST_KEY: [u8; 40] = [
        0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f,
        0xb0, 0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30,
        0xf2, 0x0c, 0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
    ];

    #[test]
    fn matches_microsoft_ndis_toeplitz_reference_vectors() {
        let src = Ipv4Addr::new(66, 9, 149, 187);
        let dst = Ipv4Addr::new(161, 142, 100, 80);
        assert_eq!(toeplitz_ipv4(&MS_TEST_KEY, src, dst), Some(0x323e_8fc2));
        assert_eq!(
            toeplitz_tcp_ipv4(&MS_TEST_KEY, src, dst, 2794, 1766),
            Some(0x51cc_c178)
        );
    }

    #[test]
    fn steerer_maps_through_verified_processor_affinities_not_raw_cpu_numbers() {
        // Queue 0 runs on Group 1 CPU 12; Queue 3 runs on Group 0 CPU 5!
        // Indirection slots hold PROCESSOR_NUMBERs, NOT queue IDs.
        let c_q0 = Cpu {
            group: 1,
            number: 12,
        };
        let c_q3 = Cpu {
            group: 0,
            number: 5,
        };
        let state = DriverRssState {
            flags: 0,
            hash_type: XDP_RSS_HASH_TYPE_TCP_IPV4 | XDP_RSS_HASH_TYPE_TCP_IPV6,
            secret_key: MS_TEST_KEY.to_vec(),
            indirection_processors: vec![c_q3, c_q0, c_q3, c_q0],
            hardware_receive_queues: 4,
        };
        let verified = VerifiedToeplitzSteerer::verify(&state, &[(0, c_q0), (3, c_q3)]).unwrap();
        assert!(
            verified.matches_rss(&state),
            "startup RSS snapshot must match"
        );
        let mut changed = state.clone();
        changed.indirection_processors.rotate_left(1);
        assert!(
            !verified.matches_rss(&changed),
            "changed indirection must invalidate startup steering"
        );
        let remote: SocketAddr = "198.51.100.77:443".parse().unwrap();
        let local_ip: IpAddr = "192.0.2.10".parse().unwrap();
        let mut cursor = 17;
        for target_q in [0u32, 3u32] {
            let chosen = verified
                .select_port_for_queue(
                    remote,
                    local_ip,
                    target_q,
                    40960..=49151,
                    &mut cursor,
                    |_| true,
                )
                .expect("must find port steering to verified queue");
            assert_eq!(
                verified.inbound_queue_for(remote, local_ip, chosen),
                Some(target_q)
            );
        }
        // Ambiguous CPU -> Queue mapping (two queues claiming same processor) must be rejected.
        assert!(VerifiedToeplitzSteerer::verify(&state, &[(0, c_q0), (1, c_q0)]).is_err());
    }
}
