//! Read-only startup inventory and verified hardware queue-to-worker topology planner.
//! Group/mask pairs identify CPUs across all Windows Processor Groups (>64 logical CPUs).
use super::invalid;
pub mod rss;
pub use rss::{
    DriverRssState, SoftwareFlowKey, SoftwareRssRouter, VerifiedToeplitzSteerer, toeplitz_hash,
    toeplitz_ipv4, toeplitz_tcp_ipv4, toeplitz_tcp_ipv6,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    io,
    mem::{offset_of, size_of},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::windows::ffi::OsStringExt,
    path::PathBuf,
    ptr::{self, null, null_mut},
};
use windows_sys::Win32::{
    Devices::{
        DeviceAndDriverInstallation::{
            DICS_FLAG_GLOBAL, DIGCF_PRESENT, DIREG_DRV, GUID_DEVCLASS_NET, HDEVINFO,
            SP_DEVINFO_DATA, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo,
            SetupDiGetClassDevsW, SetupDiGetDevicePropertyW, SetupDiOpenDevRegKey,
        },
        Properties::{
            DEVPKEY_Device_LocationInfo, DEVPKEY_Device_Numa_Node, DEVPROP_TYPE_STRING,
            DEVPROP_TYPE_UINT32,
        },
    },
    Foundation::{
        ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_ITEMS,
        INVALID_HANDLE_VALUE,
    },
    NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, GetUnicastIpAddressTable, MIB_IF_ROW2, MIB_UNICASTIPADDRESS_ROW,
        MIB_UNICASTIPADDRESS_TABLE,
    },
    Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC},
    System::{
        Registry::{KEY_QUERY_VALUE, RRF_RT_REG_SZ, RegCloseKey, RegGetValueW},
        SystemInformation::{
            CACHE_RELATIONSHIP, GROUP_AFFINITY, GROUP_RELATIONSHIP,
            GetLogicalProcessorInformationEx, GetSystemDirectoryW, NUMA_NODE_RELATIONSHIP,
            PROCESSOR_GROUP_INFO, PROCESSOR_RELATIONSHIP, RelationCache, RelationGroup,
            RelationNumaNode, RelationNumaNodeEx, RelationProcessorCore,
        },
        Threading::GetNumaHighestNodeNumber,
    },
};
use windows_sys::core::{GUID, w};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
pub struct Cpu {
    pub group: u16,
    pub number: u8,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProcessorGroupInfo {
    pub group: u16,
    pub maximum_processors: u8,
    pub active_processors: u8,
    pub active_mask: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct PhysicalCore {
    pub siblings: Vec<Cpu>,
    pub numa_node: Option<u32>,
    pub efficiency_class: u8,
    pub l3_cache_domain: Option<u32>,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Rss {
    pub enabled: bool,
    pub configured_queues: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum NumaSource {
    DeviceProperty,
    SingleSystemNode,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Nic {
    pub index: u32,
    pub luid: u64,
    pub guid: String,
    pub name: String,
    pub description: String,
    pub mac: Option<[u8; 6]>,
    pub unicast_ips: Vec<IpAddr>,
    pub mtu: u32,
    pub transmit_link_speed_bps: u64,
    pub receive_link_speed_bps: u64,
    pub up: bool,
    pub hardware: bool,
    pub is_virtual_function: bool,
    pub pcie_location: Option<String>,
    pub interface_type: u32,
    pub numa_node: Option<u32>,
    pub numa_source: Option<NumaSource>,
    pub rss: Option<Rss>,
}

impl Nic {
    #[must_use]
    pub fn format_mac(&self) -> Option<String> {
        self.mac.map(|m| {
            format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                m[0], m[1], m[2], m[3], m[4], m[5]
            )
        })
    }

    #[must_use]
    pub fn matches_selector(&self, selector: &str) -> bool {
        let needle = selector.trim();
        if needle.is_empty() {
            return false;
        }
        if let Ok(idx) = needle.parse::<u32>()
            && self.index == idx
        {
            return true;
        }
        let lower = needle.to_ascii_lowercase();
        let trimmed_guid = lower.trim_matches(['{', '}']);
        self.name.to_lowercase() == lower
            || self.description.to_lowercase() == lower
            || self.guid.to_ascii_lowercase() == trimmed_guid
            || self
                .format_mac()
                .is_some_and(|m| m == lower.replace('-', ":"))
    }

    #[must_use]
    pub const fn configured_queue_count(&self) -> u32 {
        match self.rss {
            Some(rss) if rss.enabled && rss.configured_queues > 0 => rss.configured_queues,
            _ => 1,
        }
    }
}

/// Verified end-to-end chain:
/// `NIC -> Hardware Queue -> RSS Processor -> Processor Group -> NUMA Node -> Exclusive Worker`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HardwareQueueBinding {
    pub nic_index: u32,
    pub queue_id: u32,
    pub rss_processor: Option<Cpu>,
    pub worker_cpu: Cpu,
    pub processor_group: u16,
    pub cpu_numa_node: Option<u32>,
    pub nic_numa_node: Option<u32>,
    pub numa_local: bool,
    pub l3_cache_domain: Option<u32>,
    pub exclusive_worker_id: usize,
}

#[derive(Debug)]
pub struct Topology {
    pub processor_groups: Vec<ProcessorGroupInfo>,
    pub numa_nodes: Vec<u32>,
    pub cores: Vec<PhysicalCore>,
    pub nics: Vec<Nic>,
    pub diagnostics: Vec<String>,
}

impl Topology {
    /// Total logical CPUs across all Windows processor groups.
    #[must_use]
    pub fn total_logical_cpus(&self) -> usize {
        self.cores.iter().map(|c| c.siblings.len()).sum()
    }

    /// One representative per distinct physical core on this NUMA node.
    pub fn physical_cpus(&self, node: u32) -> impl Iterator<Item = Cpu> + '_ {
        self.cores
            .iter()
            .filter(move |c| c.numa_node == Some(node))
            .filter_map(|c| c.siblings.first().copied())
    }

    #[must_use]
    pub fn cpu_numa_node(&self, target: Cpu) -> Option<u32> {
        self.cores
            .iter()
            .find(|c| c.siblings.contains(&target))
            .and_then(|c| c.numa_node)
    }

    #[must_use]
    pub fn cpu_l3_domain(&self, target: Cpu) -> Option<u32> {
        self.cores
            .iter()
            .find(|c| c.siblings.contains(&target))
            .and_then(|c| c.l3_cache_domain)
    }

    /// Select candidate CPUs on `preferred_node` (preferring distinct physical cores
    /// before SMT siblings when `prefer_physical` is true), falling back to other
    /// nodes only if the local node is exhausted.
    #[must_use]
    pub fn ordered_cpus_for_node(
        &self,
        preferred_node: Option<u32>,
        prefer_physical: bool,
    ) -> Vec<Cpu> {
        let mut out = Vec::with_capacity(self.total_logical_cpus());
        let mut push_cores = |local_only: bool| {
            let matching = self.cores.iter().filter(|c| {
                preferred_node.map_or(local_only, |n| (c.numa_node == Some(n)) == local_only)
            });
            if prefer_physical {
                for core in matching.clone() {
                    if let Some(&first) = core.siblings.first()
                        && !out.contains(&first)
                    {
                        out.push(first);
                    }
                }
                for core in matching {
                    for &sib in core.siblings.iter().skip(1) {
                        if !out.contains(&sib) {
                            out.push(sib);
                        }
                    }
                }
            } else {
                for core in matching {
                    for &sib in &core.siblings {
                        if !out.contains(&sib) {
                            out.push(sib);
                        }
                    }
                }
            }
        };
        push_cores(true);
        if preferred_node.is_some() {
            push_cores(false);
        }
        out
    }

    /// Verify and construct exclusive `Queue -> Worker` ownership bindings.
    /// Rejects duplicate `(nic_index, queue_id)` pairs so no hardware queue can ever
    /// have two concurrent workers.
    ///
    /// # Errors
    /// The queue and processor inventory cannot form an exclusive plan.
    pub fn build_verified_queue_plan(
        &self,
        requests: &[(u32, u32, Option<Cpu>)],
        prefer_physical: bool,
    ) -> io::Result<Vec<HardwareQueueBinding>> {
        let mut seen_queues = BTreeSet::new();
        let mut used_cpus = BTreeSet::new();
        let mut plan = Vec::with_capacity(requests.len());

        for (worker_id, &(nic_index, queue_id, rss_cpu)) in requests.iter().enumerate() {
            if !seen_queues.insert((nic_index, queue_id)) {
                return Err(invalid(
                    "duplicate (nic_index, queue_id) violates exclusive queue ownership",
                ));
            }
            let nic_node = self
                .nics
                .iter()
                .find(|n| n.index == nic_index)
                .and_then(|n| n.numa_node);

            // Prefer the actual hardware RSS processor reported by XSK when available
            // and unassigned; otherwise pick a NUMA-local physical core sharing the
            // RSS processor's L3 cache domain or the NIC's NUMA node.
            let target_l3 = rss_cpu.and_then(|c| self.cpu_l3_domain(c));
            let target_node = rss_cpu.and_then(|c| self.cpu_numa_node(c)).or(nic_node);

            let candidates = self.ordered_cpus_for_node(target_node, prefer_physical);
            let worker_cpu = if let Some(rss) = rss_cpu
                && self.cores.iter().any(|c| c.siblings.contains(&rss))
                && !used_cpus.contains(&rss)
            {
                rss
            } else if let Some(l3) = target_l3
                && let Some(&same_l3) = candidates
                    .iter()
                    .find(|&&c| !used_cpus.contains(&c) && self.cpu_l3_domain(c) == Some(l3))
            {
                same_l3
            } else if let Some(&unused) = candidates.iter().find(|&c| !used_cpus.contains(c)) {
                unused
            } else {
                rss_cpu
                    .or_else(|| candidates.get(worker_id % candidates.len().max(1)).copied())
                    .ok_or_else(|| invalid("no logical processors discovered in topology"))?
            };
            used_cpus.insert(worker_cpu);
            let cpu_numa_node = self.cpu_numa_node(worker_cpu);
            let numa_local = match (nic_node, cpu_numa_node) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            };
            plan.push(HardwareQueueBinding {
                nic_index,
                queue_id,
                rss_processor: rss_cpu,
                worker_cpu,
                processor_group: worker_cpu.group,
                cpu_numa_node,
                nic_numa_node: nic_node,
                numa_local,
                l3_cache_domain: self.cpu_l3_domain(worker_cpu),
                exclusive_worker_id: worker_id,
            });
        }
        Ok(plan)
    }
}

fn last() -> io::Error {
    io::Error::last_os_error()
}
fn utf16(s: &[u16]) -> String {
    String::from_utf16_lossy(&s[..s.iter().position(|&v| v == 0).unwrap_or(s.len())])
}
fn guid(g: GUID) -> String {
    let b = g.data4;
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1, g.data2, g.data3, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
    )
}
pub(super) fn system_dir() -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 32_768];
    let n = unsafe {
        GetSystemDirectoryW(
            buf.as_mut_ptr(),
            u32::try_from(buf.len()).map_err(io::Error::other)?,
        )
    } as usize;
    if n == 0 {
        return Err(last());
    }
    if n >= buf.len() {
        return Err(invalid("system directory too long"));
    }
    Ok(PathBuf::from(OsString::from_wide(&buf[..n])))
}

/// Query twice, retry if CPU hot-add changed the allocation size. Buffer
/// alignment is sufficient for every Windows relationship variant.
fn records(kind: i32, mut visit: impl FnMut(i32, &[u8]) -> io::Result<()>) -> io::Result<()> {
    let mut length = 0;
    let mut words: Vec<usize> = Vec::new();
    loop {
        let p = if words.is_empty() {
            null_mut()
        } else {
            words.as_mut_ptr().cast()
        };
        if unsafe { GetLogicalProcessorInformationEx(kind, p, &raw mut length) } != 0 {
            break;
        }
        let e = last();
        if e.raw_os_error() != Some(i32::from_ne_bytes(ERROR_INSUFFICIENT_BUFFER.to_ne_bytes())) {
            return Err(e);
        }
        if length == 0 || length > 64 << 20 {
            return Err(invalid("invalid Windows topology size"));
        }
        words.resize((length as usize).div_ceil(size_of::<usize>()), 0);
    }
    if length as usize > words.len() * size_of::<usize>() {
        return Err(invalid("oversized topology reply"));
    }
    let mut bytes =
        unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), length as usize) };
    while !bytes.is_empty() {
        if bytes.len() < 8 {
            return Err(invalid("truncated relationship header"));
        }
        let kind = i32::from_ne_bytes(record_field::<4>(bytes, 0)?);
        let n = u32::from_ne_bytes(record_field::<4>(bytes, 4)?) as usize;
        if !(8..=bytes.len()).contains(&n) {
            return Err(invalid("invalid relationship extent"));
        }
        visit(kind, &bytes[8..n])?;
        bytes = &bytes[n..];
    }
    Ok(())
}

fn read_masks(body: &[u8], offset: usize, count: usize) -> io::Result<Vec<Cpu>> {
    let raw = body
        .get(offset..)
        .and_then(|b| b.get(..count.checked_mul(size_of::<GROUP_AFFINITY>())?))
        .ok_or_else(|| invalid("truncated affinity masks"))?;
    let mut cpus = Vec::new();
    for bytes in raw.as_chunks::<{ size_of::<GROUP_AFFINITY>() }>().0 {
        let mask = usize::from_ne_bytes(record_field::<{ size_of::<usize>() }>(bytes, 0)?);
        let group =
            u16::from_ne_bytes(record_field::<2>(bytes, offset_of!(GROUP_AFFINITY, Group))?);
        for bit in 0..usize::BITS {
            if mask & (1usize << bit) != 0 {
                cpus.push(Cpu {
                    group,
                    number: u8::try_from(bit).map_err(io::Error::other)?,
                });
            }
        }
    }
    Ok(cpus)
}

fn record_field<const N: usize>(record: &[u8], offset: usize) -> io::Result<[u8; N]> {
    let end = offset
        .checked_add(N)
        .ok_or_else(|| invalid("record field overflow"))?;
    record
        .get(offset..end)
        .and_then(|value| value.try_into().ok())
        .ok_or_else(|| invalid("truncated topology field"))
}

///
/// # Errors
/// Windows topology discovery fails or returns a malformed group record.
pub fn processor_groups() -> io::Result<Vec<ProcessorGroupInfo>> {
    let mut groups = Vec::new();
    records(RelationGroup, |_, b| {
        let off = offset_of!(GROUP_RELATIONSHIP, GroupInfo);
        let p_active = offset_of!(GROUP_RELATIONSHIP, ActiveGroupCount);
        if b.len() < off || b.len() < p_active + 2 {
            return Err(invalid("short group relationship"));
        }
        let active_count = u16::from_ne_bytes(record_field(b, p_active)?) as usize;
        let stride = size_of::<PROCESSOR_GROUP_INFO>();
        let span = active_count
            .checked_mul(stride)
            .and_then(|s| off.checked_add(s))
            .ok_or_else(|| invalid("group info overflow"))?;
        if b.len() < span {
            return Err(invalid("truncated PROCESSOR_GROUP_INFO array"));
        }
        for idx in 0..active_count {
            let at = off + idx * stride;
            let entry = b
                .get(at..at + stride)
                .ok_or_else(|| invalid("truncated group entry"))?;
            let max_p = *entry
                .get(offset_of!(PROCESSOR_GROUP_INFO, MaximumProcessorCount))
                .ok_or_else(|| invalid("missing maximum processor count"))?;
            let act_p = *entry
                .get(offset_of!(PROCESSOR_GROUP_INFO, ActiveProcessorCount))
                .ok_or_else(|| invalid("missing active processor count"))?;
            let mask_off = offset_of!(PROCESSOR_GROUP_INFO, ActiveProcessorMask);
            let mask = usize::from_ne_bytes(record_field(entry, mask_off)?);
            groups.push(ProcessorGroupInfo {
                group: u16::try_from(idx).map_err(io::Error::other)?,
                maximum_processors: max_p,
                active_processors: act_p,
                active_mask: mask,
            });
        }
        Ok(())
    })?;
    Ok(groups)
}

fn l3_cache_domains() -> BTreeMap<Cpu, u32> {
    let mut map = BTreeMap::new();
    let mut domain_id = 0u32;
    let _ = records(RelationCache, |_, b| {
        let off = offset_of!(CACHE_RELATIONSHIP, Anonymous);
        if b.len() < off {
            return Err(invalid("short cache relationship"));
        }
        let level = b[offset_of!(CACHE_RELATIONSHIP, Level)];
        if level != 3 {
            return Ok(());
        }
        let p_gc = offset_of!(CACHE_RELATIONSHIP, GroupCount);
        let gc = u16::from_ne_bytes(record_field(b, p_gc)?).max(1);
        for cpu in read_masks(b, off, gc.into())? {
            map.insert(cpu, domain_id);
        }
        domain_id = domain_id.saturating_add(1);
        Ok(())
    });
    map
}

///
/// # Errors
/// Windows topology discovery fails or records are malformed.
pub fn core_inventory() -> io::Result<Vec<PhysicalCore>> {
    let mut nodes = BTreeMap::new();
    let mut add_node = |_: i32, b: &[u8]| {
        let off = offset_of!(NUMA_NODE_RELATIONSHIP, Anonymous);
        if b.len() < off {
            return Err(invalid("short NUMA relationship"));
        }
        let node = u32::from_ne_bytes(record_field(b, 0)?);
        let p = offset_of!(NUMA_NODE_RELATIONSHIP, GroupCount);
        let groups = u16::from_ne_bytes(record_field(b, p)?).max(1);
        for cpu in read_masks(b, off, groups.into())? {
            nodes.insert(cpu, node);
        }
        Ok(())
    };
    if let Err(e) = records(RelationNumaNodeEx, &mut add_node) {
        if e.raw_os_error() != Some(i32::from_ne_bytes(ERROR_INVALID_PARAMETER.to_ne_bytes())) {
            return Err(e);
        }
        records(RelationNumaNode, &mut add_node)?;
    }
    let l3 = l3_cache_domains();
    let mut cores = Vec::new();
    let mut seen = BTreeSet::new();
    records(RelationProcessorCore, |_, b| {
        let off = offset_of!(PROCESSOR_RELATIONSHIP, GroupMask);
        if b.len() < off {
            return Err(invalid("short core relationship"));
        }
        let p = offset_of!(PROCESSOR_RELATIONSHIP, GroupCount);
        let count = u16::from_ne_bytes(record_field(b, p)?);
        let siblings = read_masks(b, off, count.into())?;
        if siblings.is_empty() || siblings.iter().any(|c| !seen.insert(*c)) {
            return Err(invalid("overlapping or empty physical core"));
        }
        let first = siblings
            .first()
            .ok_or_else(|| invalid("empty physical core"))?;
        let node = nodes
            .get(first)
            .copied()
            .filter(|n| siblings.iter().all(|cpu| nodes.get(cpu) == Some(n)));
        let l3_cache_domain = l3.get(first).copied();
        cores.push(PhysicalCore {
            siblings,
            numa_node: node,
            efficiency_class: *b
                .get(offset_of!(PROCESSOR_RELATIONSHIP, EfficiencyClass))
                .ok_or_else(|| invalid("missing efficiency class"))?,
            l3_cache_domain,
        });
        Ok(())
    })?;
    Ok(cores)
}

#[derive(Default)]
struct DeviceHardwareInfo {
    numa_node: Option<u32>,
    pcie_location: Option<String>,
}

struct Devices(HDEVINFO);
impl Drop for Devices {
    fn drop(&mut self) {
        if unsafe { SetupDiDestroyDeviceInfoList(self.0) } == 0 {
            super::cleanup_error("SetupDiDestroyDeviceInfoList", &last());
        }
    }
}

fn read_device_properties(
    set: HDEVINFO,
    dev: &SP_DEVINFO_DATA,
    diagnostics: &mut Vec<String>,
) -> io::Result<DeviceHardwareInfo> {
    let mut node = 0u32;
    let mut ty = 0;
    let mut used = 0;
    let numa_node = if unsafe {
        SetupDiGetDevicePropertyW(
            set,
            dev,
            &DEVPKEY_Device_Numa_Node,
            &raw mut ty,
            (&raw mut node).cast(),
            4,
            &raw mut used,
            0,
        )
    } != 0
        && ty == DEVPROP_TYPE_UINT32
        && used == 4
        && node != u32::MAX
    {
        Some(node)
    } else {
        let e = last();
        if e.raw_os_error() != Some(1168) && e.raw_os_error() != Some(0) {
            diagnostics.push(format!("NUMA property on device {}: {e}", dev.DevInst));
        }
        None
    };

    let mut loc_buf = [0u16; 128];
    let mut loc_ty = 0;
    let mut loc_used = 0;
    let pcie_location = if unsafe {
        SetupDiGetDevicePropertyW(
            set,
            dev,
            &DEVPKEY_Device_LocationInfo,
            &raw mut loc_ty,
            loc_buf.as_mut_ptr().cast(),
            u32::try_from(size_of_val(&loc_buf)).map_err(io::Error::other)?,
            &raw mut loc_used,
            0,
        )
    } != 0
        && loc_ty == DEVPROP_TYPE_STRING
        && loc_used >= 2
    {
        let s = utf16(&loc_buf);
        (!s.is_empty()).then_some(s)
    } else {
        None
    };

    Ok(DeviceHardwareInfo {
        numa_node,
        pcie_location,
    })
}

fn read_device_netcfg_id(
    set: HDEVINFO,
    dev: &SP_DEVINFO_DATA,
    diagnostics: &mut Vec<String>,
) -> io::Result<Option<String>> {
    let key =
        unsafe { SetupDiOpenDevRegKey(set, dev, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_QUERY_VALUE) };
    if key == INVALID_HANDLE_VALUE {
        diagnostics.push(format!("device-to-NIC mapping: {}", last()));
        return Ok(None);
    }
    let mut s = [0u16; 64];
    let mut n = u32::try_from(size_of_val(&s)).map_err(io::Error::other)?;
    let rc = unsafe {
        RegGetValueW(
            key,
            null(),
            w!("NetCfgInstanceId"),
            RRF_RT_REG_SZ,
            null_mut(),
            s.as_mut_ptr().cast(),
            &raw mut n,
        )
    };
    let closed = unsafe { RegCloseKey(key) };
    if closed != 0 {
        diagnostics.push(format!("RegCloseKey returned {closed}"));
    }
    if rc != 0 {
        diagnostics.push(format!("NetCfgInstanceId query returned {rc}"));
        return Ok(None);
    }
    Ok(Some(
        utf16(&s).trim_matches(['{', '}']).to_ascii_lowercase(),
    ))
}

fn device_inventory(
    diagnostics: &mut Vec<String>,
) -> io::Result<BTreeMap<String, DeviceHardwareInfo>> {
    let h = unsafe { SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, null(), null_mut(), DIGCF_PRESENT) };
    if h == -1 {
        return Err(last());
    }
    let set = Devices(h);
    let mut info_map = BTreeMap::new();
    for i in 0..u32::MAX {
        let mut dev = SP_DEVINFO_DATA {
            cbSize: u32::try_from(size_of::<SP_DEVINFO_DATA>()).map_err(io::Error::other)?,
            ..Default::default()
        };
        if unsafe { SetupDiEnumDeviceInfo(set.0, i, &raw mut dev) } == 0 {
            let e = last();
            if e.raw_os_error() == Some(i32::from_ne_bytes(ERROR_NO_MORE_ITEMS.to_ne_bytes())) {
                break;
            }
            return Err(e);
        }
        let info = read_device_properties(set.0, &dev, diagnostics)?;
        if info.numa_node.is_none() && info.pcie_location.is_none() {
            continue;
        }
        if let Some(id) = read_device_netcfg_id(set.0, &dev, diagnostics)? {
            info_map.insert(id, info);
        }
    }
    Ok(info_map)
}

struct UnicastTableGuard(*mut MIB_UNICASTIPADDRESS_TABLE);
impl Drop for UnicastTableGuard {
    fn drop(&mut self) {
        unsafe { FreeMibTable(self.0.cast()) };
    }
}

struct IfTableGuard(*mut windows_sys::Win32::NetworkManagement::IpHelper::MIB_IF_TABLE2);
impl Drop for IfTableGuard {
    fn drop(&mut self) {
        unsafe { FreeMibTable(self.0.cast()) };
    }
}

fn unicast_addresses_by_ifindex(diagnostics: &mut Vec<String>) -> BTreeMap<u32, Vec<IpAddr>> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = null_mut();
    let rc = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &raw mut table) };
    if rc != 0 || table.is_null() {
        diagnostics.push(format!("GetUnicastIpAddressTable returned {rc}"));
        return BTreeMap::new();
    }
    let guard = UnicastTableGuard(table);
    let count = unsafe { (*guard.0).NumEntries } as usize;
    let first = unsafe { ptr::addr_of!((*guard.0).Table).cast::<MIB_UNICASTIPADDRESS_ROW>() };
    let rows = unsafe { std::slice::from_raw_parts(first, count) };
    let mut map: BTreeMap<u32, Vec<IpAddr>> = BTreeMap::new();
    for row in rows {
        let family = unsafe { row.Address.si_family };
        let ip = if family == AF_INET {
            let addr = unsafe { row.Address.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes();
            let v4 = Ipv4Addr::from(addr);
            if v4.is_unspecified() || v4.is_loopback() {
                continue;
            }
            IpAddr::V4(v4)
        } else if family == AF_INET6 {
            let addr = unsafe { row.Address.Ipv6.sin6_addr.u.Byte };
            let v6 = Ipv6Addr::from(addr);
            if v6.is_unspecified() || v6.is_loopback() || v6.is_unicast_link_local() {
                continue;
            }
            IpAddr::V6(v6)
        } else {
            continue;
        };
        let list = map.entry(row.InterfaceIndex).or_default();
        if !list.contains(&ip) {
            list.push(ip);
        }
    }
    map
}

///
/// # Errors
/// Windows adapter or processor topology discovery fails.
pub fn discover() -> io::Result<Topology> {
    let processor_groups = processor_groups().unwrap_or_default();
    let cores = core_inventory()?;
    let numa_nodes: Vec<u32> = cores
        .iter()
        .filter_map(|c| c.numa_node)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut diagnostics = Vec::new();
    // Device properties can be absent on a VM. Node zero is unambiguous
    // only when Windows also reports zero as the highest available node.
    let mut highest = u32::MAX;
    let single_node = if unsafe { GetNumaHighestNodeNumber(&raw mut highest) } == 0 {
        diagnostics.push(format!("GetNumaHighestNodeNumber: {}", last()));
        false
    } else {
        highest == 0 && !cores.is_empty() && cores.iter().all(|c| c.numa_node == Some(0))
    };
    let devices = device_inventory(&mut diagnostics).unwrap_or_else(|e| {
        diagnostics.push(format!("SetupAPI: {e}"));
        BTreeMap::default()
    });
    let rss = rss::settings(&mut diagnostics).unwrap_or_else(|e| {
        diagnostics.push(format!("RSS inventory: {e}"));
        BTreeMap::default()
    });
    let unicast = unicast_addresses_by_ifindex(&mut diagnostics);

    let mut table = null_mut();
    let rc = unsafe { GetIfTable2(&raw mut table) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(i32::from_ne_bytes(
            rc.to_ne_bytes(),
        )));
    }
    if table.is_null() {
        return Err(invalid("GetIfTable2 returned a null table"));
    }
    let table = IfTableGuard(table);
    let n = unsafe { (*table.0).NumEntries } as usize;
    let first = unsafe { ptr::addr_of!((*table.0).Table).cast::<MIB_IF_ROW2>() };
    let rows = unsafe { std::slice::from_raw_parts(first, n) };
    let nics = rows
        .iter()
        .map(|r| {
            let id = guid(r.InterfaceGuid);
            let name = utf16(&r.Alias);
            let description = utf16(&r.Description);
            let dev_hw = devices.get(&id);
            let placement = dev_hw
                .and_then(|d| d.numa_node)
                .map(|n| (n, NumaSource::DeviceProperty))
                .or_else(|| single_node.then_some((0, NumaSource::SingleSystemNode)));
            let (numa_node, numa_source) = placement.unzip();
            let mac = (r.PhysicalAddressLength == 6).then(|| {
                let mut m = [0u8; 6];
                m.copy_from_slice(&r.PhysicalAddress[..6]);
                m
            });
            let desc_lower = description.to_ascii_lowercase();
            let is_virtual_function = desc_lower.contains("virtual function")
                || desc_lower.contains("sr-iov")
                || desc_lower.contains(" vf ")
                || desc_lower.ends_with(" vf");
            Nic {
                index: r.InterfaceIndex,
                luid: unsafe { r.InterfaceLuid.Value },
                numa_node,
                numa_source,
                rss: rss.get(&name.to_lowercase()).copied(),
                guid: id,
                name,
                description,
                mac,
                unicast_ips: unicast.get(&r.InterfaceIndex).cloned().unwrap_or_default(),
                mtu: r.Mtu,
                transmit_link_speed_bps: r.TransmitLinkSpeed,
                receive_link_speed_bps: r.ReceiveLinkSpeed,
                up: r.OperStatus == 1,
                hardware: r.InterfaceAndOperStatusFlags._bitfield & 1 != 0,
                is_virtual_function,
                pcie_location: dev_hw.and_then(|d| d.pcie_location.clone()),
                interface_type: r.Type,
            }
        })
        .collect();
    Ok(Topology {
        processor_groups,
        numa_nodes,
        cores,
        nics,
        diagnostics,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn group_masks_keep_processor_groups_distinct() {
        let mut b = [0u8; 32];
        b[0] = 3;
        b[16] = 1;
        b[24] = 1;
        assert_eq!(
            read_masks(&b, 0, 2).unwrap(),
            [
                Cpu {
                    group: 0,
                    number: 0
                },
                Cpu {
                    group: 0,
                    number: 1
                },
                Cpu {
                    group: 1,
                    number: 0
                }
            ]
        );
        assert!(read_masks(&b[..31], 0, 2).is_err());
    }
    #[test]
    fn real_cpu_discovery_has_no_sibling_duplicates() {
        let c = core_inventory().unwrap();
        assert!(!c.is_empty());
        let cpus: BTreeSet<_> = c.iter().flat_map(|c| c.siblings.iter().copied()).collect();
        assert_eq!(
            cpus.len(),
            c.iter().map(|c| c.siblings.len()).sum::<usize>()
        );
    }
    #[test]
    fn verified_queue_plan_enforces_exclusive_ownership_and_numa_locality() {
        let topo = Topology {
            processor_groups: vec![
                ProcessorGroupInfo {
                    group: 0,
                    maximum_processors: 64,
                    active_processors: 2,
                    active_mask: 3,
                },
                ProcessorGroupInfo {
                    group: 1,
                    maximum_processors: 64,
                    active_processors: 2,
                    active_mask: 3,
                },
            ],
            numa_nodes: vec![0, 1],
            cores: vec![
                PhysicalCore {
                    siblings: vec![
                        Cpu {
                            group: 0,
                            number: 0,
                        },
                        Cpu {
                            group: 0,
                            number: 1,
                        },
                    ],
                    numa_node: Some(0),
                    efficiency_class: 0,
                    l3_cache_domain: Some(0),
                },
                PhysicalCore {
                    siblings: vec![
                        Cpu {
                            group: 1,
                            number: 4,
                        },
                        Cpu {
                            group: 1,
                            number: 5,
                        },
                    ],
                    numa_node: Some(1),
                    efficiency_class: 0,
                    l3_cache_domain: Some(1),
                },
            ],
            nics: vec![Nic {
                index: 22,
                numa_node: Some(1),
                numa_source: Some(NumaSource::DeviceProperty),
                mtu: 9000,
                up: true,
                hardware: true,
                ..Default::default()
            }],
            diagnostics: Vec::new(),
        };
        let plan = topo
            .build_verified_queue_plan(
                &[
                    (
                        22,
                        0,
                        Some(Cpu {
                            group: 1,
                            number: 4,
                        }),
                    ),
                    (22, 1, None),
                ],
                true,
            )
            .unwrap();
        assert_eq!(plan.len(), 2);
        assert_eq!(
            plan[0].worker_cpu,
            Cpu {
                group: 1,
                number: 4
            }
        );
        assert!(plan[0].numa_local);
        assert_eq!(
            plan[1].worker_cpu,
            Cpu {
                group: 1,
                number: 5
            }
        );
        assert!(plan[1].numa_local);

        // Duplicate hardware queue ownership must be rejected.
        assert!(
            topo.build_verified_queue_plan(&[(22, 0, None), (22, 0, None)], true)
                .is_err()
        );
    }
}
