//! Read-only startup inventory. Group/mask pairs identify CPUs beyond group zero.
use super::invalid;
mod rss;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    io,
    mem::{offset_of, size_of},
    os::windows::ffi::OsStringExt,
    path::PathBuf,
    ptr::{self, null, null_mut},
};
use windows_sys::{
    Win32::{
        Devices::{
            DeviceAndDriverInstallation::*,
            Properties::{DEVPKEY_Device_Numa_Node, DEVPROP_TYPE_UINT32},
        },
        Foundation::{
            ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_ITEMS,
            INVALID_HANDLE_VALUE,
        },
        NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_ROW2},
        System::{
            Registry::{KEY_QUERY_VALUE, RRF_RT_REG_SZ, RegCloseKey, RegGetValueW},
            SystemInformation::*,
            Threading::GetNumaHighestNodeNumber,
        },
    },
    core::{GUID, w},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Cpu {
    pub group: u16,
    pub number: u8,
}
#[derive(Debug)]
pub struct PhysicalCore {
    pub siblings: Vec<Cpu>,
    pub numa_node: Option<u32>,
    pub efficiency_class: u8,
}
#[derive(Debug, Clone, Copy)]
pub struct Rss {
    pub enabled: bool,
    pub configured_queues: u32,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NumaSource {
    DeviceProperty,
    SingleSystemNode,
}
#[derive(Debug)]
pub struct Nic {
    pub index: u32,
    pub guid: String,
    pub name: String,
    pub description: String,
    pub mtu: u32,
    pub up: bool,
    pub hardware: bool,
    pub interface_type: u32,
    pub numa_node: Option<u32>,
    pub numa_source: Option<NumaSource>,
    pub rss: Option<Rss>,
}
#[derive(Debug)]
pub struct Topology {
    pub cores: Vec<PhysicalCore>,
    pub nics: Vec<Nic>,
    pub diagnostics: Vec<String>,
}
impl Topology {
    /// One representative per distinct physical core on this NUMA node.
    pub fn physical_cpus(&self, node: u32) -> impl Iterator<Item = Cpu> + '_ {
        self.cores
            .iter()
            .filter(move |c| c.numa_node == Some(node))
            .filter_map(|c| c.siblings.first().copied())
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
    let mut buf = [0u16; 32768];
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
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
        if unsafe { GetLogicalProcessorInformationEx(kind, p, &mut length) } != 0 {
            break;
        }
        let e = last();
        if e.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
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
        let kind = i32::from_ne_bytes(bytes[..4].try_into().unwrap());
        let n = u32::from_ne_bytes(bytes[4..8].try_into().unwrap()) as usize;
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
    for bytes in raw.chunks_exact(size_of::<GROUP_AFFINITY>()) {
        let mask = usize::from_ne_bytes(bytes[..size_of::<usize>()].try_into().unwrap());
        let group = u16::from_ne_bytes(
            bytes[offset_of!(GROUP_AFFINITY, Group)..][..2]
                .try_into()
                .unwrap(),
        );
        for bit in 0..usize::BITS {
            if mask & (1usize << bit) != 0 {
                cpus.push(Cpu {
                    group,
                    number: bit as u8,
                });
            }
        }
    }
    Ok(cpus)
}
pub fn core_inventory() -> io::Result<Vec<PhysicalCore>> {
    let mut nodes = BTreeMap::new();
    let mut add_node = |_: i32, b: &[u8]| {
        let off = offset_of!(NUMA_NODE_RELATIONSHIP, Anonymous);
        if b.len() < off {
            return Err(invalid("short NUMA relationship"));
        }
        let node = u32::from_ne_bytes(b[..4].try_into().unwrap());
        let p = offset_of!(NUMA_NODE_RELATIONSHIP, GroupCount);
        let groups = u16::from_ne_bytes(b[p..p + 2].try_into().unwrap()).max(1);
        for cpu in read_masks(b, off, groups.into())? {
            nodes.insert(cpu, node);
        }
        Ok(())
    };
    if let Err(e) = records(RelationNumaNodeEx, &mut add_node) {
        if e.raw_os_error() != Some(ERROR_INVALID_PARAMETER as i32) {
            return Err(e);
        }
        records(RelationNumaNode, &mut add_node)?;
    }
    let mut cores = Vec::new();
    let mut seen = BTreeSet::new();
    records(RelationProcessorCore, |_, b| {
        let off = offset_of!(PROCESSOR_RELATIONSHIP, GroupMask);
        if b.len() < off {
            return Err(invalid("short core relationship"));
        }
        let p = offset_of!(PROCESSOR_RELATIONSHIP, GroupCount);
        let count = u16::from_ne_bytes(b[p..p + 2].try_into().unwrap());
        let siblings = read_masks(b, off, count.into())?;
        if siblings.is_empty() || siblings.iter().any(|c| !seen.insert(*c)) {
            return Err(invalid("overlapping or empty physical core"));
        }
        let node = nodes
            .get(&siblings[0])
            .copied()
            .filter(|n| siblings.iter().all(|cpu| nodes.get(cpu) == Some(n)));
        cores.push(PhysicalCore {
            siblings,
            numa_node: node,
            efficiency_class: b[offset_of!(PROCESSOR_RELATIONSHIP, EfficiencyClass)],
        });
        Ok(())
    })?;
    Ok(cores)
}
struct Devices(HDEVINFO);
impl Drop for Devices {
    fn drop(&mut self) {
        if unsafe { SetupDiDestroyDeviceInfoList(self.0) } == 0 {
            super::cleanup_error("SetupDiDestroyDeviceInfoList", &last());
        }
    }
}
fn device_nodes(diagnostics: &mut Vec<String>) -> io::Result<BTreeMap<String, u32>> {
    let h = unsafe { SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, null(), null_mut(), DIGCF_PRESENT) };
    if h == -1 {
        return Err(last());
    }
    let set = Devices(h);
    let mut nodes = BTreeMap::new();
    for i in 0..u32::MAX {
        let mut dev = SP_DEVINFO_DATA {
            cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        if unsafe { SetupDiEnumDeviceInfo(set.0, i, &mut dev) } == 0 {
            let e = last();
            if e.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                break;
            }
            return Err(e);
        }
        let mut node = 0u32;
        let mut ty = 0;
        let mut used = 0;
        if unsafe {
            SetupDiGetDevicePropertyW(
                set.0,
                &dev,
                &DEVPKEY_Device_Numa_Node,
                &mut ty,
                (&raw mut node).cast(),
                4,
                &mut used,
                0,
            )
        } == 0
        {
            let e = last();
            if e.raw_os_error() != Some(1168) {
                diagnostics.push(format!("NUMA property on device {}: {e}", dev.DevInst));
            }
            continue;
        }
        if ty != DEVPROP_TYPE_UINT32 || used != 4 || node == u32::MAX {
            continue;
        }
        let key = unsafe {
            SetupDiOpenDevRegKey(set.0, &dev, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_QUERY_VALUE)
        };
        if key == INVALID_HANDLE_VALUE {
            diagnostics.push(format!("device-to-NIC mapping: {}", last()));
            continue;
        }
        let mut s = [0u16; 64];
        let mut n = size_of_val(&s) as u32;
        let rc = unsafe {
            RegGetValueW(
                key,
                null(),
                w!("NetCfgInstanceId"),
                RRF_RT_REG_SZ,
                null_mut(),
                s.as_mut_ptr().cast(),
                &mut n,
            )
        };
        let closed = unsafe { RegCloseKey(key) };
        if closed != 0 {
            diagnostics.push(format!("RegCloseKey returned {closed}"));
        }
        if rc != 0 {
            diagnostics.push(format!("NetCfgInstanceId query returned {rc}"));
            continue;
        }
        let id = utf16(&s).trim_matches(['{', '}']).to_ascii_lowercase();
        nodes.insert(id, node);
    }
    Ok(nodes)
}
pub fn discover() -> io::Result<Topology> {
    let cores = core_inventory()?;
    let mut diagnostics = Vec::new();
    // Device properties can be absent on a VM. Node zero is unambiguous
    // only when Windows also reports zero as the highest available node.
    let mut highest = u32::MAX;
    let single_node = if unsafe { GetNumaHighestNodeNumber(&mut highest) } == 0 {
        diagnostics.push(format!("GetNumaHighestNodeNumber: {}", last()));
        false
    } else {
        highest == 0 && !cores.is_empty() && cores.iter().all(|c| c.numa_node == Some(0))
    };
    let nodes = device_nodes(&mut diagnostics).unwrap_or_else(|e| {
        diagnostics.push(format!("SetupAPI: {e}"));
        Default::default()
    });
    let rss = rss::settings(&mut diagnostics).unwrap_or_else(|e| {
        diagnostics.push(format!("RSS inventory: {e}"));
        Default::default()
    });
    let mut table = null_mut();
    let rc = unsafe { GetIfTable2(&mut table) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    if table.is_null() {
        return Err(invalid("GetIfTable2 returned a null table"));
    }
    struct Table(*mut windows_sys::Win32::NetworkManagement::IpHelper::MIB_IF_TABLE2);
    impl Drop for Table {
        fn drop(&mut self) {
            unsafe { FreeMibTable(self.0.cast()) }
        }
    }
    let table = Table(table);
    // The MIB_IF_TABLE2 allocation contains NumEntries trailing rows, including ABI padding.
    let n = unsafe { (*table.0).NumEntries } as usize;
    let first = unsafe { ptr::addr_of!((*table.0).Table).cast::<MIB_IF_ROW2>() };
    let rows = unsafe { std::slice::from_raw_parts(first, n) };
    let nics = rows
        .iter()
        .map(|r| {
            let id = guid(r.InterfaceGuid);
            let name = utf16(&r.Alias);
            let placement = nodes
                .get(&id)
                .map(|&n| (n, NumaSource::DeviceProperty))
                .or_else(|| single_node.then_some((0, NumaSource::SingleSystemNode)));
            let (numa_node, numa_source) = placement.unzip();
            Nic {
                index: r.InterfaceIndex,
                numa_node,
                numa_source,
                rss: rss.get(&name.to_lowercase()).copied(),
                guid: id,
                name,
                description: utf16(&r.Description),
                mtu: r.Mtu,
                up: r.OperStatus == 1,
                hardware: r.InterfaceAndOperStatusFlags._bitfield & 1 != 0,
                interface_type: r.Type,
            }
        })
        .collect();
    Ok(Topology {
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
}
