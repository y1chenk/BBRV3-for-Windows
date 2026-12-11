use super::{Config, io};
use bbr3_edge_relay::interceptor::{Cpu, core_inventory};
use std::collections::BTreeMap;
use windows_sys::Win32::System::{
    SystemInformation::GROUP_AFFINITY,
    Threading::{GetCurrentThread, SetThreadGroupAffinity},
};

/// Distribute workers across NUMA nodes before using another core on a node.
/// Visit SMT siblings only after every physical core has a representative.
pub(super) fn placements(config: &Config) -> io::Result<Vec<Option<Cpu>>> {
    let mut cores = core_inventory()?;
    cores.sort_by_key(|c| std::cmp::Reverse(c.efficiency_class));
    let mut cpus = Vec::new();
    for sibling in 0..cores.iter().map(|c| c.siblings.len()).max().unwrap_or(0) {
        let mut nodes = BTreeMap::<_, Vec<_>>::new();
        for core in &cores {
            if let Some(cpu) = core.siblings.get(sibling) {
                nodes.entry(core.numa_node).or_default().push(*cpu);
            }
        }
        let width = nodes.values().map(Vec::len).max().unwrap_or(0);
        for i in 0..width {
            cpus.extend(nodes.values().filter_map(|v| v.get(i)).copied());
        }
    }
    let n = if config.runtime.workers == 0 {
        cores.len().min(config.max_flows).clamp(1, 256)
    } else {
        config.runtime.workers
    };
    if n > cpus.len() {
        return Err(io::Error::other(
            "more workers requested than active logical processors",
        ));
    }
    Ok(cpus
        .into_iter()
        .take(n)
        .map(|cpu| config.runtime.pin_cores.then_some(cpu))
        .collect())
}

pub(super) fn pin(cpu: Option<Cpu>) -> io::Result<()> {
    if let Some(cpu) = cpu {
        let affinity = GROUP_AFFINITY {
            Group: cpu.group,
            Mask: 1usize << cpu.number,
            Reserved: [0; 3],
        };
        // The structure contains a single active CPU from the Windows topology inventory.
        if unsafe {
            SetThreadGroupAffinity(
                GetCurrentThread(),
                &raw const affinity,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
