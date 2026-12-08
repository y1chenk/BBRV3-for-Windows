use super::super::{FRAME_ALIGNMENT, cleanup_error, invalid};
use std::{
    io,
    mem::size_of_val,
    ptr::{NonNull, null},
    sync::Mutex,
};
use windows_sys::Win32::System::{
    Memory::*,
    ProcessStatus::{K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION},
    Threading::{GetCurrentProcess, GetNumaHighestNodeNumber},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Limits {
    min: usize,
    max: usize,
    flags: u32,
}
impl Limits {
    fn get() -> io::Result<Self> {
        let mut value = Self {
            min: 0,
            max: 0,
            flags: 0,
        };
        if unsafe {
            GetProcessWorkingSetSizeEx(
                GetCurrentProcess(),
                &mut value.min,
                &mut value.max,
                &mut value.flags,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(value)
    }
    fn set(self) -> io::Result<()> {
        if unsafe {
            SetProcessWorkingSetSizeEx(GetCurrentProcess(), self.min, self.max, self.flags)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    fn plus(self, bytes: usize) -> io::Result<Self> {
        Ok(Self {
            min: self
                .min
                .checked_add(bytes)
                .ok_or_else(|| invalid("working set overflow"))?,
            max: self
                .max
                .checked_add(bytes)
                .ok_or_else(|| invalid("working set overflow"))?,
            flags: self.flags,
        })
    }
}
#[derive(Default)]
struct Budget {
    base: Option<Limits>,
    applied: Option<Limits>,
    reserved: usize,
}
// Only the allocation/teardown path changes the process-wide quota.
static BUDGET: Mutex<Budget> = Mutex::new(Budget {
    base: None,
    applied: None,
    reserved: 0,
});
struct Reservation(usize);
impl Reservation {
    fn new(bytes: usize) -> io::Result<Self> {
        let mut b = BUDGET.lock().unwrap_or_else(|e| e.into_inner());
        let current = Limits::get()?;
        if b.applied.is_some_and(|v| v != current) {
            return Err(io::Error::other(
                "process working-set limits changed externally",
            ));
        }
        let base = b.base.unwrap_or(current);
        let total = b
            .reserved
            .checked_add(bytes)
            .ok_or_else(|| invalid("total UMEM overflow"))?;
        let target = base.plus(total)?;
        target.set()?;
        // Windows may round sizes or normalize quota flags.
        let applied = match Limits::get() {
            Ok(v) => v,
            Err(e) => {
                if let Err(restore) = current.set() {
                    cleanup_error("restore working set", &restore);
                }
                return Err(e);
            }
        };
        *b = Budget {
            base: Some(base),
            applied: Some(applied),
            reserved: total,
        };
        Ok(Self(bytes))
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        let mut b = BUDGET.lock().unwrap_or_else(|e| e.into_inner());
        b.reserved -= self.0;
        if let (Some(base), Some(applied)) = (b.base, b.applied) {
            match Limits::get() {
                Ok(current) if current == applied => {
                    match base
                        .plus(b.reserved)
                        .and_then(|v| v.set())
                        .and_then(|()| Limits::get())
                    {
                        Ok(now) => b.applied = Some(now),
                        Err(e) => cleanup_error("restore process working set", &e),
                    }
                }
                Ok(_) => {}
                Err(e) => cleanup_error("read process working set", &e),
            }
        }
        if b.reserved == 0 {
            *b = Budget::default();
        }
    }
}

pub(super) struct Arena {
    pub base: NonNull<u8>,
    pub bytes: usize,
    locked: bool,
    _quota: Reservation,
}
impl Arena {
    pub fn new(bytes: usize, node: u32) -> io::Result<Self> {
        if bytes == 0
            || bytes > u32::MAX as usize
            || !bytes.is_multiple_of(FRAME_ALIGNMENT as usize)
            || node >= 64
        {
            return Err(invalid(
                "invalid UMEM size or NUMA node outside working-set reporting range",
            ));
        }
        // PSAPI_WORKING_SET_EX_BLOCK::Node is only six bits. Do not accept
        // apparent matches on a host where larger node IDs could alias.
        let mut highest = 0;
        if unsafe { GetNumaHighestNodeNumber(&mut highest) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if highest >= 64 || node > highest {
            return Err(invalid(
                "requested NUMA placement cannot be verified on this host",
            ));
        }
        let quota = Reservation::new(bytes)?;
        let p = unsafe {
            VirtualAllocExNuma(
                GetCurrentProcess(),
                null(),
                bytes,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
                node,
            )
        };
        let base = NonNull::new(p.cast::<u8>()).ok_or_else(io::Error::last_os_error)?;
        let mut arena = Self {
            base,
            bytes,
            locked: false,
            _quota: quota,
        };
        if !(base.as_ptr() as usize).is_multiple_of(FRAME_ALIGNMENT as usize) {
            return Err(invalid("unaligned UMEM allocation"));
        }
        if unsafe { VirtualLock(p, bytes) } == 0 {
            return Err(io::Error::last_os_error());
        }
        arena.locked = true;
        arena.verify_node(node)?;
        Ok(arena)
    }
    fn verify_node(&self, node: u32) -> io::Result<()> {
        // VirtualAllocExNuma expresses a preference. Verify each resident page
        // after VirtualLock has faulted it in and before the XSK can own it.
        let mut pages = [PSAPI_WORKING_SET_EX_INFORMATION::default(); 256];
        let step = FRAME_ALIGNMENT as usize;
        for first in (0..self.bytes / step).step_by(pages.len()) {
            let n = (self.bytes / step - first).min(pages.len());
            let batch = &mut pages[..n];
            for (i, page) in batch.iter_mut().enumerate() {
                page.VirtualAddress = unsafe { self.base.as_ptr().add((first + i) * step) }.cast();
            }
            if unsafe {
                K32QueryWorkingSetEx(
                    GetCurrentProcess(),
                    batch.as_mut_ptr().cast(),
                    size_of_val(batch) as u32,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            for p in batch {
                let attr = unsafe { p.VirtualAttributes.Flags };
                let resident = attr & 1 != 0;
                let locked = attr & (1 << 22) != 0;
                if !resident || !locked || (attr >> 16) & 63 != node as usize {
                    return Err(io::Error::other(
                        "UMEM page is not locked on the requested NUMA node",
                    ));
                }
            }
        }
        Ok(())
    }
}
impl Drop for Arena {
    fn drop(&mut self) {
        let p = self.base.as_ptr().cast();
        if self.locked && unsafe { VirtualUnlock(p, self.bytes) } == 0 {
            cleanup_error("VirtualUnlock", &io::Error::last_os_error());
        }
        if unsafe { VirtualFree(p, 0, MEM_RELEASE) } == 0 {
            cleanup_error("VirtualFree", &io::Error::last_os_error());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verify_locked_pages_and_restore_working_set() {
        let before = Limits::get().unwrap();
        // Query the node on which this test thread currently runs. This test
        // never registers memory with a driver or binds to a live interface.
        use windows_sys::Win32::System::{
            Kernel::PROCESSOR_NUMBER,
            Threading::{GetCurrentProcessorNumberEx, GetNumaProcessorNodeEx},
        };
        let mut cpu = PROCESSOR_NUMBER::default();
        unsafe { GetCurrentProcessorNumberEx(&mut cpu) };
        let mut node = 0;
        if unsafe { GetNumaProcessorNodeEx(&cpu, &mut node) } == 0 {
            panic!("{}", io::Error::last_os_error())
        }
        match Arena::new(64 * 1024, node.into()) {
            Ok(arena) => {
                arena.verify_node(node.into()).unwrap();
                drop(arena);
                println!("locked_umem_bytes=65536 verified_numa_node={node}");
            }
            Err(e) if matches!(e.raw_os_error(), Some(5 | 1314 | 1453 | 1455)) => {
                println!("working_set_quota_unavailable={e}")
            }
            Err(e) => panic!("UMEM verification: {e}"),
        }
        assert_eq!(Limits::get().unwrap(), before);
    }
}
