use super::{api::RingInfo, invalid};
use std::{
    io,
    marker::PhantomData,
    mem::{align_of, size_of},
    ptr::{self, NonNull},
    sync::atomic::{
        AtomicU32,
        Ordering::{Acquire, Release},
    },
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE, PAGE_GUARD, PAGE_READWRITE,
    VirtualQuery,
};

/// Cache-line isolation applies to our metadata. Driver-owned producer,
/// consumer and flags stay at the ABI's offsets in the shared mapping.
#[repr(align(64))]
pub(super) struct Ring<T: Copy> {
    producer: NonNull<AtomicU32>,
    consumer: NonNull<AtomicU32>,
    flags: NonNull<AtomicU32>,
    data: NonNull<u8>,
    stride: usize,
    size: u32,
    marker: PhantomData<T>,
}
impl<T: Copy> Ring<T> {
    pub fn map(info: RingInfo, expected: u32) -> io::Result<Self> {
        let n = info.count;
        let stride = info.stride as usize;
        if !n.is_power_of_two()
            || n != expected
            || info.base.is_null()
            || stride < size_of::<T>()
            || !stride.is_multiple_of(align_of::<T>())
        {
            return Err(invalid("invalid XSK ring geometry"));
        }
        let mut region = MEMORY_BASIC_INFORMATION::default();
        let written = unsafe {
            VirtualQuery(
                info.base.cast(),
                &mut region,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if written == 0 {
            return Err(io::Error::last_os_error());
        }
        if written != size_of::<MEMORY_BASIC_INFORMATION>()
            || region.State != MEM_COMMIT
            || region.Protect & PAGE_GUARD != 0
            || !matches!(
                region.Protect & 0xff,
                PAGE_READWRITE | PAGE_EXECUTE_READWRITE
            )
        {
            return Err(invalid("unusable XSK ring mapping"));
        }
        let delta = (info.base as usize)
            .checked_sub(region.BaseAddress as usize)
            .ok_or_else(|| invalid("mapping base"))?;
        let available = region
            .RegionSize
            .checked_sub(delta)
            .ok_or_else(|| invalid("mapping length"))?;
        let descriptors = info.descriptors as usize;
        let end = (n as usize)
            .checked_mul(stride)
            .and_then(|s| s.checked_add(descriptors))
            .ok_or_else(|| invalid("descriptor span overflow"))?;
        let fields = [info.producer, info.consumer, info.flags];
        if end > available || !((info.base as usize) + descriptors).is_multiple_of(align_of::<T>())
        {
            return Err(invalid("invalid descriptor mapping"));
        }
        for (i, &field) in fields.iter().enumerate() {
            let at = field as usize;
            if at + 4 > available
                || !((info.base as usize) + at).is_multiple_of(4)
                || (at < end && at + 4 > descriptors)
                || fields[..i].contains(&field)
            {
                return Err(invalid("invalid shared ring index"));
            }
        }
        // All pointers are within the committed driver mapping and properly aligned.
        let index = |at: u32| unsafe {
            NonNull::new_unchecked(info.base.add(at as usize).cast::<AtomicU32>())
        };
        Ok(Self {
            producer: index(info.producer),
            consumer: index(info.consumer),
            flags: index(info.flags),
            data: unsafe { NonNull::new_unchecked(info.base.add(descriptors)) },
            stride,
            size: n,
            marker: PhantomData,
        })
    }
    pub fn read_flags(&self) -> u32 {
        unsafe { self.flags.as_ref() }.load(Acquire)
    }
    fn occupancy(&self) -> io::Result<(u32, u32, u32)> {
        let p = unsafe { self.producer.as_ref() }.load(Acquire);
        let c = unsafe { self.consumer.as_ref() }.load(Acquire);
        let used = p.wrapping_sub(c);
        if used > self.size {
            return Err(invalid("corrupt XSK ring counters"));
        }
        Ok((p, c, used))
    }
    pub fn readable(&self, limit: usize) -> io::Result<(u32, usize)> {
        let (_, c, n) = self.occupancy()?;
        Ok((c, limit.min(n as usize)))
    }
    pub fn writable(&self, limit: usize) -> io::Result<(u32, usize)> {
        let (p, _, n) = self.occupancy()?;
        Ok((p, limit.min((self.size - n) as usize)))
    }
    fn slot(&self, index: u32) -> *mut T {
        unsafe {
            self.data
                .as_ptr()
                .add((index & (self.size - 1)) as usize * self.stride)
                .cast()
        }
    }
    pub fn read(&self, index: u32) -> T {
        unsafe { ptr::read_volatile(self.slot(index)) }
    }
    pub fn write(&mut self, index: u32, value: T) {
        unsafe { ptr::write_volatile(self.slot(index), value) }
    }
    pub fn consume(&mut self, from: u32, n: usize) {
        unsafe { self.consumer.as_ref() }.store(from.wrapping_add(n as u32), Release)
    }
    pub fn publish(&mut self, from: u32, n: usize) {
        unsafe { self.producer.as_ref() }.store(from.wrapping_add(n as u32), Release)
    }
}
