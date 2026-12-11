use super::{api::RingInfo, invalid};
use std::{
    ffi::c_void,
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
// SAFETY: Shared ring memory mapped by `xdp.sys` is thread-safe when accessed
// exclusively by the owning queue worker.
unsafe impl<T: Copy> Send for Ring<T> {}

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
                &raw mut region,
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
            let end_field = at.checked_add(size_of::<AtomicU32>());
            if end_field.is_none_or(|e| e > available)
                || !((info.base as usize).wrapping_add(at)).is_multiple_of(align_of::<AtomicU32>())
                || (at < end && at + size_of::<AtomicU32>() > descriptors)
                || fields[..i].contains(&field)
            {
                return Err(invalid("invalid shared ring index"));
            }
        }
        // SAFETY: `VirtualQuery` verified that `info.base..info.base + available` is
        // committed read-write memory, `at + size_of::<AtomicU32>() <= available`,
        // `info.base + at` is 4-byte aligned (`align_of::<AtomicU32>()`), and the three
        // shared counter slots are pairwise disjoint and non-overlapping with descriptors.
        let base_void = info.base.cast::<c_void>();
        let index = |at: u32| unsafe {
            NonNull::new_unchecked(base_void.byte_add(at as usize).cast::<AtomicU32>())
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
    #[inline]
    pub const fn capacity(&self) -> u32 {
        self.size
    }
    #[allow(dead_code)]
    #[inline]
    pub const fn stride(&self) -> usize {
        self.stride
    }
    #[inline]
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
    #[inline]
    pub fn used_slots(&self) -> u32 {
        self.occupancy().map_or(0, |(_, _, u)| u)
    }
    pub fn readable(&self, limit: usize) -> io::Result<(u32, usize)> {
        let (_, c, n) = self.occupancy()?;
        Ok((c, limit.min(n as usize)))
    }
    pub fn writable(&self, limit: usize) -> io::Result<(u32, usize)> {
        let (p, _, n) = self.occupancy()?;
        Ok((p, limit.min((self.size - n) as usize)))
    }
    #[inline]
    const fn slot_bytes(&self, index: u32) -> *mut u8 {
        unsafe {
            self.data
                .as_ptr()
                .add((index & (self.size - 1)) as usize * self.stride)
        }
    }
    #[inline]
    pub fn read(&self, index: u32) -> T {
        unsafe { ptr::read_volatile(self.slot_bytes(index).cast::<T>()) }
    }
    #[inline]
    pub fn write(&mut self, index: u32, value: T) {
        unsafe { ptr::write_volatile(self.slot_bytes(index).cast::<T>(), value) }
    }
    #[inline]
    pub fn read_extension<E: Copy>(&self, index: u32, ext_offset: u16) -> Option<E> {
        let off = usize::from(ext_offset);
        if off < size_of::<T>() || off.checked_add(size_of::<E>())? > self.stride {
            return None;
        }
        Some(unsafe { ptr::read_unaligned(self.slot_bytes(index).add(off).cast::<E>()) })
    }
    #[inline]
    pub fn write_extension<E: Copy>(&mut self, index: u32, ext_offset: u16, value: E) -> bool {
        let off = usize::from(ext_offset);
        let Some(end) = off.checked_add(size_of::<E>()) else {
            return false;
        };
        if off < size_of::<T>() || end > self.stride {
            return false;
        }
        unsafe { ptr::write_unaligned(self.slot_bytes(index).add(off).cast::<E>(), value) };
        true
    }
    #[inline]
    pub fn consume(&mut self, from: u32, count: u32) -> io::Result<()> {
        if count > self.size {
            return Err(invalid("ring count exceeds capacity"));
        }
        unsafe { self.consumer.as_ref() }.store(from.wrapping_add(count), Release);
        Ok(())
    }
    #[inline]
    pub fn publish(&mut self, from: u32, count: u32) -> io::Result<()> {
        if count > self.size {
            return Err(invalid("ring count exceeds capacity"));
        }
        unsafe { self.producer.as_ref() }.store(from.wrapping_add(count), Release);
        Ok(())
    }
}
