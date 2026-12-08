//! Driver-free release microbenchmark. The timed region excludes corpus construction.
use bbr3_edge_relay::interceptor::windivert_io::{checksums, parse, valid_checksums};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    hint::black_box,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Instant,
};

struct CountingAllocator;
static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Relaxed);
        // SAFETY: forward the layout and exact system allocation unchanged.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: ptr came from System using this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Relaxed);
        // SAFETY: all allocations use System, including reallocation.
        unsafe { System.realloc(ptr, layout, size) }
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentThread() -> *mut std::ffi::c_void;
    fn QueryThreadCycleTime(thread: *mut std::ffi::c_void, cycles: *mut u64) -> i32;
}

fn thread_cycles() -> u64 {
    let mut value = 0;
    // SAFETY: the pseudo-handle is valid on this thread, and value lives through the call.
    assert_ne!(
        unsafe { QueryThreadCycleTime(GetCurrentThread(), &mut value) },
        0
    );
    value
}

fn packet(n: usize, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    buf[8] = 64;
    buf[9] = 6;
    buf[12..20].copy_from_slice(&[192, 0, 2, 12, 198, 51, 100, 23]);
    buf[20..22].copy_from_slice(&(20000 + n as u16).to_be_bytes());
    buf[22..24].copy_from_slice(&443u16.to_be_bytes());
    buf[32] = 5 << 4;
    buf[33] = 16;
    for (offset, byte) in buf[40..].iter_mut().enumerate() {
        *byte = (offset ^ n) as u8;
    }
    assert!(checksums(&mut buf));
    buf
}

fn main() {
    let rounds: usize = std::env::args()
        .nth(1)
        .expect("rounds")
        .parse()
        .expect("integer");
    assert!(rounds > 0);
    let lengths = [40, 64, 127, 576, 1200, 1441, 1499, 1500];
    let mut packets: Vec<_> = (0..256)
        .map(|i| packet(i, lengths[i % lengths.len()]))
        .collect();
    let count = rounds * packets.len();
    let mut sum = 0u64;
    let started = Instant::now();
    let before = thread_cycles();
    let alloc = ALLOCATIONS.load(Relaxed);
    for sequence in 0..rounds {
        for frame in &mut packets {
            let segment = parse(black_box(&*frame)).unwrap();
            assert!(valid_checksums(&segment));
            sum = sum.wrapping_add(u64::from(segment.src.port()) + segment.payload.len() as u64);
            frame[24..28].copy_from_slice(&(sequence as u32).to_be_bytes());
            assert!(checksums(black_box(frame)));
        }
    }
    black_box(sum);
    let allocations = ALLOCATIONS.load(Relaxed) - alloc;
    let cycles = thread_cycles() - before;
    let nanos = started.elapsed().as_nanos();
    println!(
        "{{\"operations\":{count},\"wall_ns\":{nanos},\"thread_cycles\":{cycles},\"allocation_calls\":{allocations},\"check\":{sum}}}"
    );
}
