#![cfg(windows)]

use bbr3_edge_relay::interceptor::xdp_io::FrameReturnQueue;
use std::{
    thread,
    time::{Duration, Instant},
};

#[test]
fn concurrent_return_and_drain_preserve_every_frame_across_wraps() {
    const CAPACITY: u32 = 64;
    let queue = FrameReturnQueue::new(CAPACITY).expect("valid queue capacity");
    for _ in 0..32 {
        for slot in 0..CAPACITY {
            queue.on_pin(slot).expect("each frame reserved once");
        }
        thread::scope(|scope| {
            for start in (0..CAPACITY).step_by(16) {
                let queue = &queue;
                scope.spawn(move || {
                    for slot in start..start + 16 {
                        queue.push_returned(slot).expect("valid return");
                        thread::yield_now();
                    }
                });
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut actual = Vec::with_capacity(CAPACITY as usize);
            let mut batch = [0_u32; 7];
            while actual.len() < CAPACITY as usize {
                let count = queue.pop_batch(&mut batch);
                actual.extend_from_slice(batch.get(..count).expect("valid return count"));
                assert!(Instant::now() < deadline, "frame return stalled");
                thread::yield_now();
            }
            actual.sort_unstable();
            assert!(
                actual.into_iter().eq(0..CAPACITY),
                "duplicate or missing frame"
            );
        });
        assert_eq!(queue.pinned(), 0);
        assert_eq!(queue.pop_batch(&mut [0_u32; 1]), 0);
    }
}

#[test]
fn invalid_duplicate_and_queued_frame_returns_are_rejected() -> std::io::Result<()> {
    assert!(FrameReturnQueue::new(0).is_err());
    assert!(FrameReturnQueue::new(3).is_err());
    let queue = FrameReturnQueue::new(2)?;
    assert!(queue.on_pin(2).is_err());
    assert!(queue.push_returned(0).is_err());
    queue.on_pin(0)?;
    assert!(queue.on_pin(0).is_err());
    queue.push_returned(0)?;
    assert!(queue.push_returned(0).is_err());
    assert!(queue.on_pin(0).is_err());
    assert_eq!(queue.pinned(), 1);
    let mut out = [u32::MAX; 1];
    assert_eq!(queue.pop_batch(&mut out), 1);
    assert_eq!(out, [0]);
    assert_eq!(queue.pinned(), 0);
    queue.on_pin(0)?;
    queue.push_returned(0)?;
    assert_eq!(queue.pop_batch(&mut out), 1);
    Ok(())
}
