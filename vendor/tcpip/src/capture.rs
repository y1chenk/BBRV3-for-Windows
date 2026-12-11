//! Watching an interface: a copy of every frame that arrives on it and of every packet that
//! leaves through it, for whoever wants to look at them.

use std::future::poll_fn;
use std::sync::{Arc, PoisonError};
use std::task::{Context as TaskContext, Poll, Waker};

use bytes::Bytes;

use crate::buffer::Memory;
use crate::error::{Error, Result};
use crate::socket::inbox::Inbox;
use crate::stack::{IfaceState, Stack};
use crate::sync::RwLock;
use crate::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use crate::time::Instant;

/// How much memory the frames that wait in one capture may hold.
const BUFFER: usize = 4 << 20;
/// What a frame that waits is counted for besides its bytes.
const PER_FRAME: usize = 64;

/// Which way a captured frame went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// It arrived from the device.
    In,
    /// The stack handed it to the device.
    Out,
}

/// A frame as a capture saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Captured {
    /// When the stack took it from its device or handed it over.
    pub at: Instant,
    /// Which way it went.
    pub direction: Direction,
    /// Its bytes, as the device has them: an Ethernet frame on an Ethernet interface, an IP
    /// packet on any other. What the stack leaves to its device (a checksum to be finished,
    /// a segment to be cut) is here as the stack left it.
    pub frame: Bytes,
    /// How many frames the capture missed between the frame before this one and this one.
    pub missed: u64,
}

struct Tap {
    inbox: Inbox<Captured>,
    /// How many frames found no room.
    missed: AtomicU64,
    /// How many of them the next frame that finds room has to tell of.
    untold: AtomicU64,
}

/// The captures that watch an interface.
#[derive(Default)]
pub(crate) struct Taps {
    /// How many there are, to be read without the lock.
    count: AtomicUsize,
    taps: RwLock<Vec<Arc<Tap>>>,
}

impl std::fmt::Debug for Taps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Taps")
            .field("count", &self.count.load(Ordering::Relaxed))
            .finish()
    }
}

impl Taps {
    /// Whether anyone watches.
    pub fn active(&self) -> bool {
        self.count.load(Ordering::Acquire) != 0
    }

    /// Shows a frame in pieces to everyone who watches. Whoever waits for one is put into
    /// `wakers`.
    pub fn see(
        &self,
        memory: &Memory,
        at: Instant,
        direction: Direction,
        pieces: &[&[u8]],
        wakers: &mut Vec<Waker>,
    ) {
        let taps = self.taps.read().unwrap_or_else(PoisonError::into_inner);
        if taps.is_empty() {
            return;
        }
        let mut whole = Vec::with_capacity(pieces.iter().map(|piece| piece.len()).sum());
        for piece in pieces {
            whole.extend_from_slice(piece);
        }
        let frame = Bytes::from(whole);
        for tap in taps.iter() {
            let untold = tap.untold.swap(0, Ordering::AcqRel);
            let captured = Captured {
                at,
                direction,
                frame: frame.clone(),
                missed: untold,
            };
            if !tap
                .inbox
                .push(memory, captured, frame.len() + PER_FRAME, wakers)
            {
                tap.missed.fetch_add(1, Ordering::Relaxed);
                tap.untold.fetch_add(untold + 1, Ordering::AcqRel);
            }
        }
    }
}

/// A capture of one interface: every frame that arrives on it and every packet that leaves
/// through it, in the order the stack saw them. It holds up to 4 MiB of frames for whoever
/// reads it; what arrives beyond that is missed. Dropping it ends the capture.
pub struct Capture {
    stack: Stack,
    state: Arc<IfaceState>,
    tap: Arc<Tap>,
    ethernet: bool,
}

impl std::fmt::Debug for Capture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Capture")
            .field("waiting", &self.tap.inbox.len())
            .field("missed", &self.missed())
            .finish()
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        let taps = &self.state.taps;
        let mut list = taps.taps.write().unwrap_or_else(PoisonError::into_inner);
        list.retain(|tap| !Arc::ptr_eq(tap, &self.tap));
        taps.count.store(list.len(), Ordering::Release);
        drop(list);
        self.tap.inbox.close(&self.stack.inner.memory);
    }
}

impl Capture {
    pub(crate) fn open(stack: &Stack, interface: u32) -> Result<Capture> {
        let iface = stack
            .inner
            .config()
            .interface(interface)
            .cloned()
            .ok_or(Error::Closed)?;
        let tap = Arc::new(Tap {
            inbox: Inbox::new(BUFFER),
            missed: AtomicU64::new(0),
            untold: AtomicU64::new(0),
        });
        let taps = &iface.state.taps;
        let mut list = taps.taps.write().unwrap_or_else(PoisonError::into_inner);
        list.push(tap.clone());
        taps.count.store(list.len(), Ordering::Release);
        drop(list);
        Ok(Capture {
            stack: stack.clone(),
            state: iface.state.clone(),
            tap,
            ethernet: iface.link_address().is_some(),
        })
    }

    /// Whether the frames are Ethernet frames; if not, they are IP packets.
    pub fn is_ethernet(&self) -> bool {
        self.ethernet
    }

    /// How many frames the capture has missed because nobody read it fast enough.
    pub fn missed(&self) -> u64 {
        self.tap.missed.load(Ordering::Relaxed)
    }

    /// The stack whose interface is watched.
    pub fn stack(&self) -> &Stack {
        &self.stack
    }

    /// The next frame, when the capture has seen one.
    pub fn poll_recv(&self, cx: &mut TaskContext<'_>) -> Poll<Captured> {
        self.tap
            .inbox
            .pop(&self.stack.inner.memory, Some(cx.waker()))
            .map_or(Poll::Pending, Poll::Ready)
    }

    /// The next frame, if the capture has seen one.
    pub fn try_recv(&self) -> Option<Captured> {
        self.tap.inbox.pop(&self.stack.inner.memory, None)
    }

    /// The next frame.
    pub async fn recv(&self) -> Captured {
        poll_fn(|cx| self.poll_recv(cx)).await
    }
}
