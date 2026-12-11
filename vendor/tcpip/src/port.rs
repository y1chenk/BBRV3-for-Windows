//! A port: where the frames of one packet queue of a device enter the stack, and where the
//! packets for that queue wait to be taken.

use std::collections::VecDeque;
use std::sync::{Arc, PoisonError};
use std::task::{Poll, Waker};

use bytes::Bytes;
use smallvec::SmallVec;
use xtun_wire::{Checksum, Gso};

use crate::ip::{self, Context};
use crate::stack::{IfaceState, Inner, Stack};
use crate::stats::DropReason;
use crate::sync::Mutex;
use crate::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use crate::tcp::conn::Flow;
use crate::tcp::demux::Batch;
use crate::tcp::shard::ConnId;
use crate::time::Instant;
use crate::wire::protocol;

/// How many packets a port hands over at a time.
pub const BATCH: usize = 64;

/// A frame from a device.
#[derive(Clone, Debug)]
pub struct Received<'a> {
    /// The bytes: an IP packet, or an Ethernet frame on an Ethernet interface.
    pub data: Data<'a>,
    /// How far the transport checksum is done.
    pub checksum: Checksum,
    /// Set when the frame is a segment that stands for several packets.
    pub gso: Option<Gso>,
}

impl<'a> Received<'a> {
    /// A frame that is lent, with checksums nobody has checked.
    pub fn borrowed(data: &'a [u8]) -> Received<'a> {
        Received {
            data: Data::Borrowed(data),
            checksum: Checksum::Unverified,
            gso: None,
        }
    }

    /// A frame that is handed over and keeps no more memory than its own bytes, with checksums
    /// nobody has checked.
    pub fn owned(bytes: Bytes) -> Received<'static> {
        let memory = bytes.len();
        Received {
            data: Data::Owned { bytes, memory },
            checksum: Checksum::Unverified,
            gso: None,
        }
    }
}

/// The bytes of a frame.
#[derive(Clone, Debug)]
pub enum Data<'a> {
    /// Lent until `input` returns: what is kept of it is copied.
    Borrowed(&'a [u8]),
    /// Handed over: what is kept of it is a slice of `bytes`. `memory` is how many bytes stay
    /// allocated for as long as any slice lives.
    Owned {
        /// The bytes.
        bytes: Bytes,
        /// How much memory the bytes keep allocated.
        memory: usize,
    },
}

impl Data<'_> {
    /// The bytes.
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Data::Borrowed(data) => data,
            Data::Owned { bytes, .. } => bytes,
        }
    }
}

/// A packet for a device, in pieces: `head` holds the link, IP and transport headers, `body`
/// the payload, next to `checksum` and `gso`.
pub type Transmit<'a> = xtun_wire::Pieces<'a, Bytes>;

/// A packet that waits in an output queue.
#[derive(Debug)]
pub(crate) struct Queued {
    pub head: SmallVec<[u8; 128]>,
    pub body: SmallVec<[Bytes; 2]>,
    pub checksum: Checksum,
    pub gso: Option<Gso>,
    /// The memory counted for the packet while it waits.
    pub charge: u32,
    /// The connection the packet belongs to, if it is one that counts what it has waiting.
    pub owner: Option<Owner>,
}

/// Whom a packet in an output queue belongs to: whoever counts what it has waiting there.
#[derive(Clone, Debug)]
pub(crate) enum Owner {
    /// A connection, and where it lives.
    Connection {
        flow: Arc<Flow>,
        shard: u32,
        id: ConnId,
    },
    /// A socket that sends datagrams.
    Socket(Arc<Budget>),
}

impl Owner {
    /// Counts `bytes` more as waiting.
    pub fn queued(&self, bytes: u64) {
        match self {
            Owner::Connection { flow, .. } => flow.queued.fetch_add(bytes, Ordering::AcqRel),
            Owner::Socket(budget) => budget.queued.fetch_add(bytes, Ordering::AcqRel),
        };
    }

    /// Counts `bytes` less as waiting, for a packet that was counted and never got into the
    /// queue. Its sender is at work, and has not stopped for room.
    pub fn unqueued(&self, bytes: u64) {
        match self {
            Owner::Connection { flow, .. } => flow.queued.fetch_sub(bytes, Ordering::SeqCst),
            Owner::Socket(budget) => budget.queued.fetch_sub(bytes, Ordering::SeqCst),
        };
    }
}

/// What a socket that sends datagrams has waiting in the output queues, against the size of
/// its send buffer.
#[derive(Debug)]
pub(crate) struct Budget {
    queued: AtomicU64,
    limit: u64,
    /// Set while someone waits for room.
    waiting: AtomicBool,
    wakers: Mutex<Vec<Waker>>,
}

impl Budget {
    /// A budget of `limit` bytes.
    pub fn new(limit: usize) -> Budget {
        Budget {
            queued: AtomicU64::new(0),
            limit: limit as u64,
            waiting: AtomicBool::new(false),
            wakers: Mutex::new(Vec::new()),
        }
    }

    /// How many bytes wait.
    pub fn queued(&self) -> u64 {
        self.queued.load(Ordering::Acquire)
    }

    /// Whether another packet may be queued.
    pub fn has_room(&self) -> bool {
        self.queued() < self.limit
    }

    /// Whether another packet may be queued; if not, `waker` is woken once one may.
    pub fn wait(&self, waker: &Waker) -> bool {
        if self.has_room() {
            return true;
        }
        let mut wakers = self.wakers.lock().unwrap_or_else(PoisonError::into_inner);
        if !wakers.iter().any(|waiting| waiting.will_wake(waker)) {
            wakers.push(waker.clone());
        }
        // Whoever takes packets away changes the count first and looks at the flag then;
        // this side sets the flag first and looks at the count then. In one order for
        // both sides, one of them sees what the other did.
        self.waiting.store(true, Ordering::SeqCst);
        drop(wakers);
        // The device may have taken the packets in between.
        self.queued.load(Ordering::SeqCst) < self.limit && {
            self.wake();
            true
        }
    }

    /// Counts `bytes` as gone to the device.
    fn sent(&self, bytes: u64) {
        let left = self.queued.fetch_sub(bytes, Ordering::SeqCst) - bytes;
        if left < self.limit && self.waiting.load(Ordering::SeqCst) {
            self.wake();
        }
    }

    /// Wakes everyone who waits for room.
    pub fn wake(&self) {
        self.waiting.store(false, Ordering::Release);
        let wakers =
            std::mem::take(&mut *self.wakers.lock().unwrap_or_else(PoisonError::into_inner));
        for waker in wakers {
            waker.wake();
        }
    }
}

impl Queued {
    /// How many bytes the packet has.
    pub fn len(&self) -> usize {
        self.head.len() + self.body.iter().map(Bytes::len).sum::<usize>()
    }
}

/// How many lanes the output queue of a port has: one bit each in a word.
const LANES: usize = 64;

/// How many emptied batches a port keeps for the next ones to be filled into.
const SPARES: usize = 32;

/// Which lane of an output queue a packet waits in. Packets between the same two addresses
/// share a lane, and so do the packets of one TCP connection and the datagrams between two
/// UDP ports, which are told apart by their ports as long as they are not fragments.
/// `packet` starts at the IP header and holds all of it; `rest` is what follows `packet`.
pub(crate) fn lane(packet: &[u8], rest: &[Bytes]) -> usize {
    // The ports of a TCP or UDP header at `at`, which may be the first bytes of `rest`.
    let ports = |at: usize| {
        let bytes = match packet.get(at..at + 4) {
            Some(bytes) => Some(bytes),
            None if packet.len() == at => rest.first().and_then(|piece| piece.get(..4)),
            None => None,
        };
        bytes.map_or(0, |bytes| {
            u64::from(u32::from_be_bytes(bytes.try_into().expect("four bytes")))
        })
    };
    let word = |at: usize| u64::from_be_bytes(packet[at..at + 8].try_into().expect("eight bytes"));
    let carries_ports = |protocol: u8| matches!(protocol, protocol::TCP | protocol::UDP);
    let (addresses, flow) = match packet.first().map(|first| first >> 4) {
        Some(4) if packet.len() >= 20 => {
            let whole = u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff == 0;
            let header = usize::from(packet[0] & 0x0f) * 4;
            (
                word(12),
                if whole && carries_ports(packet[9]) {
                    ports(header)
                } else {
                    0
                },
            )
        }
        Some(6) if packet.len() >= 40 => {
            let addresses = word(8)
                ^ word(16).rotate_left(13)
                ^ word(24).rotate_left(29)
                ^ word(32).rotate_left(43);
            (
                addresses,
                if carries_ports(packet[6]) {
                    ports(40)
                } else {
                    0
                },
            )
        }
        // What is no IP packet, such as an ARP packet, keeps no order with anything else.
        _ => return 0,
    };
    let mixed =
        (addresses ^ flow.wrapping_mul(0xc2b2_ae3d_27d4_eb4f)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (mixed >> (u64::BITS - LANES.trailing_zeros())) as usize
}

/// One lane of an output queue.
#[derive(Debug, Default)]
struct Lane {
    /// The packets that wait, each with its place among all packets the port was given.
    queue: VecDeque<(u64, Queued)>,
    /// Someone has taken packets of the lane and the device does not have all of them yet:
    /// nobody else takes the ones behind them.
    held: bool,
}

/// The tasks that wait for packets of a port, the one that began to wait last at the end.
#[derive(Debug, Default)]
struct Sleepers {
    waiting: Vec<(usize, Waker)>,
    /// The number the next outlet is known by; zero is whoever polls the port itself.
    next: usize,
}

/// The output queue of a port: lanes that are filled and emptied apart from each other.
#[derive(Debug)]
pub(crate) struct PortState {
    lanes: Box<[Mutex<Lane>]>,
    /// One bit for every lane that has packets and that nobody holds.
    ready: AtomicU64,
    /// How many packets the port was given so far.
    given: AtomicU64,
    /// How many packets wait, to be read without a lock.
    waiting: AtomicUsize,
    /// The lane the next batch starts with, so that every lane has its turn.
    turn: AtomicUsize,
    /// How many tasks wait for packets, to be read without the lock.
    asleep: AtomicUsize,
    sleepers: Mutex<Sleepers>,
    /// How many tasks look at the port by themselves before they wait again, those that were
    /// woken to do so among them: nobody is woken for a packet while one of them is about to
    /// find it.
    looking: AtomicUsize,
    /// Emptied batches, for the next ones to be filled into.
    spares: Mutex<Vec<Vec<(u64, Queued)>>>,
    /// Set once the interface is removed: the queue takes nothing from then on.
    removed: AtomicBool,
}

impl Default for PortState {
    fn default() -> PortState {
        PortState {
            lanes: (0..LANES).map(|_| Mutex::default()).collect(),
            ready: AtomicU64::new(0),
            given: AtomicU64::new(0),
            waiting: AtomicUsize::new(0),
            turn: AtomicUsize::new(0),
            asleep: AtomicUsize::new(0),
            sleepers: Mutex::default(),
            looking: AtomicUsize::new(0),
            spares: Mutex::default(),
            removed: AtomicBool::new(false),
        }
    }
}

impl PortState {
    /// Adds a packet to a lane of the queue and returns who is to be woken for it: one of the
    /// tasks that wait, if the lane had nothing for them before and no task is looking at the
    /// port already. The packet comes back if the interface was removed.
    pub fn push(&self, lane: usize, packet: Queued) -> Result<Option<Waker>, Box<Queued>> {
        let bit = 1u64 << lane;
        let mut state = self.lanes[lane]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // The flag is set before the lanes are emptied, each under its lock: a packet that
        // comes after a lane was emptied finds it set.
        if self.removed.load(Ordering::SeqCst) {
            return Err(Box::new(packet));
        }
        state
            .queue
            .push_back((self.given.fetch_add(1, Ordering::Relaxed), packet));
        self.waiting.fetch_add(1, Ordering::AcqRel);
        // Whoever holds the lane looks at it again when it lets go.
        let news = !state.held && self.ready.fetch_or(bit, Ordering::SeqCst) & bit == 0;
        drop(state);
        // A task that looks at the port finds the packet, or wakes another when it stops
        // looking.
        Ok(if news && self.looking.load(Ordering::SeqCst) == 0 {
            self.sleeper()
        } else {
            None
        })
    }

    /// Whether the interface was removed.
    fn is_removed(&self) -> bool {
        self.removed.load(Ordering::SeqCst)
    }

    /// Empties the queue of an interface that is removed, and has it take nothing from now
    /// on. Every task that waits for packets is woken, to find the port removed. Returns the
    /// packets that waited.
    fn remove(&self) -> Vec<Queued> {
        self.removed.store(true, Ordering::SeqCst);
        let mut packets = Vec::new();
        for lane in &self.lanes {
            let mut state = lane.lock().unwrap_or_else(PoisonError::into_inner);
            let count = state.queue.len();
            packets.extend(state.queue.drain(..).map(|(_, packet)| packet));
            self.waiting.fetch_sub(count, Ordering::AcqRel);
        }
        self.ready.store(0, Ordering::SeqCst);
        let mut sleepers = self.sleepers.lock().unwrap_or_else(PoisonError::into_inner);
        let woken = std::mem::take(&mut sleepers.waiting);
        self.asleep.store(0, Ordering::SeqCst);
        // As with any task that is woken: one that waits with an outlet counts as looking.
        let outlets = woken.iter().filter(|(number, _)| *number != 0).count();
        self.looking.fetch_add(outlets, Ordering::SeqCst);
        drop(sleepers);
        for (_, waker) in woken {
            waker.wake();
        }
        packets
    }

    /// How many packets wait.
    pub fn len(&self) -> usize {
        self.waiting.load(Ordering::Acquire)
    }

    /// Whether packets wait in a lane that nobody holds.
    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst) != 0
    }

    /// Moves up to [`BATCH`] packets into `batch`, from lanes that nobody holds, and holds
    /// those lanes: returns one bit for each. The lanes are taken in turn, each from its
    /// oldest packet on.
    fn claim(&self, batch: &mut Vec<(u64, Queued)>) -> u64 {
        let start = (self.turn.fetch_add(1, Ordering::Relaxed) % LANES) as u32;
        let (mut held, mut passed) = (0u64, 0u64);
        while batch.len() < BATCH {
            let ready = self.ready.load(Ordering::SeqCst) & !passed;
            if ready == 0 {
                break;
            }
            let lane = (ready.rotate_right(start).trailing_zeros() + start) as usize % LANES;
            let bit = 1u64 << lane;
            passed |= bit;
            if self.ready.fetch_and(!bit, Ordering::SeqCst) & bit == 0 {
                continue;
            }
            let mut state = self.lanes[lane]
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // The bit may be left from before another caller took the lane and emptied it.
            if state.held || state.queue.is_empty() {
                continue;
            }
            state.held = true;
            held |= bit;
            let count = state.queue.len().min(BATCH - batch.len());
            batch.extend(state.queue.drain(..count));
            self.waiting.fetch_sub(count, Ordering::AcqRel);
        }
        held
    }

    /// Lets go of the lanes of `held`: what waits in them is anyone's to take again.
    fn release(&self, held: u64) {
        let mut left = held;
        while left != 0 {
            let lane = left.trailing_zeros() as usize;
            left &= left - 1;
            let mut state = self.lanes[lane]
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.held = false;
            if !state.queue.is_empty() {
                self.ready.fetch_or(1u64 << lane, Ordering::SeqCst);
            }
        }
    }

    /// The task that began to wait last, if any waits: it is to be woken, and waits no
    /// longer. One that waits with an outlet counts as looking at the port from now on.
    fn sleeper(&self) -> Option<Waker> {
        if self.asleep.load(Ordering::SeqCst) == 0 {
            return None;
        }
        let mut sleepers = self.sleepers.lock().unwrap_or_else(PoisonError::into_inner);
        let (number, waker) = sleepers.waiting.pop()?;
        self.asleep.store(sleepers.waiting.len(), Ordering::SeqCst);
        if number != 0 {
            self.looking.fetch_add(1, Ordering::SeqCst);
        }
        Some(waker)
    }

    /// Wakes one more task that waits, if packets wait that nobody holds.
    fn pass_on(&self) {
        if self.is_ready()
            && let Some(waker) = self.sleeper()
        {
            waker.wake();
        }
    }

    /// A task that looked at the port stops: if packets wait that nobody holds and no other
    /// task looks, one that waits is woken for them.
    fn rest(&self) {
        if self.looking.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.pass_on();
        }
    }

    /// Ready once packets wait that nobody holds, or once the interface is removed; until
    /// then the task known by `number` is woken when there are some.
    fn poll_ready(&self, number: usize, cx: &mut std::task::Context<'_>) -> Poll<()> {
        if self.is_ready() || self.is_removed() {
            // A task that waited and was woken by something else waits no longer.
            if self.asleep.load(Ordering::SeqCst) != 0 {
                self.awake(number);
            }
            return Poll::Ready(());
        }
        let mut sleepers = self.sleepers.lock().unwrap_or_else(PoisonError::into_inner);
        match sleepers
            .waiting
            .iter_mut()
            .find(|(waiting, _)| *waiting == number)
        {
            Some((_, waker)) if waker.will_wake(cx.waker()) => {}
            Some((_, waker)) => *waker = cx.waker().clone(),
            None => sleepers.waiting.push((number, cx.waker().clone())),
        }
        self.asleep.store(sleepers.waiting.len(), Ordering::SeqCst);
        // A packet may have come in between: whoever queued it saw nobody waiting. The
        // interface may have been removed in between too, and everyone woken before.
        if self.is_ready() || self.is_removed() {
            sleepers.waiting.retain(|(waiting, _)| *waiting != number);
            self.asleep.store(sleepers.waiting.len(), Ordering::SeqCst);
            return Poll::Ready(());
        }
        Poll::Pending
    }

    /// The task known by `number` no longer waits. Returns whether it still did: if not, it
    /// was woken for packets.
    fn awake(&self, number: usize) -> bool {
        let mut sleepers = self.sleepers.lock().unwrap_or_else(PoisonError::into_inner);
        let before = sleepers.waiting.len();
        sleepers.waiting.retain(|(waiting, _)| *waiting != number);
        self.asleep.store(sleepers.waiting.len(), Ordering::SeqCst);
        sleepers.waiting.len() < before
    }

    /// An emptied batch to fill.
    fn spare(&self) -> Vec<(u64, Queued)> {
        self.spares
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(BATCH))
    }

    /// Keeps an emptied batch for the next one.
    fn keep(&self, batch: Vec<(u64, Queued)>) {
        let mut spares = self.spares.lock().unwrap_or_else(PoisonError::into_inner);
        if spares.len() < SPARES {
            spares.push(batch);
        }
    }
}

/// A batch of packets taken from a [`Port`] for its device, in the order in which the port
/// was given them. The lanes they come from are held for as long as the batch lives: nobody
/// else takes the packets behind them in their connections. Whoever took the batch drops it
/// once the device has all of its packets, and what waits behind them is free again.
pub struct Outgoing {
    port: Port,
    now: Instant,
    batch: Vec<(u64, Queued)>,
    /// The places of the packets in `batch`, in the order in which the port was given them.
    order: SmallVec<[u8; BATCH]>,
    /// One bit for each lane that is held.
    held: u64,
}

impl std::fmt::Debug for Outgoing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outgoing")
            .field("port", &self.port)
            .field("packets", &self.batch.len())
            .finish_non_exhaustive()
    }
}

impl Outgoing {
    /// How many packets the batch has: one at least, [`BATCH`] at most.
    pub fn len(&self) -> usize {
        self.batch.len()
    }

    /// Whether the batch has no packet; one that was taken from a port always has.
    pub fn is_empty(&self) -> bool {
        self.batch.is_empty()
    }

    /// The packets, as they are handed to the device.
    pub fn packets(&self) -> Vec<Transmit<'_>> {
        self.iter_packets().collect()
    }

    /// Borrows each ordered packet directly from the output batch.
    pub fn iter_packets(&self) -> impl Iterator<Item = Transmit<'_>> {
        self.in_order().map(|packet| Transmit {
            head: &packet.head,
            body: &packet.body,
            checksum: packet.checksum,
            gso: packet.gso,
        })
    }

    fn in_order(&self) -> impl Iterator<Item = &Queued> {
        self.order.iter().map(|at| &self.batch[usize::from(*at)].1)
    }
}

impl Drop for Outgoing {
    /// The device has the packets: they are counted as sent, the connections that had
    /// stopped because too much of their data waited go on, and the lanes are let go.
    fn drop(&mut self) {
        let inner = &self.port.stack.inner;
        let state = &self.port.state;
        let port = &state.ports[self.port.index];
        let mut resumed: SmallVec<[(u32, ConnId); 8]> = SmallVec::new();
        for (_, packet) in self.batch.drain(..) {
            let len = packet.len();
            state.counters.sent(len);
            inner.stats.total.sent(len);
            resumed.extend(let_go(inner, packet));
        }
        // What the connections send now waits in lanes that are still held, behind what the
        // device was just given.
        resume(inner, self.now, &resumed);
        port.release(self.held);
        port.keep(std::mem::take(&mut self.batch));
    }
}

/// Lets go of what a packet that leaves its queue kept counted while it waited: its memory,
/// and what its connection or socket had waiting. Returns the connection that goes on now, if
/// it had stopped because too much of its data waited and enough of it is gone.
fn let_go(inner: &Inner, packet: Queued) -> Option<(u32, ConnId)> {
    inner.memory.release(u64::from(packet.charge));
    let len = packet.len() as u64;
    match packet.owner {
        Some(Owner::Connection { flow, shard, id }) => {
            // The count changes before the flag is looked at, in one order with the
            // connection, which sets the flag before it looks at the count.
            let left = flow.queued.fetch_sub(len, Ordering::SeqCst) - len;
            let resumes = flow.waiting.load(Ordering::SeqCst)
                && left <= flow.resume_at.load(Ordering::Acquire)
                && flow.waiting.swap(false, Ordering::AcqRel);
            resumes.then_some((shard, id))
        }
        // Whoever waits to send on the socket goes on.
        Some(Owner::Socket(budget)) => {
            budget.sent(len);
            None
        }
        None => None,
    }
}

/// Has the connections that had stopped because too much of their data waited go on.
fn resume(inner: &Inner, now: Instant, resumed: &[(u32, ConnId)]) {
    if resumed.is_empty() {
        return;
    }
    let mut context = Context::new(inner, now);
    for &(shard, id) in resumed {
        let mut shard = context.shard(shard as usize);
        if let Some(conn) = shard.take(id) {
            shard.settle(&mut context, conn);
        }
    }
    context.finish();
}

/// Drops the packets that wait in the queues of the ports of an interface that is removed,
/// and has the queues take nothing from now on. Whoever waits for packets of the ports is
/// woken, and the connections that had stopped for what waited there go on.
pub(crate) fn remove(inner: &Inner, state: &IfaceState, now: Instant) {
    let mut resumed = Vec::new();
    for port in &state.ports {
        for packet in port.remove() {
            inner.stats.drop(DropReason::InterfaceRemoved);
            resumed.extend(let_go(inner, packet));
        }
    }
    resume(inner, now, &resumed);
}

/// One of the tasks that write the packets of a [`Port`] to its device: its place among
/// those that wait for packets. Any number of tasks may write the packets of one port at the
/// same time, each to a writer of its own.
///
/// A task with an outlet either looks at the port or waits. It looks from the moment it is
/// woken for packets, or says [`Outlet::look`], until [`Outlet::poll_ready`] has it wait or
/// it says [`Outlet::rest`]. While it looks it takes batches with [`Outlet::take`] and
/// writes them. A packet that comes while some task looks wakes nobody: that task finds it,
/// and when the last of them stops looking with packets left, one that waits is woken for
/// them. The task that began to wait last is woken first.
#[derive(Debug)]
pub struct Outlet {
    port: Port,
    number: usize,
    /// The task was among those that wait when it last polled.
    waits: bool,
    /// The task counts among those that look at the port.
    looks: bool,
}

impl Outlet {
    /// The port.
    pub fn port(&self) -> &Port {
        &self.port
    }

    fn state(&self) -> &PortState {
        &self.port.state.ports[self.port.index]
    }

    /// The task runs again. If it was woken for packets, it has counted as looking at the
    /// port since then.
    fn arrive(&mut self) {
        if std::mem::take(&mut self.waits) && !self.state().awake(self.number) {
            self.looks = true;
        }
    }

    /// The task has begun to work, and looks at the port by itself before it waits again.
    pub fn look(&mut self) {
        self.arrive();
        if !std::mem::replace(&mut self.looks, true) {
            self.state().looking.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// [`Port::take`].
    pub fn take(&mut self, now: Instant) -> Option<Outgoing> {
        self.arrive();
        self.port.take(now)
    }

    /// Ready once packets wait that nobody has taken or holds the lane of, or once the
    /// interface is removed. Until then the task waits: it looks at the port no longer, and is
    /// woken when there are packets for it.
    pub fn poll_ready(&mut self, cx: &mut std::task::Context<'_>) -> Poll<()> {
        self.arrive();
        let ready = self.state().poll_ready(self.number, cx);
        if ready.is_pending() {
            self.waits = true;
            self.rest();
        }
        ready
    }

    /// The task stops looking at the port without waiting for its packets: it turns to
    /// something else, or waits for its device. If packets wait that nobody has taken and no
    /// other task looks, one that waits is woken for them.
    pub fn rest(&mut self) {
        if std::mem::take(&mut self.looks) {
            self.state().rest();
        }
    }

    /// Wakes one more task that waits for packets of the port, if some wait that nobody has
    /// taken, whoever else looks. A task calls this when it has more for the device than it
    /// writes now.
    pub fn pass_on(&self) {
        self.state().pass_on();
    }

    /// Leaves the packets that wait, and that nobody has taken, to another task, and says
    /// whether there are such packets and such a task: one that looks at the port already,
    /// or one that waited and is woken by this call. A task that has more to do than to
    /// write the packets calls this, and writes them itself when it says no.
    pub fn hand_over(&self) -> bool {
        let state = self.state();
        if !state.is_ready() {
            return false;
        }
        if state.looking.load(Ordering::SeqCst) > usize::from(self.looks) {
            return true;
        }
        match state.sleeper() {
            Some(waker) => {
                waker.wake();
                true
            }
            None => false,
        }
    }
}

impl Drop for Outlet {
    /// A task that was woken for packets and is gone before it took them leaves them to the
    /// next one that waits.
    fn drop(&mut self) {
        self.arrive();
        self.rest();
    }
}

/// The input and output of one packet queue of a device. A handle; clones are the same port.
#[derive(Clone)]
pub struct Port {
    stack: Stack,
    state: Arc<IfaceState>,
    interface: u32,
    index: usize,
}

impl std::fmt::Debug for Port {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Port")
            .field("interface", &self.interface)
            .field("index", &self.index)
            .field("waiting", &self.waiting())
            .finish()
    }
}

impl Port {
    pub(crate) fn new(stack: Stack, state: Arc<IfaceState>, interface: u32, index: usize) -> Port {
        Port {
            stack,
            state,
            interface,
            index,
        }
    }

    /// The stack the port belongs to.
    pub fn stack(&self) -> &Stack {
        &self.stack
    }

    /// The number of the interface the port belongs to.
    pub fn interface(&self) -> u32 {
        self.interface
    }

    /// Which of the ports of its interface this is.
    pub fn index(&self) -> usize {
        self.index
    }

    /// Whether the interface of the port was removed from its stack: the port takes no
    /// frames and has no packets for the device from then on.
    pub fn is_removed(&self) -> bool {
        self.state.ports[self.index].is_removed()
    }

    /// Hands the stack a batch of frames that the device has read, at the moment `now`.
    /// Everything they lead to happens before the call returns: connections take their
    /// segments and answer, sockets get their datagrams, and what is to be sent waits in the
    /// output queues of the ports it leaves through.
    pub fn input<'a>(&self, now: Instant, frames: impl IntoIterator<Item = Received<'a>>) {
        let mut context = Context::new(&self.stack.inner, now);
        let Some(iface) = context.config.interface(self.interface).cloned() else {
            // What the device of a removed interface still reads goes nowhere.
            for _ in frames {
                context.dropped(DropReason::InterfaceRemoved);
            }
            return;
        };
        // The frames stay where they are until the batch is done with them: what the batch
        // keeps of a frame that was lent is copied at the end, in one go. The
        // common single-frame input needs no allocation for this staging.
        let frames: SmallVec<[Received<'a>; 1]> = frames.into_iter().collect();
        let mut batch = Batch::new();
        for frame in &frames {
            ip::input_frame(&mut context, &iface, self.index, frame, &mut batch);
        }
        batch.run(&mut context);
        drop(frames);
        context.finish();
    }

    /// Hands `write` the packets that wait for the device, in the order in which the port was
    /// given them and up to [`BATCH`] at a time, until none waits that the caller may take. A
    /// batch is the caller's for as long as `write` runs, and counts as gone to the device
    /// when `write` returns.
    pub fn output(&self, now: Instant, write: &mut dyn FnMut(&[Transmit<'_>])) {
        while let Some(batch) = self.take(now) {
            write(&batch.packets());
        }
    }

    /// Takes up to [`BATCH`] packets that wait for the device, or `None` if none waits that
    /// the caller may take.
    ///
    /// The queue of a port is made of lanes, and the packets of a connection all wait in the
    /// same one. A batch holds the lanes its packets come from until it is dropped, which its
    /// taker does once the device has the packets. Any number of threads may take batches of
    /// one port at the same time and write them to the device side by side: the packets of a
    /// connection reach the device in the order in which the connection sent them.
    pub fn take(&self, now: Instant) -> Option<Outgoing> {
        let inner = &self.stack.inner;
        let port = &self.state.ports[self.index];
        if !port.is_ready() {
            return None;
        }
        let now = inner.see(now);
        let mut batch = port.spare();
        let held = port.claim(&mut batch);
        if batch.is_empty() {
            port.keep(batch);
            return None;
        }
        // What this batch has no room for goes with one more task that waits.
        port.pass_on();
        let mut order: SmallVec<[u8; BATCH]> = (0..batch.len() as u8).collect();
        if held.count_ones() > 1 {
            order.sort_unstable_by_key(|at| batch[usize::from(*at)].0);
        }
        let outgoing = Outgoing {
            port: self.clone(),
            now,
            batch,
            order,
            held,
        };
        if self.state.taps.active() {
            // Whoever watches the interface sees each packet as it is handed over.
            let mut wakers = Vec::new();
            for packet in outgoing.in_order() {
                let mut pieces: SmallVec<[&[u8]; 4]> = SmallVec::from_iter([&packet.head[..]]);
                pieces.extend(packet.body.iter().map(|piece| &piece[..]));
                self.state.taps.see(
                    &inner.memory,
                    now,
                    crate::capture::Direction::Out,
                    &pieces,
                    &mut wakers,
                );
            }
            for waker in wakers {
                waker.wake();
            }
        }
        Some(outgoing)
    }

    /// The place of one more task among those that write the packets of the port to its
    /// device.
    pub fn outlet(&self) -> Outlet {
        let port = &self.state.ports[self.index];
        let mut sleepers = port.sleepers.lock().unwrap_or_else(PoisonError::into_inner);
        sleepers.next += 1;
        Outlet {
            port: self.clone(),
            number: sleepers.next,
            waits: false,
            looks: false,
        }
    }

    /// How many packets wait for the device.
    pub fn waiting(&self) -> usize {
        self.state.ports[self.index].len()
    }

    /// Ready once a packet waits for the device that nobody has taken or holds the lane of, or
    /// once the interface is removed; until then whoever polls is woken when there is one.
    /// For the one task that writes the packets of the port; tasks that write them side by
    /// side each wait with an [`Outlet`].
    pub fn poll_output(&self, cx: &mut std::task::Context<'_>) -> Poll<()> {
        self.state.ports[self.index].poll_ready(0, cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An IPv4 packet of `protocol` between two hosts of `10.0.0.0/24`, with `fragment` in
    /// the field of flags and offset, and `payload` behind the header.
    fn v4(src: u8, dst: u8, protocol: u8, fragment: u16, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[6..8].copy_from_slice(&fragment.to_be_bytes());
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&[10, 0, 0, src]);
        packet[16..20].copy_from_slice(&[10, 0, 0, dst]);
        packet.extend_from_slice(payload);
        packet
    }

    /// The first bytes of a TCP or UDP header between two ports.
    fn ports(src: u16, dst: u16) -> Vec<u8> {
        [src.to_be_bytes(), dst.to_be_bytes()].concat()
    }

    #[test]
    fn the_packets_of_a_connection_share_a_lane() {
        let one = lane(&v4(1, 2, protocol::TCP, 0x4000, &ports(80, 40_000)), &[]);
        assert_eq!(
            lane(
                &v4(
                    1,
                    2,
                    protocol::TCP,
                    0x4000,
                    &[&ports(80, 40_000)[..], b"with data behind"].concat()
                ),
                &[]
            ),
            one
        );
        // The ports may lie behind the head, where a packet that is passed on keeps them.
        assert_eq!(
            lane(
                &v4(1, 2, protocol::TCP, 0x4000, &[]),
                &[Bytes::from(ports(80, 40_000))]
            ),
            one
        );
        // Other connections between the same two hosts spread over the lanes.
        let lanes: std::collections::HashSet<usize> = (0..1000)
            .map(|port| {
                lane(
                    &v4(1, 2, protocol::TCP, 0x4000, &ports(80, 40_000 + port)),
                    &[],
                )
            })
            .collect();
        assert_eq!(lanes.len(), LANES, "a thousand connections use every lane");
        assert!(lanes.iter().all(|lane| *lane < LANES));
    }

    #[test]
    fn fragments_and_other_protocols_go_by_their_addresses() {
        let by_addresses = lane(&v4(1, 2, protocol::ICMP, 0, &[8, 0, 0, 0]), &[]);
        // The fragments of a datagram, of which only the first has the ports.
        assert_eq!(
            lane(&v4(1, 2, protocol::UDP, 0x2000, &ports(53, 9)), &[]),
            by_addresses
        );
        assert_eq!(
            lane(&v4(1, 2, protocol::UDP, 185, b"more of it"), &[]),
            by_addresses
        );
        assert_ne!(
            lane(&v4(1, 2, protocol::UDP, 0, &ports(53, 9)), &[]),
            by_addresses,
            "a whole datagram goes by its ports too"
        );
        let hosts: std::collections::HashSet<usize> = (0..=255)
            .map(|host| lane(&v4(1, host, protocol::ICMP, 0, &[8, 0, 0, 0]), &[]))
            .collect();
        assert!(
            hosts.len() > LANES / 2,
            "other hosts have other lanes: {}",
            hosts.len()
        );
    }

    #[test]
    fn ipv6_packets_and_what_is_no_ip_packet_have_lanes() {
        let v6 = |src: u8, protocol: u8, payload: &[u8]| {
            let mut packet = vec![0u8; 40];
            packet[0] = 0x60;
            packet[6] = protocol;
            packet[8] = 0xfd;
            packet[23] = src;
            packet[24] = 0xfd;
            packet[39] = 2;
            packet.extend_from_slice(payload);
            packet
        };
        let one = lane(&v6(1, protocol::TCP, &ports(443, 50_000)), &[]);
        assert_eq!(
            lane(
                &v6(
                    1,
                    protocol::TCP,
                    &[&ports(443, 50_000)[..], b"data"].concat()
                ),
                &[]
            ),
            one
        );
        let lanes: std::collections::HashSet<usize> = (0..1000)
            .map(|port| lane(&v6(1, protocol::TCP, &ports(443, 50_000 + port)), &[]))
            .collect();
        assert_eq!(lanes.len(), LANES);
        // Behind an extension header the ports are not looked for.
        assert_eq!(
            lane(&v6(1, protocol::HOP_BY_HOP, &ports(443, 50_000)), &[]),
            lane(&v6(1, protocol::HOP_BY_HOP, &ports(443, 50_001)), &[])
        );
        // An ARP packet, and bytes too short to be a packet.
        assert_eq!(lane(&[0, 1, 8, 0, 6, 4, 0, 1], &[]), 0);
        assert_eq!(lane(&[0x45, 0, 0], &[]), 0);
        assert_eq!(lane(&[], &[]), 0);
    }
}
