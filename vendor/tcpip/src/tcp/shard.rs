//! A shard: one of the parts the connections of a stack are divided into, each with a lock, a
//! table of connections and a timer wheel of its own.

use std::ops::{Deref, DerefMut};
use std::sync::{Arc, PoisonError};
use std::task::Waker;

use hashbrown::HashMap;

use super::conn::{LINGER, Tcb};
use super::output::Marks;
use super::wheel::Wheel;
use super::{State, Tuple};
use crate::ip::Context;
use crate::random::Key;
use crate::sync::atomic::{AtomicU64, Ordering};
use crate::sync::{Mutex, MutexGuard};
use crate::time::Instant;

/// The number of a connection in its shard. A number is not given out twice: the place of a
/// connection that is gone is used again under another number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ConnId {
    index: u32,
    generation: u32,
}

impl ConnId {
    /// The number of no connection.
    pub const NONE: ConnId = ConnId {
        index: u32::MAX,
        generation: 0,
    };
}

enum Slot {
    /// Nothing lives here; the place is on the list of free ones.
    Free,
    /// The connection is out, being worked on by whoever holds the lock.
    Out,
    Full(Box<Tcb>),
}

/// The places connections live in.
#[derive(Default)]
struct Slab {
    slots: Vec<(u32, Slot)>,
    free: Vec<u32>,
    len: usize,
}

impl Slab {
    fn insert(&mut self, conn: Box<Tcb>) -> ConnId {
        self.len += 1;
        match self.free.pop() {
            Some(index) => {
                let slot = &mut self.slots[index as usize];
                slot.1 = Slot::Full(conn);
                ConnId {
                    index,
                    generation: slot.0,
                }
            }
            None => {
                self.slots.push((0, Slot::Full(conn)));
                ConnId {
                    index: self.slots.len() as u32 - 1,
                    generation: 0,
                }
            }
        }
    }

    fn slot(&mut self, id: ConnId) -> Option<&mut Slot> {
        self.slots
            .get_mut(id.index as usize)
            .filter(|slot| slot.0 == id.generation)
            .map(|slot| &mut slot.1)
    }

    /// Takes the connection out of its place, which stays its own.
    fn take(&mut self, id: ConnId) -> Option<Box<Tcb>> {
        let slot = self.slot(id)?;
        match std::mem::replace(slot, Slot::Out) {
            Slot::Full(conn) => Some(conn),
            other => {
                *slot = other;
                None
            }
        }
    }

    /// Puts a connection back into its place.
    fn put(&mut self, id: ConnId, conn: Box<Tcb>) {
        let slot = self
            .slot(id)
            .expect("the place of a connection that is out");
        debug_assert!(matches!(slot, Slot::Out));
        *slot = Slot::Full(conn);
    }

    /// Gives up the place of a connection that is out.
    fn release(&mut self, id: ConnId) {
        let slot = &mut self.slots[id.index as usize];
        debug_assert!(slot.0 == id.generation && matches!(slot.1, Slot::Out));
        slot.0 = slot.0.wrapping_add(1);
        slot.1 = Slot::Free;
        self.free.push(id.index);
        self.len -= 1;
    }

    fn get(&self, id: ConnId) -> Option<&Tcb> {
        match self.slots.get(id.index as usize) {
            Some((generation, Slot::Full(conn))) if *generation == id.generation => Some(conn),
            _ => None,
        }
    }
}

/// What is left of a connection that has closed in both directions: enough to answer late
/// segments for a while (RFC 9293, section 3.6.1).
#[derive(Clone, Debug)]
pub(crate) struct TimeWait {
    /// The sequence number this end would send next.
    pub snd_nxt: u32,
    /// The sequence number this end expects next.
    pub rcv_nxt: u32,
    /// The offset of this end's timestamps and the latest timestamp of the peer.
    pub timestamps: Option<(u32, u32)>,
    pub expires: Instant,
    /// What its packets carried besides their addresses.
    pub marks: Marks,
}

/// What waits in the timer wheel of a shard.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Timer {
    /// A connection, and the moment it was put in for. A connection that no longer counts on
    /// that moment has no use for this one.
    Conn(ConnId, u64),
    TimeWait(Tuple),
}

/// The connections of one shard.
pub(crate) struct Shard {
    slab: Slab,
    /// The connections that segments are handed to, by their two ends.
    pub table: HashMap<Tuple, ConnId, Key>,
    /// The connections that have closed and linger.
    pub timewait: HashMap<Tuple, TimeWait, Key>,
    wheel: Wheel<Timer>,
}

/// Those who wait for the stack's timers, to be woken when a timer is set for an earlier
/// moment than any they knew of.
#[derive(Default)]
pub(crate) struct Alarm {
    wakers: Mutex<Vec<Waker>>,
}

impl Alarm {
    /// Notes that `waker` is to be woken the next time a timer moves forward.
    pub fn watch(&self, waker: &Waker) {
        let mut wakers = self.wakers.lock().unwrap_or_else(PoisonError::into_inner);
        if !wakers.iter().any(|waiting| waiting.will_wake(waker)) {
            wakers.push(waker.clone());
        }
    }

    /// Wakes everyone who watches.
    pub fn ring(&self) {
        let wakers =
            std::mem::take(&mut *self.wakers.lock().unwrap_or_else(PoisonError::into_inner));
        for waker in wakers {
            waker.wake();
        }
    }
}

/// A shard and what can be read of it without its lock.
pub(crate) struct ShardCell {
    lock: Mutex<Shard>,
    /// The moment the timer wheel points at, in nanoseconds; all ones when it is empty.
    next_timer: AtomicU64,
    alarm: Arc<Alarm>,
}

/// A locked shard. When the lock is released, the moment its timer wheel points at is put
/// where it can be read without the lock, and whoever waits for the timers is woken if that
/// moment has come nearer.
pub(crate) struct ShardGuard<'a> {
    shard: Option<MutexGuard<'a, Shard>>,
    cell: &'a ShardCell,
}

impl Deref for ShardGuard<'_> {
    type Target = Shard;

    fn deref(&self) -> &Shard {
        self.shard
            .as_ref()
            .expect("the lock is held until the guard is dropped")
    }
}

impl DerefMut for ShardGuard<'_> {
    fn deref_mut(&mut self) -> &mut Shard {
        self.shard
            .as_mut()
            .expect("the lock is held until the guard is dropped")
    }
}

impl Drop for ShardGuard<'_> {
    fn drop(&mut self) {
        let Some(shard) = self.shard.take() else {
            return;
        };
        let next = shard.wheel.next().unwrap_or(u64::MAX);
        let before = self.cell.next_timer.swap(next, Ordering::AcqRel);
        // Nobody is woken while the lock is held.
        drop(shard);
        if next < before {
            self.cell.alarm.ring();
        }
    }
}

impl ShardCell {
    pub fn new(key: Key, now: Instant, alarm: Arc<Alarm>) -> ShardCell {
        let shard = Shard {
            slab: Slab::default(),
            table: HashMap::with_hasher(key),
            timewait: HashMap::with_hasher(key),
            wheel: Wheel::new(now.as_nanos()),
        };
        ShardCell {
            lock: Mutex::new(shard),
            next_timer: AtomicU64::new(u64::MAX),
            alarm,
        }
    }

    pub fn lock(&self) -> ShardGuard<'_> {
        ShardGuard {
            shard: Some(self.lock.lock().unwrap_or_else(PoisonError::into_inner)),
            cell: self,
        }
    }

    /// The moment at which the shard has something to do on its own, if there is one.
    pub fn next_timer(&self) -> Option<Instant> {
        match self.next_timer.load(Ordering::Acquire) {
            u64::MAX => None,
            nanos => Some(Instant::from_nanos(nanos)),
        }
    }
}

impl Shard {
    /// Gives a new connection its place and hands segments for its two ends to it.
    pub fn insert(&mut self, shard: u32, mut conn: Box<Tcb>) -> ConnId {
        conn.shard = shard;
        conn.in_table = true;
        let tuple = conn.tuple;
        let id = self.slab.insert(conn);
        self.table.insert(tuple, id);
        id
    }

    /// Takes a connection out of its place to work on it. It goes back with [`Shard::settle`].
    pub fn take(&mut self, id: ConnId) -> Option<Box<Tcb>> {
        let mut conn = self.slab.take(id)?;
        conn.id = id;
        Some(conn)
    }

    /// Puts a connection back without anything having been done that needs settling.
    pub fn put(&mut self, conn: Box<Tcb>) {
        self.slab.put(conn.id, conn);
    }

    /// A connection, to look at.
    pub fn get(&self, id: ConnId) -> Option<&Tcb> {
        self.slab.get(id)
    }

    /// The connections that live in the shard.
    pub fn each(&self) -> impl Iterator<Item = &Tcb> {
        self.slab.slots.iter().filter_map(|(_, slot)| match slot {
            Slot::Full(conn) => Some(&**conn),
            _ => None,
        })
    }

    /// Ends the work on a connection that was taken out: it sends what it has to send, and
    /// then goes back to its place with its timers set, or lingers, or is gone.
    pub fn settle(&mut self, context: &mut Context<'_>, mut conn: Box<Tcb>) {
        super::output::run(context, &mut conn);
        if let Some(probe) = &context.inner.probe {
            super::probe::report(probe.as_ref(), context.now, &mut conn);
        }
        self.catch_up(context.now);
        let id = conn.id;
        match conn.state {
            State::Closed | State::TimeWait => {
                if conn.in_table {
                    conn.in_table = false;
                    if self.table.get(&conn.tuple) == Some(&id) {
                        self.table.remove(&conn.tuple);
                    }
                    if conn.state == State::TimeWait {
                        let expires = context.now + LINGER;
                        let record = TimeWait {
                            snd_nxt: conn.seq(conn.snd.nxt),
                            rcv_nxt: conn.ack_number(),
                            timestamps: conn.ts.map(|ts| (conn.ts_offset, ts.recent)),
                            expires,
                            marks: Marks::of(&conn),
                        };
                        self.timewait.insert(conn.tuple, record);
                        self.wheel
                            .insert(expires.as_nanos(), Timer::TimeWait(conn.tuple));
                    }
                    conn.retire(context);
                }
                if !conn.owned {
                    conn.rcv.clear(&context.inner.memory);
                    if let Some(order) = conn.let_go.take() {
                        context
                            .inner
                            .let_go
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .remove(&order);
                    }
                    self.slab.release(id);
                    context.inner.connections.fetch_sub(1, Ordering::Relaxed);
                } else {
                    // The application still holds the connection: what it has not read waits
                    // for it, and nothing else happens here any more.
                    conn.wheel.clear();
                    self.slab.put(id, conn);
                }
            }
            _ => {
                self.schedule(&mut conn);
                self.slab.put(id, conn);
            }
        }
    }

    /// Makes sure the timer wheel fires no later than the earliest moment the connection
    /// waits for. A moment that the connection waits for in the wheel already and that comes
    /// no later needs nothing: when the wheel fires early, the connection is put in again.
    /// Only a moment before all of those goes into the wheel, so a timer that lies far ahead
    /// waits in it once, however often the nearer ones come and go.
    fn schedule(&mut self, conn: &mut Tcb) {
        let Some(earliest) = conn.timers.earliest() else {
            return;
        };
        let at = earliest.as_nanos();
        if conn.wheel.first().is_some_and(|waiting| *waiting <= at) {
            return;
        }
        self.wheel.insert(at, Timer::Conn(conn.id, at));
        if conn.wheel.len() == conn.wheel.inline_size() {
            conn.wheel.pop();
        }
        conn.wheel.insert(0, at);
    }

    /// Moves the timer wheel on to `now` while nothing in it is due: a shard that had no
    /// timers for a while puts the next ones where they belong from the present moment on.
    fn catch_up(&mut self, now: Instant) {
        let now = now.as_nanos();
        if self.wheel.next().is_none_or(|next| next > now) {
            self.wheel.advance(now, &mut Vec::new());
        }
    }

    /// The timer of a connection that lingers has fired: the connection is forgotten, or
    /// waits on if a FIN that was sent again has started its wait anew.
    pub fn linger(&mut self, tuple: &Tuple, now: Instant) {
        let Some(record) = self.timewait.get(tuple) else {
            return;
        };
        if record.expires <= now {
            self.timewait.remove(tuple);
        } else {
            let expires = record.expires;
            self.wheel
                .insert(expires.as_nanos(), Timer::TimeWait(*tuple));
        }
    }

    /// Advances the timer wheel to `now` and returns what has come due.
    pub fn expire(&mut self, now: Instant) -> Vec<Timer> {
        let mut fired = Vec::new();
        self.wheel.advance(now.as_nanos(), &mut fired);
        fired
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::random::Keys;
    use crate::tcp::TcpOptions;

    fn shard(now: Instant) -> ShardCell {
        ShardCell::new(Keys::new([1; 32]).tables, now, Arc::new(Alarm::default()))
    }

    fn conn(now: Instant) -> Tcb {
        let tuple = Tuple {
            local: "10.0.0.1:80".parse().unwrap(),
            remote: "10.0.0.2:40000".parse().unwrap(),
        };
        Tcb::new(
            tuple,
            State::Established,
            TcpOptions::default(),
            1,
            1500,
            now,
        )
    }

    /// Hands the connection what the wheel fires by `now`, as a shard does.
    fn fire(shard: &mut Shard, conn: &mut Tcb, now: Instant) {
        for timer in shard.expire(now) {
            let Timer::Conn(_, at) = timer else {
                panic!("{timer:?}")
            };
            if let Some(place) = conn.wheel.iter().position(|waiting| *waiting == at) {
                conn.wheel.remove(place);
            }
        }
    }

    #[test]
    fn a_timer_far_ahead_waits_in_the_wheel_once_while_nearer_ones_come_and_go() {
        let start = Instant::from_secs(1);
        let cell = shard(start);
        let mut shard = cell.lock();
        let mut conn = conn(start);
        conn.timers.keepalive = Some(start + Duration::from_secs(7200));
        shard.schedule(&mut conn);
        let mut now = start;
        for _ in 0..1000 {
            now += Duration::from_millis(50);
            conn.timers.delayed_ack = Some(now + Duration::from_millis(40));
            shard.schedule(&mut conn);
            fire(&mut shard, &mut conn, now + Duration::from_millis(40));
            conn.timers.delayed_ack = None;
            shard.schedule(&mut conn);
        }
        assert_eq!(shard.wheel.len(), 1, "the keepalive and nothing else");
        assert_eq!(
            &conn.wheel[..],
            [(start + Duration::from_secs(7200)).as_nanos()]
        );
    }

    #[test]
    fn a_shard_that_had_no_timers_puts_the_next_one_where_it_belongs() {
        let cell = shard(Instant::ZERO);
        let mut shard = cell.lock();
        let mut conn = conn(Instant::ZERO);
        let now = Instant::from_secs(10 * 24 * 3600);
        shard.catch_up(now);
        conn.timers.delayed_ack = Some(now + Duration::from_millis(40));
        shard.schedule(&mut conn);
        // The wheel points at the timer, not at a slot that began long ago.
        let next = shard.wheel.next().unwrap();
        assert!(now.as_nanos() < next && next <= (now + Duration::from_millis(40)).as_nanos());
    }
}
