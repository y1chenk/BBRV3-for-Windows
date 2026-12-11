//! Listening: which SYNs the stack takes, and where the connections they open wait for the
//! application.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, PoisonError};
use std::task::Waker;

use hashbrown::HashMap;

use super::shard::ConnId;
use super::{TcpOptions, cookie};
use crate::error::{Error, Result};
use crate::random::Key;
use crate::sync::atomic::{AtomicU64, Ordering};
use crate::sync::{Mutex, MutexGuard, RwLock};
use crate::time::Instant;

/// What a listener or a socket is bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Local {
    /// One address and port.
    Addr(SocketAddr),
    /// One port, on every address that packets for the stack go to.
    Port(u16),
    /// Everything that nothing more specific takes: every address and every port. On an
    /// interface that takes packets to every address, this is every connection that anyone
    /// behind the interface opens to anywhere.
    Any,
}

/// When a listener answers a SYN.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Handshake {
    /// At once. The application gets the connection when the handshake is done.
    #[default]
    Immediate,
    /// When the application says so. The application gets the connection when its SYN has
    /// arrived, and nothing is answered until it has decided.
    OnAccept,
}

/// How a listener is set up.
#[derive(Clone, Debug)]
pub struct ListenOptions {
    /// When SYNs are answered.
    pub handshake: Handshake,
    /// How many connections may wait for their handshake or for the application at a time.
    pub backlog: usize,
    /// The options of the connections that come in.
    pub connection: TcpOptions,
}

impl Default for ListenOptions {
    fn default() -> ListenOptions {
        ListenOptions {
            handshake: Handshake::Immediate,
            backlog: 4096,
            connection: TcpOptions::default(),
        }
    }
}

/// The connections of a listener that are ready for the application, and how many wait for
/// their handshake. The shards of the stack count them under one lock.
#[derive(Default)]
struct Queue {
    ready: VecDeque<(u32, ConnId)>,
    pending: usize,
    waker: Option<Waker>,
    closed: bool,
}

/// A listener as the stack holds it.
pub(crate) struct Listener {
    pub local: Local,
    pub options: ListenOptions,
    queue: Mutex<Queue>,
    /// When the listener last answered a SYN with a cookie, in milliseconds and one more;
    /// zero while it never has.
    cookie_given: AtomicU64,
}

impl Listener {
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether another connection may start its handshake; if so it counts from now on.
    pub fn admit(&self) -> bool {
        let mut queue = self.queue();
        if queue.ready.len() + queue.pending >= self.options.backlog {
            return false;
        }
        queue.pending += 1;
        true
    }

    /// Whether a connection whose handshake a cookie has carried may come in: it needs room
    /// among those that wait for the application. If so it counts from now on.
    pub fn admit_ready(&self) -> bool {
        let mut queue = self.queue();
        if queue.ready.len() >= self.options.backlog {
            return false;
        }
        queue.pending += 1;
        true
    }

    /// Notes that the listener has answered a SYN with a cookie at `now`.
    pub fn cookie_given(&self, now: Instant) {
        self.cookie_given
            .store(now.as_millis() + 1, Ordering::Relaxed);
    }

    /// Whether the listener has given out a cookie that may still come back at `now`.
    pub fn takes_cookies(&self, now: Instant) -> bool {
        let given = self.cookie_given.load(Ordering::Relaxed);
        given != 0 && now.as_millis().saturating_sub(given - 1) <= cookie::VALID.as_millis() as u64
    }

    /// A connection that was admitted is gone before its handshake was done.
    pub fn gone(&self) {
        self.queue().pending -= 1;
    }

    /// A connection that was admitted is ready for the application. Returns whether the
    /// listener is still there to take it.
    pub fn ready(&self, shard: u32, id: ConnId, wakers: &mut Vec<Waker>) -> bool {
        let mut queue = self.queue();
        queue.pending -= 1;
        if queue.closed {
            return false;
        }
        queue.ready.push_back((shard, id));
        wakers.extend(queue.waker.take());
        true
    }

    /// A connection that was ready is gone before the application took it: it counts no
    /// longer.
    pub fn left(&self, shard: u32, id: ConnId) {
        self.queue().ready.retain(|ready| *ready != (shard, id));
    }

    /// The next connection that is ready, or the note that `waker` waits for one.
    pub fn next(&self, waker: Option<&Waker>) -> Result<Option<(u32, ConnId)>> {
        let mut queue = self.queue();
        if let Some(next) = queue.ready.pop_front() {
            return Ok(Some(next));
        }
        if queue.closed {
            return Err(Error::Closed);
        }
        if let Some(waker) = waker {
            match &mut queue.waker {
                Some(waiting) if waiting.will_wake(waker) => {}
                slot => *slot = Some(waker.clone()),
            }
        }
        Ok(None)
    }

    /// Closes the listener and returns the connections nobody took.
    pub fn close(&self) -> Vec<(u32, ConnId)> {
        let mut queue = self.queue();
        queue.closed = true;
        queue.waker = None;
        queue.ready.drain(..).collect()
    }
}

/// How many parts the table of listeners is divided into, each with a lock of its own.
const PARTS: usize = 16;

/// The listeners on an address and port, or on a port of every address.
type Bound = HashMap<(Option<IpAddr>, u16), Arc<Listener>, Key>;

/// The listeners of a stack.
pub(crate) struct Listeners {
    /// The listeners on an address and port or on a port, by their port.
    parts: [RwLock<Bound>; PARTS],
    /// The listener that takes everything else.
    any: RwLock<Option<Arc<Listener>>>,
}

impl Listeners {
    pub fn new(key: Key) -> Listeners {
        Listeners {
            parts: std::array::from_fn(|_| RwLock::new(HashMap::with_hasher(key))),
            any: RwLock::new(None),
        }
    }

    /// Adds a listener, unless another one is bound to the same thing. A listener with a
    /// backlog of nothing would take no connection.
    pub fn add(&self, local: Local, options: ListenOptions) -> Result<Arc<Listener>> {
        if options.backlog == 0 {
            return Err(Error::InvalidInput);
        }
        let listener = Arc::new(Listener {
            local,
            options,
            queue: Mutex::new(Queue::default()),
            cookie_given: AtomicU64::new(0),
        });
        let key = match local {
            Local::Any => {
                let mut any = self.any.write().unwrap_or_else(PoisonError::into_inner);
                if any.is_some() {
                    return Err(Error::AddressInUse);
                }
                *any = Some(listener.clone());
                return Ok(listener);
            }
            Local::Port(0) => return Err(Error::InvalidInput),
            Local::Addr(addr) if addr.port() == 0 => return Err(Error::InvalidInput),
            Local::Port(port) => (None, port),
            Local::Addr(addr) => (Some(addr.ip()), addr.port()),
        };
        let mut part = self.parts[usize::from(key.1) % PARTS]
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if part.contains_key(&key) {
            return Err(Error::AddressInUse);
        }
        part.insert(key, listener.clone());
        Ok(listener)
    }

    /// Takes a listener out.
    pub fn remove(&self, listener: &Arc<Listener>) {
        let key = match listener.local {
            Local::Any => {
                let mut any = self.any.write().unwrap_or_else(PoisonError::into_inner);
                if any
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, listener))
                {
                    *any = None;
                }
                return;
            }
            Local::Port(port) => (None, port),
            Local::Addr(addr) => (Some(addr.ip()), addr.port()),
        };
        let mut part = self.parts[usize::from(key.1) % PARTS]
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if part
            .get(&key)
            .is_some_and(|current| Arc::ptr_eq(current, listener))
        {
            part.remove(&key);
        }
    }

    /// The listener that takes a SYN to `local`: the one on that address and port, else the
    /// one on that port, else the one that takes everything.
    pub fn find(&self, local: SocketAddr) -> Option<Arc<Listener>> {
        let part = self.parts[usize::from(local.port()) % PARTS]
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(listener) = part
            .get(&(Some(local.ip()), local.port()))
            .or_else(|| part.get(&(None, local.port())))
        {
            return Some(listener.clone());
        }
        drop(part);
        self.any
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Whether a listener is bound to the port `port`, on some address or on all.
    pub fn uses_port(&self, port: u16) -> bool {
        let part = self.parts[usize::from(port) % PARTS]
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        part.keys().any(|(_, bound)| *bound == port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::random::Keys;

    #[test]
    fn the_most_specific_listener_takes_a_syn() {
        let listeners = Listeners::new(Keys::new([0; 32]).tables);
        let exact = listeners
            .add(
                Local::Addr("10.0.0.1:443".parse().unwrap()),
                ListenOptions::default(),
            )
            .unwrap();
        let port = listeners
            .add(Local::Port(443), ListenOptions::default())
            .unwrap();
        assert!(Arc::ptr_eq(
            &listeners.find("10.0.0.1:443".parse().unwrap()).unwrap(),
            &exact
        ));
        assert!(Arc::ptr_eq(
            &listeners.find("10.0.0.2:443".parse().unwrap()).unwrap(),
            &port
        ));
        assert!(listeners.find("10.0.0.1:80".parse().unwrap()).is_none());
        let any = listeners.add(Local::Any, ListenOptions::default()).unwrap();
        assert!(Arc::ptr_eq(
            &listeners.find("10.0.0.1:80".parse().unwrap()).unwrap(),
            &any
        ));
        assert!(Arc::ptr_eq(
            &listeners.find("[fd00::1]:443".parse().unwrap()).unwrap(),
            &port
        ));
        assert_eq!(
            listeners
                .add(Local::Port(443), ListenOptions::default())
                .err(),
            Some(Error::AddressInUse)
        );
        assert_eq!(
            listeners.add(Local::Any, ListenOptions::default()).err(),
            Some(Error::AddressInUse)
        );
        assert_eq!(
            listeners
                .add(Local::Port(0), ListenOptions::default())
                .err(),
            Some(Error::InvalidInput)
        );
        assert_eq!(
            listeners
                .add(
                    Local::Port(80),
                    ListenOptions {
                        backlog: 0,
                        ..ListenOptions::default()
                    }
                )
                .err(),
            Some(Error::InvalidInput)
        );
        assert!(listeners.uses_port(443) && !listeners.uses_port(80));
        listeners.remove(&port);
        assert!(Arc::ptr_eq(
            &listeners.find("10.0.0.2:443".parse().unwrap()).unwrap(),
            &any
        ));
        listeners.remove(&any);
        listeners.remove(&any);
        assert!(listeners.find("10.0.0.2:443".parse().unwrap()).is_none());
        assert!(
            listeners.uses_port(443),
            "the listener on one address is still there"
        );
    }

    #[test]
    fn a_listener_admits_no_more_than_its_backlog() {
        let listeners = Listeners::new(Keys::new([0; 32]).tables);
        let listener = listeners
            .add(
                Local::Port(80),
                ListenOptions {
                    backlog: 2,
                    ..ListenOptions::default()
                },
            )
            .unwrap();
        assert!(listener.admit() && listener.admit() && !listener.admit());
        listener.gone();
        assert!(listener.admit());
        let mut wakers = Vec::new();
        assert!(listener.ready(3, ConnId::NONE, &mut wakers));
        assert!(
            !listener.admit(),
            "a connection that waits for the application still counts"
        );
        assert_eq!(listener.next(None), Ok(Some((3, ConnId::NONE))));
        assert_eq!(listener.next(None), Ok(None));
        assert!(listener.admit());
        assert!(listener.ready(4, ConnId::NONE, &mut wakers));
        // One that is gone before the application took it counts no longer.
        assert!(!listener.admit());
        listener.left(4, ConnId::NONE);
        assert!(listener.admit() && !listener.admit());
        assert!(listener.ready(4, ConnId::NONE, &mut wakers));
        assert_eq!(listener.close(), [(4, ConnId::NONE)]);
        assert!(!listener.ready(5, ConnId::NONE, &mut wakers));
        assert_eq!(listener.next(None), Err(Error::Closed));
    }
}
