//! ICMP echo for applications: a socket that sends echo requests and receives what comes
//! back, and the queue of the echo requests that pass through the stack on their way to
//! other hosts.

use std::future::poll_fn;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError};
use std::task::{Context as TaskContext, Poll};

use bytes::Bytes;
use hashbrown::HashMap;

use super::inbox::Inbox;
use crate::buffer::Pressure;
use crate::error::{Error, Result};
use crate::ip::icmp::{self, Echo};
use crate::ip::{Context, Packet};
use crate::port::{Budget, Owner};
use crate::random::Key;
use crate::stack::{Inner, Stack};
use crate::stats::DropReason;
use crate::sync::RwLock;
use crate::sync::atomic::{AtomicU8, Ordering};
use crate::tcp::pmtu::Signal;

/// How much memory the echo requests that wait for the application may hold.
const PINGS_BUFFER: usize = 256 << 10;
/// How much memory the answers that wait in an echo socket may hold.
const RECEIVE_BUFFER: usize = 256 << 10;
/// How many bytes of an echo socket may wait in the output queues of the devices.
const SEND_BUFFER: usize = 256 << 10;
/// What a message that waits is counted for besides its payload.
const PER_MESSAGE: usize = 64;

/// An echo request to an address that is not the stack's, which arrived on an interface that
/// takes packets to every address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ping {
    /// Who asks.
    pub src: IpAddr,
    /// Whom it asks.
    pub dst: IpAddr,
    /// The identifier of the request.
    pub id: u16,
    /// The sequence number of the request.
    pub seq: u16,
    /// The data of the request, which the answer repeats.
    pub payload: Bytes,
    /// The interface it arrived on.
    pub interface: u32,
    /// Its type of service.
    pub tos: u8,
    /// How many hops it had left.
    pub hop_limit: u8,
}

/// What came back for an echo request of an [`IcmpSocket`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// Who sent it: the host that was asked, or a router on the way that reports why the
    /// request did not get further.
    pub from: IpAddr,
    /// The sequence number of the request it is about.
    pub seq: u16,
    /// The data of an echo reply; empty for a report.
    pub payload: Bytes,
    /// How many hops the message had left when it arrived.
    pub hop_limit: u8,
    /// What it says.
    pub answer: Answer,
}

/// What a [`Reply`] says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The host answered.
    Echo,
    /// The request could not be delivered, for this reason.
    Unreachable(Error),
    /// The request ran out of hops at the router that reports it.
    HopsExceeded,
    /// The request is larger than a link on the way takes, whose MTU this is.
    TooBig {
        /// The MTU of the link; zero if the router did not say.
        mtu: usize,
    },
}

struct PingsShared {
    inbox: Inbox<Ping>,
}

/// An echo socket as the stack holds it.
pub(crate) struct EchoShared {
    id: u16,
    /// The address its requests come from, and the only one it takes answers for.
    local: Option<IpAddr>,
    inbox: Inbox<Reply>,
    budget: Arc<Budget>,
    hop_limit: AtomicU8,
}

/// The echo sockets of a stack, and who takes the echo requests for other hosts.
pub(crate) struct Echoes {
    pings: RwLock<Option<Arc<PingsShared>>>,
    sockets: RwLock<HashMap<u16, Arc<EchoShared>, Key>>,
}

impl Echoes {
    pub fn new(key: Key) -> Echoes {
        Echoes {
            pings: RwLock::new(None),
            sockets: RwLock::new(HashMap::with_hasher(key)),
        }
    }

    fn socket(&self, id: u16, local: IpAddr) -> Option<Arc<EchoShared>> {
        let sockets = self.sockets.read().unwrap_or_else(PoisonError::into_inner);
        sockets
            .get(&id)
            .filter(|socket| socket.local.is_none_or(|bound| bound == local))
            .cloned()
    }

    /// Hands an echo request for another host to the application that takes them. Returns
    /// whether there is one.
    pub fn request(
        &self,
        context: &mut Context<'_>,
        packet: &Packet<'_>,
        id: u16,
        seq: u16,
    ) -> bool {
        let Some(pings) = self
            .pings
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        else {
            return false;
        };
        if at_limit(context) {
            return true;
        }
        let (payload, charge) = packet.keep_whole(context.inner, &packet.payload()[8..]);
        let ping = Ping {
            src: packet.src,
            dst: packet.dst,
            id,
            seq,
            payload,
            interface: packet.iface.id,
            tos: packet.tos,
            hop_limit: packet.hop_limit,
        };
        if !pings.inbox.push(
            &context.inner.memory,
            ping,
            charge + PER_MESSAGE,
            &mut context.wakers,
        ) {
            context.dropped(DropReason::ReceiveBuffer);
        }
        true
    }

    /// Hands an echo reply to the socket whose request it answers. Returns whether there is
    /// one.
    pub fn reply(&self, context: &mut Context<'_>, packet: &Packet<'_>, id: u16, seq: u16) -> bool {
        let Some(socket) = self.socket(id, packet.dst) else {
            return false;
        };
        if at_limit(context) {
            return true;
        }
        let (payload, charge) = packet.keep_whole(context.inner, &packet.payload()[8..]);
        let reply = Reply {
            from: packet.src,
            seq,
            payload,
            hop_limit: packet.hop_limit,
            answer: Answer::Echo,
        };
        if !socket.inbox.push(
            &context.inner.memory,
            reply,
            charge + PER_MESSAGE,
            &mut context.wakers,
        ) {
            context.dropped(DropReason::ReceiveBuffer);
        }
        true
    }

    /// Hands what an ICMP error from `from` says about the echo request `id`, `seq` that
    /// went out from `local` to the socket that sent it. Returns whether there is one.
    pub fn error(
        &self,
        context: &mut Context<'_>,
        from: (IpAddr, u8),
        local: IpAddr,
        id: u16,
        seq: u16,
        signal: Signal,
    ) -> bool {
        let Some(socket) = self.socket(id, local) else {
            return false;
        };
        if at_limit(context) {
            return true;
        }
        let answer = match signal {
            Signal::Soft(error) => Answer::Unreachable(error),
            Signal::Refused => Answer::Unreachable(Error::PortUnreachable),
            Signal::HopsExceeded => Answer::HopsExceeded,
            Signal::TooBig { mtu, .. } => Answer::TooBig { mtu },
        };
        let reply = Reply {
            from: from.0,
            seq,
            payload: Bytes::new(),
            hop_limit: from.1,
            answer,
        };
        if !socket.inbox.push(
            &context.inner.memory,
            reply,
            PER_MESSAGE,
            &mut context.wakers,
        ) {
            context.dropped(DropReason::ReceiveBuffer);
        }
        true
    }
}

/// Whether the stack is at its memory limit, where a message for the application is dropped.
/// Counts the drop.
fn at_limit(context: &mut Context<'_>) -> bool {
    let full = context.inner.memory.pressure() == Pressure::Full;
    if full {
        context.dropped(DropReason::MemoryLimit);
    }
    full
}

struct PingsBound {
    stack: Stack,
    shared: Arc<PingsShared>,
}

impl Drop for PingsBound {
    fn drop(&mut self) {
        let inner = &self.stack.inner;
        let mut pings = inner
            .echoes
            .pings
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if pings
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &self.shared))
        {
            *pings = None;
        }
        drop(pings);
        self.shared.inbox.close(&inner.memory);
    }
}

/// The echo requests that arrive for addresses that are not the stack's, on interfaces that
/// take packets to every address. The application answers them, at once or after it has
/// asked the host they are for by other means. A handle: clones are the same queue, which is
/// closed when the last of them is dropped; without one, such requests are dropped.
#[derive(Clone)]
pub struct Pings {
    bound: Arc<PingsBound>,
}

impl std::fmt::Debug for Pings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pings")
            .field("waiting", &self.bound.shared.inbox.len())
            .finish()
    }
}

impl Pings {
    pub(crate) fn open(stack: &Stack) -> Result<Pings> {
        let mut pings = stack
            .inner
            .echoes
            .pings
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if pings.is_some() {
            return Err(Error::AddressInUse);
        }
        let shared = Arc::new(PingsShared {
            inbox: Inbox::new(PINGS_BUFFER),
        });
        *pings = Some(shared.clone());
        Ok(Pings {
            bound: Arc::new(PingsBound {
                stack: stack.clone(),
                shared,
            }),
        })
    }

    fn inner(&self) -> &Inner {
        &self.bound.stack.inner
    }

    /// The next echo request, when one has arrived.
    pub fn poll_recv(&self, cx: &mut TaskContext<'_>) -> Poll<Result<Ping>> {
        self.bound
            .shared
            .inbox
            .pop(&self.inner().memory, Some(cx.waker()))
            .map_or(Poll::Pending, |ping| Poll::Ready(Ok(ping)))
    }

    /// The next echo request, if one has arrived.
    pub fn try_recv(&self) -> Result<Ping> {
        self.bound
            .shared
            .inbox
            .pop(&self.inner().memory, None)
            .ok_or(Error::WouldBlock)
    }

    /// The next echo request.
    pub async fn recv(&self) -> Result<Ping> {
        poll_fn(|cx| self.poll_recv(cx)).await
    }

    /// Answers an echo request: the echo reply goes from the address that was asked to the
    /// one that asked, out through the interface the request arrived on.
    pub fn reply(&self, ping: &Ping) -> Result<()> {
        let inner = self.inner();
        let mut context = Context::new(inner, inner.time());
        let echo = Echo {
            src: Some(ping.dst),
            dst: ping.src,
            via: Some(ping.interface),
            reply: true,
            id: ping.id,
            seq: ping.seq,
            payload: ping.payload.clone(),
            tos: 0,
            hop_limit: 64,
            owner: None,
        };
        let result = icmp::send_echo(&mut context, echo);
        context.finish();
        result
    }
}

struct EchoBound {
    stack: Stack,
    shared: Arc<EchoShared>,
}

impl Drop for EchoBound {
    fn drop(&mut self) {
        let inner = &self.stack.inner;
        let mut sockets = inner
            .echoes
            .sockets
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if sockets
            .get(&self.shared.id)
            .is_some_and(|current| Arc::ptr_eq(current, &self.shared))
        {
            sockets.remove(&self.shared.id);
        }
        drop(sockets);
        self.shared.inbox.close(&inner.memory);
        self.shared.budget.wake();
    }
}

/// A socket that sends echo requests and receives what comes back for them: the echo
/// replies, and what routers report about requests that did not arrive. Its requests carry
/// an identifier that the stack chose for it, by which the answers find it. A handle: clones
/// are the same socket, which is closed when the last of them is dropped.
#[derive(Clone)]
pub struct IcmpSocket {
    bound: Arc<EchoBound>,
}

impl std::fmt::Debug for IcmpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IcmpSocket")
            .field("id", &self.bound.shared.id)
            .field("local", &self.bound.shared.local)
            .finish()
    }
}

impl IcmpSocket {
    pub(crate) fn bind(stack: &Stack, local: Option<IpAddr>) -> Result<IcmpSocket> {
        let inner = &stack.inner;
        if local.is_some_and(|addr| inner.config().local_interface(addr).is_none()) {
            return Err(Error::AddressNotAvailable);
        }
        let first = inner
            .numbers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .next_u32() as u16;
        let mut sockets = inner
            .echoes
            .sockets
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let id = (0..=u16::MAX)
            .map(|step| first.wrapping_add(step))
            .find(|id| !sockets.contains_key(id))
            .ok_or(Error::LimitReached)?;
        let shared = Arc::new(EchoShared {
            id,
            local,
            inbox: Inbox::new(RECEIVE_BUFFER),
            budget: Arc::new(Budget::new(SEND_BUFFER)),
            hop_limit: AtomicU8::new(64),
        });
        sockets.insert(id, shared.clone());
        Ok(IcmpSocket {
            bound: Arc::new(EchoBound {
                stack: stack.clone(),
                shared,
            }),
        })
    }

    fn inner(&self) -> &Inner {
        &self.bound.stack.inner
    }

    /// The identifier that the echo requests of the socket carry.
    pub fn id(&self) -> u16 {
        self.bound.shared.id
    }

    /// The address the socket is bound to, if it is bound to one.
    pub fn local_addr(&self) -> Option<IpAddr> {
        self.bound.shared.local
    }

    /// Sets how many hops the echo requests of the socket may travel; 64 unless set.
    pub fn set_hop_limit(&self, hops: u8) {
        self.bound.shared.hop_limit.store(hops, Ordering::Relaxed);
    }

    fn send_now(&self, dst: IpAddr, seq: u16, payload: Bytes) -> Result<()> {
        let shared = &self.bound.shared;
        let inner = self.inner();
        let mut context = Context::new(inner, inner.time());
        let owner = Some(Owner::Socket(shared.budget.clone()));
        let echo = Echo {
            src: shared.local,
            dst,
            via: None,
            reply: false,
            id: shared.id,
            seq,
            payload,
            tos: 0,
            hop_limit: shared.hop_limit.load(Ordering::Relaxed),
            owner,
        };
        let result = icmp::send_echo(&mut context, echo);
        context.finish();
        result
    }

    /// Sends an echo request with the sequence number `seq` and the data `payload` to `dst`,
    /// once the send buffer of the socket has room.
    pub fn poll_send(
        &self,
        cx: &mut TaskContext<'_>,
        dst: IpAddr,
        seq: u16,
        payload: &Bytes,
    ) -> Poll<Result<()>> {
        if !self.bound.shared.budget.wait(cx.waker()) {
            return Poll::Pending;
        }
        Poll::Ready(self.send_now(dst, seq, payload.clone()))
    }

    /// Sends an echo request with the sequence number `seq` and the data `payload` to `dst`,
    /// if the send buffer of the socket has room.
    pub fn try_send(&self, dst: IpAddr, seq: u16, payload: Bytes) -> Result<()> {
        if !self.bound.shared.budget.has_room() {
            return Err(Error::WouldBlock);
        }
        self.send_now(dst, seq, payload)
    }

    /// Sends an echo request with the sequence number `seq` and the data `payload` to `dst`.
    pub async fn send(&self, dst: IpAddr, seq: u16, payload: Bytes) -> Result<()> {
        poll_fn(|cx| self.poll_send(cx, dst, seq, &payload)).await
    }

    /// What came back next, when something has.
    pub fn poll_recv(&self, cx: &mut TaskContext<'_>) -> Poll<Result<Reply>> {
        self.bound
            .shared
            .inbox
            .pop(&self.inner().memory, Some(cx.waker()))
            .map_or(Poll::Pending, |reply| Poll::Ready(Ok(reply)))
    }

    /// What came back next, if something has.
    pub fn try_recv(&self) -> Result<Reply> {
        self.bound
            .shared
            .inbox
            .pop(&self.inner().memory, None)
            .ok_or(Error::WouldBlock)
    }

    /// What came back next.
    pub async fn recv(&self) -> Result<Reply> {
        poll_fn(|cx| self.poll_recv(cx)).await
    }
}
