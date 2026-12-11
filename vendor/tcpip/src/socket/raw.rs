//! Raw sockets: IP packets of one protocol, as they arrive and as the application makes them.

use std::future::poll_fn;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError};
use std::task::{Context as TaskContext, Poll};

use bytes::Bytes;
use hashbrown::HashMap;
use smallvec::SmallVec;
use xtun_wire::Checksum;

use super::inbox::Inbox;
use crate::buffer::Pressure;
use crate::error::{Error, Result};
use crate::ip::{self, Context, Egress, Packet};
use crate::port::{Budget, Owner};
use crate::random::Key;
use crate::stack::{Inner, Stack};
use crate::stats::DropReason;
use crate::sync::RwLock;
use crate::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use crate::wire::{ipv4, ipv6};

/// How much memory the packets that wait in a raw socket may hold.
const RECEIVE_BUFFER: usize = 1 << 20;
/// How many bytes of a raw socket may wait in the output queues of the devices.
const SEND_BUFFER: usize = 1 << 20;
/// What a packet that waits is counted for besides its bytes.
const PER_PACKET: usize = 64;

/// An IP packet as a raw socket receives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawPacket {
    /// Where it comes from.
    pub src: IpAddr,
    /// Where it goes.
    pub dst: IpAddr,
    /// The protocol of what follows its IP header and, in an IPv6 packet, its extension
    /// headers.
    pub protocol: u8,
    /// Its type of service.
    pub tos: u8,
    /// How many hops it had left.
    pub hop_limit: u8,
    /// The interface it arrived on.
    pub interface: u32,
    /// The whole packet, from its IP header on. A packet that arrived in fragments is here
    /// in one piece.
    pub packet: Bytes,
    /// Where in `packet` its IP header and extension headers end.
    pub payload_at: usize,
}

impl RawPacket {
    /// What follows the IP header and the extension headers.
    pub fn payload(&self) -> Bytes {
        self.packet.slice(self.payload_at..)
    }
}

/// A raw socket as the stack holds it.
pub(crate) struct Shared {
    protocol: u8,
    inbox: Inbox<RawPacket>,
    budget: Arc<Budget>,
    tos: AtomicU8,
    hop_limit: AtomicU8,
}

/// The raw sockets of a stack.
pub(crate) struct Sockets {
    /// How many there are, to be read without the lock.
    count: AtomicUsize,
    bound: RwLock<HashMap<u8, Vec<Arc<Shared>>, Key>>,
}

impl Sockets {
    pub fn new(key: Key) -> Sockets {
        Sockets {
            count: AtomicUsize::new(0),
            bound: RwLock::new(HashMap::with_hasher(key)),
        }
    }
}

/// Gives the raw sockets that are bound to the protocol of `packet` a copy of it. Returns
/// whether there is one.
pub(crate) fn input(context: &mut Context<'_>, packet: &Packet<'_>) -> bool {
    let inner = context.inner;
    if inner.raw.count.load(Ordering::Acquire) == 0 {
        return false;
    }
    let sockets: SmallVec<[Arc<Shared>; 2]> = {
        let bound = inner
            .raw
            .bound
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        bound
            .get(&packet.protocol)
            .map(|sockets| sockets.iter().cloned().collect())
            .unwrap_or_default()
    };
    for socket in &sockets {
        // At the memory limit no copy is kept; the stack handles the packet as ever.
        if inner.memory.pressure() == Pressure::Full {
            context.dropped(DropReason::MemoryLimit);
            continue;
        }
        let (bytes, charge) = packet.keep_whole(inner, packet.data);
        let raw = RawPacket {
            src: packet.src,
            dst: packet.dst,
            protocol: packet.protocol,
            tos: packet.tos,
            hop_limit: packet.hop_limit,
            interface: packet.iface.id,
            packet: bytes,
            payload_at: packet.offset,
        };
        if !socket
            .inbox
            .push(&inner.memory, raw, charge + PER_PACKET, &mut context.wakers)
        {
            context.dropped(DropReason::ReceiveBuffer);
        }
    }
    !sockets.is_empty()
}

struct Bound {
    stack: Stack,
    shared: Arc<Shared>,
}

impl Drop for Bound {
    fn drop(&mut self) {
        let inner = &self.stack.inner;
        let mut bound = inner
            .raw
            .bound
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(sockets) = bound.get_mut(&self.shared.protocol) {
            sockets.retain(|socket| !Arc::ptr_eq(socket, &self.shared));
            if sockets.is_empty() {
                bound.remove(&self.shared.protocol);
            }
        }
        inner
            .raw
            .count
            .store(bound.values().map(Vec::len).sum(), Ordering::Release);
        drop(bound);
        self.shared.inbox.close(&inner.memory);
        self.shared.budget.wake();
    }
}

/// A raw socket: it receives a copy of every packet of its protocol that arrives for the
/// stack, and sends what the application hands it, behind an IP header that the stack writes
/// or that the application wrote itself. A handle: clones are the same socket, which is
/// closed when the last of them is dropped.
#[derive(Clone)]
pub struct RawSocket {
    bound: Arc<Bound>,
}

impl std::fmt::Debug for RawSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawSocket")
            .field("protocol", &self.bound.shared.protocol)
            .finish()
    }
}

impl RawSocket {
    pub(crate) fn bind(stack: &Stack, protocol: u8) -> Result<RawSocket> {
        let inner = &stack.inner;
        let shared = Arc::new(Shared {
            protocol,
            inbox: Inbox::new(RECEIVE_BUFFER),
            budget: Arc::new(Budget::new(SEND_BUFFER)),
            tos: AtomicU8::new(0),
            hop_limit: AtomicU8::new(64),
        });
        let mut bound = inner
            .raw
            .bound
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        bound.entry(protocol).or_default().push(shared.clone());
        inner
            .raw
            .count
            .store(bound.values().map(Vec::len).sum(), Ordering::Release);
        drop(bound);
        Ok(RawSocket {
            bound: Arc::new(Bound {
                stack: stack.clone(),
                shared,
            }),
        })
    }

    fn inner(&self) -> &Inner {
        &self.bound.stack.inner
    }

    /// The protocol the socket is bound to.
    pub fn protocol(&self) -> u8 {
        self.bound.shared.protocol
    }

    /// Sets the type of service of the packets the stack writes the header of; zero unless
    /// set.
    pub fn set_tos(&self, tos: u8) {
        self.bound.shared.tos.store(tos, Ordering::Relaxed);
    }

    /// Sets how many hops the packets the stack writes the header of may travel; 64 unless
    /// set.
    pub fn set_hop_limit(&self, hops: u8) {
        self.bound.shared.hop_limit.store(hops, Ordering::Relaxed);
    }

    /// The next packet, when one has arrived.
    pub fn poll_recv(&self, cx: &mut TaskContext<'_>) -> Poll<Result<RawPacket>> {
        self.bound
            .shared
            .inbox
            .pop(&self.inner().memory, Some(cx.waker()))
            .map_or(Poll::Pending, |packet| Poll::Ready(Ok(packet)))
    }

    /// The next packet, if one has arrived.
    pub fn try_recv(&self) -> Result<RawPacket> {
        self.bound
            .shared
            .inbox
            .pop(&self.inner().memory, None)
            .ok_or(Error::WouldBlock)
    }

    /// The next packet.
    pub async fn recv(&self) -> Result<RawPacket> {
        poll_fn(|cx| self.poll_recv(cx)).await
    }

    fn send_now(&self, src: Option<IpAddr>, dst: IpAddr, payload: Bytes) -> Result<()> {
        let shared = &self.bound.shared;
        let inner = self.inner();
        let mut context = Context::new(inner, inner.time());
        let mut egress = Egress::new(dst, shared.protocol);
        egress.tos = shared.tos.load(Ordering::Relaxed);
        egress.hop_limit = Some(shared.hop_limit.load(Ordering::Relaxed));
        egress.may_fragment = true;
        egress.mtu = inner.path_mtus.get(dst, context.now).unwrap_or(0);
        egress.body = SmallVec::from_iter([payload]);
        egress.checksum = Checksum::Valid;
        egress.owner = Some(Owner::Socket(shared.budget.clone()));
        let result = ip::output(&mut context, src, egress);
        context.finish();
        result
    }

    /// Sends `payload` to `dst` behind an IP header that the stack writes, with the
    /// protocol of the socket, once the send buffer of the socket has room. The packet
    /// comes from `src`, or from the address that the route to `dst` gives where none is
    /// named. A payload that is longer than the path takes goes in fragments.
    pub fn poll_send(
        &self,
        cx: &mut TaskContext<'_>,
        src: Option<IpAddr>,
        dst: IpAddr,
        payload: &Bytes,
    ) -> Poll<Result<()>> {
        if !self.bound.shared.budget.wait(cx.waker()) {
            return Poll::Pending;
        }
        Poll::Ready(self.send_now(src, dst, payload.clone()))
    }

    /// Sends `payload` to `dst` behind an IP header that the stack writes, if the send
    /// buffer of the socket has room.
    pub fn try_send(&self, src: Option<IpAddr>, dst: IpAddr, payload: Bytes) -> Result<()> {
        if !self.bound.shared.budget.has_room() {
            return Err(Error::WouldBlock);
        }
        self.send_now(src, dst, payload)
    }

    /// Sends `payload` to `dst` behind an IP header that the stack writes.
    pub async fn send(&self, src: Option<IpAddr>, dst: IpAddr, payload: Bytes) -> Result<()> {
        poll_fn(|cx| self.poll_send(cx, src, dst, &payload)).await
    }

    fn send_packet_now(&self, packet: Bytes) -> Result<()> {
        let shared = &self.bound.shared;
        let inner = self.inner();
        // The header says where the packet goes; it has to be one that can be read, and to
        // be as long as it says.
        let (src, dst, header_len): (IpAddr, IpAddr, usize) =
            match packet.first().map(|byte| byte >> 4) {
                Some(4) => {
                    let header =
                        ipv4::Header::parse(&packet, false).map_err(|_| Error::InvalidInput)?;
                    if header.total_len != packet.len() {
                        return Err(Error::InvalidInput);
                    }
                    (header.src.into(), header.dst.into(), header.header_len)
                }
                Some(6) => {
                    let header = ipv6::Header::parse(&packet).map_err(|_| Error::InvalidInput)?;
                    if header.total_len() != packet.len() {
                        return Err(Error::InvalidInput);
                    }
                    (header.src.into(), header.dst.into(), ipv6::HEADER_LEN)
                }
                _ => return Err(Error::InvalidInput),
            };
        let mut context = Context::new(inner, inner.time());
        let config = context.config.clone();
        let result = ip::route(&config, dst, Some(src), None).and_then(|path| {
            ip::send_whole(
                &mut context,
                &path,
                packet,
                header_len,
                Owner::Socket(shared.budget.clone()),
            )
        });
        context.finish();
        result
    }

    /// Sends a whole IP packet that the application made, header and all, once the send
    /// buffer of the socket has room. The packet goes where its header says, by the routes
    /// of the stack; the stack writes the checksum of an IPv4 header and changes nothing
    /// else. A packet that is longer than the interface takes is refused.
    pub fn poll_send_packet(&self, cx: &mut TaskContext<'_>, packet: &Bytes) -> Poll<Result<()>> {
        if !self.bound.shared.budget.wait(cx.waker()) {
            return Poll::Pending;
        }
        Poll::Ready(self.send_packet_now(packet.clone()))
    }

    /// Sends a whole IP packet that the application made, if the send buffer of the socket
    /// has room.
    pub fn try_send_packet(&self, packet: Bytes) -> Result<()> {
        if !self.bound.shared.budget.has_room() {
            return Err(Error::WouldBlock);
        }
        self.send_packet_now(packet)
    }

    /// Sends a whole IP packet that the application made.
    pub async fn send_packet(&self, packet: Bytes) -> Result<()> {
        poll_fn(|cx| self.poll_send_packet(cx, &packet)).await
    }
}
