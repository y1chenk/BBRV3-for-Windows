//! UDP (RFC 768): datagrams between sockets. A datagram that arrives is put into the queue
//! of the socket that is bound to where it goes; a datagram that a socket sends gets its
//! header and leaves through the IP layer.

use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, PoisonError};
use std::task::Waker;

use bytes::Bytes;
use hashbrown::HashMap;
use smallvec::SmallVec;
use xtun_wire::checksum::Sum;
use xtun_wire::{Checksum, Gso, GsoKind};

use crate::buffer::{Pool, Pressure};
use crate::error::{Error, Result};
use crate::ip::icmp::{self, Problem};
use crate::ip::{self, Context, Egress, Origin, Packet};
use crate::port::{Budget, Owner};
use crate::random::Key;
use crate::socket::inbox::Inbox;
use crate::stack::Inner;
use crate::stats::DropReason;
use crate::sync::atomic::{AtomicBool, Ordering};
use crate::sync::{Mutex, RwLock};
use crate::tcp::Local;
use crate::tcp::pmtu::{self, Signal};
use crate::wire::{ethernet, protocol, udp};

/// The first of the ports that the stack gives to sockets that name none (RFC 6335, section 6).
const FIRST_EPHEMERAL: u16 = 49_152;
/// How many datagrams a segment that the device cuts holds at most: as many as Linux takes in
/// one from a device, as its kernels have long counted (`UDP_MAX_SEGMENTS`).
const MAX_SEGMENTS: usize = 64;

/// How a UDP socket is set up.
#[derive(Clone, Debug)]
pub struct UdpOptions {
    /// How much memory the datagrams that wait for the application may hold, in each of the
    /// receive ends of the socket. What arrives beyond that is dropped.
    pub receive_buffer: usize,
    /// How many bytes of the socket may wait in the output queues of the devices. Beyond
    /// that, sending waits until the devices have taken some.
    pub send_buffer: usize,
    /// How many receive ends the socket has. The datagrams are dealt out by where they come
    /// from: those of one address and port always reach the same end, in the order they
    /// arrived, so that as many tasks as there are ends can receive side by side.
    pub receivers: usize,
    /// The type of service of the datagrams that name none.
    pub tos: u8,
    /// How many hops the datagrams that name no number may travel. Unless set, 64, or over
    /// IPv6 what the routers on the link advertise.
    pub hop_limit: Option<u8>,
    /// Whether datagrams are sent whole or not at all. Unless set, one that is larger than
    /// the path takes is sent in fragments, and routers may cut it further.
    pub dont_fragment: bool,
}

impl Default for UdpOptions {
    fn default() -> UdpOptions {
        UdpOptions {
            receive_buffer: 1 << 20,
            send_buffer: 1 << 20,
            receivers: 1,
            tos: 0,
            hop_limit: None,
            dont_fragment: false,
        }
    }
}

/// A datagram, as a socket receives or sends it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datagram {
    /// Where it comes from. To send from the address the socket is bound to, or from the one
    /// that the route to the destination gives, the address is left unspecified; to send from
    /// the port the socket is bound to, the port is left zero.
    pub src: SocketAddr,
    /// Where it goes.
    pub dst: SocketAddr,
    /// What it carries.
    pub payload: Bytes,
    /// The interface it arrived on. A datagram to send leaves through this interface if one
    /// is named, and by the routes of the stack otherwise.
    pub interface: Option<u32>,
    /// Its type of service, with the two bits of explicit congestion notification. A
    /// datagram to send that names none gets that of its socket.
    pub tos: Option<u8>,
    /// How many hops it had left when it arrived. A datagram to send that names no number
    /// gets that of its socket.
    pub hop_limit: Option<u8>,
    /// Set when the payload is that of several datagrams in a row, each of this many bytes
    /// and the last one possibly shorter: what a device hands over that joins datagrams, and
    /// what an application hands in to have them sent as one segment.
    pub segment_size: Option<u16>,
    /// The hardware address it came from, on an Ethernet interface. A datagram to send that
    /// names one goes to that hardware address without anyone being asked for it: a host
    /// that has no address yet is answered this way.
    pub link: Option<ethernet::Address>,
}

impl Datagram {
    /// A datagram with `payload` for `dst`, from wherever its socket sends.
    pub fn to(dst: SocketAddr, payload: Bytes) -> Datagram {
        let unspecified: IpAddr = if dst.is_ipv4() {
            std::net::Ipv4Addr::UNSPECIFIED.into()
        } else {
            std::net::Ipv6Addr::UNSPECIFIED.into()
        };
        Datagram {
            src: SocketAddr::new(unspecified, 0),
            dst,
            payload,
            interface: None,
            tos: None,
            hop_limit: None,
            segment_size: None,
            link: None,
        }
    }

    /// A datagram with `payload` from `src` to `dst`.
    pub fn new(src: SocketAddr, dst: SocketAddr, payload: Bytes) -> Datagram {
        Datagram {
            src,
            dst,
            payload,
            interface: None,
            tos: None,
            hop_limit: None,
            segment_size: None,
            link: None,
        }
    }

    /// The answer to this datagram: `payload` from where this one went to where it came from,
    /// back through the interface it arrived on, to the hardware address it came from.
    pub fn reply(&self, payload: Bytes) -> Datagram {
        Datagram {
            src: self.dst,
            dst: self.src,
            payload,
            interface: self.interface,
            tos: None,
            hop_limit: None,
            segment_size: None,
            link: self.link,
        }
    }

    /// The payloads of the datagrams this one stands for: its own, or the pieces of
    /// `segment_size` bytes that it is made of.
    pub fn segments(&self) -> impl Iterator<Item = Bytes> + '_ {
        let size = match self.segment_size {
            Some(size) if size > 0 => usize::from(size),
            _ => self.payload.len().max(1),
        };
        let count = self.payload.len().div_ceil(size).max(1);
        (0..count).map(move |index| {
            self.payload
                .slice(index * size..((index + 1) * size).min(self.payload.len()))
        })
    }
}

/// A socket as the stack holds it.
pub(crate) struct Shared {
    /// What the socket is bound to, with the port the stack chose where the application
    /// named none.
    pub local: Local,
    pub options: UdpOptions,
    /// The receive ends: the datagrams that wait for the application.
    ends: Box<[Inbox<Datagram>]>,
    /// The only peer the socket talks to, if it was given one.
    peer: RwLock<Option<SocketAddr>>,
    /// What a router said about a datagram the socket sent to its peer.
    error: Mutex<Option<Error>>,
    /// Whether `error` holds something, to be read without the lock.
    failed: AtomicBool,
    pub budget: Arc<Budget>,
    key: Key,
}

impl Shared {
    /// How many receive ends the socket has.
    pub fn ends(&self) -> usize {
        self.ends.len()
    }

    /// The peer the socket talks to, if it was given one.
    pub fn peer(&self) -> Option<SocketAddr> {
        *self.peer.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives the socket the only peer it talks to from now on, or takes it away.
    pub fn set_peer(&self, peer: Option<SocketAddr>) {
        *self.peer.write().unwrap_or_else(PoisonError::into_inner) = peer;
        self.error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        self.failed.store(false, Ordering::Release);
    }

    /// What a router said about a datagram of the socket, once.
    pub fn take_error(&self) -> Option<Error> {
        if !self.failed.load(Ordering::Acquire) {
            return None;
        }
        self.failed.store(false, Ordering::Release);
        self.error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Notes what a router said, and returns who waits on the socket.
    fn fail(&self, error: Error, wakers: &mut Vec<Waker>) {
        *self.error.lock().unwrap_or_else(PoisonError::into_inner) = Some(error);
        self.failed.store(true, Ordering::Release);
        for end in &self.ends {
            end.rouse(wakers);
        }
        self.budget.wake();
    }

    /// The receive end with this index.
    pub fn end(&self, index: usize) -> &Inbox<Datagram> {
        &self.ends[index]
    }

    /// Closes the socket: what waits is let go, and whoever waits is woken.
    fn close(&self, inner: &Inner) {
        for end in &self.ends {
            end.close(&inner.memory);
        }
        self.budget.wake();
    }
}

/// The sockets by what they are bound to, an address and a port or a port alone, and how
/// many are bound to each port.
struct Bound {
    sockets: HashMap<(Option<IpAddr>, u16), Arc<Shared>, Key>,
    ports: HashMap<u16, usize, Key>,
}

/// What the sockets of a stack are bound to.
pub(crate) struct Sockets {
    bound: RwLock<Bound>,
    /// The socket that takes what nothing more specific takes.
    any: RwLock<Option<Arc<Shared>>>,
    key: Key,
}

impl Sockets {
    pub fn new(key: Key) -> Sockets {
        Sockets {
            bound: RwLock::new(Bound {
                sockets: HashMap::with_hasher(key),
                ports: HashMap::with_hasher(key),
            }),
            any: RwLock::new(None),
            key,
        }
    }

    /// Binds a socket to `local`. A port of zero is one for the stack to choose: `first` is
    /// where it starts looking for one that is free.
    pub fn bind(&self, local: Local, options: UdpOptions, first: u16) -> Result<Arc<Shared>> {
        if options.receivers == 0 {
            return Err(Error::InvalidInput);
        }
        let make = |local: Local| {
            Arc::new(Shared {
                local,
                ends: (0..options.receivers)
                    .map(|_| Inbox::new(options.receive_buffer))
                    .collect(),
                peer: RwLock::new(None),
                error: Mutex::new(None),
                failed: AtomicBool::new(false),
                budget: Arc::new(Budget::new(options.send_buffer)),
                key: self.key,
                options: options.clone(),
            })
        };
        let (addr, port) = match local {
            Local::Any => {
                let mut any = self.any.write().unwrap_or_else(PoisonError::into_inner);
                if any.is_some() {
                    return Err(Error::AddressInUse);
                }
                let socket = make(local);
                *any = Some(socket.clone());
                return Ok(socket);
            }
            Local::Port(port) => (None, port),
            Local::Addr(addr) => (Some(addr.ip()), addr.port()),
        };
        let mut bound = self.bound.write().unwrap_or_else(PoisonError::into_inner);
        let port = match port {
            0 => {
                // The first port from `first` on that nothing is bound to: for an address, on
                // that address or on all; for all addresses, on any.
                let span = u32::from(u16::MAX - FIRST_EPHEMERAL) + 1;
                let start = u32::from(first) % span;
                let free = |port: &u16| match addr {
                    Some(_) => {
                        !bound.sockets.contains_key(&(addr, *port))
                            && !bound.sockets.contains_key(&(None, *port))
                    }
                    None => !bound.ports.contains_key(port),
                };
                (0..span)
                    .map(|step| FIRST_EPHEMERAL + ((start + step) % span) as u16)
                    .find(free)
                    .ok_or(Error::AddressInUse)?
            }
            port if bound.sockets.contains_key(&(addr, port)) => return Err(Error::AddressInUse),
            port => port,
        };
        let socket = make(match addr {
            Some(ip) => Local::Addr(SocketAddr::new(ip, port)),
            None => Local::Port(port),
        });
        bound.sockets.insert((addr, port), socket.clone());
        *bound.ports.entry(port).or_default() += 1;
        Ok(socket)
    }

    /// Takes a socket out and closes it.
    pub fn unbind(&self, inner: &Inner, socket: &Arc<Shared>) {
        match socket.local {
            Local::Any => {
                let mut any = self.any.write().unwrap_or_else(PoisonError::into_inner);
                if any
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, socket))
                {
                    *any = None;
                }
            }
            Local::Port(port) => self.remove((None, port), socket),
            Local::Addr(addr) => self.remove((Some(addr.ip()), addr.port()), socket),
        }
        socket.close(inner);
    }

    fn remove(&self, key: (Option<IpAddr>, u16), socket: &Arc<Shared>) {
        let mut bound = self.bound.write().unwrap_or_else(PoisonError::into_inner);
        if bound
            .sockets
            .get(&key)
            .is_some_and(|current| Arc::ptr_eq(current, socket))
        {
            bound.sockets.remove(&key);
            let count = bound
                .ports
                .get_mut(&key.1)
                .expect("a bound port is counted");
            *count -= 1;
            if *count == 0 {
                bound.ports.remove(&key.1);
            }
        }
    }

    /// The socket that takes datagrams between `local` and `remote`: the one bound to that
    /// address and port, or to that port, or to everything, the most specific first. One that
    /// talks to another peer takes none of them, and leaves them to the next.
    fn find(&self, local: SocketAddr, remote: SocketAddr) -> Option<Arc<Shared>> {
        let takes = |socket: &&Arc<Shared>| socket.peer().is_none_or(|peer| peer == remote);
        let bound = self.bound.read().unwrap_or_else(PoisonError::into_inner);
        let specific = bound
            .sockets
            .get(&(Some(local.ip()), local.port()))
            .filter(takes);
        if let Some(socket) =
            specific.or_else(|| bound.sockets.get(&(None, local.port())).filter(takes))
        {
            return Some(socket.clone());
        }
        drop(bound);
        self.any
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(takes)
            .cloned()
    }
}

/// Whether the checksum of a datagram is right: `sum` is that of its payload, `header` its
/// eight bytes of header.
fn checksum_ok(packet: &Packet<'_>, header: &[u8], len: usize, sum: Sum) -> bool {
    packet.pseudo(len).bytes(header).combine(sum).fold() == 0xffff
}

/// Takes a UDP datagram that arrived for the stack.
pub(crate) fn input(context: &mut Context<'_>, packet: &Packet<'_>) {
    // A host without an address yet asks for one from no address over IPv4 (RFC 2131); over
    // IPv6 no datagram comes from there (RFC 4291, section 2.5.2).
    if packet.src.is_ipv6() && packet.src.is_unspecified() {
        return context.dropped(DropReason::IpSource);
    }
    let transport = packet.payload();
    let header = match udp::Header::parse(transport) {
        Ok(header) => header,
        Err(_) => return context.dropped(DropReason::TransportHeader),
    };
    // A segment of several datagrams is as long as its packet: the device that joined them
    // may have left the length of the first one in the header.
    let segment_size = packet
        .gso
        .filter(|gso| gso.kind == GsoKind::Udp)
        .map(|gso| gso.segment_size);
    let len = if segment_size.is_some() {
        transport.len()
    } else {
        header.len
    };
    let data = &transport[udp::HEADER_LEN..len];
    let src = SocketAddr::new(packet.src, header.src_port);
    let dst = SocketAddr::new(packet.dst, header.dst_port);
    // A datagram over IPv4 may come without a checksum; one over IPv6 may not (RFC 8200,
    // section 8.1).
    let verify = packet.unverified();
    if verify && header.checksum == 0 && packet.dst.is_ipv6() {
        return context.dropped(DropReason::TransportChecksum);
    }
    let verify = verify && header.checksum != 0;
    let inner = context.inner;
    let Some(socket) = inner.udp.find(dst, src) else {
        if verify
            && !checksum_ok(
                packet,
                &transport[..udp::HEADER_LEN],
                len,
                Sum::ZERO.bytes(data),
            )
        {
            return context.dropped(DropReason::TransportChecksum);
        }
        context.dropped(DropReason::NoSocket);
        return icmp::error(context, packet, Problem::Port);
    };
    if inner.memory.pressure() == Pressure::Full {
        return context.dropped(DropReason::MemoryLimit);
    }
    // The payload to keep: a slice of the memory that was handed over, or a copy where that
    // memory is much larger than the payload or only lent. The copy is summed as it is made.
    let (payload, charge, sum) = match packet.origin {
        Origin::Handed { bytes, memory } if !Pool::worth_copying(data.len(), memory) => (
            bytes.slice_ref(data),
            memory,
            verify.then(|| Sum::ZERO.bytes(data)),
        ),
        _ => {
            let mut block = inner.pool.whole(data.len());
            let sum = xtun_wire::checksum::copy(&mut block.spare()[..data.len()], data);
            block.advance(data.len());
            let (bytes, size) = block.freeze();
            (bytes, size, Some(sum))
        }
    };
    if verify
        && !checksum_ok(
            packet,
            &transport[..udp::HEADER_LEN],
            len,
            sum.expect("a datagram to verify was summed"),
        )
    {
        return context.dropped(DropReason::TransportChecksum);
    }
    let datagram = Datagram {
        src,
        dst,
        payload,
        interface: Some(packet.iface.id),
        tos: Some(packet.tos),
        hop_limit: Some(packet.hop_limit),
        segment_size,
        link: packet.link_src,
    };
    // Datagrams from one address and port always reach the same receive end.
    let end = (socket.key.hash_one(src) % socket.ends.len() as u64) as usize;
    if socket.ends[end].push(&inner.memory, datagram, charge, &mut context.wakers) {
        inner.stats.udp.received.fetch_add(1, Ordering::Relaxed);
    } else {
        context.dropped(DropReason::ReceiveBuffer);
    }
}

/// Hands what an ICMP error says about a datagram from `local` to `remote` to the socket
/// that sent it. Returns whether there is such a socket.
pub(crate) fn error(
    context: &mut Context<'_>,
    local: SocketAddr,
    remote: SocketAddr,
    signal: Signal,
) -> bool {
    let inner = context.inner;
    let Some(socket) = inner.udp.find(local, remote) else {
        return false;
    };
    if let Signal::TooBig { mtu, packet } = signal {
        // The next datagrams to there are cut to what the path takes.
        let mtu = if mtu == 0 { pmtu::plateau(packet) } else { mtu }.max(pmtu::floor(remote.ip()));
        inner.path_mtus.lower(remote.ip(), mtu, context.now);
    }
    // Only a socket that talks to one peer can tell which of its datagrams an error is about.
    if socket.peer() == Some(remote) {
        let error = match signal {
            Signal::Soft(error) => Some(error),
            Signal::HopsExceeded => Some(Error::HostUnreachable),
            Signal::Refused => Some(Error::ConnectionRefused),
            Signal::TooBig { .. } => socket
                .options
                .dont_fragment
                .then_some(Error::MessageTooLong),
        };
        if let Some(error) = error {
            socket.fail(error, &mut context.wakers);
        }
    }
    true
}

/// Where a datagram of `socket` comes from: what the datagram says, as far as the socket
/// may send from there. `None` for the address leaves it to the route.
fn source(
    context: &Context<'_>,
    socket: &Shared,
    datagram: &Datagram,
) -> Result<(Option<IpAddr>, u16)> {
    let named = (!datagram.src.ip().is_unspecified()).then_some(datagram.src.ip());
    let port = datagram.src.port();
    match socket.local {
        Local::Addr(bound) => {
            if named.is_some_and(|ip| ip != bound.ip()) || (port != 0 && port != bound.port()) {
                return Err(Error::AddressNotAvailable);
            }
            Ok((Some(bound.ip()), bound.port()))
        }
        Local::Port(bound) => {
            if named.is_some_and(|ip| context.config.local_interface(ip).is_none())
                || (port != 0 && port != bound)
            {
                return Err(Error::AddressNotAvailable);
            }
            Ok((named, bound))
        }
        // A socket that takes everything answers from wherever a datagram went.
        Local::Any if port == 0 => Err(Error::InvalidInput),
        Local::Any => Ok((named, port)),
    }
}

/// Sends a datagram of `socket`.
pub(crate) fn send(context: &mut Context<'_>, socket: &Shared, datagram: &Datagram) -> Result<()> {
    let dst = datagram.dst;
    if dst.port() == 0 || dst.ip().is_unspecified() || dst.is_ipv4() != datagram.src.is_ipv4() {
        return Err(Error::InvalidInput);
    }
    if socket.peer().is_some_and(|peer| peer != dst) {
        return Err(Error::InvalidInput);
    }
    let (src, src_port) = source(context, socket, datagram)?;
    let config = context.config.clone();
    let path = ip::route(&config, dst.ip(), src, datagram.interface)?;
    let iface = &path.interface;
    let inner = context.inner;
    let known = inner.path_mtus.get(dst.ip(), context.now).unwrap_or(0);
    let limit = if known == 0 || iface.is_loopback() {
        path.mtu()
    } else {
        known.min(path.mtu())
    };
    let headers = if dst.is_ipv4() {
        crate::wire::ipv4::HEADER_LEN
    } else {
        crate::wire::ipv6::HEADER_LEN
    } + udp::HEADER_LEN;
    let egress = |payload: SmallVec<[Bytes; 2]>, len: usize, gso: Option<Gso>| -> Result<Egress> {
        if udp::HEADER_LEN + len > 0xffff {
            return Err(Error::MessageTooLong);
        }
        let mut egress = Egress::new(dst.ip(), protocol::UDP);
        egress.tos = datagram.tos.unwrap_or(socket.options.tos);
        egress.hop_limit = datagram.hop_limit.or(socket.options.hop_limit);
        egress.dont_fragment = socket.options.dont_fragment;
        egress.may_fragment = !socket.options.dont_fragment;
        egress.mtu = known;
        egress.flow_label =
            (inner.keys.flow_label.hash_one((path.src, src_port, dst)) & 0xf_ffff) as u32;
        let mut header = [0u8; udp::HEADER_LEN];
        // The sum of the pseudo header where the checksum goes: whoever finishes it adds the
        // datagram itself.
        let pseudo = ip::pseudo(path.src, dst.ip(), protocol::UDP, udp::HEADER_LEN + len).fold();
        udp::Header {
            src_port,
            dst_port: dst.port(),
            len: udp::HEADER_LEN + len,
            checksum: pseudo,
        }
        .emit(&mut header);
        egress.header = SmallVec::from_slice(&header);
        egress.body = payload;
        egress.checksum = Checksum::Partial {
            start: 0,
            offset: 6,
        };
        egress.gso = gso;
        egress.owner = (!iface.is_loopback()).then(|| Owner::Socket(socket.budget.clone()));
        egress.link_dst = datagram.link;
        inner.stats.udp.sent.fetch_add(1, Ordering::Relaxed);
        Ok(egress)
    };
    let payload = &datagram.payload;
    match datagram.segment_size.map(usize::from) {
        Some(0) => Err(Error::InvalidInput),
        Some(size) if payload.len() > size => {
            if headers + size > limit {
                return Err(Error::MessageTooLong);
            }
            if iface.offload.udp_segments {
                // Segments that the device cuts into the datagrams: as many datagrams in one
                // as a UDP header can count, and as Linux takes from a device at most.
                let per = MAX_SEGMENTS.min((0xffff - udp::HEADER_LEN) / size);
                for piece in (0..payload.len())
                    .step_by(per * size)
                    .map(|at| payload.slice(at..(at + per * size).min(payload.len())))
                {
                    let len = piece.len();
                    let gso = (len > size).then_some(Gso {
                        kind: GsoKind::Udp,
                        segment_size: size as u16,
                        header_len: 0,
                    });
                    let egress = egress(SmallVec::from_iter([piece]), len, gso)?;
                    ip::send(context, &path, egress)?;
                }
                return Ok(());
            }
            for piece in datagram.segments() {
                let len = piece.len();
                let egress = egress(SmallVec::from_iter([piece]), len, None)?;
                ip::send(context, &path, egress)?;
            }
            Ok(())
        }
        _ => {
            let egress = egress(SmallVec::from_iter([payload.clone()]), payload.len(), None)?;
            ip::send(context, &path, egress)
        }
    }
}
