//! TCP as an application sees it: listeners, connections on their way in, and streams.

use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;

use crate::buffer::{Chunk, Pressure};
use crate::error::{Error, Result};
use crate::ip::icmp::{self, Problem};
use crate::ip::{self, Context};
use crate::stack::{Inner, Stack};
use crate::tcp::conn::{Tcb, flow_label, initial_sequence, timestamp_offset};
use crate::tcp::listen::{ListenOptions, Listener, Local};
use crate::tcp::output::Marks;
use crate::tcp::shard::ConnId;
use crate::tcp::{Ecn, Info, Keepalive, State, TcpOptions, Tuple, fastopen, output};
use crate::wire::tcp::{Flags, Options};

/// Stores `waker` in `slot` unless the one that is there wakes the same task.
fn park(slot: &mut Option<Waker>, waker: &Waker) {
    match slot {
        Some(waiting) if waiting.will_wake(waker) => {}
        slot => *slot = Some(waker.clone()),
    }
}

/// A listener: connections that peers open to what it is bound to come out of it.
pub struct TcpListener {
    stack: Stack,
    listener: Arc<Listener>,
}

impl std::fmt::Debug for TcpListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpListener")
            .field("local", &self.listener.local)
            .finish()
    }
}

impl TcpListener {
    pub(crate) fn bind(stack: &Stack, local: Local, options: ListenOptions) -> Result<TcpListener> {
        let listener = stack.inner.listeners.add(local, options)?;
        Ok(TcpListener {
            stack: stack.clone(),
            listener,
        })
    }

    /// What the listener is bound to.
    pub fn local(&self) -> Local {
        self.listener.local
    }

    fn next(&self, waker: Option<&Waker>) -> Result<Option<Incoming>> {
        while let Some((shard, id)) = self.listener.next(waker)? {
            let stream = TcpStream {
                stack: self.stack.clone(),
                shard,
                id,
            };
            // A connection that has ended while it waited is gone, and is passed over.
            let taken = stream.with(|_, conn| {
                conn.owned = true;
                conn.listener = None;
                conn.queued = false;
                (
                    (conn.tuple.local, conn.tuple.remote, conn.peer_syn.take()),
                    false,
                )
            });
            if let Ok((local, peer, Some(syn))) = taken {
                return Ok(Some(Incoming {
                    stream,
                    local,
                    peer,
                    options: syn.0,
                    interface: syn.1,
                }));
            }
        }
        Ok(None)
    }

    /// The next connection, when one is ready.
    pub fn poll_accept(&self, cx: &mut TaskContext<'_>) -> Poll<Result<Incoming>> {
        match self.next(Some(cx.waker())) {
            Ok(Some(incoming)) => Poll::Ready(Ok(incoming)),
            Ok(None) => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    /// The next connection if one is ready, [`Error::WouldBlock`] if none is.
    pub fn try_accept(&self) -> Result<Incoming> {
        self.next(None)?.ok_or(Error::WouldBlock)
    }

    /// Waits for the next connection.
    pub async fn accept(&self) -> Result<Incoming> {
        poll_fn(|cx| self.poll_accept(cx)).await
    }
}

impl Drop for TcpListener {
    fn drop(&mut self) {
        self.stack.inner.listeners.remove(&self.listener);
        for (shard, id) in self.listener.close() {
            // Nobody will take these any more: they are reset, and gone with that.
            TcpStream {
                stack: self.stack.clone(),
                shard,
                id,
            }
            .abort();
        }
    }
}

/// How a connection on its way in is turned away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// With a reset: the peer learns at once that nobody takes the connection.
    Reset,
    /// With an ICMP error that says the destination cannot be reached, for a SYN that has
    /// not been answered. A connection whose handshake the stack has answered already is
    /// reset.
    Unreachable(Unreachable),
}

/// Why a destination cannot be reached, as an ICMP error tells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unreachable {
    /// No route leads to its network.
    Network,
    /// The host does not answer.
    Host,
    /// Nothing listens on the port.
    Port,
    /// A rule forbids the connection.
    Prohibited,
}

/// A connection that a peer has opened and the application has not taken yet.
pub struct Incoming {
    stream: TcpStream,
    local: SocketAddr,
    peer: SocketAddr,
    options: Options,
    interface: u32,
}

impl std::fmt::Debug for Incoming {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Incoming")
            .field("local", &self.local)
            .field("peer", &self.peer)
            .finish()
    }
}

impl Incoming {
    /// The address and port the peer dialed.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The address and port of the peer.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// The largest segment the peer takes, as its SYN named it.
    pub fn mss(&self) -> Option<u16> {
        self.options.mss
    }

    /// How far the peer shifts its window, if its SYN offered to scale windows.
    pub fn window_scale(&self) -> Option<u8> {
        self.options.window_scale
    }

    /// Whether the SYN of the peer permits selective acknowledgments.
    pub fn sack_permitted(&self) -> bool {
        self.options.sack_permitted
    }

    /// Whether the SYN of the peer carries a timestamp.
    pub fn timestamps(&self) -> bool {
        self.options.timestamp.is_some()
    }

    /// The number of the interface the SYN arrived on.
    pub fn interface(&self) -> u32 {
        self.interface
    }

    /// Takes the connection. A SYN that waits for its answer is answered now; the stream is
    /// there when the handshake is done.
    pub async fn accept(self) -> Result<TcpStream> {
        self.stream.with(|_, conn| {
            let waits = conn.state == State::Pending;
            if waits {
                conn.state = State::SynReceived;
                conn.timers.close = None;
            }
            ((), waits)
        })?;
        poll_fn(|cx| self.stream.poll_established(cx)).await?;
        Ok(self.stream)
    }

    /// Turns the connection away.
    pub fn reject(self, how: Reject) {
        let _ = self.stream.with(|context, conn| {
            match (conn.state, how) {
                (State::Closed | State::TimeWait, _) => {}
                (State::Pending, Reject::Reset) => {
                    // The answer to a SYN nobody takes (RFC 9293, section 3.10.7.1).
                    let ack = conn.rcv.irs.wrapping_add(1);
                    output::bare(
                        context,
                        &conn.tuple,
                        0,
                        ack,
                        Flags::RST | Flags::ACK,
                        Marks::of(conn),
                    );
                    conn.fail(context, Error::Closed);
                }
                (State::Pending, Reject::Unreachable(why)) => {
                    let problem = match why {
                        Unreachable::Network => Problem::Network,
                        Unreachable::Host => Problem::Host,
                        Unreachable::Port => Problem::Port,
                        Unreachable::Prohibited => Problem::Prohibited,
                    };
                    icmp::error_for_syn(
                        context,
                        conn.tuple.local,
                        conn.tuple.remote,
                        conn.rcv.irs,
                        conn.port,
                        problem,
                    );
                    conn.fail(context, Error::Closed);
                }
                _ => abort(context, conn),
            }
            ((), true)
        });
    }

    /// Forgets the connection without a word to the peer: a SYN that waits for its answer
    /// gets none, and a peer whose handshake is done finds out when it next sends.
    pub fn ignore(self) {
        let _ = self.stream.with(|context, conn| {
            conn.fail(context, Error::Closed);
            ((), true)
        });
    }
}

/// A connection.
///
/// Dropping it closes it: what was written is still sent, then the peer is told that nothing
/// more comes. Data that the peer sends to a stream that nobody holds any more is answered
/// with a reset, and so is data that had arrived and was never read.
pub struct TcpStream {
    stack: Stack,
    shard: u32,
    id: ConnId,
}

impl std::fmt::Debug for TcpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ends = self.peek(|conn| (conn.tuple.local, conn.tuple.remote, conn.state));
        f.debug_struct("TcpStream").field("ends", &ends).finish()
    }
}

impl TcpStream {
    /// Looks at the connection.
    fn peek<R>(&self, look: impl FnOnce(&Tcb) -> R) -> Option<R> {
        let shard = self.stack.inner.shards[self.shard as usize].lock();
        shard.get(self.id).map(look)
    }

    /// Works on the connection. `work` says with its second result whether the connection may
    /// have something to send or a timer to set afterwards.
    fn with<R>(&self, work: impl FnOnce(&mut Context<'_>, &mut Tcb) -> (R, bool)) -> Result<R> {
        work_on(&self.stack.inner, self.shard, self.id, work)
    }

    /// The stack the stream belongs to.
    pub fn stack(&self) -> &Stack {
        &self.stack
    }

    /// The address and port of this end.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.peek(|conn| conn.tuple.local).ok_or(Error::Closed)
    }

    /// The address and port of the peer.
    pub fn peer_addr(&self) -> Result<SocketAddr> {
        self.peek(|conn| conn.tuple.remote).ok_or(Error::Closed)
    }

    /// What a router last said about the way to the peer, if anything since the last call:
    /// that a network or a host cannot be reached, that packets run out of hops. The
    /// connection goes on all the same (RFC 9293, section 3.9.2.2).
    pub fn take_error(&self) -> Option<Error> {
        self.with(|_, conn| (conn.soft_error.take(), false))
            .ok()
            .flatten()
    }

    /// What the connection knows about itself.
    pub fn info(&self) -> Info {
        self.peek(Tcb::info).expect("a stream holds its connection")
    }

    /// Updates queue targets after negotiation without changing window scale,
    /// revoking advertised sequence space, or discarding queued data.
    pub fn set_buffer_target(&self, bytes: u32) -> Result<()> {
        self.with(|_, conn| {
            let bytes = bytes.max(4 << conn.rcv.wscale);
            conn.options.receive_buffer.1 = bytes;
            conn.options.send_buffer.1 = bytes;
            conn.snd.buffer = u64::from(bytes);
            conn.rcv.buffer = u64::from(bytes);
            ((), false)
        })
    }

    /// True once the connection is closed and its tuple has finished TIME_WAIT.
    pub fn tuple_reusable(&self) -> bool {
        let shard = self.stack.inner.shards[self.shard as usize].lock();
        shard.get(self.id).is_none_or(|conn| {
            matches!(conn.state, State::Closed | State::TimeWait)
                && !shard.timewait.contains_key(&conn.tuple)
        })
    }

    /// Ready once the handshake is done, or with what kept it from being done.
    pub fn poll_established(&self, cx: &mut TaskContext<'_>) -> Poll<Result<()>> {
        let waker = cx.waker();
        let state = self.with(|_, conn| {
            let state = match conn.state {
                // With Fast Open the application has the stream before the handshake is done.
                State::SynSent | State::SynReceived if conn.opens_fast() => Some(Ok(())),
                State::Pending | State::SynSent | State::SynReceived => {
                    park(&mut conn.write_waker, waker);
                    None
                }
                State::Closed if conn.error.is_some() => {
                    Some(Err(conn.error.unwrap_or(Error::Closed)))
                }
                _ => Some(Ok(())),
            };
            (state, false)
        });
        match state {
            Ok(Some(result)) => Poll::Ready(result),
            Ok(None) => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    /// The next piece of data, cut to `max` bytes; what is cut off stays for the next call.
    pub(crate) fn receive(
        &self,
        waker: Option<&Waker>,
        max: usize,
    ) -> Result<Option<Option<Bytes>>> {
        self.with(|context, conn| {
            // The buffer follows what the application takes, while the stack has memory to
            // spare.
            let grow = context.inner.memory.pressure() == Pressure::Low;
            conn.rcv.tune(
                context.now,
                conn.snd.rtt.smoothed(),
                u64::from(conn.snd.mss),
                u64::from(conn.options.receive_buffer.1),
                grow,
            );
            if let Some(mut chunk) = conn.rcv.read(&context.inner.memory) {
                if chunk.len() > max {
                    let head = chunk.split_to(max);
                    conn.rcv.unread(&context.inner.memory, chunk);
                    chunk = head;
                }
                // The peer is told of the room when its window can double, and by no less than
                // the step windows open by: a peer that waits for a closed or nearly closed
                // window hears of it at once.
                let advertised = conn.rcv.edge.saturating_sub(conn.rcv.nxt);
                let room = conn.rcv.window();
                let update = conn.is_synchronized()
                    && !conn.peer_finished()
                    && room >= 2 * advertised
                    && room >= advertised + conn.rcv.step(u64::from(conn.snd.mss));
                conn.ack.needed |= update;
                return (Ok(Some(Some(chunk.bytes))), update);
            }
            if let Some(error) = conn.error {
                return (Err(error), false);
            }
            if conn.peer_finished() || matches!(conn.state, State::Closed | State::TimeWait) {
                return (Ok(Some(None)), false);
            }
            if let Some(waker) = waker {
                park(&mut conn.read_waker, waker);
            }
            // An application that reads before it writes has nothing to send with its SYN.
            (Ok(None), std::mem::take(&mut conn.syn_deferred))
        })?
    }

    /// The next piece of data the peer has sent, when there is one; `None` once the peer has
    /// finished sending and everything was taken.
    pub fn poll_recv(&self, cx: &mut TaskContext<'_>) -> Poll<Result<Option<Bytes>>> {
        match self.receive(Some(cx.waker()), usize::MAX) {
            Ok(Some(data)) => Poll::Ready(Ok(data)),
            Ok(None) => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    /// The next piece of data if there is one, [`Error::WouldBlock`] if nothing waits.
    pub fn try_recv(&self) -> Result<Option<Bytes>> {
        self.receive(None, usize::MAX)?.ok_or(Error::WouldBlock)
    }

    /// Takes at most `max` bytes from the front of the ready receive queue.
    /// Further bytes of a split chunk stay in the socket.
    pub fn try_recv_up_to(&self, max: usize) -> Result<Option<Bytes>> {
        self.receive(None, max)?.ok_or(Error::WouldBlock)
    }

    /// Enqueues a run of stream pieces before scheduling TCP output once.
    /// Complete pieces transfer ownership. Only a final partial write splits
    /// a reference; the unsent suffix stays in the caller's queue.
    pub fn try_send_many(&self, pending: &mut std::collections::VecDeque<Bytes>) -> Result<usize> {
        self.with(|context, conn| {
            let mut room = match room(context, conn, None) {
                Ok(room) => room,
                Err(e) => return (Err(e), false),
            };
            let mut written = 0;
            while room != 0 {
                let Some(first) = pending.front_mut() else {
                    break;
                };
                let count = room.min(first.len() as u64) as usize;
                let bytes = if count == first.len() {
                    pending.pop_front().expect("a first piece is present")
                } else {
                    first.split_to(count)
                };
                conn.snd
                    .queue
                    .push(&context.inner.memory, Chunk::plain(bytes));
                written += count;
                room -= count as u64;
            }
            (Ok(written), written != 0)
        })?
    }

    /// Waits for the next piece of data the peer has sent. No byte is copied: the piece is
    /// the memory the data arrived in.
    pub async fn recv(&self) -> Result<Option<Bytes>> {
        poll_fn(|cx| self.poll_recv(cx)).await
    }

    fn write(&self, bytes: &mut Bytes, waker: Option<&Waker>) -> Result<usize> {
        self.with(|context, conn| {
            let room = match room(context, conn, waker) {
                Ok(room) => room,
                Err(error) => return (Err(error), false),
            };
            let taken = (bytes.len() as u64).min(room) as usize;
            if taken == 0 {
                return (Ok(0), false);
            }
            conn.snd
                .queue
                .push(&context.inner.memory, Chunk::plain(bytes.split_to(taken)));
            (Ok(taken), true)
        })?
    }

    /// How many bytes the send buffer takes now. When it takes none, `waker` is woken once it
    /// does.
    #[cfg(feature = "tokio")]
    pub(crate) fn send_room(&self, waker: Option<&Waker>) -> Result<u64> {
        self.with(|context, conn| (room(context, conn, waker), false))?
    }

    /// Appends pieces of data to what the connection has to send, as many as its send buffer
    /// takes whole, and returns how many bytes that were.
    #[cfg(feature = "tokio")]
    pub(crate) fn push(&self, chunks: Vec<Chunk>) -> Result<usize> {
        self.with(|context, conn| {
            let mut room = match room(context, conn, None) {
                Ok(room) => room,
                Err(error) => return (Err(error), false),
            };
            let mut taken = 0;
            for chunk in chunks {
                // A piece is counted for the memory it keeps, which may be more than it holds:
                // the first one is taken while there is any room at all.
                let charge = u64::from(chunk.charge);
                if charge > room && (taken > 0 || room == 0) {
                    break;
                }
                room = room.saturating_sub(charge);
                taken += chunk.len();
                conn.snd.queue.push(&context.inner.memory, chunk);
            }
            (Ok(taken), taken > 0)
        })?
    }

    /// Hands the connection as much of `bytes` as its send buffer takes, and takes that much
    /// off the front of `bytes`. Ready once all of it is taken.
    pub fn poll_send(&self, cx: &mut TaskContext<'_>, bytes: &mut Bytes) -> Poll<Result<()>> {
        loop {
            if bytes.is_empty() {
                return Poll::Ready(Ok(()));
            }
            match self.write(bytes, Some(cx.waker())) {
                Ok(0) => return Poll::Pending,
                Ok(_) => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }

    /// Hands the connection as much of `bytes` as its send buffer takes now, takes that much
    /// off the front of `bytes` and returns how much it was; [`Error::WouldBlock`] if it
    /// takes nothing.
    pub fn try_send(&self, bytes: &mut Bytes) -> Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        match self.write(bytes, None)? {
            0 => Err(Error::WouldBlock),
            taken => Ok(taken),
        }
    }

    /// Sends `bytes`. No byte is copied: the connection keeps `bytes` until the peer has
    /// acknowledged them.
    pub async fn send(&self, mut bytes: Bytes) -> Result<()> {
        poll_fn(|cx| self.poll_send(cx, &mut bytes)).await
    }

    /// Finishes sending: what was written goes out, then the peer is told that nothing more
    /// comes. What the peer sends is still received. The call does not wait for any of that
    /// to have happened.
    pub async fn shutdown(&self) -> Result<()> {
        self.try_shutdown()
    }

    /// [`TcpStream::shutdown`] as a plain call.
    pub fn try_shutdown(&self) -> Result<()> {
        self.with(|_, conn| {
            if let Some(error) = conn.error {
                return (Err(error), false);
            }
            (Ok(()), finish(conn))
        })?
    }

    /// Ends the connection at once, with a reset.
    pub fn abort(&self) {
        let _ = self.with(|context, conn| {
            abort(context, conn);
            ((), true)
        });
    }

    fn option(&self, set: impl FnOnce(&mut TcpOptions)) -> Result<()> {
        self.with(|_, conn| {
            set(&mut conn.options);
            ((), true)
        })
    }

    /// Whether small pieces of data go out at once.
    pub fn set_nodelay(&self, nodelay: bool) -> Result<()> {
        self.option(|options| options.nodelay = nodelay)
    }

    /// Whether anything less than a full segment is held back.
    pub fn set_cork(&self, cork: bool) -> Result<()> {
        self.option(|options| options.cork = cork)
    }

    /// Whether every segment is acknowledged at once.
    pub fn set_quick_ack(&self, quick_ack: bool) -> Result<()> {
        self.option(|options| options.quick_ack = quick_ack)
    }

    /// Whether and how an idle connection is probed.
    pub fn set_keepalive(&self, keepalive: Option<Keepalive>) -> Result<()> {
        self.option(|options| options.keepalive = keepalive)
    }

    /// How long data may stay unacknowledged before the connection is given up.
    pub fn set_user_timeout(&self, timeout: Option<Duration>) -> Result<()> {
        self.option(|options| options.user_timeout = timeout)
    }

    /// How long the connection goes on sending what is left once it is closed.
    pub fn set_linger(&self, linger: Option<Duration>) -> Result<()> {
        self.option(|options| options.linger = linger)
    }

    /// The type of service byte of the packets the connection sends from now on.
    pub fn set_tos(&self, tos: u8) -> Result<()> {
        self.option(|options| options.tos = tos)
    }

    /// The hop limit of the packets the connection sends from now on.
    pub fn set_hop_limit(&self, hop_limit: u8) -> Result<()> {
        self.option(|options| options.hop_limit = Some(hop_limit))
    }
}

/// How many bytes the send buffer of a connection takes now, or why the connection takes none
/// any more. When it takes none for the time being, `waker` is parked.
fn room(context: &Context<'_>, conn: &mut Tcb, waker: Option<&Waker>) -> Result<u64> {
    if let Some(error) = conn.error {
        return Err(error);
    }
    let room = if conn.can_send() {
        // What the stack has left below its limit, and at the limit what the connection has
        // reserved, whichever is more; never more than the send buffer.
        let memory = &context.inner.memory;
        let left = memory.limit().saturating_sub(memory.used());
        let reserved = (2 * u64::from(conn.snd.mss)).saturating_sub(conn.snd.queue.charged());
        conn.send_room().min(if memory.bounded_tcp() {
            left
        } else {
            left.max(reserved)
        })
    } else if matches!(
        conn.state,
        State::Pending | State::SynSent | State::SynReceived
    ) {
        0
    } else {
        return Err(Error::Closed);
    };
    if let (0, Some(waker)) = (room, waker) {
        park(&mut conn.write_waker, waker);
    }
    Ok(room)
}

/// Notes that the application has finished sending. Returns whether that is news.
fn finish(conn: &mut Tcb) -> bool {
    if conn.snd.fin.is_some() {
        return false;
    }
    match conn.state {
        State::Established => conn.state = State::FinWait1,
        State::CloseWait => conn.state = State::LastAck,
        // With Fast Open the application may be done before the handshake is: the FIN waits
        // for it.
        State::SynSent | State::SynReceived if conn.opens_fast() => conn.syn_deferred = false,
        _ => return false,
    }
    conn.snd.fin = Some(conn.snd.queue.end());
    true
}

/// Ends a connection at once and tells the peer, if the peer knows of the connection.
/// Works on the connection with the number `id` in the shard `shard`, if it is still there.
/// `work` says with its second result whether the connection may have something to send or a
/// timer to set afterwards.
fn work_on<R>(
    inner: &Inner,
    shard: u32,
    id: ConnId,
    work: impl FnOnce(&mut Context<'_>, &mut Tcb) -> (R, bool),
) -> Result<R> {
    let mut context = Context::new(inner, inner.time());
    let result = {
        let mut shard = context.shard(shard as usize);
        let Some(mut conn) = shard.take(id) else {
            return Err(Error::Closed);
        };
        let (result, changed) = work(&mut context, &mut conn);
        if changed {
            shard.settle(&mut context, conn);
        } else {
            shard.put(conn);
        }
        result
    };
    context.finish();
    Ok(result)
}

fn abort(context: &mut Context<'_>, conn: &mut Tcb) {
    match conn.state {
        State::Closed | State::TimeWait => {}
        State::SynSent | State::Pending => conn.fail(context, Error::Closed),
        _ => {
            output::reset(context, conn);
            conn.fail(context, Error::Closed);
        }
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let inner = &self.stack.inner;
        let _ = self.with(|context, conn| {
            conn.owned = false;
            conn.detached = true;
            // It is one of those that nobody holds any more, the latest of them.
            let order = inner.let_go_order.fetch_add(1, Ordering::Relaxed);
            conn.let_go = Some(order);
            inner
                .let_go
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(order, (conn.shard, conn.id));
            conn.read_waker = None;
            conn.write_waker = None;
            match conn.state {
                State::Closed | State::TimeWait => {}
                // A handshake nobody waits for any more is not worth finishing, unless Fast
                // Open has the connection carry data already: that is sent, and closed after.
                State::Pending | State::SynSent | State::SynReceived if !conn.opens_fast() => {
                    abort(context, conn)
                }
                // Data that arrived and was never read: the peer is told that it went nowhere.
                _ if conn.rcv.queued > 0 => abort(context, conn),
                _ => {
                    finish(conn);
                    if conn.state == State::FinWait2 {
                        conn.timers.close = Some(context.now + crate::tcp::conn::LINGER);
                    }
                    if let Some(linger) = conn.options.linger {
                        conn.timers.close = Some(context.now + linger);
                    }
                }
            }
            ((), true)
        });
        // No more of them than the stack may have: beyond that, those that were let go of
        // first are reset, however far their closing has come.
        loop {
            let oldest = {
                let let_go = inner
                    .let_go
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let_go.len() <= inner.limits.let_go {
                    break;
                }
                let_go
                    .first_key_value()
                    .map(|(order, place)| (*order, *place))
            };
            let Some((order, (shard, id))) = oldest else {
                break;
            };
            let known = work_on(inner, shard, id, |context, conn| {
                if conn.let_go == Some(order) {
                    abort(context, conn);
                }
                ((), true)
            });
            if known.is_err() {
                inner
                    .let_go
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&order);
            }
        }
    }
}

/// A connection that is being opened: a future that is ready when the handshake is done.
pub struct Connect {
    stream: Option<Result<TcpStream>>,
}

impl std::future::Future for Connect {
    type Output = Result<TcpStream>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<TcpStream>> {
        match &self.stream {
            Some(Ok(stream)) => match stream.poll_established(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(())) => {
                    Poll::Ready(self.stream.take().expect("the stream was just looked at"))
                }
                Poll::Ready(Err(error)) => {
                    self.stream = None;
                    Poll::Ready(Err(error))
                }
            },
            Some(Err(_)) => Poll::Ready(self.stream.take().expect("the error was just looked at")),
            None => Poll::Ready(Err(Error::Closed)),
        }
    }
}

impl Connect {
    /// The stream before its handshake is done, to drive by polling: [`TcpStream::poll_established`]
    /// says when it is.
    pub fn into_stream(mut self) -> Result<TcpStream> {
        self.stream.take().unwrap_or(Err(Error::Closed))
    }
}

/// Opens a connection from `local`, or from the address and a port the stack chooses, to
/// `peer`.
pub(crate) fn connect(
    stack: &Stack,
    local: Option<SocketAddr>,
    peer: SocketAddr,
    options: TcpOptions,
) -> Connect {
    Connect {
        stream: Some(open(stack, local, peer, options)),
    }
}

fn open(
    stack: &Stack,
    local: Option<SocketAddr>,
    peer: SocketAddr,
    options: TcpOptions,
) -> Result<TcpStream> {
    let inner = &stack.inner;
    if peer.port() == 0 || peer.ip().is_unspecified() || peer.ip().is_multicast() {
        return Err(Error::InvalidInput);
    }
    if local.is_some_and(|local| local.is_ipv4() != peer.is_ipv4()) {
        return Err(Error::InvalidInput);
    }
    let mut context = Context::new(inner, inner.time());
    let config = context.config.clone();
    if matches!(peer.ip(), std::net::IpAddr::V4(v4) if config.is_broadcast(v4)) {
        return Err(Error::InvalidInput);
    }
    let from = local
        .map(|local| local.ip())
        .filter(|ip| !ip.is_unspecified());
    let path = ip::route(&config, peer.ip(), from, None)?;
    if inner.connections.load(Ordering::Relaxed) >= inner.limits.connections {
        return Err(Error::LimitReached);
    }
    let now = context.now;
    let keys = &inner.keys;
    // What the SYN does about Fast Open: with a cookie of the server at hand it waits for
    // the application's first data.
    let fast_open = if options.fast_open {
        inner
            .fast_open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .plan(peer.ip(), now)
    } else {
        None
    };
    // Puts a connection from `port` in its shard, unless the two ends are taken.
    let place = |context: &mut Context<'_>, port: u16| -> Option<(u32, ConnId)> {
        let tuple = Tuple {
            local: SocketAddr::new(path.src, port),
            remote: peer,
        };
        let index = inner.shard_of(&tuple);
        let mut shard = context.shard(index);
        if shard.table.contains_key(&tuple) || shard.timewait.contains_key(&tuple) {
            return None;
        }
        let now = context.now;
        let mut conn = Box::new(Tcb::new(
            tuple,
            State::SynSent,
            options.clone(),
            initial_sequence(keys, &tuple, now),
            path.mtu(),
            now,
        ));
        conn.ts_offset = timestamp_offset(keys, &tuple);
        conn.flow_label = flow_label(keys, &tuple);
        conn.path = Some((path.clone(), config.version));
        conn.recall_path(inner, now);
        conn.owned = true;
        conn.fast_open = fast_open;
        conn.syn_deferred = matches!(fast_open, Some(fastopen::Client::Cookie { .. }));
        conn.ecn_request = conn.options.ecn == Ecn::On && conn.takes_ecn();
        let id = shard.insert(index as u32, conn);
        let conn = shard.take(id).expect("the connection was just put in");
        shard.settle(context, conn);
        Some((index as u32, id))
    };
    let placed = match local.map(|local| local.port()).filter(|port| *port != 0) {
        Some(port) => place(&mut context, port).ok_or(Error::AddressInUse),
        None => {
            let mut ports = inner
                .ports
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut placed = None;
            ports.choose(keys, path.src, peer, |port| {
                if inner.listeners.uses_port(port) {
                    return false;
                }
                placed = place(&mut context, port);
                placed.is_some()
            });
            placed.ok_or(Error::AddressInUse)
        }
    };
    if placed.is_ok() {
        inner.connections.fetch_add(1, Ordering::Relaxed);
        inner
            .stats
            .tcp
            .connections_opened
            .fetch_add(1, Ordering::Relaxed);
    }
    context.finish();
    let (shard, id) = placed?;
    Ok(TcpStream {
        stack: stack.clone(),
        shard,
        id,
    })
}
