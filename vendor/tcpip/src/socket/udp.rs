//! UDP sockets as applications hold them.

use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use bytes::Bytes;

use crate::error::{Error, Result};
use crate::ip::Context;
use crate::stack::Stack;
use crate::tcp::Local;
use crate::udp::{self, Datagram, Shared, UdpOptions};

/// What all the handles of one socket share. The socket is closed when the last of them is
/// dropped.
struct Bound {
    stack: Stack,
    shared: Arc<Shared>,
}

impl Drop for Bound {
    fn drop(&mut self) {
        let inner = &self.stack.inner;
        inner.udp.unbind(inner, &self.shared);
    }
}

/// A UDP socket. A handle: clones are the same socket, which is closed when the last of
/// them is dropped.
#[derive(Clone)]
pub struct UdpSocket {
    bound: Arc<Bound>,
    /// Which of the receive ends of the socket this handle receives from.
    end: usize,
}

impl std::fmt::Debug for UdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpSocket")
            .field("local", &self.bound.shared.local)
            .field("peer", &self.bound.shared.peer())
            .field("end", &self.end)
            .finish()
    }
}

impl UdpSocket {
    pub(crate) fn bind(stack: &Stack, local: Local, options: UdpOptions) -> Result<UdpSocket> {
        let inner = &stack.inner;
        // Where the search for a free port starts, for a socket that names none.
        let first = inner
            .numbers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .next_u32() as u16;
        let shared = inner.udp.bind(local, options, first)?;
        Ok(UdpSocket {
            bound: Arc::new(Bound {
                stack: stack.clone(),
                shared,
            }),
            end: 0,
        })
    }

    fn shared(&self) -> &Shared {
        &self.bound.shared
    }

    /// What the socket is bound to. A port that was left for the stack to choose is the one
    /// it chose.
    pub fn local(&self) -> Local {
        self.shared().local
    }

    /// The port the socket is bound to; none for a socket that takes every port.
    pub fn local_port(&self) -> Option<u16> {
        match self.shared().local {
            Local::Addr(addr) => Some(addr.port()),
            Local::Port(port) => Some(port),
            Local::Any => None,
        }
    }

    /// How many receive ends the socket has.
    pub fn receivers(&self) -> usize {
        self.shared().ends()
    }

    /// A handle of this socket that receives from the receive end `index`.
    ///
    /// # Panics
    ///
    /// When the socket has no receive end of this index.
    pub fn receiver(&self, index: usize) -> UdpSocket {
        assert!(
            index < self.receivers(),
            "a socket of {} receive ends has no end {index}",
            self.receivers()
        );
        UdpSocket {
            bound: self.bound.clone(),
            end: index,
        }
    }

    /// Gives the socket the only peer it talks to from now on: it receives from nobody else,
    /// sends to nobody else, and learns of what routers say about its datagrams.
    pub fn connect(&self, peer: SocketAddr) {
        self.shared().set_peer(Some(peer));
    }

    /// Lets the socket talk to everyone again.
    pub fn disconnect(&self) {
        self.shared().set_peer(None);
    }

    /// The only peer the socket talks to, if it was given one.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.shared().peer()
    }

    /// What a router said about a datagram the socket sent to its peer, once. The calls that
    /// receive and send fail with it too.
    pub fn take_error(&self) -> Option<Error> {
        self.shared().take_error()
    }

    /// The next datagram, when one has arrived.
    pub fn poll_recv(&self, cx: &mut TaskContext<'_>) -> Poll<Result<Datagram>> {
        let shared = self.shared();
        if let Some(error) = shared.take_error() {
            return Poll::Ready(Err(error));
        }
        match shared
            .end(self.end)
            .pop(&self.bound.stack.inner.memory, Some(cx.waker()))
        {
            Some(datagram) => Poll::Ready(Ok(datagram)),
            // What a router said while the socket was being asked wakes whoever waits.
            None => shared
                .take_error()
                .map_or(Poll::Pending, |error| Poll::Ready(Err(error))),
        }
    }

    /// The next datagram, if one has arrived.
    pub fn try_recv(&self) -> Result<Datagram> {
        let shared = self.shared();
        if let Some(error) = shared.take_error() {
            return Err(error);
        }
        shared
            .end(self.end)
            .pop(&self.bound.stack.inner.memory, None)
            .ok_or(Error::WouldBlock)
    }

    /// The next datagram.
    pub async fn recv(&self) -> Result<Datagram> {
        poll_fn(|cx| self.poll_recv(cx)).await
    }

    /// Appends the datagrams that have arrived to `out`, up to `most` of them, when at least
    /// one has, and gives how many that were.
    pub fn poll_recv_many(
        &self,
        cx: &mut TaskContext<'_>,
        out: &mut Vec<Datagram>,
        most: usize,
    ) -> Poll<Result<usize>> {
        let shared = self.shared();
        if let Some(error) = shared.take_error() {
            return Poll::Ready(Err(error));
        }
        if most == 0 {
            return Poll::Ready(Ok(0));
        }
        match shared.end(self.end).pop_many(
            &self.bound.stack.inner.memory,
            most,
            out,
            Some(cx.waker()),
        ) {
            0 => shared
                .take_error()
                .map_or(Poll::Pending, |error| Poll::Ready(Err(error))),
            count => Poll::Ready(Ok(count)),
        }
    }

    /// Appends the datagrams that have arrived to `out`, up to `most` of them, if at least
    /// one has, and gives how many that were.
    pub fn try_recv_many(&self, out: &mut Vec<Datagram>, most: usize) -> Result<usize> {
        let shared = self.shared();
        if let Some(error) = shared.take_error() {
            return Err(error);
        }
        match shared
            .end(self.end)
            .pop_many(&self.bound.stack.inner.memory, most, out, None)
        {
            0 if most > 0 => Err(Error::WouldBlock),
            count => Ok(count),
        }
    }

    /// Appends the datagrams that have arrived to `out`, up to `most` of them, and gives how
    /// many that were: at least one.
    pub async fn recv_many(&self, out: &mut Vec<Datagram>, most: usize) -> Result<usize> {
        poll_fn(|cx| self.poll_recv_many(cx, out, most)).await
    }

    /// Sends the first of `datagrams` and as many of those behind it as the send buffer has
    /// room for, and returns how many that were. An error is that of the first one; one
    /// further back ends the call before it, to be met by the next call.
    fn send_now(&self, datagrams: &[Datagram]) -> Result<usize> {
        let shared = self.shared();
        let inner = &self.bound.stack.inner;
        let mut context = Context::new(inner, inner.time());
        let mut sent = 0;
        let mut failed = None;
        for datagram in datagrams {
            if sent > 0 && !shared.budget.has_room() {
                break;
            }
            if let Err(error) = udp::send(&mut context, shared, datagram) {
                failed = Some(error);
                break;
            }
            sent += 1;
        }
        context.finish();
        match failed {
            Some(error) if sent == 0 => Err(error),
            _ => Ok(sent),
        }
    }

    /// Sends datagrams, once the send buffer of the socket has room: the first of
    /// `datagrams` and as many of those behind it as there is room for. Gives how many that
    /// were.
    pub fn poll_send(
        &self,
        cx: &mut TaskContext<'_>,
        datagrams: &[Datagram],
    ) -> Poll<Result<usize>> {
        let shared = self.shared();
        if let Some(error) = shared.take_error() {
            return Poll::Ready(Err(error));
        }
        if datagrams.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !shared.budget.wait(cx.waker()) {
            return Poll::Pending;
        }
        Poll::Ready(self.send_now(datagrams))
    }

    /// Sends datagrams if the send buffer of the socket has room: the first of `datagrams`
    /// and as many of those behind it as there is room for. Gives how many that were.
    pub fn try_send(&self, datagrams: &[Datagram]) -> Result<usize> {
        let shared = self.shared();
        if let Some(error) = shared.take_error() {
            return Err(error);
        }
        if datagrams.is_empty() {
            return Ok(0);
        }
        if !shared.budget.has_room() {
            return Err(Error::WouldBlock);
        }
        self.send_now(datagrams)
    }

    /// Sends all of `datagrams`, waiting for room in the send buffer of the socket where it
    /// has to.
    pub async fn send(&self, datagrams: &[Datagram]) -> Result<()> {
        let mut rest = datagrams;
        while !rest.is_empty() {
            let sent = poll_fn(|cx| self.poll_send(cx, rest)).await?;
            rest = &rest[sent..];
        }
        Ok(())
    }

    /// Sends `payload` to `dst`, from where the socket is bound.
    pub async fn send_to(&self, payload: Bytes, dst: SocketAddr) -> Result<()> {
        self.send(&[Datagram::to(dst, payload)]).await
    }
}
