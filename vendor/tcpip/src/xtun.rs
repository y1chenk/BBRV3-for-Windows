//! A port driven by a queue of an xtun device.

use std::io;
use std::task::{Context, Poll, ready};

use xtun::{Layer, Reader, Writer};

use crate::buffer::Pool;
use crate::drive::{Read, Write};
use crate::port::{Data, Port, Received, Transmit};
use crate::stack::{Clock, Offload};

/// What an interface is told about a device: which segments it takes and hands over whole.
/// The stack leaves checksums to xtun on every device: where the device cannot complete them,
/// xtun does before it writes.
pub fn offload(device: &xtun::Device<impl Layer>) -> Offload {
    let offload = device.offload();
    Offload {
        tcp_segments: offload.tcp,
        udp_segments: offload.udp,
        checksum: true,
    }
}

impl<L: Layer> Read for Reader<L> {
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        port: &Port,
        clock: &Clock,
    ) -> Poll<io::Result<usize>> {
        let mut batch = ready!(self.poll_recv(cx))?;
        let count = batch.len();
        // A frame that has a block of memory to itself and would not fit a much smaller one
        // is taken with its block; the others stay in the batch and are copied.
        let frames = batch.frames().map(|frame| {
            let (checksum, gso) = (frame.checksum(), frame.gso());
            match frame.block_len() {
                Some(memory) if !Pool::worth_copying(frame.data().len(), memory) => Received {
                    data: Data::Owned {
                        bytes: frame.into_owned().into(),
                        memory,
                    },
                    checksum,
                    gso,
                },
                _ => Received {
                    data: Data::Borrowed(frame.into_data()),
                    checksum,
                    gso,
                },
            }
        });
        port.input(clock.now(), frames);
        Poll::Ready(Ok(count))
    }
}

impl<L: Layer> Write for Writer<L> {
    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Writer::poll_writable(self, cx)
    }

    fn write(&mut self, packets: &[Transmit<'_>]) -> io::Result<()> {
        self.try_send_pieces(packets)
    }
}
