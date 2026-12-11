//! Writing what a capture sees as a pcapng file, which Wireshark and tcpdump read.

use std::borrow::Cow;
use std::io;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pcap_file::DataLink;
use pcap_file::pcapng::blocks::enhanced_packet::{EnhancedPacketBlock, EnhancedPacketOption};
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption, InterfaceTsResolution,
};
use pcap_file::pcapng::{PcapNgWriteError, PcapNgWriter};

use crate::capture::{Capture, Captured, Direction};

/// The flags of a packet that arrived, as pcapng has them.
const INBOUND: u32 = 1;
/// The flags of a packet that was sent.
const OUTBOUND: u32 = 2;

fn failed(error: PcapNgWriteError) -> io::Error {
    match error {
        PcapNgWriteError::Io(error) => error,
        other => io::Error::other(other),
    }
}

/// A pcapng file that is being written: one section with one interface, and a block for
/// every frame it is given. The times in it count nanoseconds.
pub struct Recorder<W: io::Write> {
    writer: PcapNgWriter<W>,
    /// What the clock on the wall read when the time of the stack was zero, since 1970.
    origin: Duration,
}

impl<W: io::Write> std::fmt::Debug for Recorder<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recorder")
            .field("origin", &self.origin)
            .finish()
    }
}

impl<W: io::Write> Recorder<W> {
    /// Begins a file in `writer` for the frames of `capture`. `origin` is what the clock on
    /// the wall read, since the beginning of 1970, at the moment the time of the stack was
    /// zero: the file gives every frame the time of the stack counted from there.
    pub fn new(writer: W, capture: &Capture, origin: Duration) -> io::Result<Recorder<W>> {
        let mut writer = PcapNgWriter::new(writer).map_err(failed)?;
        let link = if capture.is_ethernet() {
            DataLink::ETHERNET
        } else {
            DataLink::RAW
        };
        let mut interface = InterfaceDescriptionBlock::new(link, 0);
        let nanoseconds = InterfaceTsResolution::new(false, 9).map_err(io::Error::other)?;
        interface
            .options
            .push(InterfaceDescriptionOption::IfTsResol(nanoseconds));
        writer.write_pcapng_block(interface).map_err(failed)?;
        Ok(Recorder { writer, origin })
    }

    /// Begins a file in `writer` for the frames of `capture`, with the time of the stack
    /// laid on the clock on the wall as the two read now.
    pub fn starting_now(writer: W, capture: &Capture) -> io::Result<Recorder<W>> {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?;
        let stack = Duration::from_nanos(capture.stack().inner.time().as_nanos());
        Recorder::new(writer, capture, wall.saturating_sub(stack))
    }

    /// Writes one frame.
    pub fn write(&mut self, captured: &Captured) -> io::Result<()> {
        let mut options = vec![EnhancedPacketOption::Flags(match captured.direction {
            Direction::In => INBOUND,
            Direction::Out => OUTBOUND,
        })];
        if captured.missed > 0 {
            options.push(EnhancedPacketOption::DropCount(captured.missed));
        }
        let block = EnhancedPacketBlock {
            interface_id: 0,
            timestamp: self.origin + Duration::from_nanos(captured.at.as_nanos()),
            original_len: u32::try_from(captured.frame.len()).map_err(io::Error::other)?,
            data: Cow::Borrowed(&captured.frame),
            options,
        };
        self.writer.write_pcapng_block(block).map_err(failed)?;
        Ok(())
    }

    /// Passes on what has been written to wherever the writer keeps it.
    pub fn flush(&mut self) -> io::Result<()> {
        self.writer.get_mut().flush()
    }

    /// Gives the writer back.
    pub fn into_inner(self) -> W {
        self.writer.into_inner()
    }
}

/// Writes every frame `capture` sees to `writer` as a pcapng file, for as long as writing
/// works: it comes back with the failure that ended it. Whoever wants the file to end drops
/// the future; what the capture had seen up to the last wait is in the writer by then.
pub async fn record<W: io::Write>(capture: Capture, writer: W) -> io::Error {
    let mut recorder = match Recorder::starting_now(writer, &capture) {
        Ok(recorder) => recorder,
        Err(error) => return error,
    };
    loop {
        if let Err(error) = recorder.flush() {
            return error;
        }
        let mut captured = capture.recv().await;
        loop {
            if let Err(error) = recorder.write(&captured) {
                return error;
            }
            match capture.try_recv() {
                Some(next) => captured = next,
                None => break,
            }
        }
    }
}
