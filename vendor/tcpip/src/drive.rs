//! Driving a port: a loop that moves frames from a device into the stack, packets from the
//! stack to the device, and lets the stack's timers run out on time; and loops that only
//! write packets, for the device to be written to from several threads at once.

use std::future::poll_fn;
use std::io;
use std::pin::pin;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::port::{Outgoing, Outlet, Port, Transmit};
use crate::stack::Clock;
use crate::time::Instant;

/// The reading end of a device, as [`drive`] uses it.
pub trait Read {
    /// Waits for frames, and hands every frame that is ready to `port` in one batch, at the
    /// moment `clock` reads when they have arrived. Returns how many frames those were.
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        port: &Port,
        clock: &Clock,
    ) -> Poll<io::Result<usize>>;
}

/// A writing end of a device, as [`drive`] and [`output`] use it.
pub trait Write {
    /// Ready once the device has every packet this end was handed, and takes more.
    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Hands the device a batch of packets. Called after [`Write::poll_writable`] was ready.
    /// What the device does not take at once this end keeps, and writes before anything
    /// else.
    fn write(&mut self, packets: &[Transmit<'_>]) -> io::Result<()>;
}

/// How many batches of frames are read before the timers and the output have their turn.
const READS: usize = 8;

/// With how many frames a round counts as full of them, whatever the number of its batches.
const FRAMES: usize = 64;

/// How many batches of packets are written before the frames and the timers have their turn.
const WRITES: usize = 8;

/// How long a task that finds work every time it looks keeps its thread before it hands the
/// thread back to the scheduler.
const SLICE: Duration = Duration::from_micros(1000);

/// What a go at the packets of a port came to.
enum Wrote {
    /// No packet waits that this task may take.
    Nothing,
    /// The device takes no more for now. The task is woken once it does, and the packets it
    /// was last handed keep their lanes until then.
    Full,
    /// As many batches as a go has; there may be more.
    More,
    /// The packets that wait were left to other tasks, which take them now.
    Left,
}

/// One task's writing end of a device, and the packets of the port that it writes there.
struct Output<W> {
    outlet: Outlet,
    writer: W,
    /// The batch the writer was handed last, until the device has all of it.
    held: Option<Outgoing>,
}

impl<W: Write> Output<W> {
    fn new(port: &Port, writer: W) -> Output<W> {
        Output {
            outlet: port.outlet(),
            writer,
            held: None,
        }
    }

    /// Whether the device has everything the writer was handed: the lanes of those packets
    /// are let go then. The task is woken once it has, otherwise.
    fn poll_gone(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        match self.writer.poll_writable(cx) {
            Poll::Ready(Ok(())) => {
                self.held = None;
                Ok(true)
            }
            Poll::Ready(Err(error)) => Err(error),
            Poll::Pending => Ok(false),
        }
    }

    /// Writes up to [`WRITES`] batches of the packets that wait. When the task leaves
    /// packets behind, one more task that waits for packets is woken for them.
    fn write(&mut self, cx: &mut Context<'_>, clock: &Clock) -> io::Result<Wrote> {
        for _ in 0..WRITES {
            if !self.poll_gone(cx)? {
                self.outlet.pass_on();
                return Ok(Wrote::Full);
            }
            let Some(batch) = self.outlet.take(clock.now()) else {
                return Ok(Wrote::Nothing);
            };
            self.writer.write(&batch.packets())?;
            self.held = Some(batch);
        }
        let gone = self.poll_gone(cx)?;
        self.outlet.pass_on();
        Ok(if gone { Wrote::More } else { Wrote::Full })
    }
}

/// Keeps a task that finds work every time it looks from holding its thread for good.
struct Slice {
    /// When the task last gave its thread up.
    since: std::time::Instant,
}

impl Slice {
    fn new() -> Slice {
        Slice {
            since: std::time::Instant::now(),
        }
    }

    /// The task is about to wait, which frees its thread.
    fn waits(&mut self) {
        self.since = std::time::Instant::now();
    }

    /// Whether the task has kept its thread for a whole slice. If so, it is woken again at
    /// once and has to return.
    fn is_over(&mut self, cx: &mut Context<'_>) -> bool {
        let now = std::time::Instant::now();
        if now.duration_since(self.since) < SLICE {
            return false;
        }
        self.since = now;
        cx.waker().wake_by_ref();
        true
    }
}

fn clock_of(port: &Port) -> io::Result<Clock> {
    port.stack().clock().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "a stack that is driven needs a clock: see Builder::clock",
        )
    })
}

/// Drives `port` with the two ends of a device until the device fails or the interface is
/// removed: frames the device has read go into the stack, packets the stack has for the port
/// go to the device, and the stack is advanced whenever one of its timers runs out.
///
/// The stack has to have been built with a [`Clock`]; the calls of this loop and those of
/// the application's sockets read the time from it. One task drives one port. With several
/// ports, each task advances the stack; whichever comes first does the work. Tasks of
/// [`output`] next to this one write the packets of the port to the device at the same time.
pub async fn drive<R: Read, W: Write>(port: Port, mut reader: R, writer: W) -> io::Result<()> {
    let stack = port.stack().clone();
    let clock = clock_of(&port)?;
    let mut output = Output::new(&port, writer);
    let mut slice = Slice::new();
    let mut sleep = pin!(tokio::time::sleep(Duration::ZERO));
    let mut armed: Option<Instant> = None;
    poll_fn(|cx| {
        // The packets that come while this task works are its own to find: nobody is woken
        // for them until it rests.
        output.outlet.look();
        let polled = loop {
            if port.is_removed() {
                break Poll::Ready(Ok(()));
            }
            // Frames from the device.
            let (mut read, mut frames) = (0, 0);
            let mut failed = None;
            while read < READS {
                match reader.poll_read(cx, &port, &clock) {
                    Poll::Ready(Ok(count)) => {
                        read += 1;
                        frames += count;
                    }
                    Poll::Ready(Err(error)) => {
                        failed = Some(error);
                        break;
                    }
                    Poll::Pending => break,
                }
            }
            if let Some(error) = failed {
                break Poll::Ready(Err(error));
            }
            // Timers that have run out.
            let now = clock.now();
            if stack.next_timer().is_some_and(|timer| timer <= now) {
                stack.advance(now);
            }
            // Packets for the device. While the device takes none, they stay in the queue of
            // the port, where every connection has its allowance and no more. After a round
            // that was full of frames, this task leaves the packets to the tasks that only
            // write, if there are any: they write while it reads on. After any other round it
            // writes them itself, which takes less than waking another task does.
            let busy = read == READS;
            let wrote =
                if (busy || frames >= FRAMES) && output.held.is_none() && output.outlet.hand_over()
                {
                    Wrote::Left
                } else {
                    match output.write(cx, &clock) {
                        Ok(wrote) => wrote,
                        Err(error) => break Poll::Ready(Err(error)),
                    }
                };
            if busy || matches!(wrote, Wrote::More) {
                // There may be more of either: go round again, unless other tasks have
                // waited for the thread long enough.
                if slice.is_over(cx) {
                    break Poll::Pending;
                }
                continue;
            }
            // Nothing to do now. Three things end the wait: a frame, for which the reader
            // has taken the waker; a packet for the device, or room in the device for those
            // it did not take; a timer.
            if matches!(wrote, Wrote::Nothing) && output.outlet.poll_ready(cx).is_ready() {
                continue;
            }
            // A call of the application may set a timer that is due before the one this task
            // sleeps for: it is woken then, and looks again.
            stack.watch_timer(cx.waker());
            match stack.next_timer() {
                Some(timer) => {
                    if armed != Some(timer) {
                        let ahead = timer.since(clock.now());
                        sleep.as_mut().reset(tokio::time::Instant::now() + ahead);
                        armed = Some(timer);
                    }
                    if sleep.as_mut().poll(cx).is_ready() {
                        armed = None;
                        continue;
                    }
                }
                None => armed = None,
            }
            slice.waits();
            break Poll::Pending;
        };
        output.outlet.rest();
        polled
    })
    .await
}

/// Writes the packets of `port` to its device through a writing end of its own, next to the
/// task that drives the port with [`drive`], until the device fails or the interface is
/// removed. Any number of these tasks may run, each with its writing end: on a runtime with
/// several threads the device is then written to from several threads at once, and the
/// packets of each connection still reach it in the order in which the connection sent
/// them.
pub async fn output<W: Write>(port: Port, writer: W) -> io::Result<()> {
    let clock = clock_of(&port)?;
    let mut output = Output::new(&port, writer);
    let mut slice = Slice::new();
    poll_fn(|cx| {
        output.outlet.look();
        let polled = loop {
            if port.is_removed() {
                break Poll::Ready(Ok(()));
            }
            match output.write(cx, &clock) {
                Ok(Wrote::More) => {
                    if slice.is_over(cx) {
                        break Poll::Pending;
                    }
                }
                Ok(Wrote::Nothing) => {
                    if output.outlet.poll_ready(cx).is_pending() {
                        slice.waits();
                        break Poll::Pending;
                    }
                }
                Ok(Wrote::Full | Wrote::Left) => {
                    slice.waits();
                    break Poll::Pending;
                }
                Err(error) => break Poll::Ready(Err(error)),
            }
        };
        output.outlet.rest();
        polled
    })
    .await
}
