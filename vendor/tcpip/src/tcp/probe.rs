//! A record of what happens to connections, for whoever wants to watch: each time a
//! connection has been worked on, what changed about it is told to the probe of the stack.

use std::net::SocketAddr;
use std::time::Duration;

use super::State;
use super::conn::Tcb;
use crate::time::Instant;

/// Code of the application that is told what happens to the connections of a stack. Each
/// method is one kind of event; a probe that does not care for a kind leaves the method as
/// it is. A stack without a probe does nothing for this.
///
/// A probe is called with the lock of the connection's shard held: it notes what it is told
/// and returns.
pub trait Probe: Send + Sync {
    /// The connection between `local` and `remote` has changed its state. A new connection
    /// comes from [`State::Closed`].
    fn state(&self, now: Instant, local: SocketAddr, remote: SocketAddr, from: State, to: State) {
        let _ = (now, local, remote, from, to);
    }

    /// The congestion window or the slow start threshold of the connection has changed.
    fn window(
        &self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        window: u32,
        threshold: u32,
    ) {
        let _ = (now, local, remote, window, threshold);
    }

    /// The connection has come to count `bytes` more of what it sent as lost.
    fn lost(&self, now: Instant, local: SocketAddr, remote: SocketAddr, bytes: u64) {
        let _ = (now, local, remote, bytes);
    }

    /// The connection has sent `bytes` again.
    fn sent_again(&self, now: Instant, local: SocketAddr, remote: SocketAddr, bytes: u64) {
        let _ = (now, local, remote, bytes);
    }

    /// The connection has measured a round trip: the `latest` one, and what it takes the
    /// round-trip time to be with it.
    fn round_trip(
        &self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        latest: Duration,
        smoothed: Duration,
    ) {
        let _ = (now, local, remote, latest, smoothed);
    }
}

/// What the probe was last told of a connection.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Told {
    state: State,
    window: u32,
    threshold: u32,
    lost: u64,
    again: u64,
    samples: u64,
}

impl Told {
    /// Nothing yet: the connection is new.
    pub fn new() -> Told {
        Told {
            state: State::Closed,
            window: 0,
            threshold: 0,
            lost: 0,
            again: 0,
            samples: 0,
        }
    }
}

/// Tells the probe what has changed about a connection since it was last told.
pub(crate) fn report(probe: &dyn Probe, now: Instant, conn: &mut Tcb) {
    let (local, remote) = (conn.tuple.local, conn.tuple.remote);
    let told = conn.told;
    let state = conn.state;
    if state != told.state {
        probe.state(now, local, remote, told.state, state);
    }
    let (window, threshold) = (conn.snd.cc.window(), conn.snd.cc.slow_start_threshold());
    if (window, threshold) != (told.window, told.threshold) {
        probe.window(now, local, remote, window, threshold);
    }
    let lost = conn.counted.bytes_lost;
    if lost > told.lost {
        probe.lost(now, local, remote, lost - told.lost);
    }
    let again = conn.counted.bytes_retransmitted;
    if again > told.again {
        probe.sent_again(now, local, remote, again - told.again);
    }
    let samples = conn.snd.rtt.samples();
    if samples > told.samples
        && let Some(smoothed) = conn.snd.rtt.smoothed()
    {
        probe.round_trip(now, local, remote, conn.snd.rtt.latest(), smoothed);
    }
    conn.told = Told {
        state,
        window,
        threshold,
        lost,
        again,
        samples,
    };
}
