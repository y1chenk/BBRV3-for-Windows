//! A connection: everything it knows, and the small questions that input, output and the
//! timers ask of it.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::task::Waker;
use std::time::Duration;

use smallvec::SmallVec;

use super::congestion::{self, Congestion};
use super::listen::Listener;
use super::pmtu::{self, Search};
use super::probe::Told;
use super::rate::{Pace, PipeAck, Rate};
use super::recovery::Recovery;
use super::recv::Receiver;
use super::rtt::Rtt;
use super::send::{Records, SendQueue};
use super::seq::narrow;
use super::shard::ConnId;
use super::{Info, State, TcpOptions, Tuple, fastopen};
use crate::error::Error;
use crate::ip::{Context, Path};
use crate::random::Keys;
use crate::stack::Inner;
use crate::sync::atomic::{AtomicBool, AtomicU64};
use crate::time::Instant;
use crate::wire::{ipv4, ipv6, tcp};

/// The payload of a segment to a peer that named no MSS (RFC 9293, section 3.7.1).
pub(crate) const DEFAULT_MSS_V4: u32 = 536;
/// The same for IPv6, whose links carry at least 1280 bytes.
pub(crate) const DEFAULT_MSS_V6: u32 = 1220;
/// A peer that names a smaller MSS is treated as if it had named this one.
pub(crate) const MIN_MSS: u32 = 48;
/// The shortest and the longest wait before data is acknowledged on its own.
pub(crate) const DELAYED_ACK: (Duration, Duration) =
    (Duration::from_millis(40), Duration::from_millis(200));
/// How many segments in a row are acknowledged at once at the start of a connection and after
/// data arrived out of order.
pub(crate) const QUICK_ACKS: u32 = 16;
/// How long a connection lingers after both directions are closed, and how long a closed
/// connection waits for the peer's FIN.
pub(crate) const LINGER: Duration = Duration::from_secs(60);
/// How long the application has to decide about a connection whose SYN waits for its answer.
pub(crate) const DECISION: Duration = Duration::from_secs(60);
/// How many timeouts in a row end a connection.
pub(crate) const MAX_RETRIES: u32 = 15;
/// How often a SYN is sent again.
pub(crate) const SYN_RETRIES: u32 = 8;
/// The longest wait between two SYNs. With it the last SYN goes out 191 seconds after the
/// first: a SYN is sent again for at least three minutes (RFC 9293, section 3.8.3).
pub(crate) const SYN_INTERVAL: Duration = Duration::from_secs(64);
/// After this many timeouts in a row the way to the peer is looked up anew (RFC 9293,
/// section 3.8.3, the threshold R1).
pub(crate) const REROUTE_RETRIES: u32 = 3;
/// How often a SYN-ACK is sent again.
pub(crate) const SYN_ACK_RETRIES: u32 = 5;
/// The longest wait between two window probes.
pub(crate) const MAX_PROBE_INTERVAL: Duration = Duration::from_secs(120);
/// How long this end waits between two challenge acknowledgments (RFC 5961, section 7).
pub(crate) const CHALLENGE_INTERVAL: Duration = Duration::from_millis(500);

/// The timestamps of a connection that agreed on them (RFC 7323).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Timestamps {
    /// The latest timestamp of the peer that is to be echoed.
    pub recent: u32,
    /// When `recent` was taken.
    pub recent_at: Instant,
}

/// What a connection owes the peer in acknowledgments.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AckState {
    /// An acknowledgment is to go out with the next output.
    pub needed: bool,
    /// How many of the next segments are acknowledged at once.
    pub quick: u32,
    /// The time between segments of late, which the delay of acknowledgments follows.
    pub ato: Duration,
    /// When data last arrived.
    pub last_data: Option<Instant>,
    /// The offset that the last acknowledgment sent acknowledged.
    pub sent: u64,
    /// How many packets of data have arrived since an acknowledgment was sent.
    pub pending: u32,
    /// How many acknowledgments are owed for packets that arrived out of order, to a peer that
    /// counts duplicate acknowledgments because it takes no SACK blocks.
    pub duplicates: u32,
}

/// The moments at which a connection has something to do on its own.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Timers {
    /// Data that is outstanding is sent again.
    pub retransmit: Option<Instant>,
    /// Data that arrived is acknowledged.
    pub delayed_ack: Option<Instant>,
    /// A peer whose window is closed is probed.
    pub persist: Option<Instant>,
    /// A peer that has been silent is probed.
    pub keepalive: Option<Instant>,
    /// The connection is done waiting: for the peer's FIN, for late segments, for its data to
    /// be sent after it was closed, or for the application to decide about it.
    pub close: Option<Instant>,
    /// The pace of the connection lets more data out.
    pub pace: Option<Instant>,
}

impl Timers {
    /// The earliest of the moments.
    pub fn earliest(&self) -> Option<Instant> {
        [
            self.retransmit,
            self.delayed_ack,
            self.persist,
            self.keepalive,
            self.close,
            self.pace,
        ]
        .into_iter()
        .flatten()
        .min()
    }
}

/// A segment without data that output is asked to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Probe {
    /// One byte before what the peer expects, to make it answer with its window.
    Window,
    /// The same, to find out whether the peer is still there.
    Keepalive,
}

/// The sending half of a connection. Offsets count the bytes of this end's stream: zero is
/// its SYN, one the first byte of data.
pub(crate) struct SendHalf {
    /// The sequence number of the SYN.
    pub iss: u32,
    /// The first offset the peer has not acknowledged.
    pub una: u64,
    /// The next offset to send for the first time.
    pub nxt: u64,
    /// The window the peer has advertised, in bytes.
    pub wnd: u64,
    /// The offset in the peer's stream of the segment that last updated the window.
    pub wl1: u64,
    /// The acknowledgment of the segment that last updated the window.
    pub wl2: u64,
    /// The largest window the peer has ever advertised.
    pub max_wnd: u64,
    /// How far the peer shifts its window field.
    pub wscale: u8,
    /// The data that is not acknowledged.
    pub queue: SendQueue,
    /// The offset of the FIN, once the application has finished sending.
    pub fin: Option<u64>,
    /// What was sent when.
    pub records: Records,
    /// The round-trip time.
    pub rtt: Rtt,
    /// How many times the timeout was doubled since data was last acknowledged.
    pub backoff: u32,
    /// How many timeouts happened in a row.
    pub retries: u32,
    /// When the oldest outstanding data was first sent without being acknowledged since: what
    /// the user timeout counts from.
    pub stalled_since: Option<Instant>,
    /// The congestion control.
    pub cc: Box<dyn Congestion>,
    /// How many bytes the send buffer holds.
    pub buffer: u64,
    /// The largest payload of a segment.
    pub mss: u32,
    /// How many acknowledgments told of data beyond a gap since the last one that left none:
    /// duplicates, or reports of what arrived.
    pub dupacks: u32,
    /// How many window probes went unanswered.
    pub probes: u32,
    /// What is known about losses.
    pub loss: Recovery,
    /// What the rate of delivery is measured with.
    pub rate: Rate,
    /// How much a round trip has acknowledged of late.
    pub pipe_ack: PipeAck,
    /// When more data may go out, on a connection that paces what it sends.
    pub pace: Pace,
    /// Whether the congestion window held the connection back in the round trip that is
    /// under way.
    pub window_limited: bool,
    /// The most that was outstanding in that round trip.
    pub max_flight: u64,
    /// The offset at which that round trip ends.
    pub usage_end: u64,
    /// When data was last sent.
    pub last_sent: Option<Instant>,
}

/// What a connection has waiting in the output queues of the ports, shared with the packets
/// that wait there.
#[derive(Debug, Default)]
pub(crate) struct Flow {
    /// How many bytes of its packets wait.
    pub queued: AtomicU64,
    /// The connection has stopped sending until the device has taken some of them.
    pub waiting: AtomicBool,
    /// How many bytes may still wait when it goes on.
    pub resume_at: AtomicU64,
}

/// What a connection has counted.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Counted {
    pub bytes_sent: u64,
    pub bytes_acked: u64,
    pub bytes_retransmitted: u64,
    pub bytes_received: u64,
    pub bytes_lost: u64,
    pub timeouts: u32,
    /// How often the connection began to repair a loss.
    pub recoveries: u32,
    /// How often a reduction of the window was taken back.
    pub spurious: u32,
    /// How often the peer reported data that arrived twice.
    pub duplicates_reported: u32,
}

/// A connection.
pub(crate) struct Tcb {
    pub tuple: Tuple,
    pub state: State,
    pub options: TcpOptions,
    pub rcv: Receiver,
    pub snd: SendHalf,
    /// Both ends take SACK blocks.
    pub sack: bool,
    /// Both ends send timestamps.
    pub ts: Option<Timestamps>,
    /// What is added to the clock of the stack to give the timestamps of this connection.
    pub ts_offset: u32,
    pub ack: AckState,
    /// Where the connection lives: its shard and its number there.
    pub id: ConnId,
    pub shard: u32,
    /// Whether segments for the two ends of the connection are still handed to it.
    pub in_table: bool,
    pub timers: Timers,
    /// The moments the connection waits for in the timer wheel of its shard, in milliseconds,
    /// the earliest first. One it has forgotten fires for nothing.
    pub wheel: SmallVec<[u64; 3]>,
    /// What the probe of the stack was last told of the connection.
    pub told: Told,
    /// Which of the connections that their applications have let go of this one is; none
    /// for a connection that an application holds.
    pub let_go: Option<u64>,
    /// A probe that the next output sends.
    pub probe: Option<Probe>,
    /// How many keepalive probes went unanswered.
    pub keepalives: u32,
    /// How many window probes went unanswered.
    pub unanswered: u32,
    /// The way to the peer, and the configuration it was found in.
    pub path: Option<(Path, u64)>,
    /// The largest packet the path to the peer takes, as far as the connection knows.
    pub pmtu: usize,
    /// Whether that is less than the interface takes: something on the path said so, or
    /// packets of that size were found not to arrive.
    pub pmtu_learned: bool,
    /// The largest payload the peer takes in a segment, as its SYN named it.
    pub peer_mss: u32,
    /// The search for a larger path MTU, on a connection that has reason to look for one.
    pub search: Option<Search>,
    /// What a router last said about the way to the peer, for the application to ask
    /// about; a connection that gives up reports it in place of a timeout.
    pub soft_error: Option<Error>,
    /// The port of the interface the packets of the connection leave through.
    pub port: usize,
    /// What waits in the output queues for the connection.
    pub flow: Arc<Flow>,
    /// The label of the flow, for IPv6.
    pub flow_label: u32,
    /// Who waits for data to read.
    pub read_waker: Option<Waker>,
    /// Who waits for room to write, or for the connection to be established.
    pub write_waker: Option<Waker>,
    /// What ended the connection.
    pub error: Option<Error>,
    /// An application holds the connection. One that nobody holds is forgotten when it ends:
    /// one that waits to be accepted, or one whose application has let go of it.
    pub owned: bool,
    /// The application that held the connection has let go of it.
    pub detached: bool,
    /// The listener the connection came in through, until the application has taken it.
    pub listener: Option<Arc<Listener>>,
    /// The connection waits among those of its listener that are ready for the application;
    /// before, it counts among those that wait for their handshake.
    pub queued: bool,
    /// What the SYN of a connection that came in said, until the application has looked at
    /// it: its options, and the interface it arrived on.
    pub peer_syn: Option<Box<(tcp::Options, u32)>>,
    /// The SYN of this end asks for explicit congestion notification.
    pub ecn_request: bool,
    /// Both ends have agreed on explicit congestion notification (RFC 3168).
    pub ecn: bool,
    /// A packet with a congestion mark has arrived: the peer is told with every
    /// acknowledgment until it says that it has slowed down.
    pub ecn_echo: bool,
    /// The window was reduced: the next new data tells the peer so.
    pub cwr_pending: bool,
    /// The SYN of the peer brought a Fast Open cookie of this stack: the application reads
    /// and writes before the handshake is done.
    pub early: bool,
    /// The Fast Open cookie that the answer to the peer's SYN gives it.
    pub cookie_to_give: Option<tcp::Cookie>,
    /// What the SYN of this end does about Fast Open.
    pub fast_open: Option<fastopen::Client>,
    /// The SYN waits for the application to write the data that goes with it.
    pub syn_deferred: bool,
    /// When the last challenge acknowledgment was sent.
    pub challenged: Option<Instant>,
    /// When a segment last arrived.
    pub last_received: Instant,
    /// The type of service byte of the packet that arrived last.
    pub peer_tos: u8,
    pub counted: Counted,
}

/// The header of an IP packet and of a TCP segment without options, for the family of `addr`.
pub(crate) fn headers_len(addr: IpAddr) -> usize {
    tcp::HEADER_LEN
        + if addr.is_ipv4() {
            ipv4::HEADER_LEN
        } else {
            ipv6::HEADER_LEN
        }
}

/// The largest payload of a segment that fits a packet of `mtu` bytes.
pub(crate) fn mss_for(mtu: usize, addr: IpAddr) -> u32 {
    mtu.saturating_sub(headers_len(addr)).min(65_535) as u32
}

/// How far a window field has to be shifted to tell of a buffer of `buffer` bytes.
pub(crate) fn window_scale(buffer: u32) -> u8 {
    (0..=14u8)
        .find(|shift| 65_535u64 << shift >= u64::from(buffer))
        .unwrap_or(14)
}

/// The two ends of a connection as bytes to hash: the local one, then the remote one.
pub(crate) fn tuple_bytes(tuple: &Tuple) -> ([u8; 18], [u8; 18]) {
    let bytes = |addr: SocketAddr| {
        let mut out = [0u8; 18];
        match addr.ip() {
            IpAddr::V4(ip) => out[..4].copy_from_slice(&ip.octets()),
            IpAddr::V6(ip) => out[..16].copy_from_slice(&ip.octets()),
        }
        out[16..].copy_from_slice(&addr.port().to_be_bytes());
        out
    };
    (bytes(tuple.local), bytes(tuple.remote))
}

/// The sequence number a connection starts with: a clock that ticks every four microseconds
/// plus a number that only this stack can tell for these two ends (RFC 9293, section 3.4.1).
pub(crate) fn initial_sequence(keys: &Keys, tuple: &Tuple, now: Instant) -> u32 {
    let (local, remote) = tuple_bytes(tuple);
    ((now.as_micros() / 4) as u32).wrapping_add(keys.sequence.hash_parts(&[&local, &remote]) as u32)
}

/// What a connection adds to the clock of the stack for its timestamps.
pub(crate) fn timestamp_offset(keys: &Keys, tuple: &Tuple) -> u32 {
    let (local, remote) = tuple_bytes(tuple);
    keys.timestamp.hash_parts(&[&local, &remote]) as u32
}

/// The label of the flow of a connection (RFC 6437).
pub(crate) fn flow_label(keys: &Keys, tuple: &Tuple) -> u32 {
    let (local, remote) = tuple_bytes(tuple);
    keys.flow_label.hash_parts(&[&local, &remote]) as u32 & 0x000f_ffff
}

impl Tcb {
    /// A connection between the two ends of `tuple` that starts with the sequence number
    /// `iss`, in the state `state`, with a path MTU of `mtu`.
    pub fn new(
        tuple: Tuple,
        state: State,
        options: TcpOptions,
        iss: u32,
        mtu: usize,
        now: Instant,
    ) -> Tcb {
        let mss = mss_for(mtu, tuple.remote.ip())
            .min(options.max_segment.map_or(u32::MAX, u32::from))
            .max(MIN_MSS);
        let wscale = window_scale(options.receive_buffer.1);
        // The buffer starts out large enough for a window of two units of the window field,
        // with half of it taken as payload: once data has moved the window on by less than a
        // unit, the field still tells of one. A window that the field cannot tell is none.
        let buffer = u64::from(options.receive_buffer.0).max(4 << wscale);
        Tcb {
            tuple,
            state,
            rcv: Receiver::new(0, buffer, wscale, 2 * u64::from(mss)),
            snd: SendHalf {
                iss,
                una: 0,
                nxt: 0,
                wnd: 0,
                wl1: 0,
                wl2: 0,
                max_wnd: 0,
                wscale: 0,
                queue: SendQueue::new(1),
                fin: None,
                records: Records::default(),
                rtt: Rtt::new(),
                backoff: 0,
                retries: 0,
                stalled_since: None,
                cc: options.congestion.build(mss, u64::from(iss)),
                buffer: u64::from(options.send_buffer.0),
                mss,
                dupacks: 0,
                probes: 0,
                loss: Recovery::new(),
                rate: Rate::new(now),
                pipe_ack: PipeAck::default(),
                pace: Pace::new(now),
                window_limited: false,
                max_flight: 0,
                usage_end: 0,
                last_sent: None,
            },
            options,
            sack: false,
            ts: None,
            ts_offset: 0,
            ack: AckState {
                needed: false,
                quick: QUICK_ACKS,
                ato: DELAYED_ACK.0,
                last_data: None,
                sent: 0,
                pending: 0,
                duplicates: 0,
            },
            id: ConnId::NONE,
            shard: 0,
            in_table: false,
            timers: Timers::default(),
            wheel: SmallVec::new(),
            told: Told::new(),
            let_go: None,
            probe: None,
            keepalives: 0,
            unanswered: 0,
            path: None,
            pmtu: mtu,
            pmtu_learned: false,
            peer_mss: u32::MAX,
            search: None,
            soft_error: None,
            port: 0,
            flow: Arc::default(),
            flow_label: 0,
            read_waker: None,
            write_waker: None,
            error: None,
            owned: false,
            detached: false,
            listener: None,
            queued: false,
            peer_syn: None,
            ecn_request: false,
            ecn: false,
            ecn_echo: false,
            cwr_pending: false,
            early: false,
            cookie_to_give: None,
            fast_open: None,
            syn_deferred: false,
            challenged: None,
            last_received: now,
            peer_tos: 0,
            counted: Counted::default(),
        }
    }

    /// Works out the largest payload of a segment from what the path, the peer and the
    /// options of the connection allow (RFC 9293, section 3.7.1).
    pub fn update_mss(&mut self) {
        let own = mss_for(self.pmtu, self.tuple.remote.ip())
            .min(self.options.max_segment.map_or(u32::MAX, u32::from));
        let mss = own.min(self.peer_mss).max(MIN_MSS);
        // Every segment of a connection with timestamps carries twelve bytes of them.
        self.snd.mss = if self.ts.is_some() {
            mss.saturating_sub(12).max(MIN_MSS)
        } else {
            mss
        };
    }

    /// Takes what the stack remembers of the path to the peer, for a connection that is
    /// being set up: a path MTU below that of the interface, which the connection will
    /// test again once the memory of it has run out.
    pub fn recall_path(&mut self, inner: &Inner, now: Instant) {
        let remembered = inner.path_mtus.get(self.tuple.remote.ip(), now);
        if let Some(mtu) = remembered.filter(|mtu| *mtu < self.pmtu) {
            self.search = Some(Search::new(mtu, self.pmtu, now + pmtu::KEPT));
            self.pmtu = mtu;
            self.pmtu_learned = true;
            self.update_mss();
        }
    }

    /// The largest packet that is worth sending to the peer: what the interface takes, and
    /// no more than holds the largest segment the peer takes.
    pub fn mtu_ceiling(&self) -> usize {
        let interface = self.path.as_ref().map_or(self.pmtu, |(path, _)| path.mtu());
        interface.min((self.peer_mss as usize).saturating_add(headers_len(self.tuple.remote.ip())))
    }

    /// Follows the interface the connection leaves through to a new MTU.
    pub fn follow_interface(&mut self, mtu: usize) {
        self.pmtu = if self.pmtu_learned {
            self.pmtu.min(mtu)
        } else {
            mtu
        };
        self.pmtu_learned &= self.pmtu < mtu;
        if let Some(search) = &mut self.search {
            search.high = mtu;
            search.low = search.low.min(self.pmtu);
            search.probe = None;
        }
        self.update_mss();
    }

    /// The sequence number of an offset in this end's stream.
    pub fn seq(&self, offset: u64) -> u32 {
        narrow(self.snd.iss, offset)
    }

    /// The acknowledgment number: the sequence number of the next offset expected from the
    /// peer.
    pub fn ack_number(&self) -> u32 {
        narrow(self.rcv.irs, self.rcv.nxt)
    }

    /// The timestamp of this end at `now`.
    pub fn timestamp(&self, now: Instant) -> u32 {
        (now.as_millis() as u32).wrapping_add(self.ts_offset)
    }

    /// Ends the connection with `error`: nothing more is sent or taken, and whoever waits on
    /// it is told.
    pub fn fail(&mut self, context: &mut Context<'_>, error: Error) {
        if self.state == State::Closed {
            return;
        }
        self.error.get_or_insert(error);
        self.state = State::Closed;
        self.ack.needed = false;
        self.probe = None;
        self.rcv.clear(&context.inner.memory);
        self.wake_reader(&mut context.wakers);
        self.wake_writer(&mut context.wakers);
    }

    /// Gives up what a connection needs only while segments are handed to it: what it has
    /// not sent, its timers, its place among those that wait for their handshake.
    pub fn retire(&mut self, context: &mut Context<'_>) {
        self.snd.queue.clear(&context.inner.memory);
        self.snd.records.clear();
        self.timers = Timers::default();
        self.probe = None;
        if let Some(listener) = self.listener.take() {
            if self.queued {
                listener.left(self.shard, self.id);
            } else {
                listener.gone();
            }
        }
        self.wake_reader(&mut context.wakers);
        self.wake_writer(&mut context.wakers);
    }

    /// How long the connection waits for an acknowledgment of what is outstanding before it
    /// sends it again.
    pub fn retransmit_after(&self) -> Duration {
        let timeout = self.snd.rtt.backed_off(self.snd.backoff);
        if self.state == State::SynSent {
            timeout.min(SYN_INTERVAL)
        } else {
            timeout
        }
    }

    /// How many bytes are on their way: what was sent, less what the peer has reported or
    /// its duplicate acknowledgments stand for, less what counts as lost, plus what was sent
    /// again (RFC 9937, section 6.2).
    pub fn in_flight(&self) -> u64 {
        let records = &self.snd.records;
        (self.snd.nxt - self.snd.una + records.retransmitted)
            .saturating_sub(records.sacked + records.lost + self.snd.loss.reno_sacked)
    }

    /// How many bytes are sent and not acknowledged, and how many of them the peer has
    /// reported as received or its duplicate acknowledgments stand for.
    pub fn flight(&self) -> (u64, u64) {
        let outstanding = self.snd.nxt - self.snd.una;
        (
            outstanding,
            (self.snd.records.sacked + self.snd.loss.reno_sacked).min(outstanding),
        )
    }

    /// Whether the connection has used its window lately. In slow start the window is
    /// taken to be in use until it is twice what was outstanding, so that it can double.
    pub fn window_limited(&self) -> bool {
        let window = self.snd.cc.window();
        self.snd.window_limited
            || (window < self.snd.cc.slow_start_threshold()
                && u64::from(window) < 2 * self.snd.max_flight)
    }

    /// What the congestion control is told about the connection. `flight` is what was sent
    /// and not acknowledged before the event that is being handled, and `sacked` how much of
    /// it the peer had reported as received.
    pub fn view(&self, (flight, sacked): (u64, u64)) -> congestion::Sender {
        let clamp = |value: u64| value.min(u64::from(u32::MAX)) as u32;
        congestion::Sender {
            mss: self.snd.mss,
            in_flight: clamp(self.in_flight()),
            flight: clamp(flight.max(self.snd.pipe_ack.get())),
            sacked: clamp(sacked),
            smoothed_rtt: self.snd.rtt.smoothed(),
            min_rtt: self.snd.rtt.min(),
            delivered: self.snd.rate.delivered,
            lost: self.snd.rate.lost,
            window_limited: self.window_limited(),
            app_limited: self.snd.rate.app_limited != 0,
            paced: self.options.pacing,
        }
    }

    /// How fast the connection sends, in bytes a second, if it paces what it sends.
    pub fn pacing_rate(&self) -> Option<u64> {
        if self.options.pacing {
            self.send_rate()
        } else {
            None
        }
    }

    /// The rate the connection sends at, in bytes a second, once it can tell: what the
    /// congestion control asks for, or else the window in a round trip, twice over in slow
    /// start and a fifth more after.
    pub fn send_rate(&self) -> Option<u64> {
        if let Some(rate) = self.snd.cc.pacing_rate() {
            return Some(rate.max(1));
        }
        let srtt = self.snd.rtt.smoothed()?.as_nanos().max(1);
        let window = self.snd.cc.window();
        let percent: u128 = if window < self.snd.cc.slow_start_threshold() {
            200
        } else {
            120
        };
        Some(
            (u128::from(window) * percent * 10_000_000 / srtt).clamp(1, u128::from(u64::MAX))
                as u64,
        )
    }

    /// Whether the records of what was sent cover exactly what is outstanding, and no more
    /// counts as reported or lost than is outstanding.
    pub fn consistent(&self) -> bool {
        let (una, nxt) = (self.snd.una, self.snd.nxt);
        let records = &self.snd.records;
        let covered = match (records.first(), records.last()) {
            (Some(first), Some(last)) => first.start == una && last.end == nxt,
            _ => una == nxt,
        };
        covered
            && una <= nxt
            && records.sacked + records.lost + self.snd.loss.reno_sacked <= nxt - una
            && records.retransmitted <= nxt - una
    }

    /// How many records of what was sent the connection keeps before it joins neighbours.
    pub fn record_limit(&self) -> usize {
        (self.snd.queue.len() / 48).max(64) as usize
    }

    /// The offset behind the last thing this end has to send: its data, and its FIN if the
    /// application has finished.
    pub fn send_end(&self) -> u64 {
        self.snd.fin.map_or(self.snd.queue.end(), |fin| fin + 1)
    }

    /// Whether the peer has acknowledged this end's FIN.
    pub fn fin_acked(&self) -> bool {
        self.snd.fin.is_some_and(|fin| self.snd.una > fin)
    }

    /// Whether the peer has finished sending and everything it sent has arrived.
    pub fn peer_finished(&self) -> bool {
        self.rcv.fin.is_some_and(|fin| self.rcv.nxt > fin)
    }

    /// Whether the handshake is done.
    pub fn is_synchronized(&self) -> bool {
        !matches!(
            self.state,
            State::Pending | State::SynSent | State::SynReceived | State::Closed
        )
    }

    /// Whether the application may still write.
    pub fn can_send(&self) -> bool {
        (matches!(self.state, State::Established | State::CloseWait) || self.opens_fast())
            && self.snd.fin.is_none()
    }

    /// Whether the connection agrees to explicit congestion notification when a peer asks
    /// for it, and may ask for it itself.
    pub fn takes_ecn(&self) -> bool {
        self.options.ecn != super::Ecn::Off && self.snd.cc.answers_marks()
    }

    /// Whether the connection takes the application's data before its handshake is done:
    /// one whose peer brought a Fast Open cookie, or one that brings the peer's.
    pub fn opens_fast(&self) -> bool {
        match self.state {
            State::SynReceived => self.early,
            State::SynSent => matches!(self.fast_open, Some(fastopen::Client::Cookie { .. })),
            _ => false,
        }
    }

    /// How many bytes of the send buffer are free.
    pub fn send_room(&self) -> u64 {
        self.snd.buffer.saturating_sub(self.snd.queue.charged())
    }

    /// Who is to be woken when there is something to read, if anyone waits.
    pub fn wake_reader(&mut self, wakers: &mut Vec<Waker>) {
        wakers.extend(self.read_waker.take());
    }

    /// Who is to be woken when there is room to write, if anyone waits.
    pub fn wake_writer(&mut self, wakers: &mut Vec<Waker>) {
        wakers.extend(self.write_waker.take());
    }

    /// What the connection knows about itself.
    pub fn info(&self) -> Info {
        let clamp = |value: u64| value.min(u64::from(u32::MAX)) as u32;
        Info {
            state: self.state,
            smoothed_rtt: self.snd.rtt.smoothed(),
            rtt_variation: self.snd.rtt.variation(),
            min_rtt: self.snd.rtt.min(),
            rto: self.snd.rtt.backed_off(self.snd.backoff),
            congestion_window: self.snd.cc.window(),
            slow_start_threshold: self.snd.cc.slow_start_threshold(),
            in_flight: clamp(self.in_flight()),
            peer_window: clamp(self.snd.wnd),
            window: clamp(
                self.rcv.edge.saturating_sub(self.rcv.nxt) >> self.rcv.wscale << self.rcv.wscale,
            ),
            mss: self.snd.mss,
            path_mtu: self.pmtu as u32,
            bytes_sent: self.counted.bytes_sent,
            bytes_acked: self.counted.bytes_acked,
            bytes_received: self.counted.bytes_received,
            bytes_retransmitted: self.counted.bytes_retransmitted,
            bytes_lost: self.counted.bytes_lost,
            timeouts: self.counted.timeouts,
            recoveries: self.counted.recoveries,
            spurious_recoveries: self.counted.spurious,
            duplicates_reported: self.counted.duplicates_reported,
            reordering: clamp(self.snd.loss.reordering),
            delivery_rate: self.snd.rate.latest,
            pacing_rate: self.pacing_rate(),
            congestion: self.snd.cc.name(),
            send_queued: clamp(self.snd.queue.len()),
            receive_queued: clamp(self.rcv.queued),
            send_buffer: clamp(self.snd.buffer),
            receive_buffer: clamp(self.rcv.buffer),
            peer_tos: self.peer_tos,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_scale_covers_the_buffer() {
        assert_eq!(window_scale(65_535), 0);
        assert_eq!(window_scale(65_536), 1);
        assert_eq!(window_scale(6 << 20), 7);
        assert_eq!(window_scale(u32::MAX), 14);
    }

    #[test]
    fn the_mss_is_what_the_headers_leave() {
        assert_eq!(mss_for(1500, "10.0.0.1".parse().unwrap()), 1460);
        assert_eq!(mss_for(1500, "fd00::1".parse().unwrap()), 1440);
        assert_eq!(mss_for(30, "10.0.0.1".parse().unwrap()), 0);
    }

    #[test]
    fn two_connections_start_at_numbers_of_their_own() {
        let keys = Keys::new([4; 32]);
        let tuple = |port: u16| Tuple {
            local: "10.0.0.1:80".parse().unwrap(),
            remote: SocketAddr::new("10.0.0.2".parse().unwrap(), port),
        };
        let now = Instant::from_secs(5);
        assert_ne!(
            initial_sequence(&keys, &tuple(1000), now),
            initial_sequence(&keys, &tuple(1001), now)
        );
        // The clock moves the number on by one every four microseconds.
        let later = now + Duration::from_micros(400);
        assert_eq!(
            initial_sequence(&keys, &tuple(1000), later).wrapping_sub(initial_sequence(
                &keys,
                &tuple(1000),
                now
            )),
            100
        );
        assert_ne!(
            timestamp_offset(&keys, &tuple(1000)),
            timestamp_offset(&keys, &tuple(1001))
        );
        assert!(flow_label(&keys, &tuple(1000)) <= 0x000f_ffff);
        assert_ne!(
            initial_sequence(&Keys::new([5; 32]), &tuple(1000), now),
            initial_sequence(&keys, &tuple(1000), now)
        );
    }
}
