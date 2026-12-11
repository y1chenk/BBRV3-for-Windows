//! TCP (RFC 9293 and the documents that extend it).

pub mod congestion;
pub(crate) mod conn;
pub(crate) mod cookie;
pub(crate) mod demux;
pub(crate) mod fastopen;
pub(crate) mod input;
pub(crate) mod listen;
pub(crate) mod output;
pub(crate) mod pmtu;
pub(crate) mod ports;
pub mod probe;
pub(crate) mod rate;
pub(crate) mod recovery;
pub(crate) mod recv;
pub(crate) mod rtt;
pub(crate) mod send;
pub(crate) mod seq;
pub(crate) mod shard;
pub(crate) mod wheel;

use std::net::SocketAddr;
use std::time::Duration;

pub use congestion::{Algorithm, Congestion, CongestionEvent, Lost, RateSample, Sender};
pub use listen::{Handshake, ListenOptions, Local};

/// The two ends of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Tuple {
    /// The end in this stack.
    pub local: SocketAddr,
    /// The end at the peer.
    pub remote: SocketAddr,
}

/// The state of a connection (RFC 9293, section 3.3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// A SYN has arrived and the application has not decided what to answer.
    Pending,
    /// A SYN was sent and nothing has come back.
    SynSent,
    /// A SYN has arrived and was answered; the answer is not acknowledged.
    SynReceived,
    /// Both directions are open.
    Established,
    /// This end has finished sending; its FIN is not acknowledged.
    FinWait1,
    /// This end has finished sending and its FIN is acknowledged; the peer still sends.
    FinWait2,
    /// The peer has finished sending; this end still sends.
    CloseWait,
    /// Both ends have finished sending; this end's FIN is not acknowledged.
    Closing,
    /// The peer finished first and this end's FIN is not acknowledged.
    LastAck,
    /// Both directions are closed; the connection lingers to answer late segments.
    TimeWait,
    /// The connection is gone.
    Closed,
}

/// Keeps a connection that sends nothing alive, and finds out when its peer is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keepalive {
    /// How long the connection is idle before the first probe.
    pub idle: Duration,
    /// How long after a probe without answer the next one follows.
    pub interval: Duration,
    /// How many probes without answer end the connection.
    pub probes: u32,
}

impl Default for Keepalive {
    fn default() -> Keepalive {
        Keepalive {
            idle: Duration::from_secs(7200),
            interval: Duration::from_secs(75),
            probes: 9,
        }
    }
}

/// What a connection does about explicit congestion notification (RFC 3168).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Ecn {
    /// Nothing: it neither asks for it nor agrees to it.
    Off,
    /// It agrees when the peer that opens the connection asks for it.
    #[default]
    Passive,
    /// It asks for it when it opens the connection, and agrees when the peer asks.
    On,
}

/// The options of a connection.
#[derive(Clone, Debug)]
pub struct TcpOptions {
    /// Sends small pieces of data at once, without waiting for what is outstanding to be
    /// acknowledged.
    pub nodelay: bool,
    /// Holds back anything less than a full segment until the option is cleared.
    pub cork: bool,
    /// Acknowledges every segment at once.
    pub quick_ack: bool,
    /// Probes a connection that has been idle; none unless set.
    pub keepalive: Option<Keepalive>,
    /// How long data may stay unacknowledged before the connection is given up; unless set,
    /// the number of retransmissions decides.
    pub user_timeout: Option<Duration>,
    /// How long a closed connection goes on sending what is left before it is reset; unless
    /// set, as long as it takes.
    pub linger: Option<Duration>,
    /// The smallest and the largest size of the send buffer.
    pub send_buffer: (u32, u32),
    /// The smallest and the largest size of the receive buffer.
    pub receive_buffer: (u32, u32),
    /// The congestion control algorithm.
    pub congestion: Algorithm,
    /// Spreads what is sent over time, at the rate the congestion control asks for or the
    /// one that follows from its window and the round-trip time.
    pub pacing: bool,
    /// TCP Fast Open (RFC 7413). On the connections of a listener: a SYN that brings a
    /// cookie the stack gave its sender before is taken with its data, and the application
    /// gets the connection and the data before the handshake is done. On a connection the
    /// stack opens: the SYN asks the server for a cookie, and once the stack has one for a
    /// server, the SYN waits for the first data the application writes and carries it.
    pub fast_open: bool,
    /// Explicit congestion notification: routers that are congested mark packets where
    /// they would drop them, and the connection slows down without losing data. A
    /// congestion control that does not answer marks keeps the connection from using it.
    pub ecn: Ecn,
    /// The largest payload of a segment that is sent, when smaller than what the path allows.
    pub max_segment: Option<u16>,
    /// The type of service byte of the packets of the connection.
    pub tos: u8,
    /// The hop limit of the packets of the connection. Unless set, 64, or over IPv6 what the
    /// routers on the link advertise.
    pub hop_limit: Option<u8>,
}

impl Default for TcpOptions {
    fn default() -> TcpOptions {
        TcpOptions {
            nodelay: false,
            cork: false,
            quick_ack: false,
            keepalive: None,
            user_timeout: None,
            linger: None,
            send_buffer: (16 << 10, 4 << 20),
            receive_buffer: (128 << 10, 6 << 20),
            congestion: Algorithm::default(),
            pacing: true,
            fast_open: false,
            ecn: Ecn::default(),
            max_segment: None,
            tos: 0,
            hop_limit: None,
        }
    }
}

/// What a connection knows about itself.
#[derive(Clone, Debug)]
pub struct Info {
    /// The state.
    pub state: State,
    /// The smoothed round-trip time, once one was measured.
    pub smoothed_rtt: Option<Duration>,
    /// The smoothed deviation of the round-trip time.
    pub rtt_variation: Duration,
    /// The smallest round-trip time of the last minutes.
    pub min_rtt: Option<Duration>,
    /// The retransmission timeout.
    pub rto: Duration,
    /// The congestion window, in bytes.
    pub congestion_window: u32,
    /// The slow start threshold, in bytes.
    pub slow_start_threshold: u32,
    /// How many bytes are on their way to the peer.
    pub in_flight: u32,
    /// The window the peer has advertised, in bytes.
    pub peer_window: u32,
    /// The window this end has advertised, in bytes.
    pub window: u32,
    /// The largest payload of a segment that is sent.
    pub mss: u32,
    /// The largest packet the path takes.
    pub path_mtu: u32,
    /// How many bytes of data were sent, retransmissions not counted.
    pub bytes_sent: u64,
    /// How many bytes of data the peer has acknowledged.
    pub bytes_acked: u64,
    /// How many bytes of data were received in order.
    pub bytes_received: u64,
    /// How many bytes were sent again.
    pub bytes_retransmitted: u64,
    /// How many bytes came to count as lost.
    pub bytes_lost: u64,
    /// How often the retransmission timer ran out.
    pub timeouts: u32,
    /// How often the connection began to repair a loss while data flowed.
    pub recoveries: u32,
    /// How often a reduction of the congestion window was taken back, as what had counted
    /// as lost turned out to have arrived.
    pub spurious_recoveries: u32,
    /// How often the peer reported data that arrived twice.
    pub duplicates_reported: u32,
    /// The farthest that data has arrived behind data sent after it, in bytes.
    pub reordering: u32,
    /// The rate at which the peer received data of late, in bytes a second.
    pub delivery_rate: Option<u64>,
    /// The rate the connection sends at, in bytes a second, if it paces what it sends.
    pub pacing_rate: Option<u64>,
    /// The name of the congestion control algorithm.
    pub congestion: &'static str,
    /// How many bytes wait in the send buffer.
    pub send_queued: u32,
    /// How many bytes wait for the application.
    pub receive_queued: u32,
    /// The size of the send buffer.
    pub send_buffer: u32,
    /// The size of the receive buffer.
    pub receive_buffer: u32,
    /// The type of service byte of the packet that arrived last: its service class in the
    /// upper six bits, ECN in the lower two.
    pub peer_tos: u8,
}
