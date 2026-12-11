//! TCP, UDP and ICMP over IPv4 and IPv6 in user space: IP packets on one side, connections and
//! datagrams on the other.

#![forbid(unsafe_code)]

pub mod address;
pub mod buffer;
pub mod capture;
#[cfg(feature = "tokio")]
pub mod drive;
pub mod error;
pub mod ip;
mod link;
#[cfg(feature = "pcap")]
pub mod pcap;
pub mod port;
pub mod random;
pub mod socket;
pub mod stack;
pub mod stats;
mod sync;
pub mod tcp;
pub mod time;
pub mod udp;
pub mod wire;
#[cfg(feature = "xtun")]
pub mod xtun;

pub use address::Prefix;
pub use capture::{Capture, Captured, Direction};
#[cfg(feature = "tokio")]
pub use drive::{drive, output};
pub use error::{Error, Result};
pub use ip::hook::{Hook, Verdict};
pub use link::address::AddressStatus;
pub use link::router::RouterAdvertisements;
pub use port::{Data, Outgoing, Outlet, Port, Received, Transmit};
pub use socket::icmp::{Answer, IcmpSocket, Ping, Pings, Reply};
#[cfg(feature = "tokio")]
pub use socket::io::{ReadHalf, WriteHalf};
pub use socket::raw::{RawPacket, RawSocket};
pub use socket::tcp::{Connect, Incoming, Reject, TcpListener, TcpStream, Unreachable};
pub use socket::udp::UdpSocket;
pub use stack::{Builder, Clock, Connection, Interface, InterfaceBuilder, Offload, Route, Stack};
pub use stats::{DropReason, IcmpCounts, IpCounts, Stats, TcpCounts, Traffic, UdpCounts};
pub use tcp::{Handshake, ListenOptions, Local, TcpOptions};
pub use time::Instant;
pub use udp::{Datagram, UdpOptions};
