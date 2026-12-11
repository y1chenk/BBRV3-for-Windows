//! Counters: what the stack received, sent and dropped, and why.

use crate::sync::atomic::{AtomicU64, Ordering};

macro_rules! reasons {
    ($($(#[$doc:meta])* $name:ident,)*) => {
        /// Why a packet was dropped. Every place that drops a packet names one of these, and
        /// each has a counter in [`Stats`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum DropReason {
            $($(#[$doc])* $name,)*
        }

        impl DropReason {
            /// Every reason there is.
            pub const ALL: &'static [DropReason] = &[$(DropReason::$name,)*];
        }
    };
}

reasons! {
    /// The frame is shorter than its link header, or the header is wrong.
    LinkHeader,
    /// The frame carries something other than IPv4, IPv6 or ARP.
    LinkProtocol,
    /// The frame is for another hardware address.
    LinkAddress,
    /// The IP header is cut short or has a field that cannot be.
    IpHeader,
    /// The checksum of the IPv4 header is wrong.
    IpChecksum,
    /// The source address is one that packets cannot come from.
    IpSource,
    /// The packet carries a source route.
    SourceRoute,
    /// The extension headers of an IPv6 packet are wrong or ask for something the stack does
    /// not do.
    ExtensionHeader,
    /// The packet is for another host and the interface does not forward.
    NotLocal,
    /// Nothing takes the protocol of the packet.
    Protocol,
    /// The transport header is cut short or has a field that cannot be.
    TransportHeader,
    /// The checksum of the transport header is wrong.
    TransportChecksum,
    /// No socket takes the packet.
    NoSocket,
    /// No route leads to the destination.
    NoRoute,
    /// The packet ran out of hops.
    HopLimit,
    /// The packet is larger than the link takes and may not be fragmented.
    TooBig,
    /// The output queue of the port is full.
    QueueFull,
    /// The memory limit of the stack is reached.
    MemoryLimit,
    /// The receive buffer of the connection or socket is full.
    ReceiveBuffer,
    /// A hook dropped the packet.
    Filtered,
    /// The ICMP message is one the stack does not act on.
    IcmpIgnored,
    /// The ICMP error is about nothing the stack sent.
    IcmpUnmatched,
    /// Errors are sent no faster than the limit allows.
    IcmpRateLimit,
    /// The fragments of the packet overlap, exceed the largest packet, or did not all arrive
    /// in time.
    Reassembly,
    /// The neighbor did not answer, or too many packets wait for it.
    Neighbor,
    /// The segment belongs to no connection.
    NoConnection,
    /// Everything the segment takes of the sequence space, its data or its FIN, has arrived
    /// before: its peer sent it again.
    Duplicate,
    /// The segment lies outside what the connection takes: behind its window, before it without
    /// data or a FIN, or older than its timestamps allow.
    OutOfWindow,
    /// The segment does not fit the state of the connection.
    State,
    /// The stack has as many connections as it may have.
    ConnectionLimit,
    /// As many connections wait for their handshake or for the application as may wait.
    Backlog,
    /// The interface the packet came in on, or was to leave through, was removed.
    InterfaceRemoved,
}

/// The counters of the traffic of an interface or of the whole stack.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    rx_packets: AtomicU64,
    rx_bytes: AtomicU64,
    tx_packets: AtomicU64,
    tx_bytes: AtomicU64,
}

/// What an interface or the whole stack has received and sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    /// Packets received.
    pub rx_packets: u64,
    /// Bytes received.
    pub rx_bytes: u64,
    /// Packets handed to devices.
    pub tx_packets: u64,
    /// Bytes handed to devices.
    pub tx_bytes: u64,
}

/// What TCP has counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpCounts {
    /// Packets with a TCP segment that arrived for the stack.
    pub packets_received: u64,
    /// Segments handed to connections: packets of one connection that followed one another
    /// in a batch count once.
    pub segments_received: u64,
    /// Segments sent, each as often as it was sent.
    pub segments_sent: u64,
    /// Of those, the ones with data that had been sent before.
    pub segments_sent_again: u64,
    /// SYNs that were answered with a cookie, as their listener had no room to remember
    /// them.
    pub cookies_sent: u64,
    /// Connections that came of a cookie.
    pub cookies_accepted: u64,
    /// Connections the stack opened.
    pub connections_opened: u64,
    /// Connections that peers opened and listeners took.
    pub connections_accepted: u64,
    /// Segments with a reset that the stack sent.
    pub resets_sent: u64,
    /// Connections that a reset of the peer ended.
    pub resets_received: u64,
    /// Retransmission timers that ran out.
    pub timeouts: u64,
}

/// The counters of TCP.
#[derive(Debug, Default)]
pub(crate) struct TcpCounters {
    pub packets_received: AtomicU64,
    pub segments_received: AtomicU64,
    pub segments_sent: AtomicU64,
    pub segments_sent_again: AtomicU64,
    pub cookies_sent: AtomicU64,
    pub cookies_accepted: AtomicU64,
    pub connections_opened: AtomicU64,
    pub connections_accepted: AtomicU64,
    pub resets_sent: AtomicU64,
    pub resets_received: AtomicU64,
    pub timeouts: AtomicU64,
}

/// What the IP layer has counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IpCounts {
    /// Packets that arrived with an IP header that is right.
    pub received: u64,
    /// Of those, the ones that were for the stack and went to what takes their protocol; a
    /// packet that arrived in fragments counts once.
    pub delivered: u64,
    /// Packets passed on for other hosts; one that left in fragments counts for each.
    pub forwarded: u64,
    /// Packets the stack itself sent.
    pub sent: u64,
    /// Fragments that arrived for the stack.
    pub fragments_received: u64,
    /// Packets that were put together from fragments.
    pub reassembled: u64,
    /// Fragments the stack cut its own packets into.
    pub fragments_sent: u64,
}

/// The counters of the IP layer.
#[derive(Debug, Default)]
pub(crate) struct IpCounters {
    pub received: AtomicU64,
    pub delivered: AtomicU64,
    pub forwarded: AtomicU64,
    pub sent: AtomicU64,
    pub fragments_received: AtomicU64,
    pub reassembled: AtomicU64,
    pub fragments_sent: AtomicU64,
}

/// What ICMP has counted, over IPv4 and IPv6 together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IcmpCounts {
    /// Messages that arrived for the stack with a checksum that is right.
    pub received: u64,
    /// Echo requests the stack answered itself.
    pub echoes_answered: u64,
    /// Errors that arrived about packets of the stack and reached who had sent them.
    pub errors_received: u64,
    /// Errors the stack sent about packets it could not deliver or pass on.
    pub errors_sent: u64,
}

/// The counters of ICMP.
#[derive(Debug, Default)]
pub(crate) struct IcmpCounters {
    pub received: AtomicU64,
    pub echoes_answered: AtomicU64,
    pub errors_received: AtomicU64,
    pub errors_sent: AtomicU64,
}

/// What UDP has counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpCounts {
    /// Datagrams that reached the queue of a socket; a segment of several counts once.
    pub received: u64,
    /// Datagrams that sockets sent; a segment of several that the device cuts counts once.
    pub sent: u64,
}

/// The counters of UDP.
#[derive(Debug, Default)]
pub(crate) struct UdpCounters {
    pub received: AtomicU64,
    pub sent: AtomicU64,
}

/// The counters of a stack.
#[derive(Debug)]
pub struct Stats {
    drops: Vec<AtomicU64>,
    pub(crate) total: Counters,
    pub(crate) ip: IpCounters,
    pub(crate) icmp: IcmpCounters,
    pub(crate) udp: UdpCounters,
    pub(crate) tcp: TcpCounters,
}

impl Default for Stats {
    fn default() -> Stats {
        Stats {
            drops: DropReason::ALL.iter().map(|_| AtomicU64::new(0)).collect(),
            total: Counters::default(),
            ip: IpCounters::default(),
            icmp: IcmpCounters::default(),
            udp: UdpCounters::default(),
            tcp: TcpCounters::default(),
        }
    }
}

impl Stats {
    /// Counts a packet dropped for `reason`.
    pub(crate) fn drop(&self, reason: DropReason) {
        self.drops[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// How many packets were dropped for `reason`.
    pub fn dropped(&self, reason: DropReason) -> u64 {
        self.drops[reason as usize].load(Ordering::Relaxed)
    }

    /// How many packets were dropped for any reason.
    pub fn dropped_total(&self) -> u64 {
        self.drops
            .iter()
            .map(|count| count.load(Ordering::Relaxed))
            .sum()
    }

    /// The reasons packets were dropped for, each with its count.
    pub fn drops(&self) -> impl Iterator<Item = (DropReason, u64)> + '_ {
        DropReason::ALL
            .iter()
            .map(|reason| (*reason, self.dropped(*reason)))
            .filter(|(_, count)| *count > 0)
    }

    /// What all interfaces together have received and sent.
    pub fn traffic(&self) -> Traffic {
        self.total.get()
    }

    /// What the IP layer has counted.
    pub fn ip(&self) -> IpCounts {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        IpCounts {
            received: read(&self.ip.received),
            delivered: read(&self.ip.delivered),
            forwarded: read(&self.ip.forwarded),
            sent: read(&self.ip.sent),
            fragments_received: read(&self.ip.fragments_received),
            reassembled: read(&self.ip.reassembled),
            fragments_sent: read(&self.ip.fragments_sent),
        }
    }

    /// What ICMP has counted.
    pub fn icmp(&self) -> IcmpCounts {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        IcmpCounts {
            received: read(&self.icmp.received),
            echoes_answered: read(&self.icmp.echoes_answered),
            errors_received: read(&self.icmp.errors_received),
            errors_sent: read(&self.icmp.errors_sent),
        }
    }

    /// What UDP has counted.
    pub fn udp(&self) -> UdpCounts {
        UdpCounts {
            received: self.udp.received.load(Ordering::Relaxed),
            sent: self.udp.sent.load(Ordering::Relaxed),
        }
    }

    /// What TCP has counted.
    pub fn tcp(&self) -> TcpCounts {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        TcpCounts {
            packets_received: read(&self.tcp.packets_received),
            segments_received: read(&self.tcp.segments_received),
            segments_sent: read(&self.tcp.segments_sent),
            segments_sent_again: read(&self.tcp.segments_sent_again),
            cookies_sent: read(&self.tcp.cookies_sent),
            cookies_accepted: read(&self.tcp.cookies_accepted),
            connections_opened: read(&self.tcp.connections_opened),
            connections_accepted: read(&self.tcp.connections_accepted),
            resets_sent: read(&self.tcp.resets_sent),
            resets_received: read(&self.tcp.resets_received),
            timeouts: read(&self.tcp.timeouts),
        }
    }
}

impl Counters {
    pub(crate) fn get(&self) -> Traffic {
        Traffic {
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn received(&self, bytes: usize) {
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
        self.rx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(crate) fn sent(&self, bytes: usize) {
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
        self.tx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_reason_has_a_counter_of_its_own() {
        let stats = Stats::default();
        for (index, reason) in DropReason::ALL.iter().enumerate() {
            assert_eq!(*reason as usize, index);
            for _ in 0..=index {
                stats.drop(*reason);
            }
        }
        for (index, reason) in DropReason::ALL.iter().enumerate() {
            assert_eq!(stats.dropped(*reason), index as u64 + 1);
        }
        let all = DropReason::ALL.len() as u64;
        assert_eq!(stats.dropped_total(), all * (all + 1) / 2);
        assert_eq!(stats.drops().count(), DropReason::ALL.len());
    }
}
