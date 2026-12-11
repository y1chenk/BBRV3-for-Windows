//! Passive RTT admission for connections whose original handshake must stay intact.
use super::{IDLE_LIMIT, NATIVE_RETRY};
use bbr3_edge_relay::telemetry::server::{FlowDomain, FlowKey, ScopedFlowKey};
use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};

type ScopedPeer = (FlowDomain, IpAddr, IpAddr);

#[derive(Clone, Copy)]
pub(super) struct TcpEvent {
    pub domain: FlowDomain,
    pub endpoints: FlowKey,
    pub seq: u32,
    pub ack_num: u32,
    flags: u8,
}

impl TcpEvent {
    pub(super) fn from_segment(
        seg: &bbr3_edge_relay::interceptor::windivert_io::Segment<'_>,
    ) -> Self {
        Self {
            domain: FlowDomain::default(),
            endpoints: (seg.src, seg.dst),
            seq: seg.tcp.sequence_number(),
            ack_num: seg.tcp.acknowledgment_number(),
            flags: seg.tcp.slice().get(13).copied().unwrap_or_default(),
        }
    }

    pub(super) const fn syn(self) -> bool {
        self.flags & 2 != 0
    }
    pub(super) const fn ack(self) -> bool {
        self.flags & 16 != 0
    }
    pub(super) const fn fin(self) -> bool {
        self.flags & 1 != 0
    }
    pub(super) const fn rst(self) -> bool {
        self.flags & 4 != 0
    }

    fn key(self) -> ScopedFlowKey {
        let (a, b) = self.endpoints;
        (self.domain, (a.min(b), a.max(b)))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CloseState {
    Open,
    ClientFin,
    ServerFin,
    Terminal,
}

struct Observation {
    endpoints: FlowKey,
    seq: u32,
    syn_at: Instant,
    synack: Option<(u32, Instant)>,
    measured: bool,
    close: CloseState,
    expires: Instant,
}

pub(super) struct PassiveGate {
    flows: HashMap<ScopedFlowKey, Observation>,
    samples: HashMap<ScopedPeer, (Duration, Instant)>,
    capacity: usize,
    overflow_until: Option<Instant>,
}

impl PassiveGate {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            flows: HashMap::new(),
            samples: HashMap::new(),
            capacity,
            overflow_until: None,
        }
    }

    pub(super) fn eligible(
        &self,
        event: TcpEvent,
        threshold_ms: u32,
        direct: bool,
        now: Instant,
    ) -> bool {
        if self.overflow_until.is_some_and(|until| until > now) {
            return false;
        }
        direct
            || threshold_ms == 0
            || self
                .samples
                .get(&(event.domain, event.endpoints.0.ip(), event.endpoints.1.ip()))
                .is_some_and(|(rtt, expires)| {
                    *expires > now && *rtt > Duration::from_millis(u64::from(threshold_ms))
                })
    }

    pub(super) fn bypass(&mut self, event: TcpEvent, now: Instant) {
        if self.flows.len() >= self.capacity {
            self.overflow_until = Some(now + IDLE_LIMIT);
            return;
        }
        self.flows.insert(
            event.key(),
            Observation {
                endpoints: event.endpoints,
                seq: event.seq,
                syn_at: now,
                synack: None,
                measured: false,
                close: CloseState::Open,
                expires: now + IDLE_LIMIT,
            },
        );
    }

    /// Observe both directions without restarting a bypassed TCP connection.
    pub(super) fn observe(&mut self, event: TcpEvent, now: Instant, local_inbound: bool) -> bool {
        let key = event.key();
        let Some(flow) = self.flows.get_mut(&key) else {
            return false;
        };
        if flow.expires <= now
            || (flow.close == CloseState::Terminal
                && event.syn()
                && !event.ack()
                && event.seq != flow.seq)
        {
            self.flows.remove(&key);
            return false;
        }
        let client = event.endpoints == flow.endpoints;
        let mut sample = None;
        if !flow.measured {
            if (!local_inbound && client && event.syn() && !event.ack())
                || (local_inbound && !client && event.syn() && event.ack() && flow.synack.is_some())
            {
                // Retransmissions make the RTT ambiguous; do not publish a sample.
                flow.measured = true;
            } else if !client
                && event.syn()
                && event.ack()
                && event.ack_num == flow.seq.wrapping_add(1)
                && flow.synack.is_none()
            {
                flow.synack = Some((event.seq, now));
                if !local_inbound {
                    sample = Some(now.saturating_duration_since(flow.syn_at));
                }
            } else if local_inbound
                && client
                && event.ack()
                && !event.syn()
                && let Some((seq, at)) = flow.synack
                && event.ack_num == seq.wrapping_add(1)
            {
                sample = Some(now.saturating_duration_since(at));
            }
        }
        if let Some(rtt) = sample {
            flow.measured = true;
            let peer = (event.domain, flow.endpoints.0.ip(), flow.endpoints.1.ip());
            if self.samples.len() < self.capacity || self.samples.contains_key(&peer) {
                self.samples.insert(peer, (rtt, now + IDLE_LIMIT));
            }
        }
        if event.rst() {
            flow.close = CloseState::Terminal;
        } else if event.fin() {
            flow.close = match (flow.close, client) {
                (CloseState::Open, true) => CloseState::ClientFin,
                (CloseState::Open, false) => CloseState::ServerFin,
                (CloseState::ClientFin, false) | (CloseState::ServerFin, true) => {
                    CloseState::Terminal
                }
                (other, _) => other,
            };
        }
        flow.expires = now
            + if flow.close == CloseState::Terminal {
                NATIVE_RETRY
            } else {
                IDLE_LIMIT
            };
        true
    }

    pub(super) fn expire(&mut self, now: Instant) {
        self.flows.retain(|_, flow| flow.expires > now);
        self.samples.retain(|_, (_, expiry)| *expiry > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn event(client_port: u16, flags: u8, seq: u32, ack_num: u32, reverse: bool) -> TcpEvent {
        let client = SocketAddr::from(([192, 0, 2, 1], client_port));
        let server = SocketAddr::from(([198, 51, 100, 1], 443));
        TcpEvent {
            domain: FlowDomain::default(),
            endpoints: if reverse {
                (server, client)
            } else {
                (client, server)
            },
            seq,
            ack_num,
            flags,
        }
    }

    #[test]
    fn gateway_passive_sample_never_reprobes_an_active_tuple() {
        let now = Instant::now();
        let mut gate = PassiveGate::new(8);
        let syn = event(50000, 2, 100, 0, false);
        assert!(!gate.eligible(syn, 20, false, now));
        gate.bypass(syn, now);
        assert!(gate.observe(
            event(50000, 18, 200, 101, true),
            now + Duration::from_millis(60),
            false
        ));
        let future = now + Duration::from_millis(100);
        assert!(
            gate.observe(syn, future, false),
            "existing SYN must stay in bypass"
        );
        assert!(gate.eligible(event(50001, 2, 300, 0, false), 20, false, future));
        let isolated = TcpEvent {
            domain: FlowDomain {
                bridge_pair: 10,
                vlan: Some(100),
            },
            ..syn
        };
        assert!(!gate.eligible(isolated, 20, false, future));
        assert!(!gate.observe(isolated, future, false));
        assert!(gate.observe(event(50000, 17, 101, 201, false), future, false));
        assert!(gate.observe(event(50000, 17, 201, 102, true), future, false));
        assert!(
            gate.observe(syn, future, false),
            "old sequence is quarantined"
        );
        assert!(
            !gate.observe(event(50000, 2, 400, 0, false), future, false),
            "new sequence after close is a new connection"
        );
    }

    #[test]
    fn local_inbound_rtt_uses_synack_to_ack_and_ignores_retransmitted_synack() {
        let now = Instant::now();
        let mut gate = PassiveGate::new(8);
        let syn = event(50000, 2, 100, 0, false);
        gate.bypass(syn, now);
        assert!(gate.observe(
            event(50000, 18, 200, 101, true),
            now + Duration::from_millis(2),
            true
        ));
        assert!(!gate.eligible(event(50001, 2, 300, 0, false), 20, false, now));
        assert!(gate.observe(
            event(50000, 16, 101, 201, false),
            now + Duration::from_millis(80),
            true
        ));
        assert!(gate.eligible(
            event(50001, 2, 300, 0, false),
            20,
            false,
            now + Duration::from_millis(81)
        ));
        let mut gate = PassiveGate::new(1);
        gate.bypass(syn, now);
        let synack = event(50000, 18, 200, 101, true);
        assert!(gate.observe(synack, now, true));
        assert!(gate.observe(synack, now + Duration::from_millis(50), true));
        assert!(gate.observe(
            event(50000, 16, 101, 201, false),
            now + Duration::from_millis(100),
            true
        ));
        assert!(!gate.eligible(
            event(50001, 2, 300, 0, false),
            20,
            false,
            now + Duration::from_millis(101)
        ));
        gate.bypass(event(50001, 2, 300, 0, false), now);
        assert!(
            !gate.eligible(syn, 0, true, now),
            "overflow suppresses new admissions"
        );
    }
}
