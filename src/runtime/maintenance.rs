use super::{CompiledRuleSet, Instant, WorkerShard, io};

impl WorkerShard {
    pub(super) fn maintenance_deadline(
        &self,
        wanted: &CompiledRuleSet,
        next: Instant,
    ) -> Option<Instant> {
        (!wanted.disjoint_outbound_intervals().is_empty()
            || !self.readers.is_empty()
            || !self.native.is_empty()
            || self.native_full.is_some()
            || !self.retired_local.is_empty()
            || !self.retired_wire.is_empty())
        .then_some(next)
    }

    pub(super) fn maintain(&mut self, now: Instant) -> io::Result<()> {
        self.native.retain(|_, expires| *expires > now);
        self.retired_wire.retain(|_, (expires, _)| *expires > now);
        self.retired_local.retain(|_, expires| *expires > now);
        if self.native_full.is_some_and(|at| at <= now) {
            self.native_full = None;
        }
        if self.readers.is_empty() {
            self.interfaces.clear();
            return Ok(());
        }
        self.refresh_interfaces()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{Config, EventSender, Metrics, RELOAD};
    use socket2::{Domain, Protocol, Socket, Type};
    use std::{
        net::SocketAddr,
        sync::{Arc, atomic::AtomicBool},
    };

    #[test]
    fn port_reservations_expire_without_targets_or_reload() {
        let (events, rx) = EventSender::channel(1).expect("channel");
        let mut worker = WorkerShard::new(
            0,
            1,
            Config::default(),
            Arc::new(Metrics::default()),
            Arc::new(AtomicBool::new(false)),
            events,
            rx,
        )
        .expect("worker");
        let now = Instant::now();
        let expires = now + RELOAD;
        let empty = CompiledRuleSet::default();
        let local = "127.0.0.1:0".parse::<SocketAddr>().expect("local");
        let reservation =
            Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).expect("socket");
        reservation.bind(&local.into()).expect("bind");
        let local = reservation
            .local_addr()
            .expect("local_addr")
            .as_socket()
            .expect("socket addr");
        let key = (local, "192.0.2.2:443".parse().expect("peer"));
        worker.retired_wire.insert(key, (expires, reservation));
        worker.retired_local.insert(key, expires);
        worker.native.insert((key, 3), expires);
        worker.native_full = Some(expires);

        worker.maintain(now).expect("maintain now");
        assert!(worker.retired_wire.contains_key(&key));
        assert_eq!(worker.maintenance_deadline(&empty, expires), Some(expires));
        worker.maintain(expires).expect("maintain expire");
        assert!(worker.retired_wire.is_empty());
        assert_eq!(worker.maintenance_deadline(&empty, expires), None);
        let reused = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).expect("reused");
        reused.bind(&local.into()).expect("rebind");
    }
}
