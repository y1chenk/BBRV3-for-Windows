use super::tcp_bridge::TcpBridge;
use crate::telemetry::server::{FlowKey, FlowStats};
use slab::Slab;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Instant,
};

pub struct Flow<F, A> {
    pub template: A,
    pub key: FlowKey,
    pub wire_local: SocketAddr,
    pub bridge: TcpBridge,
    pub original: Option<F>,
    pub wire_syn: Option<(u32, i64)>,
    pub probe_deadline: Instant,
    pub last_activity: Instant,
    pub metrics: Arc<FlowStats>,
    pub timer: Option<Instant>,
    pub port_reservation: socket2::Socket,
}
/// The pacing thread owns transport state. The HTTP thread accesses its
/// `DashMap` of atomic observations. A slot has two independent tuple indices.
pub struct FlowTable<F, A> {
    slots: Slab<Flow<F, A>>,
    local: HashMap<FlowKey, usize>,
    wire: HashMap<FlowKey, usize>,
    timers: Deadlines,
    peers: HashMap<IpAddr, usize>,
    limit: usize,
}
impl<F, A> FlowTable<F, A> {
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            slots: Slab::with_capacity(limit),
            local: HashMap::with_capacity(limit),
            wire: HashMap::with_capacity(limit),
            timers: Deadlines::new(limit),
            peers: HashMap::new(),
            limit,
        }
    }
    #[must_use]
    pub fn room(&self) -> bool {
        self.slots.len() < self.limit
    }
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
    ///
    /// # Errors
    /// The flow table is full or a TCP tuple is already reserved.
    pub fn insert(&mut self, flow: Flow<F, A>) -> std::io::Result<usize> {
        let key = flow.key;
        let wire = (flow.wire_local, key.1);
        if !self.room() || self.local.contains_key(&key) || self.wire.contains_key(&wire) {
            return Err(std::io::Error::other("flow capacity or tuple collision"));
        }
        let id = self.slots.insert(flow);
        self.local.insert(key, id);
        self.wire.insert(wire, id);
        *self.peers.entry(key.1.ip()).or_default() += 1;
        Ok(id)
    }
    #[must_use]
    pub fn local(&self, key: &FlowKey) -> Option<usize> {
        self.local.get(key).copied()
    }
    #[must_use]
    pub fn wire(&self, key: &FlowKey) -> Option<usize> {
        self.wire.get(key).copied()
    }
    #[must_use]
    pub fn get(&self, id: usize) -> Option<&Flow<F, A>> {
        self.slots.get(id)
    }
    pub fn get_mut(&mut self, id: usize) -> Option<&mut Flow<F, A>> {
        self.slots.get_mut(id)
    }
    #[must_use]
    pub fn peer_busy(&self, peer: IpAddr) -> bool {
        self.peers.contains_key(&peer)
    }
    #[must_use]
    pub fn interval_busy(&self, interval: crate::control::rule_compiler::IpInterval) -> bool {
        self.peers.keys().any(|ip| interval.contains(*ip))
    }
    #[must_use]
    pub fn ids(&self) -> Vec<usize> {
        self.slots.iter().map(|(id, _)| id).collect()
    }
    pub fn schedule(&mut self, id: usize, at: Instant) {
        if let Some(flow) = self.slots.get_mut(id)
            && flow.timer.replace(at) != Some(at)
        {
            self.timers.set(id, at);
        }
    }
    #[must_use]
    pub fn next(&self) -> Option<(Instant, usize)> {
        self.timers.first()
    }
    pub fn remove(&mut self, id: usize) -> Option<Flow<F, A>> {
        let flow = self.slots.try_remove(id)?;
        self.local.remove(&flow.key);
        self.wire.remove(&(flow.wire_local, flow.key.1));
        let peer = flow.key.1.ip();
        if let Some(count) = self.peers.get_mut(&peer) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.peers.remove(&peer);
            }
        }
        self.timers.remove(id);
        Some(flow)
    }
}

/// Indexed min-heap. One entry per slab slot, no stale entries when a flow
/// is removed or its timer changes, and no quantization of pacing deadlines.
struct Deadlines {
    heap: Vec<(Instant, usize)>,
    index: Vec<usize>,
}
impl Deadlines {
    const NONE: usize = usize::MAX;
    fn new(limit: usize) -> Self {
        Self {
            heap: Vec::with_capacity(limit),
            index: vec![Self::NONE; limit],
        }
    }
    fn first(&self) -> Option<(Instant, usize)> {
        self.heap.first().copied()
    }
    fn swap(&mut self, a: usize, b: usize) {
        self.heap.swap(a, b);
        self.index[self.heap[a].1] = a;
        self.index[self.heap[b].1] = b;
    }
    fn repair(&mut self, mut i: usize) {
        while i > 0 {
            let p = (i - 1) / 2;
            if self.heap[p] <= self.heap[i] {
                break;
            }
            self.swap(p, i);
            i = p;
        }
        loop {
            let left = 2 * i + 1;
            if left >= self.heap.len() {
                break;
            }
            let right = left + 1;
            let child = if right < self.heap.len() && self.heap[right] < self.heap[left] {
                right
            } else {
                left
            };
            if self.heap[i] <= self.heap[child] {
                break;
            }
            self.swap(i, child);
            i = child;
        }
    }
    fn set(&mut self, id: usize, at: Instant) {
        let mut i = self.index[id];
        if i == Self::NONE {
            i = self.heap.len();
            self.index[id] = i;
            self.heap.push((at, id));
        } else {
            self.heap[i].0 = at;
        }
        self.repair(i);
    }
    fn remove(&mut self, id: usize) {
        let i = std::mem::replace(&mut self.index[id], Self::NONE);
        if i == Self::NONE {
            return;
        }
        self.heap.swap_remove(i);
        if let Some((_, moved)) = self.heap.get(i) {
            self.index[*moved] = i;
            self.repair(i);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn invalid_flow_id_is_not_a_panic_or_timer() {
        let mut table = FlowTable::<(), ()>::new(2);
        assert!(table.get(usize::MAX).is_none());
        assert!(table.get_mut(usize::MAX).is_none());
        assert!(table.remove(usize::MAX).is_none());
        table.schedule(usize::MAX, Instant::now());
        assert!(table.next().is_none());
        assert!(table.is_empty());
    }

    #[test]
    fn indexed_deadlines_match_sorted_reference_across_slot_reuse() {
        let base = Instant::now();
        let mut deadlines = Deadlines::new(32);
        let mut reference = [None; 32];
        let mut x = 829u32;
        for _ in 0..4000 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let id = ((x >> 16) % 32) as usize;
            if x.trailing_zeros() >= 2 {
                deadlines.remove(id);
                reference[id] = None;
            } else {
                let at = base + Duration::from_nanos(u64::from(x % 37));
                deadlines.set(id, at);
                reference[id] = Some((at, id));
            }
            assert_eq!(deadlines.first(), reference.iter().flatten().min().copied());
            assert_eq!(deadlines.heap.len(), reference.iter().flatten().count());
        }
    }
}
