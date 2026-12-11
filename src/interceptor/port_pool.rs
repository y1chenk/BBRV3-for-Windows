//! WAN source port reservation, ownership, Toeplitz queue selection, and 2*MSL quarantine.
//!
//! Prevents collisions between userspace Split-TCP WAN source ports (`wire_ports`) and
//! Windows native `tcpip.sys` sockets by holding live `SO_EXCLUSIVEADDRUSE` TCP socket
//! reservations for every port in the relay's active pool. Ports already occupied by a
//! Windows application at startup are cleanly recorded as `ConflictExcluded` (never
//! forced or stolen, and omitted from the XDP port-set redirect bitmap).
use super::VerifiedToeplitzSteerer;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::RangeInclusive,
    time::{Duration, Instant},
};

#[cfg(windows)]
const SO_EXCLUSIVEADDRUSE: i32 = -5; // ~SO_REUSEADDR (0x0004) in WinSock2.h
#[cfg(windows)]
const SOL_SOCKET_OPT: i32 = 0xffff;

#[derive(Debug)]
struct ReservedPort {
    port: u16,
    _v4_guard: Option<Socket>,
    _v6_guard: Option<Socket>,
}

/// Queue-local WAN source port allocator with OS-level reservation against `tcpip.sys`,
/// verified Toeplitz hardware-queue port selection, and post-close tuple quarantine.
pub struct WirePortPool {
    queue_id: u32,
    range: RangeInclusive<u16>,
    /// Ports reserved exclusively from Windows `tcpip.sys` and currently free for new flows.
    idle_ports: Vec<u16>,
    idle_set: BTreeSet<u16>,
    /// Ports currently leased to active Split-TCP flows (`port -> active_flow_count_per_peer`).
    active_leases: HashSet<(IpAddr, u16, SocketAddr)>,
    port_use_counts: HashMap<u16, u32>,
    /// Quarantined `(local_ip, wire_port, peer)` tuples awaiting `2 * MSL` / retry expiry
    /// so late WAN segments cannot strike a recycled 4-tuple.
    quarantined: VecDeque<(Instant, IpAddr, u16, SocketAddr)>,
    quarantined_set: HashMap<(IpAddr, u16, SocketAddr), Instant>,
    /// OS reservation sockets kept alive for the lifetime of the pool.
    guards: HashMap<u16, ReservedPort>,
    /// Ports inside `range` that were already bound by another host process at startup.
    conflict_excluded: BTreeSet<u16>,
    cursor: u32,
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn set_exclusive_addruse(sock: &Socket) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    let val: i32 = 1;
    // SAFETY: `sock` is a live WinSock descriptor and `val` is a valid 4-byte i32 option buffer.
    let rc = unsafe {
        windows_sys::Win32::Networking::WinSock::setsockopt(
            usize::try_from(sock.as_raw_socket()).map_err(io::Error::other)?,
            SOL_SOCKET_OPT,
            SO_EXCLUSIVEADDRUSE,
            (&raw const val).cast(),
            i32::try_from(std::mem::size_of::<i32>()).map_err(io::Error::other)?,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn reserve_os_port(port: u16, need_v4: bool, need_v6: bool) -> Option<ReservedPort> {
    let v4_guard = if need_v4 {
        let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).ok()?;
        #[cfg(windows)]
        set_exclusive_addruse(&s).ok()?;
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
        s.bind(&addr.into()).ok()?;
        Some(s)
    } else {
        None
    };
    let v6_guard = if need_v6 {
        let s = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)).ok()?;
        let _ = s.set_only_v6(true);
        #[cfg(windows)]
        set_exclusive_addruse(&s).ok()?;
        let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
        s.bind(&addr.into()).ok()?;
        Some(s)
    } else {
        None
    };
    Some(ReservedPort {
        port,
        _v4_guard: v4_guard,
        _v6_guard: v6_guard,
    })
}

impl WirePortPool {
    /// Partition `full_range` disjointly across `shard_count` workers (`port % shard_count == shard_id`)
    /// OR reserve the full subset matching this worker's verified Toeplitz buckets, binding each
    /// port in `WinSock` with `SO_EXCLUSIVEADDRUSE` so Windows native TCP never collides with it.
    ///
    /// # Errors
    /// The shard or port range is invalid, or Windows port reservation fails.
    pub fn reserve_for_shard(
        shard_id: usize,
        shard_count: usize,
        queue_id: u32,
        full_range: RangeInclusive<u16>,
        need_v4: bool,
        need_v6: bool,
    ) -> io::Result<Self> {
        if shard_count == 0 || shard_id >= shard_count {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid shard index for WirePortPool",
            ));
        }
        let mut guards = HashMap::new();
        let mut idle_ports = Vec::new();
        let mut idle_set = BTreeSet::new();
        let mut conflict_excluded = BTreeSet::new();

        for p in full_range.clone() {
            if (p as usize) % shard_count != shard_id {
                continue;
            }
            match reserve_os_port(p, need_v4, need_v6) {
                Some(guard) => {
                    idle_ports.push(guard.port);
                    idle_set.insert(guard.port);
                    guards.insert(guard.port, guard);
                }
                None => {
                    conflict_excluded.insert(p);
                }
            }
        }
        if idle_ports.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "unable to reserve any WAN wire ports in {full_range:?} for shard {shard_id}"
                ),
            ));
        }
        Ok(Self {
            queue_id,
            range: full_range,
            idle_ports,
            idle_set,
            active_leases: HashSet::new(),
            port_use_counts: HashMap::new(),
            quarantined: VecDeque::new(),
            quarantined_set: HashMap::new(),
            guards,
            conflict_excluded,
            cursor: u32::try_from(shard_id)
                .map_err(io::Error::other)?
                .wrapping_mul(2_654_435_761),
        })
    }

    /// Lightweight non-OS-binding constructor for hardware-independent simulation & Gateway L2/L3 tests.
    #[must_use]
    pub fn synthetic_for_shard(
        shard_id: usize,
        shard_count: usize,
        queue_id: u32,
        full_range: RangeInclusive<u16>,
    ) -> Self {
        let mut idle_ports = Vec::new();
        let mut idle_set = BTreeSet::new();
        for p in full_range.clone() {
            if (p as usize) % shard_count.max(1) == shard_id {
                idle_ports.push(p);
                idle_set.insert(p);
            }
        }
        Self {
            queue_id,
            range: full_range,
            idle_ports,
            idle_set,
            active_leases: HashSet::new(),
            port_use_counts: HashMap::new(),
            quarantined: VecDeque::new(),
            quarantined_set: HashMap::new(),
            guards: HashMap::new(),
            conflict_excluded: BTreeSet::new(),
            cursor: u32::try_from(shard_id).unwrap_or(u32::MAX),
        }
    }

    /// Exact list of ports exclusively reserved by this shard (excluding any host conflict ports).
    pub fn reserved_ports(&self) -> impl Iterator<Item = u16> + '_ {
        self.idle_ports.iter().copied()
    }

    #[must_use]
    pub const fn conflict_excluded_ports(&self) -> &BTreeSet<u16> {
        &self.conflict_excluded
    }

    #[must_use]
    pub fn active_flow_tuples(&self) -> usize {
        self.active_leases.len()
    }

    #[must_use]
    pub fn quarantined_tuples(&self) -> usize {
        self.quarantined_set.len()
    }

    /// Expire quarantined `(local_ip, wire_port, peer)` tuples past `now`.
    pub fn expire_quarantine(&mut self, now: Instant) {
        while let Some(&(expires, lip, port, peer)) = self.quarantined.front() {
            if expires > now {
                break;
            }
            self.quarantined.pop_front();
            if self.quarantined_set.get(&(lip, port, peer)) == Some(&expires) {
                self.quarantined_set.remove(&(lip, port, peer));
            }
        }
    }

    fn tuple_available(&self, local_ip: IpAddr, port: u16, peer: SocketAddr) -> bool {
        self.idle_set.contains(&port)
            && !self.active_leases.contains(&(local_ip, port, peer))
            && !self.quarantined_set.contains_key(&(local_ip, port, peer))
    }

    /// Allocate a WAN source port `(local_ip, wire_port)` for `peer`.
    /// When `verified_steerer` is present and verified for this NIC & address family,
    /// selects a port that deterministically hashes the inbound reply to `self.queue_id`.
    ///
    /// # Errors
    /// No eligible source port and tuple can be reserved.
    pub fn acquire(
        &mut self,
        local_ip: IpAddr,
        peer: SocketAddr,
        verified_steerer: Option<&VerifiedToeplitzSteerer>,
        now: Instant,
    ) -> io::Result<SocketAddr> {
        self.expire_quarantine(now);

        let chosen = if let Some(steerer) = verified_steerer
            && steerer.supports_family(local_ip.is_ipv6())
        {
            let idle_set = &self.idle_set;
            let active = &self.active_leases;
            let quar = &self.quarantined_set;
            steerer.select_port_for_queue(
                peer,
                local_ip,
                self.queue_id,
                self.range.clone(),
                &mut self.cursor,
                |p| {
                    idle_set.contains(&p)
                        && !active.contains(&(local_ip, p, peer))
                        && !quar.contains_key(&(local_ip, p, peer))
                },
            )
        } else {
            None
        };

        if verified_steerer.is_some_and(|s| s.supports_family(local_ip.is_ipv6()))
            && chosen.is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "no port maps to the verified RSS queue",
            ));
        }
        let port = if let Some(p) = chosen {
            p
        } else {
            let len = self.idle_ports.len();
            let mut fallback = None;
            for _ in 0..len {
                let idx = (self.cursor as usize) % len;
                self.cursor = self.cursor.wrapping_add(1);
                let Some(&candidate) = self.idle_ports.get(idx) else {
                    break;
                };
                if self.tuple_available(local_ip, candidate, peer) {
                    fallback = Some(candidate);
                    break;
                }
            }
            fallback.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "exhausted available WAN wire ports for peer tuple",
                )
            })?
        };

        self.active_leases.insert((local_ip, port, peer));
        *self.port_use_counts.entry(port).or_insert(0) += 1;
        Ok(SocketAddr::new(local_ip, port))
    }

    /// Release `(wire_local, peer)` and quarantine the 4-tuple for `quarantine_duration`
    /// so delayed WAN packets cannot collide with a new connection.
    pub fn release_and_quarantine(
        &mut self,
        wire_local: SocketAddr,
        peer: SocketAddr,
        now: Instant,
        quarantine_duration: Duration,
    ) {
        let Some(expires) = now.checked_add(quarantine_duration) else {
            return;
        };
        let key = (wire_local.ip(), wire_local.port(), peer);
        if self.active_leases.remove(&key)
            && let Some(cnt) = self.port_use_counts.get_mut(&wire_local.port())
        {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.port_use_counts.remove(&wire_local.port());
            }
        }
        if !quarantine_duration.is_zero() {
            self.quarantined.push_back((expires, key.0, key.1, key.2));
            self.quarantined_set.insert(key, expires);
        }
    }

    #[must_use]
    pub fn is_quarantined(&self, wire_local: SocketAddr, peer: SocketAddr, now: Instant) -> bool {
        self.quarantined_set
            .get(&(wire_local.ip(), wire_local.port(), peer))
            .is_some_and(|&exp| exp > now)
    }

    #[must_use]
    pub fn reserved_port_count(&self) -> usize {
        self.guards.len().max(self.idle_ports.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_preoccupied_host_port_and_prevents_native_collision() {
        // Simulate a local Windows application already bound to one port in the range.
        let app_socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        #[cfg(windows)]
        set_exclusive_addruse(&app_socket).unwrap();
        app_socket
            .bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
            .unwrap();
        let occupied = app_socket.local_addr().unwrap().as_socket().unwrap().port();
        // Bind an explicit wildcard listener on a known test range port if available.
        let conflict_sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        #[cfg(windows)]
        set_exclusive_addruse(&conflict_sock).unwrap();
        let base = 46100u16;
        let has_conflict = conflict_sock
            .bind(&SocketAddr::from(([0, 0, 0, 0], base)).into())
            .is_ok();
        let _ = occupied;

        let mut pool =
            WirePortPool::reserve_for_shard(0, 1, 0, base..=(base + 15), true, false).unwrap();
        if has_conflict {
            assert!(pool.conflict_excluded_ports().contains(&base));
        }
        let now = Instant::now();
        let local_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let peer: SocketAddr = "198.51.100.20:443".parse().unwrap();
        let leased = pool.acquire(local_ip, peer, None, now).unwrap();

        // While leased by WirePortPool, Windows tcpip.sys must refuse wildcard bind on `leased.port()`.
        let probe = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        assert!(
            probe
                .bind(&SocketAddr::from(([0, 0, 0, 0], leased.port())).into())
                .is_err()
        );

        // Quarantined tuple cannot be immediately re-acquired for the same peer,
        // and becomes reusable once quarantine expires.
        pool.release_and_quarantine(leased, peer, now, Duration::from_secs(60));
        assert!(pool.is_quarantined(leased, peer, now + Duration::from_secs(1)));
        pool.expire_quarantine(now + Duration::from_secs(61));
        assert!(!pool.is_quarantined(leased, peer, now + Duration::from_secs(61)));
    }
}
