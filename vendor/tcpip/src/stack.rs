//! The stack: its configuration, which is replaced whole whenever it changes, and the state
//! that everything else hangs on.

use std::collections::BTreeMap;
use std::hash::BuildHasher;
use std::net::SocketAddr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, PoisonError};

use hashbrown::HashMap;

use crate::address::Prefix;
use crate::buffer::{Memory, Pool};
use crate::capture::{Capture, Taps};
use crate::error::{Error, Result};
use crate::ip::hook::Hook;
use crate::ip::icmp::Limiter;
use crate::ip::reassembly::Reassembly;
use crate::ip::route::{Hop, Routes};
use crate::ip::{self, Context};
use crate::link::address::{AddressStatus, Pending};
use crate::link::group::Groups;
use crate::link::router::{RouterAdvertisements, Routers};
use crate::link::{self, Link};
use crate::port::{Port, PortState};
use crate::random::{Key, Keys, Numbers};
use crate::socket::icmp::{Echoes, IcmpSocket, Pings};
use crate::socket::raw::{self, RawSocket};
use crate::socket::tcp::{Connect, TcpListener};
use crate::socket::udp::UdpSocket;
use crate::stats::{Counters, Stats, Traffic};
use crate::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use crate::sync::{Mutex, RwLock};
use crate::tcp::listen::{ListenOptions, Listeners, Local};
use crate::tcp::output::ResetLimiter;
use crate::tcp::ports::Ports;
use crate::tcp::probe::Probe;
use crate::tcp::shard::{Alarm, ConnId, ShardCell};
use crate::tcp::{TcpOptions, Tuple, demux, fastopen, pmtu};
use crate::time::Instant;
use crate::udp::{self, UdpOptions};
use crate::wire::{ethernet, ndp};

/// The interface that packets between local addresses pass through.
pub(crate) const LOOPBACK: u32 = 0;

/// What a device does for the stack.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Offload {
    /// The device takes and hands over TCP segments of up to 64 KiB.
    pub tcp_segments: bool,
    /// The device takes and hands over UDP segments that stand for several datagrams.
    pub udp_segments: bool,
    /// The device completes transport checksums that are handed to it partially done.
    pub checksum: bool,
}

/// What an interface is attached to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Nothing: packets between local addresses.
    Loopback,
    /// A device of IP packets.
    Ip,
    /// A device of Ethernet frames, with this hardware address.
    Ethernet(ethernet::Address),
}

/// How an interface is set up: what [`Stack::add_interface`] takes.
#[derive(Clone, Debug)]
pub struct InterfaceBuilder {
    kind: Kind,
    mtu: usize,
    ports: usize,
    offload: Offload,
    any_address: bool,
    forwarding: bool,
    proxy: Vec<Prefix>,
    conflict_detection: bool,
    advertise: Option<RouterAdvertisements>,
    accept_advertisements: bool,
}

impl InterfaceBuilder {
    /// Has an Ethernet interface advertise itself as a router to the hosts on its link, with
    /// what `advertised` says. [`Interface::advertise`] changes or ends that later.
    pub fn router_advertisements(mut self, advertised: RouterAdvertisements) -> InterfaceBuilder {
        self.advertise = Some(advertised);
        self
    }

    /// Whether an Ethernet interface takes what the routers on its link advertise: its way
    /// out, the prefixes on the link and the addresses it makes from them, the MTU, the hop
    /// limit and the DNS servers. It does not unless told to.
    pub fn accept_router_advertisements(mut self, accept: bool) -> InterfaceBuilder {
        self.accept_advertisements = accept;
        self
    }

    /// The prefixes an Ethernet interface that takes packets to every address stands in
    /// for: whoever on the link asks for the hardware address of an address in one of them
    /// is given that of the interface, so that what hosts on the link send to such
    /// addresses arrives at the stack.
    pub fn proxy(mut self, prefixes: impl IntoIterator<Item = Prefix>) -> InterfaceBuilder {
        self.proxy = prefixes.into_iter().collect();
        self
    }

    /// Whether an Ethernet interface looks whether another host on the link has an address
    /// before it uses the address; it does unless told otherwise. An interface that does
    /// not uses every address from the moment it is given: for a stack that is the one to
    /// hand out the addresses of its link.
    pub fn conflict_detection(mut self, detect: bool) -> InterfaceBuilder {
        self.conflict_detection = detect;
        self
    }

    /// The largest IP packet the interface carries; 1500 unless set.
    pub fn mtu(mut self, mtu: usize) -> InterfaceBuilder {
        self.mtu = mtu;
        self
    }

    /// How many packet queues the device has; one unless set. Each gets a [`Port`].
    pub fn ports(mut self, ports: usize) -> InterfaceBuilder {
        self.ports = ports;
        self
    }

    /// What the device does for the stack.
    pub fn offload(mut self, offload: Offload) -> InterfaceBuilder {
        self.offload = offload;
        self
    }

    /// Whether every destination address counts as local on this interface, so that the stack
    /// takes whatever arrives on it.
    pub fn any_address(mut self, any_address: bool) -> InterfaceBuilder {
        self.any_address = any_address;
        self
    }

    /// Whether packets that arrive on this interface for other hosts are sent on by the routes
    /// of the stack.
    pub fn forwarding(mut self, forwarding: bool) -> InterfaceBuilder {
        self.forwarding = forwarding;
        self
    }
}

/// An interface as the configuration holds it.
#[derive(Clone, Debug)]
pub(crate) struct Iface {
    pub id: u32,
    pub kind: Kind,
    pub mtu: usize,
    pub offload: Offload,
    pub any_address: bool,
    pub forwarding: bool,
    /// The prefixes the interface answers for on its link.
    pub proxy: Vec<Prefix>,
    /// Whether the interface looks for conflicts before it uses an address.
    pub detect_conflicts: bool,
    /// The addresses that are the interface's.
    pub addresses: Vec<Prefix>,
    /// The addresses it is taking into use, and those it gave up as duplicates.
    pub pending: Vec<Pending>,
    /// The groups the application has the interface listen to.
    pub groups: Vec<IpAddr>,
    /// What the interface tells the hosts on its link as a router, if it does.
    pub advertise: Option<Arc<RouterAdvertisements>>,
    /// Whether the interface takes what the routers on its link advertise.
    pub accept_advertisements: bool,
    /// The addresses that are made to change after a while: the connections the stack opens
    /// come from them where there is a choice (RFC 6724, section 5, rule 7).
    pub temporary: Vec<IpAddr>,
    /// The addresses that are no longer used for new connections (rule 3).
    pub deprecated: Vec<IpAddr>,
    /// The DNS servers the routers on the link have advertised.
    pub dns: Vec<Ipv6Addr>,
    /// The MTU for IPv6 and the hop limit that the routers on the link have advertised.
    pub mtu6: Option<usize>,
    pub hop_limit6: Option<u8>,
    pub state: Arc<IfaceState>,
}

impl Iface {
    /// Whether this is the loopback interface.
    pub fn is_loopback(&self) -> bool {
        self.kind == Kind::Loopback
    }

    /// The hardware address of an Ethernet interface.
    pub fn link_address(&self) -> Option<ethernet::Address> {
        match self.kind {
            Kind::Ethernet(address) => Some(address),
            _ => None,
        }
    }

    /// How long the link header of the interface is.
    pub fn link_len(&self) -> usize {
        match self.kind {
            Kind::Ethernet(_) => ethernet::HEADER_LEN,
            _ => 0,
        }
    }

    /// Whether the interface listens to the IPv6 group `group` for one of its addresses: the
    /// group that those who look for the hardware address of an address ask (RFC 4291,
    /// section 2.7.1). An address that is still being taken into use listens too, to hear
    /// of another host that has it.
    pub fn solicited(&self, group: Ipv6Addr) -> bool {
        let of = |prefix: &Prefix| matches!(prefix.addr(), IpAddr::V6(addr) if ndp::solicited_node(addr) == group);
        if self.addresses.iter().any(of)
            || self
                .pending
                .iter()
                .any(|pending| pending.status == AddressStatus::Tentative && of(&pending.prefix))
        {
            return true;
        }
        // An interface that stands in for prefixes listens for every address in them.
        let any_solicited = ndp::solicited_node(group) == group;
        any_solicited && self.any_address && self.proxy.iter().any(|prefix| !prefix.is_ipv4())
    }
}

/// What lives as long as an interface does, whatever happens to its configuration.
#[derive(Debug)]
pub(crate) struct IfaceState {
    pub ports: Box<[PortState]>,
    pub counters: Counters,
    /// What an Ethernet interface knows of its link.
    pub link: Option<Link>,
    /// The groups the interface listens to, and what it has told the routers about them.
    pub groups: Mutex<Groups>,
    /// What the interface advertises as a router, and what it has learned from routers.
    pub routers: Mutex<Routers>,
    /// Who watches the frames of the interface.
    pub taps: Taps,
}

impl std::fmt::Debug for Routers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Routers").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Groups {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Groups").finish_non_exhaustive()
    }
}

/// One state of the configuration. It is never changed: a change makes the next one.
#[derive(Clone)]
pub(crate) struct Config {
    /// Counts the configurations of the stack; whoever caches something that follows from one
    /// compares it.
    pub version: u64,
    /// The interfaces by their numbers; removed ones leave a gap.
    pub interfaces: Vec<Option<Arc<Iface>>>,
    /// The routes that were added, in the order they were added.
    explicit: Vec<(Prefix, Hop)>,
    /// The routes that interfaces learned from the routers on their links, each with the
    /// interface that learned it.
    learned: Vec<(u32, Prefix, Hop)>,
    /// The routes that were added, those that were learned, and those that follow from the
    /// addresses of interfaces.
    pub routes: Routes,
    /// The local addresses and the interface each one belongs to.
    pub local: HashMap<IpAddr, u32, Key>,
    /// The broadcast addresses of the IPv4 prefixes of interfaces.
    pub broadcasts: Vec<(Ipv4Addr, u32)>,
    /// The hooks of the application, in the order they are called in.
    pub hooks: Vec<Arc<dyn Hook>>,
}

impl Config {
    fn new(keys: &Keys) -> Config {
        let state = Arc::new(IfaceState {
            ports: Box::new([]),
            counters: Counters::default(),
            link: None,
            groups: Mutex::default(),
            routers: Mutex::default(),
            taps: Taps::default(),
        });
        let loopback = Iface {
            id: LOOPBACK,
            kind: Kind::Loopback,
            mtu: 65_535,
            offload: Offload {
                tcp_segments: true,
                udp_segments: true,
                checksum: true,
            },
            any_address: false,
            forwarding: false,
            proxy: Vec::new(),
            detect_conflicts: false,
            addresses: vec![
                Prefix::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8).expect("eight bits fit"),
                Prefix::host(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            ],
            pending: Vec::new(),
            groups: Vec::new(),
            advertise: None,
            accept_advertisements: false,
            temporary: Vec::new(),
            deprecated: Vec::new(),
            dns: Vec::new(),
            mtu6: None,
            hop_limit6: None,
            state,
        };
        let mut config = Config {
            version: 0,
            interfaces: vec![Some(Arc::new(loopback))],
            explicit: Vec::new(),
            learned: Vec::new(),
            routes: Routes::default(),
            local: HashMap::with_hasher(keys.tables),
            broadcasts: Vec::new(),
            hooks: Vec::new(),
        };
        config.derive();
        config
    }

    /// Works out what follows from the interfaces and the routes that were added.
    fn derive(&mut self) {
        let mut routes = Routes::default();
        self.local.clear();
        self.broadcasts.clear();
        // What routers advertised first: the addresses of interfaces and the routes that
        // were added have the last word about a prefix.
        for (_, prefix, hop) in &self.learned {
            routes.insert(prefix.network(), *hop);
        }
        for iface in self.interfaces.iter().flatten() {
            for prefix in &iface.addresses {
                routes.insert(
                    prefix.network(),
                    Hop {
                        interface: iface.id,
                        gateway: None,
                    },
                );
                self.local.insert(prefix.addr(), iface.id);
                if let Some(broadcast) = prefix.broadcast() {
                    self.broadcasts.push((broadcast, iface.id));
                }
            }
        }
        for (prefix, hop) in &self.explicit {
            routes.insert(prefix.network(), *hop);
        }
        self.routes = routes;
    }

    /// The interface with this number.
    pub fn interface(&self, id: u32) -> Option<&Arc<Iface>> {
        self.interfaces.get(id as usize).and_then(Option::as_ref)
    }

    /// The loopback interface.
    pub fn loopback(&self) -> &Arc<Iface> {
        self.interface(LOOPBACK)
            .expect("the loopback interface is never removed")
    }

    /// Whether `addr` is an address of the stack, and of which interface.
    pub fn local_interface(&self, addr: IpAddr) -> Option<u32> {
        match addr {
            IpAddr::V4(v4) if v4.is_loopback() => Some(LOOPBACK),
            _ => self.local.get(&addr).copied(),
        }
    }

    /// Whether `addr` is a broadcast address: the limited one or that of a prefix of an
    /// interface.
    pub fn is_broadcast(&self, addr: Ipv4Addr) -> bool {
        addr.is_broadcast()
            || self
                .broadcasts
                .iter()
                .any(|(broadcast, _)| *broadcast == addr)
    }
}

/// How a stack is set up.
#[derive(Clone)]
pub struct Builder {
    seed: [u8; 32],
    memory_limit: u64,
    pool: Option<Pool>,
    bounded_tcp: bool,
    shards: usize,
    connections: usize,
    let_go: usize,
    clock: Option<Clock>,
    probe: Option<Arc<dyn Probe>>,
}

impl std::fmt::Debug for Builder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Builder")
            .field("memory_limit", &self.memory_limit)
            .field("shards", &self.shards)
            .field("connections", &self.connections)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Clock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Clock").field(&self.now()).finish()
    }
}

/// Where a stack reads the time when nobody hands it in: when an application calls one of
/// its sockets.
///
/// A stack without a clock takes the latest moment that a call of [`Port::input`],
/// [`Port::output`] or [`Stack::advance`] has named, which is what a simulation wants: time
/// moves only when the simulation says so. A stack that is driven by real devices gets a
/// clock, so that a write after a long silence is not taken to have happened when the
/// silence began.
#[derive(Clone)]
pub struct Clock(Arc<dyn Fn() -> Instant + Send + Sync>);

impl Clock {
    /// A clock that reads the time with `read`. The time it reads never goes back.
    pub fn new(read: impl Fn() -> Instant + Send + Sync + 'static) -> Clock {
        Clock(Arc::new(read))
    }

    /// The clock of the machine: it starts at zero now and counts on steadily.
    pub fn real() -> Clock {
        let start = std::time::Instant::now();
        Clock::new(move || {
            Instant::from_nanos(u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX))
        })
    }

    /// What time it is.
    pub fn now(&self) -> Instant {
        (self.0)()
    }
}

impl Builder {
    /// Where the stack reads the time when an application calls one of its sockets. Unless
    /// set, it takes the latest moment that was handed in.
    pub fn clock(mut self, clock: Clock) -> Builder {
        self.clock = Some(clock);
        self
    }

    /// How many connections the stack may have at a time; 262,144 unless set. A SYN that
    /// would open one more is dropped.
    pub fn max_connections(mut self, connections: usize) -> Builder {
        self.connections = connections;
        self
    }

    /// How many connections may go on closing after their applications have let go of them;
    /// 16,384 unless set. Beyond that, the ones that were let go of first are reset.
    pub fn max_closed_connections(mut self, connections: usize) -> Builder {
        self.let_go = connections;
        self
    }

    /// Code that is told what happens to the connections of the stack: their states, their
    /// windows, what they lose and send again, and the round trips they measure.
    pub fn probe(mut self, probe: Arc<dyn Probe>) -> Builder {
        self.probe = Some(probe);
        self
    }

    /// How much memory the queues of the stack may hold in all; 256 MiB unless set.
    pub fn memory_limit(mut self, bytes: u64) -> Builder {
        self.memory_limit = bytes;
        self
    }

    /// Into how many parts, each with a lock of its own, the connections are divided; 64
    /// unless set.
    pub fn shards(mut self, shards: usize) -> Builder {
        self.shards = shards;
        self
    }

    /// Uses the caller's payload-block cache across independent stacks.
    pub fn buffer_pool(mut self, pool: Pool) -> Builder {
        self.pool = Some(pool);
        self
    }

    /// Enforces the current queue budget for raw TCP input, socket writes
    /// and device output on an exclusively driven raw-IP stack.
    pub fn bounded_tcp(mut self) -> Builder {
        self.bounded_tcp = true;
        self
    }

    /// The stack, at the moment `now`.
    pub fn build(self, now: Instant) -> Stack {
        assert!(self.shards > 0, "a stack has at least one shard");
        let keys = Keys::new(self.seed);
        let mut numbers = Numbers::new(self.seed);
        let identifications = (0..IDENTIFICATIONS)
            .map(|_| AtomicU32::new(numbers.next_u32()))
            .collect();
        let config = Config::new(&keys);
        let alarm = Arc::new(Alarm::default());
        Stack {
            inner: Arc::new(Inner {
                numbers: Mutex::new(numbers),
                pool: self.pool.unwrap_or_default(),
                memory: Memory::with_policy(self.memory_limit, self.bounded_tcp),
                stats: Stats::default(),
                now: AtomicU64::new(now.as_nanos()),
                config: RwLock::new(Arc::new(config)),
                writer: Mutex::new(()),
                icmp: Mutex::new(Limiter::new(now)),
                identifications,
                shards: (0..self.shards)
                    .map(|_| ShardCell::new(keys.tables, now, alarm.clone()))
                    .collect(),
                alarm,
                listeners: Listeners::new(keys.tables),
                ports: Mutex::new(Ports::new()),
                connections: AtomicUsize::new(0),
                limits: Limits {
                    connections: self.connections,
                    let_go: self.let_go,
                },
                let_go: Mutex::new(BTreeMap::new()),
                let_go_order: AtomicU64::new(0),
                probe: self.probe,
                resets: Mutex::new(ResetLimiter::new(now)),
                fast_open: Mutex::new(fastopen::Cache::new(keys.tables)),
                path_mtus: pmtu::Paths::new(keys.tables),
                reassembly: Mutex::new(Reassembly::new(keys.tables)),
                reassembly_next: AtomicU64::new(u64::MAX),
                udp: udp::Sockets::new(keys.tables),
                echoes: Echoes::new(keys.tables),
                raw: raw::Sockets::new(keys.tables),
                link_timers: link::Timers::new(),
                clock: self.clock,
                keys,
            }),
        }
    }
}

/// How many counters the identifications of IPv4 packets are spread over.
const IDENTIFICATIONS: usize = 1024;

/// What a stack consists of.
pub(crate) struct Inner {
    pub keys: Keys,
    pub numbers: Mutex<Numbers>,
    pub pool: Pool,
    pub memory: Memory,
    pub stats: Stats,
    /// The latest moment a caller has named.
    now: AtomicU64,
    config: RwLock<Arc<Config>>,
    /// Held by whoever is making the next configuration.
    writer: Mutex<()>,
    pub icmp: Mutex<Limiter>,
    /// Counters for the identifications of IPv4 packets, chosen by destination.
    identifications: Box<[AtomicU32]>,
    /// The connections, in parts that each have a lock of their own.
    pub shards: Box<[ShardCell]>,
    pub listeners: Listeners,
    /// The choice of ports for connections the stack opens. Whoever holds this lock may take
    /// the lock of a shard, never the other way round.
    pub ports: Mutex<Ports>,
    /// How many connections there are.
    pub connections: AtomicUsize,
    pub limits: Limits,
    pub resets: Mutex<ResetLimiter>,
    /// What the stack remembers of servers for TCP Fast Open.
    pub fast_open: Mutex<fastopen::Cache>,
    /// What the stack remembers of the largest packets that paths take.
    pub path_mtus: pmtu::Paths,
    /// The fragments that wait for the rest of their packets.
    pub reassembly: Mutex<Reassembly>,
    /// When the first of them runs out of time, in nanoseconds; the largest number while
    /// none waits.
    reassembly_next: AtomicU64,
    /// The UDP sockets.
    pub udp: udp::Sockets,
    /// The echo sockets, and who takes the echo requests for other hosts.
    pub echoes: Echoes,
    /// The raw sockets.
    pub raw: raw::Sockets,
    /// What the link layers of the Ethernet interfaces have to do later.
    pub link_timers: link::Timers,
    /// The connections that their applications have let go of and that have not ended yet,
    /// in the order they were let go of: where each lives.
    pub let_go: Mutex<BTreeMap<u64, (u32, ConnId)>>,
    /// Counts the connections that applications let go of.
    pub let_go_order: AtomicU64,
    /// Who is told what happens to connections.
    pub probe: Option<Arc<dyn Probe>>,
    clock: Option<Clock>,
    /// Those who wait for the timers of the stack.
    alarm: Arc<Alarm>,
}

/// How many of each thing a stack may have.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub connections: usize,
    /// How many connections may go on closing after their applications have let go of them.
    pub let_go: usize,
}

impl Inner {
    /// The configuration as it is now.
    pub fn config(&self) -> Arc<Config> {
        self.config
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Replaces the configuration by what `change` makes of it.
    fn update<T>(&self, change: impl FnOnce(&mut Config) -> Result<T>) -> Result<T> {
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let mut config = (*self.config()).clone();
        let result = change(&mut config)?;
        config.version += 1;
        config.derive();
        *self.config.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(config);
        Ok(result)
    }

    /// The latest moment a caller has named.
    pub fn now(&self) -> Instant {
        Instant::from_nanos(self.now.load(Ordering::Relaxed))
    }

    /// What time it is for a call that names no moment: what the clock of the stack reads,
    /// or the latest moment a caller has named when the stack has no clock.
    pub fn time(&self) -> Instant {
        match &self.clock {
            Some(clock) => self.see(clock.now()),
            None => self.now(),
        }
    }

    /// Takes note of the moment a caller names; time does not go back.
    pub fn see(&self, now: Instant) -> Instant {
        Instant::from_nanos(
            self.now
                .fetch_max(now.as_nanos(), Ordering::Relaxed)
                .max(now.as_nanos()),
        )
    }

    /// Which shard the connection between two ends lives in.
    pub fn shard_of(&self, tuple: &Tuple) -> usize {
        (self.keys.tables.hash_one(tuple) % self.shards.len() as u64) as usize
    }

    /// The next identification for a packet from `src` to `dst` that may be fragmented: its
    /// lower half for an IPv4 packet, all of it for the fragment header of an IPv6 packet.
    pub fn fragment_id(&self, src: IpAddr, dst: IpAddr) -> u32 {
        let slot = self.keys.fragment.hash_one((src, dst)) as usize % IDENTIFICATIONS;
        self.identifications[slot].fetch_add(1, Ordering::Relaxed)
    }

    /// When the first of the packets that wait for fragments runs out of time.
    pub fn reassembly_deadline(&self) -> Option<Instant> {
        match self.reassembly_next.load(Ordering::Acquire) {
            u64::MAX => None,
            nanos => Some(Instant::from_nanos(nanos)),
        }
    }

    /// Notes when the first of the packets that wait for fragments runs out of time, and
    /// returns whether that is sooner than before: whoever sleeps until the next timer of the
    /// stack is then to be woken, once no lock is held.
    pub fn note_reassembly(&self, deadline: Option<Instant>) -> bool {
        let next = deadline.map_or(u64::MAX, |deadline| deadline.as_nanos());
        next < self.reassembly_next.swap(next, Ordering::AcqRel)
    }

    /// Notes what the interface `iface` has learned from the routers on its link, in place of
    /// what it had learned before. A configuration that says the same already stays as it is.
    pub fn learned(
        &self,
        iface: u32,
        routes: Vec<(Prefix, Hop)>,
        deprecated: Vec<IpAddr>,
        dns: Vec<Ipv6Addr>,
        mtu6: Option<usize>,
        hop_limit6: Option<u8>,
    ) {
        let config = self.config();
        let Some(known) = config.interface(iface) else {
            return;
        };
        let same_routes = config
            .learned
            .iter()
            .filter(|(owner, ..)| *owner == iface)
            .map(|(_, prefix, hop)| (*prefix, *hop))
            .eq(routes.iter().copied());
        if same_routes
            && known.deprecated == deprecated
            && known.dns == dns
            && known.mtu6 == mtu6
            && known.hop_limit6 == hop_limit6
        {
            return;
        }
        let _ = self.update(|config| {
            config.learned.retain(|(owner, ..)| *owner != iface);
            config
                .learned
                .extend(routes.iter().map(|(prefix, hop)| (iface, *prefix, *hop)));
            let slot = config
                .interfaces
                .get_mut(iface as usize)
                .and_then(Option::as_mut)
                .ok_or(Error::Closed)?;
            let mut changed = (**slot).clone();
            changed.deprecated = deprecated;
            changed.dns = dns;
            changed.mtu6 = mtu6;
            changed.hop_limit6 = hop_limit6;
            *slot = Arc::new(changed);
            Ok(())
        });
    }

    /// Wakes whoever sleeps until the next timer of the stack: a timer has moved forward.
    pub fn ring_alarm(&self) {
        self.alarm.ring();
    }

    /// A random number below `bound`.
    pub fn random_below(&self, bound: u64) -> u64 {
        self.numbers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .below(bound)
    }

    /// Notes what became of an address that the interface `iface` was taking into use: it is
    /// the interface's from now on, or another host has it.
    pub fn settle_address(&self, iface: u32, addr: IpAddr, status: AddressStatus) {
        let _ = self.update(|config| {
            let slot = config
                .interfaces
                .get_mut(iface as usize)
                .and_then(Option::as_mut)
                .ok_or(Error::Closed)?;
            let mut changed = (**slot).clone();
            let at = changed
                .pending
                .iter()
                .position(|pending| pending.prefix.addr() == addr)
                .ok_or(Error::AddressNotAvailable)?;
            match status {
                AddressStatus::Assigned => {
                    let pending = changed.pending.remove(at);
                    changed.addresses.push(pending.prefix);
                }
                status => changed.pending[at].status = status,
            }
            *slot = Arc::new(changed);
            Ok(())
        });
    }
}

/// A TCP/IP stack. A handle: clones are the same stack, and every method takes `&self`.
#[derive(Clone)]
pub struct Stack {
    pub(crate) inner: Arc<Inner>,
}

impl std::fmt::Debug for Stack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let config = self.inner.config();
        f.debug_struct("Stack")
            .field("interfaces", &config.interfaces.iter().flatten().count())
            .field("routes", &config.routes.len())
            .finish_non_exhaustive()
    }
}

impl Stack {
    /// A stack whose random choices all derive from `seed`, with a memory limit of 256 MiB and
    /// 64 shards, to be changed before it is built. The sequence numbers, the cookies and the
    /// keys of the hash tables follow from the seed: a stack that faces a network needs one
    /// that nobody else knows, and a simulation gives the same one to get the same run.
    pub fn builder(seed: [u8; 32]) -> Builder {
        Builder {
            seed,
            memory_limit: 256 << 20,
            pool: None,
            bounded_tcp: false,
            shards: 64,
            connections: 262_144,
            let_go: 16_384,
            clock: None,
            probe: None,
        }
    }

    /// Adds an interface.
    pub fn add_interface(&self, builder: InterfaceBuilder) -> Result<Interface> {
        if builder.ports == 0 || builder.mtu < 68 || builder.mtu > 65_535 {
            return Err(Error::InvalidInput);
        }
        let keys = &self.inner.keys;
        let id = self.inner.update(|config| {
            let id = config.interfaces.len() as u32;
            let ports = (0..builder.ports).map(|_| PortState::default()).collect();
            let link = matches!(builder.kind, Kind::Ethernet(_)).then(|| Link::new(keys.tables));
            let state = Arc::new(IfaceState {
                ports,
                counters: Counters::default(),
                link,
                groups: Mutex::default(),
                routers: Mutex::default(),
                taps: Taps::default(),
            });
            config.interfaces.push(Some(Arc::new(Iface {
                id,
                kind: builder.kind,
                mtu: builder.mtu,
                offload: builder.offload,
                any_address: builder.any_address,
                forwarding: builder.forwarding,
                proxy: builder.proxy.clone(),
                detect_conflicts: builder.conflict_detection,
                addresses: Vec::new(),
                pending: Vec::new(),
                groups: Vec::new(),
                advertise: builder.advertise.clone().map(Arc::new),
                accept_advertisements: builder.accept_advertisements,
                temporary: Vec::new(),
                deprecated: Vec::new(),
                dns: Vec::new(),
                mtu6: None,
                hop_limit6: None,
                state,
            })));
            Ok(id)
        })?;
        let interface = Interface {
            stack: self.clone(),
            id,
        };
        if let Kind::Ethernet(address) = builder.kind {
            // An address on the link itself, which neighbor discovery speaks from (RFC 4291,
            // section 2.5.6), with an identifier that does not give the hardware address
            // away (RFC 7217).
            let on_link = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0);
            let addr = link::address::with_id(
                on_link,
                link::address::stable_id(&keys.interface, on_link, address, 0),
            );
            interface
                .add_address(Prefix::new(IpAddr::V6(addr), 64).expect("sixty-four bits fit"))?;
        }
        Ok(interface)
    }

    /// Adds a route for a prefix, in place of the one that was added for it before.
    pub fn add_route(&self, prefix: Prefix, route: Route) -> Result<()> {
        if route
            .gateway
            .is_some_and(|gateway| gateway.is_ipv4() != prefix.is_ipv4())
        {
            return Err(Error::InvalidInput);
        }
        self.inner.update(|config| {
            if config.interface(route.interface).is_none() {
                return Err(Error::InvalidInput);
            }
            let prefix = prefix.network();
            config.explicit.retain(|(existing, _)| *existing != prefix);
            config.explicit.push((
                prefix,
                Hop {
                    interface: route.interface,
                    gateway: route.gateway,
                },
            ));
            Ok(())
        })
    }

    /// Removes the route that was added for a prefix.
    pub fn remove_route(&self, prefix: Prefix) -> Result<()> {
        self.inner.update(|config| {
            let prefix = prefix.network();
            let before = config.explicit.len();
            config.explicit.retain(|(existing, _)| *existing != prefix);
            if config.explicit.len() == before {
                Err(Error::InvalidInput)
            } else {
                Ok(())
            }
        })
    }

    /// Sets the hooks of the stack, in place of those it had: code of the application that
    /// looks at every packet at five points of its way and may change, drop or take it.
    /// They are called in the order they are given in. A stack without hooks does nothing
    /// for them.
    pub fn set_hooks(&self, hooks: Vec<Arc<dyn Hook>>) {
        let _ = self.inner.update(|config| {
            config.hooks = hooks;
            Ok(())
        });
    }

    /// The loopback interface, which every stack has: `127.0.0.1/8` and `::1`.
    pub fn loopback(&self) -> Interface {
        Interface {
            stack: self.clone(),
            id: LOOPBACK,
        }
    }

    /// The latest moment a caller has named.
    pub fn now(&self) -> Instant {
        self.inner.now()
    }

    /// Asks for `waker` to be woken the next time [`Stack::next_timer`] moves to an earlier
    /// moment, as it does when an application's call sets a timer. Whoever sleeps until the
    /// next timer calls this before it reads the timer, and reads it again when it is woken.
    pub fn watch_timer(&self, waker: &std::task::Waker) {
        self.inner.alarm.watch(waker);
    }

    /// The blocks that payload is copied into.
    #[cfg(feature = "tokio")]
    pub(crate) fn pool(&self) -> &Pool {
        &self.inner.pool
    }

    /// The clock the stack was built with, if it was built with one.
    pub fn clock(&self) -> Option<Clock> {
        self.inner.clock.clone()
    }

    /// Whether `other` is a handle of this same stack.
    pub fn same(&self, other: &Stack) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// The earliest moment at which the stack has something to do on its own, if there is one.
    /// The caller calls [`Stack::advance`] then.
    pub fn next_timer(&self) -> Option<Instant> {
        self.inner
            .shards
            .iter()
            .filter_map(ShardCell::next_timer)
            .chain(self.inner.reassembly_deadline())
            .chain(self.inner.link_timers.next())
            .min()
    }

    /// Listens for connections to `local`.
    pub fn tcp_listen(&self, local: Local, options: ListenOptions) -> Result<TcpListener> {
        TcpListener::bind(self, local, options)
    }

    /// Opens a connection to `peer`: from `local`, or from the address that the route to the
    /// peer gives and a port the stack chooses where `local` leaves them open. The connection
    /// is being opened from this call on; the future that comes back is ready when the
    /// handshake is done.
    pub fn tcp_connect(
        &self,
        local: Option<SocketAddr>,
        peer: SocketAddr,
        options: TcpOptions,
    ) -> Connect {
        crate::socket::tcp::connect(self, local, peer, options)
    }

    /// How many connections the stack has, the ones that are being opened or closed included.
    pub fn connection_count(&self) -> usize {
        self.inner.connections.load(Ordering::Relaxed)
    }

    /// The connections of the stack, each with its two ends and what it knows about itself:
    /// those that are being opened or closed, and those that have ended and that their
    /// applications still hold. The list is put together shard by shard, so that it shows
    /// each connection as it was at some moment of the call.
    pub fn connections(&self) -> Vec<Connection> {
        let mut connections = Vec::with_capacity(self.connection_count());
        for shard in &self.inner.shards {
            let shard = shard.lock();
            connections.extend(shard.each().map(|conn| Connection {
                local: conn.tuple.local,
                remote: conn.tuple.remote,
                info: conn.info(),
            }));
        }
        connections
    }

    /// Does what has come due by `now`.
    pub fn advance(&self, now: Instant) {
        let mut context = Context::new(&self.inner, now);
        demux::expire(&mut context);
        ip::expire_fragments(&mut context);
        link::expire(&mut context);
        context.finish();
    }

    /// Binds a UDP socket to `local`. A port of zero is one for the stack to choose.
    pub fn udp_bind(&self, local: Local, options: UdpOptions) -> Result<UdpSocket> {
        UdpSocket::bind(self, local, options)
    }

    /// The echo requests that arrive for addresses that are not the stack's, on interfaces
    /// that take packets to every address. There is one such queue at a time.
    pub fn pings(&self) -> Result<Pings> {
        Pings::open(self)
    }

    /// A socket that sends echo requests and receives what comes back for them: from
    /// `local`, or from whatever address the route to each destination gives.
    pub fn icmp_bind(&self, local: Option<IpAddr>) -> Result<IcmpSocket> {
        IcmpSocket::bind(self, local)
    }

    /// Watches an interface: the capture that comes back sees every frame that arrives on
    /// the interface and every packet that leaves through it from now on.
    pub fn capture(&self, interface: &Interface) -> Result<Capture> {
        Capture::open(self, interface.id)
    }

    /// A raw socket for the IP protocol with the number `protocol`.
    pub fn raw_bind(&self, protocol: u8) -> Result<RawSocket> {
        RawSocket::bind(self, protocol)
    }

    /// The counters of the stack.
    pub fn stats(&self) -> &Stats {
        &self.inner.stats
    }

    /// How many bytes the queues of the stack hold.
    pub fn memory_used(&self) -> u64 {
        self.inner.memory.used()
    }

    /// Changes the budget for future queue growth. Existing bytes remain valid.
    pub fn set_memory_limit(&self, bytes: u64) {
        self.inner.memory.set_limit(bytes);
    }

    /// Where a packet to `dst` would go: the interface, the next hop and the source address.
    pub fn route(&self, dst: IpAddr) -> Result<(Interface, IpAddr, IpAddr)> {
        let config = self.inner.config();
        let path = ip::route(&config, dst, None, None)?;
        Ok((
            Interface {
                stack: self.clone(),
                id: path.interface.id,
            },
            path.next_hop,
            path.src,
        ))
    }
}

/// Replaces the interface `id` by what `change` makes of it.
fn change_interface(
    inner: &Inner,
    id: u32,
    change: impl FnOnce(&mut Iface) -> Result<()>,
) -> Result<()> {
    inner.update(|config| {
        let slot = config
            .interfaces
            .get_mut(id as usize)
            .and_then(Option::as_mut)
            .ok_or(Error::Closed)?;
        let mut iface = (**slot).clone();
        change(&mut iface)?;
        *slot = Arc::new(iface);
        Ok(())
    })
}

/// Gives the interface `id` an address; `temporary` marks one that is made to be used for
/// the connections the stack opens and to change after a while.
pub(crate) fn add_address(inner: &Inner, id: u32, address: Prefix, temporary: bool) -> Result<()> {
    let addr = address.addr();
    if addr.is_unspecified()
        || addr.is_multicast()
        || address
            .broadcast()
            .is_some_and(|broadcast| IpAddr::V4(broadcast) == addr)
    {
        return Err(Error::AddressNotAvailable);
    }
    let config = inner.config();
    if config.local.contains_key(&addr)
        || config.interfaces.iter().flatten().any(|iface| {
            iface
                .pending
                .iter()
                .any(|pending| pending.prefix.addr() == addr)
        })
    {
        return Err(Error::AddressInUse);
    }
    let probe = config
        .interface(id)
        .is_some_and(|iface| iface.link_address().is_some() && iface.detect_conflicts);
    change_interface(inner, id, |iface| {
        if probe {
            iface.pending.push(Pending {
                prefix: address,
                status: AddressStatus::Tentative,
            });
        } else {
            iface.addresses.push(address);
        }
        if temporary {
            iface.temporary.push(addr);
        }
        Ok(())
    })?;
    let iface = inner.config().interface(id).cloned().ok_or(Error::Closed)?;
    if let Some(link) = iface.state.link.as_ref() {
        let now = inner.time();
        // The routers on the link are told that the interface listens to the group that
        // solicitations for the address go to, before it asks for the address itself.
        if let IpAddr::V6(v6) = addr {
            let mut context = Context::new(inner, now);
            link::group::join(&mut context, &iface, IpAddr::V6(ndp::solicited_node(v6)));
            context.finish();
        }
        link::address::begin(inner, &iface, link, addr, probe, now);
    }
    Ok(())
}

/// Takes an address from the interface `id`.
pub(crate) fn remove_address(inner: &Inner, id: u32, addr: IpAddr) -> Result<()> {
    change_interface(inner, id, |iface| {
        let before = iface.addresses.len() + iface.pending.len();
        iface.addresses.retain(|prefix| prefix.addr() != addr);
        iface
            .pending
            .retain(|pending| pending.prefix.addr() != addr);
        iface.temporary.retain(|known| *known != addr);
        iface.deprecated.retain(|known| *known != addr);
        if iface.addresses.len() + iface.pending.len() == before {
            Err(Error::AddressNotAvailable)
        } else {
            Ok(())
        }
    })?;
    let iface = inner.config().interface(id).cloned().ok_or(Error::Closed)?;
    if let Some(link) = iface.state.link.as_ref() {
        link.probing.forget(addr);
        if let IpAddr::V6(v6) = addr {
            let mut context = Context::new(inner, inner.time());
            link::group::leave(&mut context, &iface, IpAddr::V6(ndp::solicited_node(v6)));
            context.finish();
        }
    }
    Ok(())
}

/// A connection as [`Stack::connections`] lists it.
#[derive(Clone, Debug)]
pub struct Connection {
    /// The end of the connection at the stack.
    pub local: SocketAddr,
    /// The end of the connection at the peer.
    pub remote: SocketAddr,
    /// What the connection knows about itself.
    pub info: crate::tcp::Info,
}

/// An interface of a stack.
#[derive(Clone, Debug)]
pub struct Interface {
    stack: Stack,
    id: u32,
}

impl Interface {
    /// The set-up of an interface over a device of IP packets, such as a TUN device.
    pub fn ip() -> InterfaceBuilder {
        InterfaceBuilder {
            kind: Kind::Ip,
            mtu: 1500,
            ports: 1,
            offload: Offload::default(),
            any_address: false,
            forwarding: false,
            proxy: Vec::new(),
            conflict_detection: true,
            advertise: None,
            accept_advertisements: false,
        }
    }

    /// The set-up of an interface over a device of Ethernet frames, such as a TAP device or
    /// the network card of a virtual machine, with the hardware address `address`. The
    /// interface finds the hardware addresses of the hosts on its link by ARP and neighbor
    /// discovery, and has an IPv6 address on the link from the start.
    pub fn ethernet(address: ethernet::Address) -> InterfaceBuilder {
        InterfaceBuilder {
            kind: Kind::Ethernet(address),
            ..Interface::ip()
        }
    }

    /// The number of the interface in its stack.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Takes the interface out of its stack. Its addresses go with it, and so do the routes
    /// that were added through it and what it learned from the routers on its link. The
    /// packets that wait in its ports, or for its neighbors to answer, are dropped. From then
    /// on its ports take no frames and have no packets for the device, and the loops `drive`
    /// and `output` return for them; the methods of the interface find nothing, or fail with
    /// [`Error::Closed`]. No other interface gets its number. Connections and sockets of its
    /// addresses stay as they are when an address is taken away.
    ///
    /// An interface that advertises itself as a router is to tell the hosts on its link that
    /// it no longer does, with [`Interface::advertise`], and to have its ports written to the
    /// device before it is removed. The loopback interface cannot be removed.
    pub fn remove(&self) -> Result<()> {
        if self.id == LOOPBACK {
            return Err(Error::InvalidInput);
        }
        let inner = &self.stack.inner;
        let removed = inner.update(|config| {
            let iface = config
                .interfaces
                .get_mut(self.id as usize)
                .and_then(Option::take)
                .ok_or(Error::Closed)?;
            config.explicit.retain(|(_, hop)| hop.interface != self.id);
            config.learned.retain(|(owner, ..)| *owner != self.id);
            Ok(iface)
        })?;
        let now = inner.time();
        let mut context = Context::new(inner, now);
        link::remove(&mut context, &removed);
        context.finish();
        crate::port::remove(inner, &removed.state, now);
        Ok(())
    }

    fn iface(&self) -> Result<Arc<Iface>> {
        self.stack
            .inner
            .config()
            .interface(self.id)
            .cloned()
            .ok_or(Error::Closed)
    }

    fn change(&self, change: impl FnOnce(&mut Iface) -> Result<()>) -> Result<()> {
        change_interface(&self.stack.inner, self.id, change)
    }

    /// Gives the interface an address. The prefix of the address is on the link: the stack
    /// routes it to this interface.
    ///
    /// On an Ethernet interface the address is not in use at once: the interface first
    /// looks whether another host on the link has it, which takes about a second for an
    /// IPv6 address and several for an IPv4 address. [`Interface::address_status`] tells how
    /// far that is. An interface that was set up without that check uses the address from
    /// this call on.
    pub fn add_address(&self, address: Prefix) -> Result<()> {
        add_address(&self.stack.inner, self.id, address, false)
    }

    /// Takes an address from the interface.
    pub fn remove_address(&self, addr: IpAddr) -> Result<()> {
        remove_address(&self.stack.inner, self.id, addr)
    }

    /// Has the interface advertise itself as a router to the hosts on its link, with what
    /// `advertised` says, or stop doing so. Hosts that take the advertisements make their
    /// addresses from the prefixes and send what is not for their link to this interface.
    pub fn advertise(&self, advertised: Option<RouterAdvertisements>) -> Result<()> {
        let inner = &self.stack.inner;
        let before = self.iface()?;
        if before.link_address().is_none()
            || advertised
                .as_ref()
                .is_some_and(|advertised| advertised.prefixes.iter().any(Prefix::is_ipv4))
        {
            return Err(Error::InvalidInput);
        }
        let advertised = advertised.map(Arc::new);
        self.change(|iface| {
            iface.advertise = advertised.clone();
            Ok(())
        })?;
        let now = inner.time();
        match (&before.advertise, &advertised) {
            (_, Some(_)) => link::router::begin(inner, &before, now),
            (Some(old), None) => {
                let mut context = Context::new(inner, now);
                link::router::end(&mut context, &self.iface()?, old);
                context.finish();
            }
            (None, None) => {}
        }
        Ok(())
    }

    /// The DNS servers that the routers on the link have advertised to the interface.
    pub fn dns_servers(&self) -> Vec<Ipv6Addr> {
        self.iface()
            .map(|iface| iface.dns.clone())
            .unwrap_or_default()
    }

    /// Has the interface listen to a multicast group: what is sent to the group arrives at
    /// the sockets of the stack, and the routers on the link are told that someone here
    /// listens.
    pub fn join_group(&self, group: IpAddr) -> Result<()> {
        if !group.is_multicast() {
            return Err(Error::InvalidInput);
        }
        self.change(|iface| {
            if iface.groups.contains(&group) {
                return Err(Error::AddressInUse);
            }
            iface.groups.push(group);
            Ok(())
        })?;
        let inner = &self.stack.inner;
        let mut context = Context::new(inner, inner.time());
        link::group::join(&mut context, &self.iface()?, group);
        context.finish();
        Ok(())
    }

    /// Has the interface stop listening to a multicast group, and tells the routers on the
    /// link.
    pub fn leave_group(&self, group: IpAddr) -> Result<()> {
        self.change(|iface| {
            let before = iface.groups.len();
            iface.groups.retain(|joined| *joined != group);
            if iface.groups.len() == before {
                Err(Error::AddressNotAvailable)
            } else {
                Ok(())
            }
        })?;
        let inner = &self.stack.inner;
        let mut context = Context::new(inner, inner.time());
        link::group::leave(&mut context, &self.iface()?, group);
        context.finish();
        Ok(())
    }

    /// The multicast groups the application has the interface listen to.
    pub fn groups(&self) -> Vec<IpAddr> {
        self.iface()
            .map(|iface| iface.groups.clone())
            .unwrap_or_default()
    }

    /// The addresses of the interface that are in use.
    pub fn addresses(&self) -> Vec<Prefix> {
        self.iface()
            .map(|iface| iface.addresses.clone())
            .unwrap_or_default()
    }

    /// How far an address that the interface was given is in use; `None` for an address
    /// it was not given.
    pub fn address_status(&self, addr: IpAddr) -> Option<AddressStatus> {
        let iface = self.iface().ok()?;
        if iface.addresses.iter().any(|prefix| prefix.addr() == addr) {
            return Some(AddressStatus::Assigned);
        }
        iface
            .pending
            .iter()
            .find(|pending| pending.prefix.addr() == addr)
            .map(|pending| pending.status)
    }

    /// The hardware address of an Ethernet interface.
    pub fn link_address(&self) -> Option<ethernet::Address> {
        self.iface().ok()?.link_address()
    }

    /// The largest IP packet the interface carries.
    pub fn mtu(&self) -> usize {
        self.iface().map_or(0, |iface| iface.mtu)
    }

    /// Sets the largest IP packet the interface carries.
    pub fn set_mtu(&self, mtu: usize) -> Result<()> {
        if !(68..=65_535).contains(&mtu) {
            return Err(Error::InvalidInput);
        }
        self.change(|iface| {
            iface.mtu = mtu;
            Ok(())
        })
    }

    /// How many ports the interface has.
    pub fn ports(&self) -> usize {
        self.iface().map_or(0, |iface| iface.state.ports.len())
    }

    /// The port with this index: the input and output of one packet queue of the device.
    ///
    /// # Panics
    ///
    /// When the interface was removed, or has no port of this index.
    pub fn port(&self, index: usize) -> Port {
        let iface = self.iface().expect("the interface is part of its stack");
        assert!(
            index < iface.state.ports.len(),
            "an interface of {} ports has no port {index}",
            iface.state.ports.len()
        );
        Port::new(self.stack.clone(), iface.state.clone(), self.id, index)
    }

    /// What the interface has received and sent so far.
    pub fn traffic(&self) -> Traffic {
        self.iface()
            .map(|iface| iface.state.counters.get())
            .unwrap_or_default()
    }
}

/// Where the packets for a prefix go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    interface: u32,
    gateway: Option<IpAddr>,
}

impl Route {
    /// Out through `interface`, to destinations that are on its link.
    pub fn through(interface: &Interface) -> Route {
        Route {
            interface: interface.id,
            gateway: None,
        }
    }

    /// The same route with a router on the link that the packets are handed to.
    pub fn via(mut self, gateway: IpAddr) -> Route {
        self.gateway = Some(gateway);
        self
    }
}
