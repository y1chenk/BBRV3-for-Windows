use bbr3_ipc::{rules::AccelerationRule, schema::PerformanceProfileKind};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    path::Path,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    #[default]
    Auto,
    NativeXdp,
    GenericXdp,
    Windivert,
    Hybrid,
}

impl std::fmt::Display for BackendKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Auto => "auto",
            Self::NativeXdp => "native_xdp",
            Self::GenericXdp => "generic_xdp",
            Self::Windivert => "windivert",
            Self::Hybrid => "hybrid",
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayMode {
    #[default]
    LocalHost,
    Gateway,
}

impl std::fmt::Display for RelayMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::LocalHost => "local_host",
            Self::Gateway => "gateway",
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackPolicy {
    #[default]
    FailClosed,
    AllowGenericXdp,
    AllowWindivert,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RssStrategy {
    #[default]
    ToeplitzPortSteering,
    SymmetricHash,
    ShardPinned,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NumaPlacementPolicy {
    #[default]
    NicLocal,
    Explicit,
    RoundRobin,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureToggle {
    #[default]
    Auto,
    Enabled,
    Disabled,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LargePagesPolicy {
    #[default]
    Auto,
    Required,
    Disabled,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PollMode {
    #[default]
    Adaptive,
    BusyPoll,
    EventDriven,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacingMode {
    #[default]
    Adaptive,
    TscBusy,
    HybridTimer,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TakeoverGateMode {
    #[default]
    RttGated,
    Direct,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayTopology {
    #[default]
    L3Router,
    L2Bridge,
}

impl std::fmt::Display for GatewayTopology {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::L3Router => "l3_router",
            Self::L2Bridge => "l2_bridge",
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnselectedForwarding {
    #[default]
    KernelPass,
    XdpL2Bridge,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XdpRedirectMechanism {
    #[default]
    Auto,
    EbpfXskMap,
    XskMapProgram,
    PerQueueRule,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct BackendConfig {
    pub kind: BackendKind,
    pub mode: RelayMode,
    pub fallback_policy: FallbackPolicy,
    pub wire_port_start: u16,
    pub wire_port_end: u16,
    pub max_wfp_handles_per_numa: usize,
}

impl Default for BackendConfig {
    fn default() -> Self {
        Self {
            kind: BackendKind::Auto,
            mode: RelayMode::LocalHost,
            fallback_policy: FallbackPolicy::FailClosed,
            wire_port_start: 40960,
            wire_port_end: 49151,
            max_wfp_handles_per_numa: 4,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct InboundConfig {
    pub enabled: bool,
    pub ports: BTreeSet<u16>,
    pub gate_mode: TakeoverGateMode,
    pub rtt_gate_ms: Option<u32>,
    pub allowed_client_prefixes: Vec<String>,
    pub direct_client_prefixes: Vec<String>,
    pub bypass_client_prefixes: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GatewayRouteConfig {
    pub prefix: String,
    pub egress_interface: String,
    pub next_hop: Option<IpAddr>,
    pub vlan_id: Option<u16>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct GatewayConfig {
    pub topology: GatewayTopology,
    pub lan_interfaces: Vec<String>,
    pub wan_interfaces: Vec<String>,
    pub accelerated_prefixes: Vec<String>,
    pub direct_takeover_prefixes: Vec<String>,
    pub unselected_forwarding: UnselectedForwarding,
    pub preserve_vlan_tags: bool,
    pub routes: Vec<GatewayRouteConfig>,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            topology: GatewayTopology::L3Router,
            lan_interfaces: Vec::new(),
            wan_interfaces: Vec::new(),
            accelerated_prefixes: Vec::new(),
            direct_takeover_prefixes: Vec::new(),
            unselected_forwarding: UnselectedForwarding::KernelPass,
            preserve_vlan_tags: true,
            routes: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NicsConfig {
    pub allowlist: Vec<String>,
    pub denylist: Vec<String>,
    pub queue_ids: Vec<u32>,
    pub rss_strategy: RssStrategy,
    pub vlans: Vec<u16>,
    pub mtu_override: Option<u32>,
    pub gateway_routes: Vec<GatewayRouteConfig>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct NumaConfig {
    pub placement: NumaPlacementPolicy,
    pub nodes: Vec<u32>,
    pub cpu_affinity: Vec<String>,
    pub dedicated_polling_cores: bool,
    pub prefer_physical_cores: bool,
    pub rx_tx_split: bool,
}

impl Default for NumaConfig {
    fn default() -> Self {
        Self {
            placement: NumaPlacementPolicy::NicLocal,
            nodes: Vec::new(),
            cpu_affinity: Vec::new(),
            dedicated_polling_cores: false,
            prefer_physical_cores: true,
            rx_tx_split: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct XdpConfig {
    pub redirect_mechanism: XdpRedirectMechanism,
    pub ebpf_program_path: Option<String>,
    pub umem_frames_per_queue: u32,
    pub max_umem_frames_per_flow: u32,
    pub frame_size: u32,
    pub headroom: u16,
    pub rx_ring_size: u32,
    pub tx_ring_size: u32,
    pub fill_ring_size: u32,
    pub completion_ring_size: u32,
    pub batch_packets: usize,
    pub umem_spill_threshold_pct: u8,
    pub large_pages: LargePagesPolicy,
    pub tx_checksum_offload: FeatureToggle,
    pub rx_checksum_offload: FeatureToggle,
    pub hw_timestamps: FeatureToggle,
    pub poll_mode: PollMode,
}

impl Default for XdpConfig {
    fn default() -> Self {
        Self {
            redirect_mechanism: XdpRedirectMechanism::Auto,
            ebpf_program_path: None,
            umem_frames_per_queue: 8192,
            max_umem_frames_per_flow: 128,
            frame_size: 0,
            headroom: 128,
            rx_ring_size: 2048,
            tx_ring_size: 2048,
            fill_ring_size: 4096,
            completion_ring_size: 2048,
            batch_packets: 64,
            umem_spill_threshold_pct: 25,
            large_pages: LargePagesPolicy::Auto,
            tx_checksum_offload: FeatureToggle::Auto,
            rx_checksum_offload: FeatureToggle::Auto,
            hw_timestamps: FeatureToggle::Auto,
            poll_mode: PollMode::Adaptive,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub schema_version: u32,
    pub active_profile: PerformanceProfileKind,
    pub update_manifest_url: Option<String>,
    pub rules: Vec<AccelerationRule>,
    pub auto_accelerate_tcp: bool,
    pub target_ips: BTreeSet<IpAddr>,
    pub direct_takeover_ips: BTreeSet<IpAddr>,
    pub rtt_gate_ms: u32,
    pub gate_mode: TakeoverGateMode,
    pub max_flows: usize,
    pub probe_timeout_ms: u32,
    pub buffer_limit_mib: u32,
    pub per_flow_limit_mib: u32,
    pub backend: BackendConfig,
    pub inbound: InboundConfig,
    pub gateway: GatewayConfig,
    pub nics: NicsConfig,
    pub numa: NumaConfig,
    pub xdp: XdpConfig,
    pub runtime: RuntimeConfig,
    pub pacer: PacerConfig,
    pub telemetry: TelemetryConfig,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct PacerConfig {
    pub spin_window_us: u32,
    pub mode: PacingMode,
    pub quantum_bytes: u32,
    pub hw_pacing: FeatureToggle,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeConfig {
    pub workers: usize,
    pub pin_cores: bool,
    pub batch_packets: usize,
    pub capture_pool_slots: usize,
    pub queue_batches: usize,
    pub io_limit_mib: u32,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            workers: 0,
            pin_cores: true,
            batch_packets: 64,
            capture_pool_slots: 3,
            queue_batches: 32,
            io_limit_mib: 512,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct TelemetryConfig {
    pub listen: SocketAddr,
    pub sample_interval_ms: u32,
    pub detailed_queues: bool,
}

impl Default for PacerConfig {
    fn default() -> Self {
        Self {
            spin_window_us: 40,
            mode: PacingMode::Adaptive,
            quantum_bytes: 0,
            hw_pacing: FeatureToggle::Auto,
        }
    }
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 9090)),
            sample_interval_ms: 100,
            detailed_queues: true,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: 1,
            active_profile: PerformanceProfileKind::Balanced,
            update_manifest_url: None,
            rules: Vec::new(),
            auto_accelerate_tcp: false,
            target_ips: BTreeSet::new(),
            direct_takeover_ips: BTreeSet::new(),
            rtt_gate_ms: 50,
            gate_mode: TakeoverGateMode::RttGated,
            max_flows: 1024,
            probe_timeout_ms: 1000,
            buffer_limit_mib: 512,
            per_flow_limit_mib: 128,
            backend: BackendConfig::default(),
            inbound: InboundConfig::default(),
            gateway: GatewayConfig::default(),
            nics: NicsConfig::default(),
            numa: NumaConfig::default(),
            xdp: XdpConfig::default(),
            runtime: RuntimeConfig::default(),
            pacer: PacerConfig::default(),
            telemetry: TelemetryConfig::default(),
        }
    }
}

///
/// # Errors
/// The processor-group or CPU number is malformed or outside its supported range.
pub fn parse_cpu_spec(spec: &str) -> io::Result<(u16, u8)> {
    let spec = spec.trim();
    if let Some((g, c)) = spec.split_once(':') {
        let group: u16 = g.trim().parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid processor group in cpu_affinity",
            )
        })?;
        let cpu: u8 = c.trim().parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid processor number in cpu_affinity",
            )
        })?;
        if cpu >= 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "processor index within a Windows processor group must be < 64",
            ));
        }
        Ok((group, cpu))
    } else {
        let flat: u32 = spec.parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid cpu_affinity entry")
        })?;
        Ok((
            u16::try_from(flat / 64).map_err(io::Error::other)?,
            u8::try_from(flat % 64).map_err(io::Error::other)?,
        ))
    }
}

#[must_use]
pub const fn valid_target_ip(ip: &IpAddr) -> bool {
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || match ip {
            IpAddr::V4(v4) => v4.is_broadcast(),
            IpAddr::V6(v6) => v6.is_unicast_link_local() || v6.to_ipv4_mapped().is_some(),
        })
}

impl Config {
    ///
    /// # Errors
    /// The file cannot be read, parsed or validated.
    pub fn load(path: &Path) -> io::Result<Self> {
        let config: Self = toml::from_str(&fs::read_to_string(path)?).map_err(io::Error::other)?;
        config.validate()?;
        Ok(config)
    }

    #[must_use]
    pub fn effective_batch_packets(&self) -> usize {
        if self.xdp.batch_packets > 0 && self.backend.kind != BackendKind::Windivert {
            self.xdp.batch_packets
        } else {
            self.runtime.batch_packets
        }
    }

    #[must_use]
    pub fn wire_port_span(&self) -> u32 {
        u32::from(self.backend.wire_port_end)
            .saturating_sub(u32::from(self.backend.wire_port_start))
            + 1
    }

    #[must_use]
    pub fn is_direct_takeover(&self, peer: IpAddr) -> bool {
        self.gate_mode == TakeoverGateMode::Direct
            || self.rtt_gate_ms == 0
            || self.direct_takeover_ips.contains(&peer)
    }

    /// Validate configuration ranges, budgets, and mode invariants.
    ///
    /// # Errors
    /// A configured range, resource budget or mode combination is invalid.
    pub fn validate(&self) -> io::Result<()> {
        self.validate_core_and_runtime()?;
        self.validate_backend_and_network()?;
        self.validate_gateway_policy()?;
        self.validate_policy_prefixes()?;
        self.validate_xdp_geometry()
    }

    fn validate_core_and_runtime(&self) -> io::Result<()> {
        if self.schema_version == 0 || self.schema_version > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported configuration schema_version (supported: 1)",
            ));
        }
        if self.target_ips.iter().any(|ip| !valid_target_ip(ip))
            || self
                .direct_takeover_ips
                .iter()
                .any(|ip| !valid_target_ip(ip))
            || !self.telemetry.listen.ip().is_loopback()
            || self.telemetry.listen.port() == 0
            || !(10..=60_000).contains(&self.telemetry.sample_interval_ms)
            || self.max_flows == 0
            || self.buffer_limit_mib < 8
            || self.per_flow_limit_mib == 0
            || (self.runtime.workers > 0 && self.runtime.workers > self.max_flows)
            || self.runtime.batch_packets == 0
            || self.runtime.capture_pool_slots < 2
            || self.runtime.queue_batches == 0
            || self.runtime.io_limit_mib == 0
            || self.probe_timeout_ms == 0
            || self.rtt_gate_ms >= self.probe_timeout_ms
            || self.probe_timeout_ms > 30_000
            || self.pacer.spin_window_us > 10_000
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid peer, loopback listener, admission limit, or timer setting",
            ));
        }
        Ok(())
    }

    fn validate_backend_and_network(&self) -> io::Result<()> {
        if self.backend.max_wfp_handles_per_numa == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "backend.max_wfp_handles_per_numa must be >= 1",
            ));
        }
        if self.backend.kind == BackendKind::Windivert && self.runtime.batch_packets > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WinDivert backend requires runtime.batch_packets <= 255",
            ));
        }
        if self.backend.kind == BackendKind::NativeXdp
            && self.backend.fallback_policy != FallbackPolicy::FailClosed
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "explicit native_xdp backend requires fallback_policy = 'fail_closed'",
            ));
        }
        if self.backend.mode == RelayMode::Gateway && self.backend.kind == BackendKind::Windivert {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "gateway mode requires XDP data plane and does not accept legacy windivert-only backend",
            ));
        }
        if self.backend.wire_port_start < 1024
            || self.backend.wire_port_end < self.backend.wire_port_start
            || self.wire_port_span() < 64
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid wire port range (must be >= 1024 and span at least 64 ports)",
            ));
        }
        if self.inbound.ports.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "inbound TCP port 0 is invalid",
            ));
        }
        if self
            .inbound
            .ports
            .iter()
            .any(|p| (self.backend.wire_port_start..=self.backend.wire_port_end).contains(p))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "inbound server ports must not overlap reserved WAN wire_port range",
            ));
        }
        if let Some(gate) = self.inbound.rtt_gate_ms
            && gate >= self.probe_timeout_ms
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "inbound.rtt_gate_ms must be < probe_timeout_ms",
            ));
        }
        if self.nics.vlans.iter().any(|&v| v == 0 || v > 4094) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VLAN IDs must be within 1..=4094",
            ));
        }
        if let Some(mtu) = self.nics.mtu_override
            && !(68..=65_535).contains(&mtu)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "nics.mtu_override must be within 68..=65535",
            ));
        }
        for spec in &self.numa.cpu_affinity {
            parse_cpu_spec(spec)?;
        }
        Ok(())
    }

    fn validate_policy_prefixes(&self) -> io::Result<()> {
        let lists = [
            &self.inbound.allowed_client_prefixes,
            &self.inbound.direct_client_prefixes,
            &self.inbound.bypass_client_prefixes,
            &self.gateway.accelerated_prefixes,
            &self.gateway.direct_takeover_prefixes,
        ];
        for prefix in lists.into_iter().flatten() {
            validate_cidr(prefix)?;
        }
        for route in &self.gateway.routes {
            let address = validate_cidr(&route.prefix)?;
            if route.egress_interface.trim().is_empty()
                || route
                    .vlan_id
                    .is_some_and(|vlan| !(1..=4094).contains(&vlan))
                || route.next_hop.is_some_and(|hop| {
                    hop.is_ipv4() != address.is_ipv4() || hop.is_multicast() || hop.is_unspecified()
                })
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid gateway route interface, VLAN or next hop",
                ));
            }
        }
        Ok(())
    }

    fn validate_gateway_policy(&self) -> io::Result<()> {
        if self.backend.mode != RelayMode::Gateway {
            return Ok(());
        }
        if self.gateway.topology == GatewayTopology::L2Bridge {
            if self.gateway.unselected_forwarding != UnselectedForwarding::XdpL2Bridge
                || !self.gateway.preserve_vlan_tags
                || self.gateway.lan_interfaces.is_empty()
                || self.gateway.lan_interfaces.len() != self.gateway.wan_interfaces.len()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "L2 gateway requires explicit paired LAN/WAN interfaces, xdp_l2_bridge forwarding and VLAN preservation",
                ));
            }
        } else if self.gateway.unselected_forwarding != UnselectedForwarding::KernelPass {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "L3 gateway requires kernel pass for non-TCP traffic",
            ));
        }
        Ok(())
    }

    fn validate_xdp_geometry(&self) -> io::Result<()> {
        if !self.xdp.umem_frames_per_queue.is_power_of_two()
            || self.xdp.umem_frames_per_queue < 256
            || self.xdp.max_umem_frames_per_flow == 0
            || self.xdp.max_umem_frames_per_flow > self.xdp.umem_frames_per_queue / 2
            || !matches!(self.xdp.frame_size, 0 | 2048 | 4096 | 8192 | 16384)
            || self.xdp.headroom > 1024
            || !self.xdp.rx_ring_size.is_power_of_two()
            || !self.xdp.tx_ring_size.is_power_of_two()
            || !self.xdp.fill_ring_size.is_power_of_two()
            || !self.xdp.completion_ring_size.is_power_of_two()
            || self.xdp.rx_ring_size < 64
            || self.xdp.tx_ring_size < 64
            || self.xdp.fill_ring_size < 64
            || self.xdp.completion_ring_size < 64
            || !(5..=90).contains(&self.xdp.umem_spill_threshold_pct)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid XDP ring geometry, per-flow UMEM quota, or spill threshold",
            ));
        }
        Ok(())
    }

    /// Serialize independent CLI writers across processes; rename only after a
    /// complete, flushed TOML has been staged on the same volume.
    ///
    /// # Errors
    /// The configuration cannot be loaded, edited, validated or persisted.
    pub fn edit_target(path: &Path, peer: IpAddr, add: bool) -> io::Result<()> {
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("config filename required"))?
            .to_string_lossy();
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_file_name(format!(".{name}.lock")))?;
        lock.lock()?;
        let mut config = Self::load(path)?;
        let changed = if add {
            config.target_ips.insert(peer)
        } else {
            config.target_ips.remove(&peer)
        };
        if !changed {
            return Ok(());
        }
        config.validate()?;
        let temp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
        let result = (|| {
            let mut file = File::create(&temp)?;
            file.write_all(
                toml::to_string_pretty(&config)
                    .map_err(io::Error::other)?
                    .as_bytes(),
            )?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temp, path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }
}

fn validate_cidr(cidr: &str) -> io::Result<IpAddr> {
    let (address, prefix) = cidr.trim().split_once('/').map_or_else(
        || (cidr.trim(), None),
        |(ip, len)| (ip.trim(), Some(len.trim())),
    );
    let address: IpAddr = address.parse().map_err(io::Error::other)?;
    if let Some(prefix) = prefix {
        let prefix = prefix.parse::<u8>().map_err(io::Error::other)?;
        if prefix > if address.is_ipv4() { 32 } else { 128 } {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "CIDR prefix length out of range",
            ));
        }
    }
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_xdp_requires_fail_closed_and_supports_direct_takeover() {
        let mut cfg = Config::default();
        cfg.backend.kind = BackendKind::NativeXdp;
        cfg.rtt_gate_ms = 0;
        assert!(cfg.validate().is_ok());
        assert!(cfg.is_direct_takeover("198.51.100.10".parse().unwrap()));

        cfg.backend.fallback_policy = FallbackPolicy::AllowWindivert;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_invalid_gateway_and_inbound_policy_prefixes() {
        let mut cfg = Config::default();
        cfg.inbound
            .allowed_client_prefixes
            .push("192.0.2.1/33".into());
        assert!(cfg.validate().is_err());
        cfg.inbound.allowed_client_prefixes.clear();
        cfg.backend.mode = RelayMode::Gateway;
        cfg.gateway.topology = GatewayTopology::L2Bridge;
        assert!(cfg.validate().is_err());
        cfg.gateway.unselected_forwarding = UnselectedForwarding::XdpL2Bridge;
        cfg.gateway.lan_interfaces.push("lan".into());
        cfg.gateway.wan_interfaces.push("wan".into());
        assert!(cfg.validate().is_ok());
        cfg.gateway.accelerated_prefixes.push("not-a-prefix".into());
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn inbound_ports_cannot_overlap_reserved_wire_ports() {
        let mut cfg = Config::default();
        cfg.inbound.enabled = true;
        cfg.inbound.ports.insert(443);
        assert!(cfg.validate().is_ok());

        cfg.inbound.ports.insert(cfg.backend.wire_port_start);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn cpu_affinity_supports_processor_groups_and_flat_indices() {
        assert_eq!(parse_cpu_spec("0:5").unwrap(), (0, 5));
        assert_eq!(parse_cpu_spec("2:19").unwrap(), (2, 19));
        assert_eq!(parse_cpu_spec("130").unwrap(), (2, 2));
        assert!(parse_cpu_spec("0:64").is_err());
    }

    #[test]
    fn config_example_toml_parses_and_validates_cleanly() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");
        let cfg = Config::load(&path).expect("config.example.toml must parse and validate");
        assert!(cfg.validate().is_ok());
    }
}
