use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    path::Path,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub target_ips: BTreeSet<IpAddr>,
    pub rtt_gate_ms: u32,
    pub max_flows: usize,
    pub probe_timeout_ms: u32,
    pub buffer_limit_mib: u32,
    pub per_flow_limit_mib: u32,
    pub runtime: RuntimeConfig,
    pub pacer: PacerConfig,
    pub telemetry: TelemetryConfig,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PacerConfig {
    pub spin_window_us: u32,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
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
            batch_packets: 32,
            capture_pool_slots: 3,
            queue_batches: 16,
            io_limit_mib: 128,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TelemetryConfig {
    pub listen: SocketAddr,
}
impl Default for PacerConfig {
    fn default() -> Self {
        Self { spin_window_us: 40 }
    }
}
impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 9090)),
        }
    }
}
impl Default for Config {
    fn default() -> Self {
        Self {
            target_ips: BTreeSet::new(),
            rtt_gate_ms: 50,
            max_flows: 64,
            probe_timeout_ms: 1000,
            buffer_limit_mib: 256,
            per_flow_limit_mib: 128,
            runtime: Default::default(),
            pacer: Default::default(),
            telemetry: Default::default(),
        }
    }
}
impl Config {
    pub fn load(path: &Path) -> io::Result<Self> {
        let config: Self = toml::from_str(&fs::read_to_string(path)?).map_err(io::Error::other)?;
        config.validate()?;
        Ok(config)
    }
    pub fn validate(&self) -> io::Result<()> {
        if self.target_ips.iter().any(|ip| {
            ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || match ip {
                    IpAddr::V4(ip) => ip.is_broadcast(),
                    IpAddr::V6(ip) => ip.is_unicast_link_local() || ip.to_ipv4_mapped().is_some(),
                }
        }) || self.target_ips.len() > 128
            || !self.telemetry.listen.ip().is_loopback()
            || self.telemetry.listen.port() == 0
            || !(1..=4096).contains(&self.max_flows)
            || !(8..=8192).contains(&self.buffer_limit_mib)
            || !(1..=4096).contains(&self.per_flow_limit_mib)
            || self.runtime.workers > 256
            || self.runtime.workers > self.max_flows
            || !(1..=255).contains(&self.runtime.batch_packets)
            || !(2..=64).contains(&self.runtime.capture_pool_slots)
            || !(1..=1024).contains(&self.runtime.queue_batches)
            || !(1..=8192).contains(&self.runtime.io_limit_mib)
            || self.rtt_gate_ms >= self.probe_timeout_ms
            || self.probe_timeout_ms > 30_000
            || self.pacer.spin_window_us > 2000
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid peer, loopback listener, admission limit, or timer setting",
            ));
        }
        Ok(())
    }
    /// Serialize independent CLI writers across processes; rename only after a
    /// complete, flushed TOML has been staged on the same volume.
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
