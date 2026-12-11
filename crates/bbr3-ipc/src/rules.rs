use crate::error::IpcError;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::{NonZeroU16, NonZeroU32};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct RuleId(pub NonZeroU32);

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[must_use]
pub const fn is_valid_unicast_target(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            let [first, ..] = v4.octets();
            first != 0 && !v4.is_broadcast()
        }
        IpAddr::V6(v6) => !v6.is_unicast_link_local() && v6.to_ipv4_mapped().is_none(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct ValidTargetIp(IpAddr);

impl ValidTargetIp {
    /// # Errors
    /// Returns `IpcError::InvalidTarget` when the IP is loopback, unspecified, multicast, broadcast, link-local, or IPv4-mapped.
    pub fn parse(ip: IpAddr) -> Result<Self, IpcError> {
        if !is_valid_unicast_target(ip) {
            return Err(IpcError::InvalidTarget(format!(
                "address {ip} is not an acceleratable unicast peer"
            )));
        }
        Ok(Self(ip))
    }

    #[must_use]
    pub const fn addr(self) -> IpAddr {
        self.0
    }
}

impl fmt::Display for ValidTargetIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct ValidTargetPrefix {
    network: IpAddr,
    prefix_len: u8,
}

impl ValidTargetPrefix {
    /// # Errors
    /// Returns `IpcError::InvalidTarget` when the CIDR syntax, prefix length, or address range is invalid.
    pub fn parse_str(input: &str) -> Result<Self, IpcError> {
        let trimmed = input.trim();
        let Some((addr_part, len_part)) = trimmed.split_once('/') else {
            return Err(IpcError::InvalidTarget(format!(
                "CIDR '{trimmed}' missing '/' prefix length"
            )));
        };
        let ip: IpAddr = addr_part
            .trim()
            .parse()
            .map_err(|_| IpcError::InvalidTarget(format!("invalid IP in CIDR '{trimmed}'")))?;
        let prefix_len: u8 = len_part.trim().parse().map_err(|_| {
            IpcError::InvalidTarget(format!("invalid prefix length in CIDR '{trimmed}'"))
        })?;
        if prefix_len == 0 {
            return Err(IpcError::InvalidTarget(
                "zero-length wildcard prefix /0 is not permitted; use explicit subnets".into(),
            ));
        }
        let network = match ip {
            IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return Err(IpcError::InvalidTarget(format!(
                        "IPv4 prefix length {prefix_len} exceeds 32"
                    )));
                }
                let mask = !0u32 << (32 - u32::from(prefix_len));
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
            }
            IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return Err(IpcError::InvalidTarget(format!(
                        "IPv6 prefix length {prefix_len} exceeds 128"
                    )));
                }
                let mask = !0u128 << (128 - u32::from(prefix_len));
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
        };
        if !is_valid_unicast_target(network) {
            return Err(IpcError::InvalidTarget(format!(
                "CIDR network {network}/{prefix_len} falls in a non-acceleratable address range"
            )));
        }
        Ok(Self {
            network,
            prefix_len,
        })
    }

    #[must_use]
    pub const fn network(&self) -> IpAddr {
        self.network
    }

    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(candidate)) => {
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    !0u32 << (32 - u32::from(self.prefix_len))
                };
                (u32::from(candidate) & mask) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(candidate)) => {
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    !0u128 << (128 - u32::from(self.prefix_len))
                };
                (u128::from(candidate) & mask) == u128::from(net)
            }
            _ => false,
        }
    }

    #[must_use]
    pub fn ip_bounds(&self) -> (IpAddr, IpAddr) {
        match self.network {
            IpAddr::V4(net) => {
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    !0u32 << (32 - u32::from(self.prefix_len))
                };
                let lo = u32::from(net) & mask;
                let hi = lo | !mask;
                (
                    IpAddr::V4(Ipv4Addr::from(lo)),
                    IpAddr::V4(Ipv4Addr::from(hi)),
                )
            }
            IpAddr::V6(net) => {
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    !0u128 << (128 - u32::from(self.prefix_len))
                };
                let lo = u128::from(net) & mask;
                let hi = lo | !mask;
                (
                    IpAddr::V6(Ipv6Addr::from(lo)),
                    IpAddr::V6(Ipv6Addr::from(hi)),
                )
            }
        }
    }
}

impl fmt::Display for ValidTargetPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct DomainName(String);

impl DomainName {
    /// # Errors
    /// Returns `IpcError::InvalidDomain` when the hostname violates RFC 1123 or is an IP literal.
    pub fn parse(input: &str) -> Result<Self, IpcError> {
        let trimmed = input.trim().trim_end_matches('.');
        if trimmed.is_empty() || trimmed.len() > 253 {
            return Err(IpcError::InvalidDomain(
                "domain name must be 1..=253 ASCII characters".into(),
            ));
        }
        if trimmed.parse::<IpAddr>().is_ok() {
            return Err(IpcError::InvalidDomain(
                "IP literal must be configured as an IP target rather than a domain".into(),
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        let mut label_count = 0usize;
        let mut last_label = "";
        for label in lower.split('.') {
            label_count += 1;
            last_label = label;
            if label.is_empty() || label.len() > 63 {
                return Err(IpcError::InvalidDomain(format!(
                    "invalid domain label '{label}' in '{trimmed}'"
                )));
            }
            let bytes = label.as_bytes();
            let valid_edges = bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                && bytes.last().is_some_and(u8::is_ascii_alphanumeric);
            let valid_chars = bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-');
            if !valid_edges || !valid_chars {
                return Err(IpcError::InvalidDomain(format!(
                    "domain label '{label}' contains illegal characters or leading/trailing hyphen"
                )));
            }
        }
        if label_count < 2 || last_label.bytes().all(|b| b.is_ascii_digit()) {
            return Err(IpcError::InvalidDomain(format!(
                "domain '{trimmed}' must be a valid multi-label FQDN"
            )));
        }
        Ok(Self(lower))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum RuleTarget {
    Ip(ValidTargetIp),
    Cidr(ValidTargetPrefix),
    Domain(DomainName),
}

impl RuleTarget {
    /// # Errors
    /// Returns `IpcError` if the input matches none of IP, CIDR, or RFC 1123 domain.
    pub fn parse_auto(input: &str) -> Result<Self, IpcError> {
        let trimmed = input.trim();
        if trimmed.contains('/') {
            return ValidTargetPrefix::parse_str(trimmed).map(Self::Cidr);
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return ValidTargetIp::parse(ip).map(Self::Ip);
        }
        DomainName::parse(trimmed).map(Self::Domain)
    }

    #[must_use]
    pub fn display_target(&self) -> String {
        match self {
            Self::Ip(ip) => ip.to_string(),
            Self::Cidr(cidr) => cidr.to_string(),
            Self::Domain(domain) => domain.to_string(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PortSpec {
    #[default]
    Any,
    Single {
        port: NonZeroU16,
    },
    Range {
        start: NonZeroU16,
        end: NonZeroU16,
    },
}

impl PortSpec {
    /// # Errors
    /// Returns `IpcError::InvalidPortSpec` if port is 0, malformed, or `start > end`.
    pub fn parse_str(input: &str) -> Result<Self, IpcError> {
        let mut cleaned = input.trim().to_ascii_lowercase();
        if let Some(stripped) = cleaned.strip_suffix("/tcp") {
            cleaned = stripped.trim().to_owned();
        }
        if cleaned.is_empty() || matches!(cleaned.as_str(), "*" | "any" | "all") {
            return Ok(Self::Any);
        }
        let normalized = cleaned.replace(['–', '—'], "-");
        if let Some((lo_str, hi_str)) = normalized.split_once('-') {
            let lo_raw: u16 = lo_str.trim().parse().map_err(|_| {
                IpcError::InvalidPortSpec(format!("invalid start port in '{input}'"))
            })?;
            let hi_raw: u16 = hi_str
                .trim()
                .parse()
                .map_err(|_| IpcError::InvalidPortSpec(format!("invalid end port in '{input}'")))?;
            let Some(start) = NonZeroU16::new(lo_raw) else {
                return Err(IpcError::InvalidPortSpec("port 0 is invalid".into()));
            };
            let Some(end) = NonZeroU16::new(hi_raw) else {
                return Err(IpcError::InvalidPortSpec("port 0 is invalid".into()));
            };
            if start > end {
                return Err(IpcError::InvalidPortSpec(format!(
                    "port range start {start} exceeds end {end}"
                )));
            }
            if start == end {
                return Ok(Self::Single { port: start });
            }
            return Ok(Self::Range { start, end });
        }
        let single_raw: u16 = normalized
            .parse()
            .map_err(|_| IpcError::InvalidPortSpec(format!("invalid port '{input}'")))?;
        let Some(port) = NonZeroU16::new(single_raw) else {
            return Err(IpcError::InvalidPortSpec("port 0 is invalid".into()));
        };
        Ok(Self::Single { port })
    }

    #[must_use]
    pub const fn matches(self, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        match self {
            Self::Any => true,
            Self::Single { port: p } => port == p.get(),
            Self::Range { start, end } => port >= start.get() && port <= end.get(),
        }
    }

    #[must_use]
    pub fn display_tcp(self) -> String {
        match self {
            Self::Any => "* / TCP".into(),
            Self::Single { port } => format!("{port} / TCP"),
            Self::Range { start, end } => format!("{start} – {end} / TCP"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDirection {
    #[default]
    Outbound,
    Inbound,
    Both,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum RuleGateOverride {
    #[default]
    Inherit,
    Direct,
    RttGated {
        rtt_ms: u32,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AccelerationRule {
    pub id: RuleId,
    pub enabled: bool,
    #[serde(default)]
    pub note: String,
    pub target: RuleTarget,
    #[serde(default)]
    pub ports: PortSpec,
    #[serde(default)]
    pub direction: RuleDirection,
    #[serde(default)]
    pub gate: RuleGateOverride,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DnsRuleStatus {
    NotApplicable,
    Pending,
    Resolved {
        effective_ips: Vec<IpAddr>,
        ttl_remaining_s: u32,
        shared_ip_notice: bool,
    },
    PausedFailure {
        reason: String,
        failed_at_unix_ms: u64,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuleRuntimeSummary {
    pub priority: u32,
    pub rule: AccelerationRule,
    pub dns_status: DnsRuleStatus,
    pub active_flows: u32,
    pub total_matched_flows: u64,
    pub tx_bps: u64,
    pub rx_bps: u64,
}
