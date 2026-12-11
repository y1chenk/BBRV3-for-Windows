use crate::config::{Config, TakeoverGateMode};
use crate::control::dns_tracker::DnsSnapshot;
use bbr3_ipc::rules::{
    DnsRuleStatus, PortSpec, RuleDirection, RuleGateOverride, RuleId, RuleTarget,
    ValidTargetPrefix, is_valid_unicast_target,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;

const LEGACY_RULE_ID_BASE: u32 = 0x8000_0000;
/// Synthetic rule identifier used when `auto_accelerate_tcp` admits an eligible WAN TCP flow.
pub const AUTO_TCP_RULE_ID: u32 = 0x7FFF_FFFF;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct IpInterval {
    pub start: IpAddr,
    pub end: IpAddr,
}

impl IpInterval {
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.start, self.end, ip) {
            (IpAddr::V4(lo), IpAddr::V4(hi), IpAddr::V4(v)) => {
                let x = u32::from(v);
                x >= u32::from(lo) && x <= u32::from(hi)
            }
            (IpAddr::V6(lo), IpAddr::V6(hi), IpAddr::V6(v)) => {
                let x = u128::from(v);
                x >= u128::from(lo) && x <= u128::from(hi)
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MatchedRule {
    pub id: RuleId,
    pub direct_takeover: bool,
    pub effective_rtt_gate_ms: u32,
}

#[derive(Clone, Debug)]
enum CompiledTarget {
    Ip(IpAddr),
    Prefix(ValidTargetPrefix),
    IpList(Vec<IpAddr>),
}

impl CompiledTarget {
    fn matches(&self, ip: IpAddr) -> bool {
        match self {
            Self::Ip(expected) => *expected == ip,
            Self::Prefix(prefix) => prefix.contains(ip),
            Self::IpList(list) => list.contains(&ip),
        }
    }

    fn push_intervals(&self, v4: &mut Vec<(u32, u32)>, v6: &mut Vec<(u128, u128)>) {
        match self {
            Self::Ip(IpAddr::V4(ip)) => {
                let x = u32::from(*ip);
                v4.push((x, x));
            }
            Self::Ip(IpAddr::V6(ip)) => {
                let x = u128::from(*ip);
                v6.push((x, x));
            }
            Self::Prefix(prefix) => match prefix.ip_bounds() {
                (IpAddr::V4(lo), IpAddr::V4(hi)) => v4.push((u32::from(lo), u32::from(hi))),
                (IpAddr::V6(lo), IpAddr::V6(hi)) => v6.push((u128::from(lo), u128::from(hi))),
                _ => {}
            },
            Self::IpList(ips) => {
                for ip in ips {
                    match ip {
                        IpAddr::V4(a) => {
                            let x = u32::from(*a);
                            v4.push((x, x));
                        }
                        IpAddr::V6(a) => {
                            let x = u128::from(*a);
                            v6.push((x, x));
                        }
                    }
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
struct CompiledEntry {
    id: RuleId,
    target: CompiledTarget,
    ports: PortSpec,
    direct_takeover: bool,
    effective_rtt_gate_ms: u32,
}

#[derive(Clone, Debug, Default)]
pub struct CompiledRuleSet {
    epoch: u64,
    auto_accelerate_tcp: bool,
    auto_direct_takeover: bool,
    auto_rtt_gate_ms: u32,
    outbound: Vec<CompiledEntry>,
    inbound: Vec<CompiledEntry>,
    outbound_intervals: Vec<IpInterval>,
}

impl CompiledRuleSet {
    #[must_use]
    pub fn compile(config: &Config, dns: &DnsSnapshot, epoch: u64) -> Self {
        let mut outbound = Vec::new();
        let mut inbound = Vec::new();
        let global_direct = config.gate_mode == TakeoverGateMode::Direct || config.rtt_gate_ms == 0;

        for rule in config.rules.iter().filter(|r| r.enabled) {
            let compiled_target = match &rule.target {
                RuleTarget::Ip(vip) => CompiledTarget::Ip(vip.addr()),
                RuleTarget::Cidr(prefix) => CompiledTarget::Prefix(*prefix),
                RuleTarget::Domain(_) => match dns.by_rule.get(&rule.id) {
                    Some(DnsRuleStatus::Resolved { effective_ips, .. })
                        if !effective_ips.is_empty() =>
                    {
                        CompiledTarget::IpList(effective_ips.clone())
                    }
                    // Unresolved or failed DNS rules pause safely without affecting lower rules.
                    _ => continue,
                },
            };

            let (direct_takeover, effective_rtt_gate_ms) = match rule.gate {
                RuleGateOverride::Inherit => (global_direct, config.rtt_gate_ms),
                RuleGateOverride::Direct => (true, 0),
                RuleGateOverride::RttGated { rtt_ms } => (rtt_ms == 0, rtt_ms),
            };

            let entry = CompiledEntry {
                id: rule.id,
                target: compiled_target,
                ports: rule.ports,
                direct_takeover,
                effective_rtt_gate_ms,
            };

            match rule.direction {
                RuleDirection::Outbound => outbound.push(entry),
                RuleDirection::Inbound => inbound.push(entry),
                RuleDirection::Both => {
                    outbound.push(entry.clone());
                    inbound.push(entry);
                }
            }
        }

        // Synthesize backward-compatible legacy `target_ips` after explicit ordered rules
        // so existing `config.toml` and `bbr3-edge-relay add-ip` CLI continue working seamlessly.
        let mut legacy_offset = 1u32;
        for &ip in &config.target_ips {
            if !is_valid_unicast_target(ip) {
                continue;
            }
            let raw_id = LEGACY_RULE_ID_BASE.saturating_add(legacy_offset);
            legacy_offset = legacy_offset.saturating_add(1);
            let Some(nz) = NonZeroU32::new(raw_id) else {
                continue;
            };
            let direct = global_direct || config.direct_takeover_ips.contains(&ip);
            outbound.push(CompiledEntry {
                id: RuleId(nz),
                target: CompiledTarget::Ip(ip),
                ports: PortSpec::Any,
                direct_takeover: direct,
                effective_rtt_gate_ms: if direct { 0 } else { config.rtt_gate_ms },
            });
        }

        let outbound_intervals = build_disjoint_intervals(&outbound, config.auto_accelerate_tcp);
        Self {
            epoch,
            auto_accelerate_tcp: config.auto_accelerate_tcp,
            auto_direct_takeover: global_direct,
            auto_rtt_gate_ms: if global_direct { 0 } else { config.rtt_gate_ms },
            outbound,
            inbound,
            outbound_intervals,
        }
    }

    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    #[must_use]
    pub const fn auto_accelerate_tcp(&self) -> bool {
        self.auto_accelerate_tcp
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.auto_accelerate_tcp && self.outbound.is_empty() && self.inbound.is_empty()
    }

    /// Top-to-bottom first-match evaluation for outbound TCP SYNs.
    /// Zero heap allocations and zero locks in the data-plane hot path.
    #[must_use]
    pub fn match_outbound(&self, dst: SocketAddr) -> Option<MatchedRule> {
        let port = dst.port();
        let ip = dst.ip();
        for entry in &self.outbound {
            if entry.ports.matches(port) && entry.target.matches(ip) {
                return Some(MatchedRule {
                    id: entry.id,
                    direct_takeover: entry.direct_takeover,
                    effective_rtt_gate_ms: entry.effective_rtt_gate_ms,
                });
            }
        }
        if self.auto_accelerate_tcp
            && is_auto_tcp_eligible(ip)
            && let Some(nz) = NonZeroU32::new(AUTO_TCP_RULE_ID)
        {
            return Some(MatchedRule {
                id: RuleId(nz),
                direct_takeover: self.auto_direct_takeover,
                effective_rtt_gate_ms: self.auto_rtt_gate_ms,
            });
        }
        None
    }

    /// Top-to-bottom first-match evaluation for inbound TCP connections.
    #[must_use]
    pub fn match_inbound(&self, client_src: IpAddr, local_port: u16) -> Option<MatchedRule> {
        for entry in &self.inbound {
            if entry.ports.matches(local_port) && entry.target.matches(client_src) {
                return Some(MatchedRule {
                    id: entry.id,
                    direct_takeover: entry.direct_takeover,
                    effective_rtt_gate_ms: entry.effective_rtt_gate_ms,
                });
            }
        }
        None
    }

    #[must_use]
    pub fn disjoint_outbound_intervals(&self) -> &[IpInterval] {
        &self.outbound_intervals
    }
}

/// Determine whether an IP is eligible for Full-Auto TCP BBRv3 acceleration.
/// Excludes loopback, private RFC1918/ULA, link-local, CGNAT, multicast, broadcast, and unspecified
/// so local LAN services are never disrupted unless added as an explicit rule.
#[must_use]
pub fn is_auto_tcp_eligible(ip: IpAddr) -> bool {
    if !is_valid_unicast_target(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            !v4.is_private() && !v4.is_link_local() && !is_cgnat && a < 224
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xFE00) == 0xFC00;
            let is_link_local = (seg0 & 0xFFC0) == 0xFE80;
            !is_ula && !is_link_local
        }
    }
}

fn build_disjoint_intervals(
    entries: &[CompiledEntry],
    auto_accelerate_tcp: bool,
) -> Vec<IpInterval> {
    let mut v4_raw = Vec::new();
    let mut v6_raw = Vec::new();
    for entry in entries {
        entry.target.push_intervals(&mut v4_raw, &mut v6_raw);
    }
    if auto_accelerate_tcp {
        v4_raw.push((
            u32::from(Ipv4Addr::new(1, 0, 0, 0)),
            u32::from(Ipv4Addr::new(223, 255, 255, 255)),
        ));
        v6_raw.push((
            0x2000_0000_0000_0000_0000_0000_0000_0000u128,
            0x3FFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFFu128,
        ));
    }
    let mut out = Vec::new();
    for (lo, hi) in merge_u32_intervals(v4_raw) {
        out.push(IpInterval {
            start: IpAddr::V4(Ipv4Addr::from(lo)),
            end: IpAddr::V4(Ipv4Addr::from(hi)),
        });
    }
    for (lo, hi) in merge_u128_intervals(v6_raw) {
        out.push(IpInterval {
            start: IpAddr::V6(Ipv6Addr::from(lo)),
            end: IpAddr::V6(Ipv6Addr::from(hi)),
        });
    }
    out
}

fn merge_u32_intervals(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if ranges.is_empty() {
        return Vec::new();
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (lo, hi) in ranges {
        if let Some(last) = merged.last_mut()
            && lo <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(hi);
        } else {
            merged.push((lo, hi));
        }
    }
    merged
}

fn merge_u128_intervals(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if ranges.is_empty() {
        return Vec::new();
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (lo, hi) in ranges {
        if let Some(last) = merged.last_mut()
            && lo <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(hi);
        } else {
            merged.push((lo, hi));
        }
    }
    merged
}
