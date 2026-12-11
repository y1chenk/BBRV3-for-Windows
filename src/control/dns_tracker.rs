use bbr3_ipc::rules::{
    AccelerationRule, DnsRuleStatus, RuleId, RuleTarget, is_valid_unicast_target,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

pub const MIN_DNS_TTL_SECS: u32 = 15;
pub const MAX_DNS_TTL_SECS: u32 = 3600;
pub const DNS_FAILURE_RETRY_SECS: u32 = 15;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsRecordSet {
    pub ips: Vec<IpAddr>,
    pub min_ttl_secs: u32,
}

pub trait DnsResolverPort: Send + Sync {
    /// # Errors
    /// Returns a descriptive error string when DNS resolution fails or times out.
    fn resolve_domain(&self, domain: &str) -> Result<DnsRecordSet, String>;
}

/// Cross-platform fallback resolver using OS `getaddrinfo` when Win32 `DnsQuery_W` is not wired.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemAddrInfoResolver;

impl DnsResolverPort for SystemAddrInfoResolver {
    fn resolve_domain(&self, domain: &str) -> Result<DnsRecordSet, String> {
        let addrs = (domain, 443u16)
            .to_socket_addrs()
            .map_err(|e| e.to_string())?;
        let mut unique = BTreeSet::new();
        for sa in addrs {
            if is_valid_unicast_target(sa.ip()) {
                unique.insert(sa.ip());
            }
        }
        if unique.is_empty() {
            return Err("no acceleratable unicast A/AAAA records found".into());
        }
        Ok(DnsRecordSet {
            ips: unique.into_iter().collect(),
            min_ttl_secs: 60,
        })
    }
}

#[derive(Clone, Debug)]
enum CachedDomainState {
    Resolved {
        ips: Vec<IpAddr>,
        expires_at: Instant,
    },
    PausedFailure {
        reason: String,
        failed_at_unix_ms: u64,
        retry_at: Instant,
    },
}

#[derive(Clone, Debug, Default)]
pub struct DnsSnapshot {
    pub by_rule: BTreeMap<RuleId, DnsRuleStatus>,
}

pub struct DnsTracker<R: DnsResolverPort> {
    resolver: R,
    cache: BTreeMap<String, CachedDomainState>,
}

impl<R: DnsResolverPort> DnsTracker<R> {
    #[must_use]
    pub const fn new(resolver: R) -> Self {
        Self {
            resolver,
            cache: BTreeMap::new(),
        }
    }

    pub const fn resolver_mut(&mut self) -> &mut R {
        &mut self.resolver
    }

    /// Refresh expired or newly added domain rules on the control plane.
    /// Returns `true` if any domain's effective IP set or pause status changed.
    pub fn refresh_due(
        &mut self,
        rules: &[AccelerationRule],
        now: Instant,
        now_unix_ms: u64,
        force: bool,
    ) -> bool {
        let active_domains: BTreeSet<String> = rules
            .iter()
            .filter(|r| r.enabled)
            .filter_map(|r| match &r.target {
                RuleTarget::Domain(d) => Some(d.as_str().to_owned()),
                RuleTarget::Ip(_) | RuleTarget::Cidr(_) => None,
            })
            .collect();

        let prev_len = self.cache.len();
        self.cache
            .retain(|domain, _| active_domains.contains(domain));
        let mut changed = self.cache.len() != prev_len;

        for domain in active_domains {
            let due = force
                || match self.cache.get(&domain) {
                    None => true,
                    Some(CachedDomainState::Resolved { expires_at, .. }) => now >= *expires_at,
                    Some(CachedDomainState::PausedFailure { retry_at, .. }) => now >= *retry_at,
                };
            if !due {
                continue;
            }
            let next_state = match self.resolver.resolve_domain(&domain) {
                Ok(records) => {
                    let valid_ips: Vec<IpAddr> = records
                        .ips
                        .into_iter()
                        .filter(|ip| is_valid_unicast_target(*ip))
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    if valid_ips.is_empty() {
                        CachedDomainState::PausedFailure {
                            reason: "DNS returned zero valid unicast target IPs".into(),
                            failed_at_unix_ms: now_unix_ms,
                            retry_at: now + Duration::from_secs(u64::from(DNS_FAILURE_RETRY_SECS)),
                        }
                    } else {
                        let clamped_ttl = records
                            .min_ttl_secs
                            .clamp(MIN_DNS_TTL_SECS, MAX_DNS_TTL_SECS);
                        CachedDomainState::Resolved {
                            ips: valid_ips,
                            expires_at: now + Duration::from_secs(u64::from(clamped_ttl)),
                        }
                    }
                }
                Err(reason) => CachedDomainState::PausedFailure {
                    reason,
                    failed_at_unix_ms: now_unix_ms,
                    retry_at: now + Duration::from_secs(u64::from(DNS_FAILURE_RETRY_SECS)),
                },
            };

            let state_changed = match (self.cache.get(&domain), &next_state) {
                (
                    Some(CachedDomainState::Resolved { ips: old_ips, .. }),
                    CachedDomainState::Resolved { ips: new_ips, .. },
                ) => old_ips != new_ips,
                (
                    Some(CachedDomainState::PausedFailure { reason: r1, .. }),
                    CachedDomainState::PausedFailure { reason: r2, .. },
                ) => r1 != r2,
                _ => true,
            };
            if state_changed {
                changed = true;
            }
            self.cache.insert(domain, next_state);
        }
        changed
    }

    #[must_use]
    pub fn snapshot(&self, rules: &[AccelerationRule], now: Instant) -> DnsSnapshot {
        // Count how many enabled rules reference or contain each resolved IP so we can
        // flag shared-IP destination matching semantics transparently (Spec 5.2).
        let mut ip_claim_counts: BTreeMap<IpAddr, usize> = BTreeMap::new();
        let enabled_prefixes: Vec<_> = rules
            .iter()
            .filter(|r| r.enabled)
            .filter_map(|r| match &r.target {
                RuleTarget::Cidr(prefix) => Some(*prefix),
                RuleTarget::Ip(_) | RuleTarget::Domain(_) => None,
            })
            .collect();

        for rule in rules.iter().filter(|r| r.enabled) {
            match &rule.target {
                RuleTarget::Ip(vip) => {
                    *ip_claim_counts.entry(vip.addr()).or_insert(0) += 1;
                }
                RuleTarget::Domain(dom) => {
                    if let Some(CachedDomainState::Resolved { ips, .. }) =
                        self.cache.get(dom.as_str())
                    {
                        for &ip in ips {
                            *ip_claim_counts.entry(ip).or_insert(0) += 1;
                        }
                    }
                }
                RuleTarget::Cidr(_) => {}
            }
        }

        let mut by_rule = BTreeMap::new();
        for rule in rules {
            let status = match &rule.target {
                RuleTarget::Ip(_) | RuleTarget::Cidr(_) => DnsRuleStatus::NotApplicable,
                RuleTarget::Domain(dom) => {
                    if !rule.enabled {
                        DnsRuleStatus::Pending
                    } else {
                        match self.cache.get(dom.as_str()) {
                            None => DnsRuleStatus::Pending,
                            Some(CachedDomainState::Resolved { ips, expires_at }) => {
                                let rem = expires_at.saturating_duration_since(now).as_secs();
                                let ttl_remaining_s = u32::try_from(rem).unwrap_or(u32::MAX);
                                let shared_ip_notice = ips.iter().any(|ip| {
                                    ip_claim_counts.get(ip).copied().unwrap_or(0) > 1
                                        || enabled_prefixes.iter().any(|p| p.contains(*ip))
                                });
                                DnsRuleStatus::Resolved {
                                    effective_ips: ips.clone(),
                                    ttl_remaining_s,
                                    shared_ip_notice,
                                }
                            }
                            Some(CachedDomainState::PausedFailure {
                                reason,
                                failed_at_unix_ms,
                                ..
                            }) => DnsRuleStatus::PausedFailure {
                                reason: reason.clone(),
                                failed_at_unix_ms: *failed_at_unix_ms,
                            },
                        }
                    }
                }
            };
            by_rule.insert(rule.id, status);
        }
        DnsSnapshot { by_rule }
    }
}
