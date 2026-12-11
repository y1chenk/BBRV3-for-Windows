//! Modern XDP program & queue redirect management:
//! 1. **eBPF for Windows (`EbpfXskMap`)**: dynamic `ebpfapi.dll` / pinned eBPF program
//!    handle + `XDP_PROGRAM_ACTION_EBPF` + `XSKMAP` queue dispatch (when `eBPF for Windows`
//!    is deployed on the server).
//! 2. **XDP v3 `XSKMAP` (`XskMapProgram`)**: single NIC-wide `XDP_MAP_TYPE_XSKMAP`
//!    (`XDP_CREATE_PROGRAM_FLAG_ALL_QUEUES` + `XDP_REDIRECT_TARGET_TYPE_XSKMAP_BY_QUEUEID`)
//!    routing inbound packets directly to the receiving hardware queue's XSK without
//!    duplicating rules per queue.
//! 3. **Per-Queue Rule (`PerQueueRule`)**: per-queue `XSK` redirect fallback for NIC
//!    drivers that require queue-scoped attachment.
use super::{
    XdpMode,
    api::{Api, Bbr3XdpRuleSpec, H, Handle, flags, match_type, redirect_target, rule_action},
};
use crate::{
    config::{GatewayTopology, UnselectedForwarding, XdpRedirectMechanism},
    interceptor::invalid,
};
use serde::Serialize;
use std::{
    ffi::OsStr,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::RangeInclusive,
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr::null,
};
use windows_sys::Win32::{
    Foundation::GENERIC_READ,
    Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum ActiveRedirectKind {
    EbpfXskMap,
    XskMapAllQueues,
    PerQueueRedirect,
}

impl std::fmt::Display for ActiveRedirectKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::EbpfXskMap => "ebpf_xskmap",
            Self::XskMapAllQueues => "xskmap_all_queues",
            Self::PerQueueRedirect => "per_queue_redirect",
        })
    }
}

#[derive(Clone, Debug)]
pub enum IpPrefix {
    V4 { addr: Ipv4Addr, mask: Ipv4Addr },
    V6 { addr: Ipv6Addr, mask: Ipv6Addr },
}

impl IpPrefix {
    ///
    /// # Errors
    /// The CIDR address or prefix length is invalid.
    pub fn parse(cidr: &str) -> io::Result<Self> {
        let cidr = cidr.trim();
        let (ip_part, len_part) = match cidr.split_once('/') {
            Some((a, b)) => (a.trim(), Some(b.trim())),
            None => (cidr, None),
        };
        let ip: IpAddr = ip_part
            .parse()
            .map_err(|_| invalid("invalid IP address in prefix"))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix_len: u32 = match len_part {
                    Some(s) => s
                        .parse()
                        .map_err(|_| invalid("invalid IPv4 prefix length"))?,
                    None => 32,
                };
                if prefix_len > 32 {
                    return Err(invalid("IPv4 prefix length > 32"));
                }
                let mask_u32 = if prefix_len == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix_len)
                };
                let addr_u32 = u32::from(v4) & mask_u32;
                Ok(Self::V4 {
                    addr: Ipv4Addr::from(addr_u32),
                    mask: Ipv4Addr::from(mask_u32),
                })
            }
            IpAddr::V6(v6) => {
                let prefix_len: u32 = match len_part {
                    Some(s) => s
                        .parse()
                        .map_err(|_| invalid("invalid IPv6 prefix length"))?,
                    None => 128,
                };
                if prefix_len > 128 {
                    return Err(invalid("IPv6 prefix length > 128"));
                }
                let mask_u128 = if prefix_len == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix_len)
                };
                let addr_u128 = u128::from(v6) & mask_u128;
                Ok(Self::V6 {
                    addr: Ipv6Addr::from(addr_u128),
                    mask: Ipv6Addr::from(mask_u128),
                })
            }
        }
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { addr, mask }, IpAddr::V4(v4)) => {
                (u32::from(v4) & u32::from(*mask)) == u32::from(*addr)
            }
            (Self::V6 { addr, mask }, IpAddr::V6(v6)) => {
                (u128::from(v6) & u128::from(*mask)) == u128::from(*addr)
            }
            _ => false,
        }
    }
}

/// Build an 8192-byte network-byte-order `XDP_PORT_SET` bitmap covering `wire_ports`
/// and optional `inbound_ports`.
#[must_use]
pub fn build_port_bitmap(
    wire_ports: Option<RangeInclusive<u16>>,
    inbound_ports: &[u16],
) -> Box<[u8; 8192]> {
    let mut bits = Box::new([0u8; 8192]);
    if let Some(range) = wire_ports {
        for p in range {
            if p != 0 {
                let idx = p.to_be() as usize;
                bits[idx / 8] |= 1 << (idx % 8);
            }
        }
    }
    for &p in inbound_ports {
        if p != 0 {
            let idx = p.to_be() as usize;
            bits[idx / 8] |= 1 << (idx % 8);
        }
    }
    bits
}

/// Redirect policy attached to one NIC across its owned XSK queues.
pub struct NicRedirectAttachment {
    pub kind: ActiveRedirectKind,
    _xskmap: Option<Handle>,
    _ebpf_handle: Option<Handle>,
    _programs: Vec<Handle>,
    _port_bitmaps: Vec<Box<[u8; 8192]>>,
}

#[derive(Clone, Debug)]
pub enum RedirectProfile {
    /// Local-Host mode: redirect packets addressed to `local_ips` on `wire_ports`
    /// (outbound WAN replies) or `inbound_ports` (external clients connecting in).
    LocalHost {
        local_ips: Vec<IpAddr>,
        wire_ports: RangeInclusive<u16>,
        inbound_ports: Vec<u16>,
    },
    /// Standalone Gateway mode (L3 Router or L2 Transparent Bridge).
    Gateway {
        topology: GatewayTopology,
        accelerated_prefixes: Vec<IpPrefix>,
        unselected: UnselectedForwarding,
    },
}

fn open_ebpf_handle(path: &Path) -> io::Result<Handle> {
    let mut wide: Vec<u16> = OsStr::new(path).encode_wide().collect();
    if wide.contains(&0) {
        return Err(invalid("NUL in eBPF object path"));
    }
    wide.push(0);
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    Handle::new(h).map_err(|_| io::Error::last_os_error())
}

fn build_localhost_rule_specs(
    local_ips: &[IpAddr],
    wire_ports: &RangeInclusive<u16>,
    inbound_ports: &[u16],
    target_type: u32,
    target: H,
    bitmaps: &mut Vec<Box<[u8; 8192]>>,
) -> io::Result<Vec<Bbr3XdpRuleSpec>> {
    if local_ips.is_empty() {
        return Err(invalid(
            "NIC has no active IPv4/IPv6 unicast addresses for XDP LocalHost redirect",
        ));
    }
    let bitmap = build_port_bitmap(Some(wire_ports.clone()), inbound_ports);
    let bitmap_ptr = bitmap.as_ptr();
    bitmaps.push(bitmap);
    let mut specs = Vec::with_capacity(local_ips.len());
    for &ip in local_ips {
        let mut address = [0u8; 16];
        let mtype = match ip {
            IpAddr::V4(v4) => {
                address[..4].copy_from_slice(&v4.octets());
                match_type::IPV4_TCP_PORT_SET
            }
            IpAddr::V6(v6) => {
                address = v6.octets();
                match_type::IPV6_TCP_PORT_SET
            }
        };
        specs.push(Bbr3XdpRuleSpec {
            match_type: mtype,
            action: rule_action::REDIRECT,
            target_type,
            port: 0,
            next_header: 0,
            _pad: 0,
            address,
            mask: [0; 16],
            port_set: bitmap_ptr,
            target,
        });
    }
    Ok(specs)
}

fn build_gateway_rule_specs(
    topology: GatewayTopology,
    _accelerated_prefixes: &[IpPrefix],
    unselected: UnselectedForwarding,
    target_type: u32,
    target: H,
) -> Vec<Bbr3XdpRuleSpec> {
    if topology == GatewayTopology::L2Bridge && unselected == UnselectedForwarding::XdpL2Bridge {
        // Transparent user-space L2 bridge forwards unselected frames across the
        // paired wire interface while intercepting accelerated TCP sessions.
        return vec![Bbr3XdpRuleSpec {
            match_type: match_type::ALL,
            action: rule_action::REDIRECT,
            target_type,
            port: 0,
            next_header: 0,
            _pad: 0,
            address: [0; 16],
            mask: [0; 16],
            port_set: null(),
            target,
        }];
    }
    // The versioned rules API has no symmetric source-prefix rule. Capture
    // transit TCP in both directions; the gateway explicitly routes bypass TCP.
    // Other protocols stay with kernel forwarding in L3 deployments.
    vec![Bbr3XdpRuleSpec {
        match_type: match_type::IP_NEXT_HEADER,
        action: rule_action::REDIRECT,
        target_type,
        port: 0,
        next_header: 6,
        _pad: 0,
        address: [0; 16],
        mask: [0; 16],
        port_set: null(),
        target,
    }]
}

fn build_rule_specs(
    profile: &RedirectProfile,
    target_type: u32,
    target: H,
    bitmaps: &mut Vec<Box<[u8; 8192]>>,
) -> io::Result<Vec<Bbr3XdpRuleSpec>> {
    match profile {
        RedirectProfile::LocalHost {
            local_ips,
            wire_ports,
            inbound_ports,
        } => build_localhost_rule_specs(
            local_ips,
            wire_ports,
            inbound_ports,
            target_type,
            target,
            bitmaps,
        ),
        RedirectProfile::Gateway {
            topology,
            accelerated_prefixes,
            unselected,
        } => Ok(build_gateway_rule_specs(
            *topology,
            accelerated_prefixes,
            *unselected,
            target_type,
            target,
        )),
    }
}

impl NicRedirectAttachment {
    fn attach_ebpf(
        api: &Api,
        if_index: u32,
        base_flag: u32,
        path_str: &str,
        queues: &[(u32, H)],
    ) -> io::Result<Self> {
        let ebpf_h = open_ebpf_handle(Path::new(path_str))?;
        let xskmap = api.create_xskmap()?;
        for &(qid, xsk) in queues {
            api.xskmap_insert(xskmap.raw(), qid, xsk)?;
        }
        let spec = Bbr3XdpRuleSpec {
            match_type: match_type::ALL,
            action: rule_action::EBPF,
            target_type: 0,
            port: 0,
            next_header: 0,
            _pad: 0,
            address: [0; 16],
            mask: [0; 16],
            port_set: null(),
            target: ebpf_h.raw(),
        };
        let prog =
            api.create_program(if_index, 0, base_flag | flags::PROGRAM_ALL_QUEUES, &[spec])?;
        Ok(Self {
            kind: ActiveRedirectKind::EbpfXskMap,
            _xskmap: Some(xskmap),
            _ebpf_handle: Some(ebpf_h),
            _programs: vec![prog],
            _port_bitmaps: Vec::new(),
        })
    }

    fn attach_xskmap(
        api: &Api,
        if_index: u32,
        base_flag: u32,
        profile: &RedirectProfile,
        queues: &[(u32, H)],
    ) -> io::Result<Self> {
        let xskmap = api.create_xskmap()?;
        for &(qid, xsk) in queues {
            api.xskmap_insert(xskmap.raw(), qid, xsk)?;
        }
        let mut bitmaps = Vec::new();
        let specs = build_rule_specs(
            profile,
            redirect_target::XSKMAP_BY_QUEUEID,
            xskmap.raw(),
            &mut bitmaps,
        )?;
        let prog =
            api.create_program(if_index, 0, base_flag | flags::PROGRAM_ALL_QUEUES, &specs)?;
        Ok(Self {
            kind: ActiveRedirectKind::XskMapAllQueues,
            _xskmap: Some(xskmap),
            _ebpf_handle: None,
            _programs: vec![prog],
            _port_bitmaps: bitmaps,
        })
    }

    /// Attach queue redirect for `queues: &[(queue_id, xsk_handle)]` on `if_index`
    /// according to `mechanism`, preferring eBPF/XSKMAP over legacy per-queue rules.
    pub(super) fn attach(
        api: &Api,
        if_index: u32,
        mode: XdpMode,
        mechanism: XdpRedirectMechanism,
        ebpf_program_path: Option<&str>,
        profile: &RedirectProfile,
        queues: &[(u32, H)],
    ) -> io::Result<Self> {
        if queues.is_empty() {
            return Err(invalid("cannot attach XDP redirect with zero XSK queues"));
        }
        let base_flag = match mode {
            XdpMode::Native => flags::PROGRAM_NATIVE,
            XdpMode::Generic => flags::PROGRAM_GENERIC,
        };

        // 1. Optional eBPF for Windows XDP program attachment + XSKMAP population.
        if matches!(
            mechanism,
            XdpRedirectMechanism::EbpfXskMap | XdpRedirectMechanism::Auto
        ) && let Some(path_str) = ebpf_program_path
            && !path_str.trim().is_empty()
        {
            match Self::attach_ebpf(api, if_index, base_flag, path_str, queues) {
                Ok(attached) => return Ok(attached),
                Err(e) if mechanism == XdpRedirectMechanism::EbpfXskMap => return Err(e),
                Err(_) => {}
            }
        } else if mechanism == XdpRedirectMechanism::EbpfXskMap {
            return Err(invalid(
                "xdp.redirect_mechanism = 'ebpf_xsk_map' requires xdp.ebpf_program_path",
            ));
        }

        // 2. XDP API v3 NIC-wide XSKMAP (`XDP_CREATE_PROGRAM_FLAG_ALL_QUEUES` +
        //    `XDP_REDIRECT_TARGET_TYPE_XSKMAP_BY_QUEUEID`).
        if api.is_v3()
            && matches!(
                mechanism,
                XdpRedirectMechanism::Auto | XdpRedirectMechanism::XskMapProgram
            )
        {
            match Self::attach_xskmap(api, if_index, base_flag, profile, queues) {
                Ok(attached) => return Ok(attached),
                Err(e) if mechanism == XdpRedirectMechanism::XskMapProgram => return Err(e),
                Err(_) => {}
            }
        }

        // 3. Per-queue XSK redirect fallback.
        let mut programs = Vec::with_capacity(queues.len());
        let mut bitmaps = Vec::new();
        for &(qid, xsk) in queues {
            let specs = build_rule_specs(profile, redirect_target::XSK, xsk, &mut bitmaps)?;
            let prog = api.create_program(if_index, qid, base_flag, &specs)?;
            programs.push(prog);
        }
        Ok(Self {
            kind: ActiveRedirectKind::PerQueueRedirect,
            _xskmap: None,
            _ebpf_handle: None,
            _programs: programs,
            _port_bitmaps: bitmaps,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_prefix_parses_and_matches_ipv4_and_ipv6_cidrs() {
        let p4 = IpPrefix::parse("198.51.100.0/24").unwrap();
        assert!(p4.contains("198.51.100.42".parse().unwrap()));
        assert!(!p4.contains("198.51.101.1".parse().unwrap()));

        let p6 = IpPrefix::parse("2001:db8:abcd::/48").unwrap();
        assert!(p6.contains("2001:db8:abcd:1::9".parse().unwrap()));
        assert!(!p6.contains("2001:db8:abce::1".parse().unwrap()));
    }

    #[test]
    fn port_bitmap_sets_network_byte_order_indices() {
        let bits = build_port_bitmap(Some(40960..=40961), &[443]);
        for p in [40960u16, 40961, 443] {
            let idx = p.to_be() as usize;
            assert_ne!(bits[idx / 8] & (1 << (idx % 8)), 0);
        }
        let unset = 80u16.to_be() as usize;
        assert_eq!(bits[unset / 8] & (1 << (unset % 8)), 0);
    }
}
