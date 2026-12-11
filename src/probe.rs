use bbr3_edge_relay::interceptor::{
    Nic, NumaSource, discover,
    xdp_io::{XdpMode, XskBackend, XskConfig, query_interface_rss, verify_sdk_abi},
};
use serde_json::{Value, json};
use std::{io, time::Duration};

fn queue_check(config: XskConfig, mode: XdpMode) -> (bool, Value) {
    match XskBackend::open(config, mode, None) {
        Ok(socket) => {
            let api = socket.api_version();
            let offloads = socket.offloads();
            let (rx_hook, tx_hook) = socket.hooks();
            let rx_aff = socket.rx_processor_affinity();
            let tx_aff = socket.tx_processor_affinity();
            let hooks_ok = rx_hook
                .is_some_and(bbr3_edge_relay::interceptor::xdp_io::HookId::is_valid_rx_inspect)
                && tx_hook
                    .is_some_and(bbr3_edge_relay::interceptor::xdp_io::HookId::is_valid_tx_inject);
            match socket.shutdown(Duration::from_millis(200)) {
                Ok(()) => (
                    hooks_ok,
                    json!({
                        "state": "xsk_bind_ok_unattached",
                        "operational": false,
                        "api_version": api,
                        "hooks_verified": hooks_ok,
                        "rx_hook": rx_hook,
                        "tx_hook": tx_hook,
                        "rx_processor_affinity": rx_aff,
                        "tx_processor_affinity": tx_aff,
                        "offloads": offloads,
                    }),
                ),
                Err(error) => (
                    false,
                    json!({"state": "close_error", "detail": error.to_string()}),
                ),
            }
        }
        Err(error) => (
            false,
            json!({"state": "bind_unavailable", "detail": error.to_string()}),
        ),
    }
}

fn capabilities(nic: &Nic, check_xdp: bool) -> (bool, Value) {
    if !check_xdp {
        return (
            false,
            json!({"native": {"state": "not_tested"}, "generic": {"state": "not_tested"}}),
        );
    }
    if !nic.up {
        return (
            false,
            json!({"native": {"state": "interface_down"}, "generic": {"state": "interface_down"}}),
        );
    }
    match XskConfig::for_queue(nic, 0, 16, 0, 128) {
        Ok(config) => {
            let (native_ok, native) = queue_check(config, XdpMode::Native);
            let (_, generic) = queue_check(config, XdpMode::Generic);
            (
                native_ok,
                json!({
                    "native": native,
                    "generic": generic,
                }),
            )
        }
        Err(error) => {
            let unavailable =
                json!({"state": "configuration_unavailable", "detail": error.to_string()});
            (
                false,
                json!({"native": unavailable, "generic": unavailable}),
            )
        }
    }
}

pub fn report(check_xdp: bool) -> io::Result<Value> {
    let topology = discover()?;
    let abi_version = verify_sdk_abi().ok().map(|a| a.api_version);
    let mut any_native_hw_ok = false;

    let adapters: Vec<_> = topology
        .nics
        .iter()
        .map(|nic| {
            let (native_ok, xdp_caps) = capabilities(nic, check_xdp);
            if native_ok && nic.hardware {
                any_native_hw_ok = true;
            }
            let driver_rss = if check_xdp && nic.up && nic.hardware {
                query_interface_rss(nic.index).ok().map(|r| {
                    json!({
                        "flags": r.flags,
                        "hash_type": r.hash_type,
                        "secret_key_bytes": r.secret_key.len(),
                        "indirection_table_entries": r.indirection_processors.len(),
                        "hardware_receive_queues": r.hardware_receive_queues,
                    })
                })
            } else {
                None
            };
            json!({
                "if_index": nic.index,
                "luid": nic.luid,
                "guid": nic.guid,
                "name": nic.name,
                "description": nic.description,
                "mac": nic.format_mac(),
                "unicast_ips": nic.unicast_ips,
                "mtu": nic.mtu,
                "transmit_link_speed_bps": nic.transmit_link_speed_bps,
                "receive_link_speed_bps": nic.receive_link_speed_bps,
                "up": nic.up,
                "hardware": nic.hardware,
                "is_virtual_function": nic.is_virtual_function,
                "pcie_location": nic.pcie_location,
                "numa_node": nic.numa_node,
                "numa_source": nic.numa_source.map(|source| match source {
                    NumaSource::DeviceProperty => "device_property",
                    NumaSource::SingleSystemNode => "single_system_node",
                }),
                "physical_cores_on_node": nic.numa_node.map(|node| topology.physical_cpus(node).count()),
                "rss": nic.rss.map(|rss| json!({
                    "enabled": rss.enabled,
                    "configured_queues": rss.configured_queues,
                })),
                "xdp_driver_rss": driver_rss,
                "xdp": xdp_caps,
            })
        })
        .collect();

    let hardware_validation_status = if !check_xdp {
        "Not Probed (run with --check-xdp)"
    } else if any_native_hw_ok {
        "Native XDP Hardware Capable (Queue 0 Verified)"
    } else {
        "Hardware Validation Pending (No Native XDP NIC detected on this host)"
    };

    Ok(json!({
        "supported_backends": ["native_xdp", "generic_xdp", "hybrid", "windivert", "auto"],
        "supported_modes": ["local_host", "gateway"],
        "supported_gateway_topologies": ["l3_router", "l2_bridge"],
        "xdp_sdk_abi_version": abi_version,
        "hardware_validation_status": hardware_validation_status,
        "processor_groups": topology.processor_groups,
        "numa_nodes": topology.numa_nodes,
        "physical_cores": topology.cores.len(),
        "logical_processors": topology.total_logical_cpus(),
        "xdp_probe_queue": check_xdp.then_some(0),
        "adapters": adapters,
        "diagnostics": topology.diagnostics,
    }))
}
