use bbr3_edge_relay::interceptor::{
    Nic, NumaSource, discover,
    xdp_io::{XdpMode, XskBackend, XskConfig},
};
use serde_json::{Value, json};
use std::{io, time::Duration};

fn queue_check(config: XskConfig, mode: XdpMode) -> Value {
    match XskBackend::open(config, mode, None) {
        Ok(socket) => {
            let api = socket.api_version();
            match socket.shutdown(Duration::from_millis(200)) {
                Ok(()) => json!({"state":"available","api_version":api}),
                Err(error) => json!({"state":"close_error","detail":error.to_string()}),
            }
        }
        Err(error) => json!({"state":"bind_unavailable","detail":error.to_string()}),
    }
}

fn capabilities(nic: &Nic, check_xdp: bool) -> Value {
    if !check_xdp {
        return json!({"native":{"state":"not_tested"},"generic":{"state":"not_tested"}});
    }
    if !nic.up {
        return json!({"native":{"state":"interface_down"},"generic":{"state":"interface_down"}});
    }
    match XskConfig::for_queue(nic, 0, 16, 0, 128) {
        Ok(config) => json!({
            "native": queue_check(config, XdpMode::Native),
            "generic": queue_check(config, XdpMode::Generic),
        }),
        Err(error) => {
            let unavailable =
                json!({"state":"configuration_unavailable","detail":error.to_string()});
            json!({"native":unavailable,"generic":unavailable})
        }
    }
}

pub(crate) fn report(check_xdp: bool) -> io::Result<Value> {
    let topology = discover()?;
    let adapters: Vec<_> = topology.nics.iter().map(|nic| json!({
        "if_index": nic.index,
        "guid": nic.guid,
        "name": nic.name,
        "description": nic.description,
        "mtu": nic.mtu,
        "up": nic.up,
        "hardware": nic.hardware,
        "numa_node": nic.numa_node,
        "numa_source": nic.numa_source.map(|source| match source {
            NumaSource::DeviceProperty => "device_property",
            NumaSource::SingleSystemNode => "single_system_node",
        }),
        "physical_cores_on_node": nic.numa_node.map(|node| topology.physical_cpus(node).count()),
        "rss": nic.rss.map(|rss| json!({
            "enabled":rss.enabled,"configured_queues":rss.configured_queues,
        })),
        "xdp": capabilities(nic, check_xdp),
    })).collect();
    Ok(json!({
        "runtime_backend": "WinDivert",
        "runtime_mode": "local_host",
        "physical_cores": topology.cores.len(),
        "logical_processors": topology.cores.iter().map(|c| c.siblings.len()).sum::<usize>(),
        "xdp_probe_queue": check_xdp.then_some(0),
        "adapters": adapters,
        "diagnostics": topology.diagnostics,
    }))
}
