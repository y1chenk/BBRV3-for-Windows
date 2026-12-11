# BBR3 Edge Relay — Configuration Reference (Schema v1)

## 1. Backward Compatibility & Unknown Field Preservation
- Existing `config.toml` files using `target_ips`, `direct_takeover_ips`, `[inbound]`, and `[gateway]` continue to load without modification.
- `ConfigStore` preserves all unknown top-level and nested TOML keys when applying GUI or rule transactions, and persists atomically via `.config.toml.<pid>.tmp` + `sync_all()` + `rename()` under `.config.toml.lock`.
- Unsupported future `schema_version > 1` files are explicitly rejected instead of silently downgraded.

## 2. Ordered Acceleration Rules (`[[rules]]`)
Rules are evaluated **top-to-bottom**; the first enabled, valid matching rule wins for each new TCP SYN. Modifying or deleting a rule never resets already-established Split-TCP connections.

```toml
schema_version = 1
active_profile = "high_performance"

[[rules]]
id = 1
enabled = true
note = "Primary HTTPS CDN"
direction = "outbound"
[rules.target]
kind = "domain"
value = "example.com"
[rules.ports]
kind = "single"
port = 443
[rules.gate]
mode = "inherit"

[[rules]]
id = 2
enabled = true
note = "Application Subnet"
direction = "outbound"
[rules.target]
kind = "cidr"
value = { network = "198.51.100.0", prefix_len = 24 }
[rules.ports]
kind = "range"
start = 8000
end = 8100
[rules.gate]
mode = "rtt_gated"
rtt_ms = 60
```

- **Domain Rule Semantics:** Resolved asynchronously in the service control plane via `DnsQuery_W` with real TTL clamping (`15..=3600` s). If resolution fails or yields zero valid unicast IPs, only that rule is paused until recovery. Matching is destination-IP based (no SNI/TLS inspection in v1); shared-IP domains are explicitly flagged in the GUI.
- **Full Field Matrix:** All 64 core fields, ranges, cross-field constraints, and `HotReload` vs `RestartRequired` classifications are defined in `bbr3_ipc::schema::builtin_field_schemas()` and inventoried in [docs/gui-p0-core-inventory.md](gui-p0-core-inventory.md).
