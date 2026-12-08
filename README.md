[English](README.md) | [繁體中文](README.zh-TW.md)

# BBRv3 for Windows

![Rust 2024](https://img.shields.io/badge/Rust-2024-orange) ![Windows x64](https://img.shields.io/badge/platform-Windows%20x64-blue) ![License MIT](https://img.shields.io/badge/license-MIT-green)

Windows TCP doesn't come with BBRv3, and high-latency international traffic often leaves bandwidth on the table. This project is a selective split TCP proxy written in Rust 2024 that runs in user mode (Ring 3). It uses WinDivert in Ring 0 to intercept outbound SYNs for selected IPv4/IPv6 destinations. If the handshake shows a high RTT, it takes over the connection and applies Google BBRv3 (`bbr-v3-2026-09-16-01`). The remote service doesn't need any changes.

* **Current status**: `v0.1.1` dev preview. The local benchmarks and C differential tests passed, but **I can't afford a two-host physical test setup**, so I haven't stress-tested it across a real network yet. If you've got two Windows Server machines or a high-latency link, grab it and give it a spin. If you hit a problem, open an issue.
* **Core architecture**: The TCP stack, pacing, and BBRv3 state machine all run in Ring 3 (`bbr3-edge-relay.exe`). Packet capture and reinjection use the officially signed `WinDivert64.sys` driver (WFP). See [docs/data-plane.md](docs/data-plane.md) for details.

## Todo / What's still missing

- [ ] Gateway forwarding mode (currently only `local_host` is supported)
- [ ] Two-host stress testing over a real high-latency link (volunteers welcome)
- [ ] Validate ICMPv6 Packet Too Big and physical IPv6 path MTU

## Quick Start

### 1. Build & Deploy

You'll need stable Rust (tested with `1.100.0`), VS C++ Build Tools, and the Windows SDK. Open an **x64 Native Tools Command Prompt** and build:

```powershell
rustup target add x86_64-pc-windows-msvc
cargo build --release --locked --target x86_64-pc-windows-msvc
cargo test --locked --all-targets --target x86_64-pc-windows-msvc
```

Take `target/x86_64-pc-windows-msvc/release/bbr3-edge-relay.exe` and `config.example.toml`, grab the officially signed `WinDivert64.sys` from [WinDivert 2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2), and put them in the same folder. Run as Administrator.

### 2. Start it & add IPs on the fly

Start with an empty allowlist to check that it starts, stops, and reports metrics (`Ctrl+C` triggers a drain):

```powershell
Copy-Item .\config.example.toml .\config.toml
.\bbr3-edge-relay.exe run --config .\config.toml
```

Open another PowerShell window and add your target IPs (the addresses below are examples):

```powershell
.\bbr3-edge-relay.exe status --config .\config.toml
.\bbr3-edge-relay.exe add-ip 192.0.2.20 --config .\config.toml
.\bbr3-edge-relay.exe add-ip 2001:db8::20 --config .\config.toml
Invoke-RestMethod http://127.0.0.1:9090/metrics | ConvertTo-Json -Depth 5
.\bbr3-edge-relay.exe remove-ip 192.0.2.20 --config .\config.toml
```

* `target_ips` hot-reloads every second. Changes to other parameters require a restart. The CLI takes a file lock, writes a temporary file, and atomically replaces the config.
* If some workers fail to open their handles during a live `add-ip`, those port ranges fall back to native Windows TCP while the workers retry in the background.

## GUI / CLI / Windows Service

Double-click `bbr3-edge-relay.exe` or pass `--gui` to open the native UI (on Win11 24H2 / Server 2025, the embedded manifest keeps an extra console window from popping up).

```powershell
# Probe NIC and backend capabilities
.\bbr3-edge-relay.exe probe --json | ConvertFrom-Json
.\bbr3-edge-relay.exe probe --check-xdp --json | ConvertFrom-Json

# Install as a Windows service (assuming C:\BBR3)
& C:\BBR3\bbr3-edge-relay.exe service install --config C:\BBR3\config.toml --json
& C:\BBR3\bbr3-edge-relay.exe service start --json
& C:\BBR3\bbr3-edge-relay.exe service stop --json
& C:\BBR3\bbr3-edge-relay.exe service uninstall --json
```

If you write PowerShell scripts, load [scripts/Bbr3Relay.psm1](scripts/Bbr3Relay.psm1). It just wraps the JSON CLI output as objects:

```powershell
Import-Module .\scripts\Bbr3Relay.psm1
$exe = 'C:\BBR3\bbr3-edge-relay.exe'
Get-Bbr3NicCapability -ExePath $exe
Get-Bbr3Metrics -ExePath $exe -Endpoint 127.0.0.1:9090
```

## Packet flow

```mermaid
flowchart TD
    A["Local application starts a TCP connection"] --> W{"WFP remote IP match?"}
    W -->|No| N["Native Windows TCP"]
    W -->|Yes| S{"Eligible new SYN?"}
    S -->|No| P["Reinject in the original direction"]
    S -->|Yes| G["Hold original SYN and probe from a separate source port"]
    G -->|Low RTT, refusal, or timeout| P
    G -->|RTT above threshold| L["Local TCP endpoint"]
    L <-->|Byte stream and backpressure| B["WAN TCP sender with BBRv3"]
    B <-->|IPv4 或 IPv6 TCP| R["Original remote service"]
    B --> M["127.0.0.1 metrics"]
```

* **Filtering and bypass**: Each worker opens a separate `NETWORK` handle for each target IP and gets a non-overlapping local port range. UDP, loopback, inbound connections, packets with IPv6 extension headers, and SYNs with TFO / MPTCP / TCP-AO / MD5 options are all reinjected in their original direction. IPv6 addresses with a scope ID are excluded, along with `::1`, link-local, and IPv4-mapped addresses.
* **Handshake probe**: The relay holds the outbound SYN and sends a probe SYN from another local port. It uses QPC to measure the time from sending the SYN to receiving the SYN-ACK:
  * **RTT ≤ 50 ms (default)**: Reset the probe connection and hand the original SYN back to the native Windows stack. This adds one probe RTT to the initial handshake on low-latency connections. A refused probe or a timeout also releases the original SYN.
  * **RTT > 50 ms (default)**: Reuse the WAN connection that just completed its handshake. On the local side, the built-in user-mode TCP stack answers the original SYN using the remote IP and bridges the two sides with a byte stream that applies backpressure.
* **Split TCP behavior**: Once taken over, the two TCP connections manage their own sequence numbers, windows, SACK, FIN/RST, and `TIME_WAIT`. The port is released after `TIME_WAIT` ends. BBRv3 only controls **upload** traffic from this machine to the WAN. Download speed still depends on the peer.
* **Cleanup and timeouts**: After `remove-ip`, existing connections keep running until they finish. A normal shutdown releases SYNs still being probed and resets connections the relay took over. A flow is reclaimed after 30 minutes without packets. On the WAN side, unacknowledged data hits the user timeout and disconnects after 120 seconds.

## BBRv3 controller and memory budget

The controller follows the C implementation of Google's `bbr-v3-2026-09-16-01` (commit `6748597`), via `vendor/bbr` and `src/engine/bbrv3.rs`. The data plane uses `tcpip` for its ACK/SACK scoreboard, RACK/TLP, and PRR.

* **Gains and state machine**: Startup pacing gain is `710/256` and Drain is `0.5`. ProbeBW has four phases: `DOWN` (`232/256`), `CRUISE` (`1`), `REFILL` (`1`), and `UP` (`1.25`). The RTprop window is 10 seconds. ProbeRTT checks every 5 seconds and stays at `0.5 BDP` (at least 4 packets) for at least 200 ms and one round.
* **Loss and ECN**: Follows the upstream 8-bit fixed-point 2% loss threshold. Telemetry calculates `loss_rate` separately with a `1/16` EMA that doesn't affect controller decisions. This upstream version removed the separate ECN path, so split TCP disables ECN negotiation and `ecn_alpha` always returns `null`.
* **Pacing**: Each worker schedules sends using a Windows waitable timer and a queue event, with adaptive spinning near the deadline (capped at 40 µs by default).
* **Metrics (`GET http://127.0.0.1:9090/metrics`)**: JSON backed by lock-free atomic reads. Fields include `btl_bw_bps`, `rtprop_us`, `handshake_rtt_us`, `pacing_rate_bps`, `throughput_bps` (250 ms window, drops to `0` after a second without a new sample), `acked_payload_bytes`, `loss_rate`, `bbr_state`, `probe_bw_phase`, `cwnd_packets`, and `inflight_hi_packets`.
* **Buffer limits**: Defaults are `buffer_limit_mib=256`, `max_flows=64`, and `per_flow_limit_mib=128`. The packet arena has its own `io_limit_mib`. Estimate one-way BDP with `bandwidth (bps) × RTT (s) ÷ 8`. A single flow at 2.5 Gbps and 100 ms needs about 31.25 MB, so raise `per_flow_limit_mib` on high-bandwidth, high-latency paths.
