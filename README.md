[English](README.md) | [繁體中文](README.zh-TW.md)

# BBRV3 for Windows

![Rust 2024](https://img.shields.io/badge/Rust-2024-orange) ![Windows x64](https://img.shields.io/badge/platform-Windows%20x64-blue) ![License MIT](https://img.shields.io/badge/license-MIT-green)

Selective TCP sender-side accelerator for Windows Server x64, intended for off-site backups, replication and large uploads. Deploy only on the sender; the peer retains its existing TCP service and port. Manually selected IPv4 and IPv6 destinations are evaluated using handshake RTT and can be accelerated with Google BBRv3. This Rust 2024 project is a **0.1.1 development preview**: nonempty allowlist, Windows Service Control Manager (SCM) and two-host transfer acceptance remain outstanding. Detailed [data-plane architecture and validation](docs/data-plane.md) is available in Traditional Chinese.

The executable and Cargo package are named `bbr3-edge-relay`.

## Contents

- [Desktop and CLI](#desktop-and-cli)
- [Architecture and packet flow](#architecture-and-packet-flow)
- [BBRv3 controller](#bbrv3-controller)
- [Server Core deployment](#server-core-deployment)
- [Metrics and capacity](#metrics-and-capacity)
- [Two-host A/B benchmark](#two-host-ab-benchmark)
- [Local benchmark results](#local-benchmark-results)
- [Controller differential test](#controller-differential-test)
- [Source and licenses](#source-and-licenses)

## Desktop and CLI

Double-click `bbr3-edge-relay.exe` or use `--gui` for the native desktop tool. An empty configuration tests startup, shutdown and telemetry. Accelerating an added remote IP requires an organization-approved x64 `WinDivert64.sys`; the EXE statically links the WinDivert user-mode library and Windows loads the driver separately. See [WinDivert deployment and errors](https://reqrypt.org/windivert-doc.html). The Windows Console subsystem lets PowerShell wait, pass Ctrl+C and read output; Windows 11 24H2 / Server 2025 can suppress a new console when double-clicked via the embedded manifest ([Console Allocation Policy](https://learn.microsoft.com/en-us/windows/console/console-allocation-policy)).

From the EXE directory, use Ctrl+C to drain a foreground instance and query it from another window:

```powershell
.\bbr3-edge-relay.exe probe --json | ConvertFrom-Json
.\bbr3-edge-relay.exe probe --check-xdp --json | ConvertFrom-Json
.\bbr3-edge-relay.exe run --config .\config.toml --mode local_host
.\bbr3-edge-relay.exe status --endpoint 127.0.0.1:9090 --json | ConvertFrom-Json
```

`--check-xdp` also attempts to bind and close a test queue. Capability detection and the currently used WinDivert host backend are reported separately. Gateway mode is unavailable. The [PowerShell module](scripts/Bbr3Relay.psm1) wraps the same JSON interface in objects; `/metrics` remains JSON.

```powershell
Import-Module .\scripts\Bbr3Relay.psm1
$exe = 'C:\BBR3\bbr3-edge-relay.exe'
Get-Bbr3NicCapability -ExePath $exe
Get-Bbr3Metrics -ExePath $exe -Endpoint 127.0.0.1:9090
```

## Architecture and packet flow

```mermaid
flowchart TD
 A[Local TCP connection] --> W{WFP remote IP match?}
 W -->|No| N[Native Windows TCP]
 W -->|Yes| S{Eligible new SYN?}
 S -->|No| P[Reinject original packet]
 S -->|Yes| G[Hold SYN and probe using another source port]
 G -->|Low RTT, refusal or timeout| P
 G -->|RTT above threshold| L[Local TCP endpoint]
 L <-->|Byte stream and backpressure| B[WAN TCP sender with BBRv3]
 B <-->|IPv4 or IPv6| R[Original remote service]
 B --> M[Loopback metrics]
```

- **Selection:** Each worker opens one NETWORK handle per remote IP; filters match remote address and local port. Workers own disjoint local port ranges and reserve WAN source ports in their own range. An empty allowlist opens no handles. Bypass reinjects original bytes and driver metadata. UDP, loopback, IPv6 extension headers, and new passively accepted local connections use native TCP. IPv6 requires unscoped unicast; `::1`, link-local and IPv4-mapped addresses are excluded. ICMPv6 Packet Too Big and physical IPv6 path MTU remain unvalidated.
- **Handshake:** The original outbound SYN and interface metadata are saved; a probe SYN uses a separate local port to the same remote IP and port. QPC at send and WinDivert's SYN-ACK capture timestamp measure RTT; the four-tuple and ACK number are checked. At the default ≤50 ms threshold, the probe is reset and the original SYN released to Windows; a first low-RTT connection incurs one extra probe round trip. Refusal, timeout or resource exhaustion also bypasses. TCP Fast Open data, MPTCP, TCP-AO, MD5 and unsupported SYN options stay native.
- **Takeover:** Above 50 ms the probe becomes the WAN connection, while a private TCP stack answers the original SYN using the remote address. Both legs maintain independent sequence numbers, windows, retransmissions, SACK, FIN/RST and TIME_WAIT; source ports remain reserved until TIME_WAIT ends. Application bytes, including TLS ciphertext, cross the bridge, and the peer sees a different source port. A local ACK confirms delivery only to the local endpoint; the application protocol must confirm remote writes.
- **Direction and failure:** BBRv3 controls this host's WAN-bound data, not the remote sender's download direction; passive inbound server connections remain native. Removing an IP stops new takeovers while existing connections drain and ports expire. Revoked probes whose SYN was sent quarantine the port and late responses. Shutdown releases undecided SYNs and attempts to reset split connections; a crash requires application reconnection. Flows expire after 30 minutes without packets; unacknowledged WAN data has a separate 120-second user timeout.

## BBRv3 controller

Pinned to Google `bbr-v3-2026-09-16-01`, commit `674859761ded9f32690c7bdaf22ef585531452ed`, whose C implementation defines the selected specification. The fixed-point Rust model in `vendor/bbr` connects via `src/engine/bbrv3.rs` to the TCP scoreboard. [Google source](https://github.com/google/bbr/blob/674859761ded9f32690c7bdaf22ef585531452ed/net/ipv4/tcp_bbr3.c) · [Rust port](https://crates.io/crates/bbr/0.2.1)

| Component | Behavior |
| --- | --- |
| Startup / Drain | Pacing gain 710/256 and 0.5 respectively; transitions use full-pipe detection, loss and actual inflight. |
| ProbeBW | DOWN, CRUISE, REFILL, UP; gains 232/256, 1, 1 and 1.25 respectively. Delivery rounds and time drive cycles. |
| Bandwidth | Save delivered, inflight, loss and timestamps on send; count only first ACK or SACK delivery. Use the longer send/ACK interval and filter invalid and low app-limited samples. Retain peaks for current and previous probe cycles. |
| RTprop / ProbeRTT | Minimum RTT window 10 s; separate ProbeRTT refresh window 5 s. After reaching low inflight, stay at least 200 ms and one round. Target 0.5 BDP, minimum four packets. |
| Loss / ECN | Upstream uses 8-bit fixed-point loss near 2% to adjust bandwidth and inflight bounds with probe/recovery state. Telemetry's per-round 1/16 EMA is separate. The dedicated ECN path was removed; split connections disable ECN negotiation and `ecn_alpha` is `null`. |
| Pacing | Per-worker deadlines use Windows waitable timers and queue events. Adaptive spinning is capped, by default at 40 µs; WAN packets are submitted immediately. |

The `tcpip` data plane uses ACK/SACK scoreboard, RACK/TLP and PRR; integration tracks segment ends, first delivery and retransmitted inflight. BBR units are packets. `bps` means bits/s; the TCP pacing API uses bytes/s. C differential tests compare controller decisions; Windows scheduling, driver queues, NIC and WAN behavior require separate measurements. [TCP stack](https://crates.io/crates/tcpip/0.2.0) · [Windows QPC](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps)

## Server Core deployment

1. Build Windows x64 with stable Rust, Visual Studio C++ Build Tools and Windows SDK (tested with Rust 1.100.0). Deploy the EXE, example configuration and license information. If not already deployed, place an organization-approved, signature-verified WinDivert 2.2.2 x64 `WinDivert64.sys` alongside the EXE. Capture and service management require an administrator session. [WinDivert 2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2) · [Deployment and error codes](https://reqrypt.org/windivert-doc.html)

```powershell
# From the source directory in an x64 Native Tools environment
rustup target add x86_64-pc-windows-msvc
cargo build --release --locked --target x86_64-pc-windows-msvc
cargo test --locked --all-targets --target x86_64-pc-windows-msvc
```

The binary is `target/x86_64-pc-windows-msvc/release/bbr3-edge-relay.exe`. An empty allowlist can start and report status. Limit write access to the installation directory and configuration to administrators and the service account.

2. In the deployment directory, copy the example and first check an empty allowlist. In another PowerShell, add actual destinations; `192.0.2.20` is a documentation example.

```powershell
Copy-Item .\config.example.toml .\config.toml
.\bbr3-edge-relay.exe run --config .\config.toml
```

```powershell
.\bbr3-edge-relay.exe status --config .\config.toml
.\bbr3-edge-relay.exe add-ip 192.0.2.20 --config .\config.toml
.\bbr3-edge-relay.exe add-ip 2001:db8::20 --config .\config.toml
Invoke-RestMethod http://127.0.0.1:9090/metrics | ConvertTo-Json -Depth 5
.\bbr3-edge-relay.exe remove-ip 192.0.2.20 --config .\config.toml
```

`target_ips` reloads every second. File locks serialize concurrent CLI edits; complete TOML is written to a same-directory temporary file and replaced. Other settings require restart. `targets` reports `active`, `partial`, `draining` or `open_failed`. Failure to open a configured target at startup reports an error and exits. For a runtime addition with failed shards, unopened port ranges remain native and workers retry. `status` reads the configured loopback HTTP endpoint; the control interface works with an empty list.

3. To use SCM, stop any foreground instance in `C:\BBR3` first so the telemetry port is free:

```powershell
& C:\BBR3\bbr3-edge-relay.exe service install --config C:\BBR3\config.toml --json
& C:\BBR3\bbr3-edge-relay.exe service start --json
& C:\BBR3\bbr3-edge-relay.exe status --config C:\BBR3\config.toml --json
& C:\BBR3\bbr3-edge-relay.exe service stop --json
# To unregister:
& C:\BBR3\bbr3-edge-relay.exe service uninstall --json
```

## Metrics and capacity

`GET /metrics` returns JSON. `btl_bw_bps` is upstream's maximum delivery-rate estimate; `rtprop_us` is minimum model RTT; `handshake_rtt_us` is the independent takeover observation. `pacing_rate_bps` is the target and `throughput_bps` is acknowledged payload rate over the last interval of at least 250 ms, or zero when the sample is more than one second old. `acked_payload_bytes` is cumulative payload, and `loss_rate` a smoothed 0–1 ratio. `bbr_state`, `probe_bw_phase`, `cwnd_packets` and `inflight_hi_packets` describe controller state; unavailable estimates are `null`. Binding is loopback-only, but other local accounts can read connection four-tuples. A single thread updates each flow's atomic counters; HTTP reads do not lock the TCP stack.

Defaults: `buffer_limit_mib=256`, `max_flows=64`, `per_flow_limit_mib=128`. TCP budget is divided among workers; each taken-over or probing flow starts with a 512 KiB lease and adjusts for delivery rate, RTT, windows and budget. The per-flow cap covers both TCP legs and bridge buffers. Estimate one-way inflight bytes as `link bits/s × RTT seconds ÷ 8`: 100 Mbps / 100 ms is 1.25 MB, and 2.5 Gbps / 100 ms is 31.25 MB. Consider worker count and `per_flow_limit_mib` when increasing a single-flow budget. Packet arenas have a separate `io_limit_mib`; working set also includes threads, TCP state and management data.

## Two-host A/B benchmark

Use two separate Windows hosts: A sends with the relay, B receives using iperf3 and Clumsy. Use the same organization-verified Windows iperf3 build and record its version. B may have a GUI; A may use Server Core. Start with negotiated physical link rates: 1 GbE can test 100 Mbps; 2.5 Gbps requires that rate throughout the path. [iperf3 invocation](https://software.es.net/iperf/invoking.html) · [Platform support](https://software.es.net/iperf/faq.html)

1. Start B's receiver. These examples use A = `192.0.2.10`, B = `192.0.2.20`; substitute real addresses. The test network must allow inbound TCP 5201.

```powershell
# B
iperf3 -s -B 192.0.2.20 -p 5201
# A: inspect native TCP settings
Get-NetTCPSetting | Select-Object SettingName,CongestionProvider
Get-NetAdapter | Select-Object Name,Status,LinkSpeed
iperf3 -c 192.0.2.20 -p 5201 -P 1 -t 60 -O 5 -J > clean-native.json
```

During transfer, inspect the actual TCP template in another A window. If Default or not CUBIC, determine the actual provider on a **dedicated test host**, record settings, set the experimental template to CUBIC, and verify with a new connection. `netsh interface tcp set supplemental template=internet congestionprovider=cubic` applies only when the flow uses the Internet template. Restore changes afterward; the relay does not call netsh. [TCP template commands](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface) · [AppliedSetting](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection)

```powershell
Get-NetTCPConnection -RemoteAddress 192.0.2.20 -RemotePort 5201 |
    Select-Object LocalPort,RemoteAddress,State,AppliedSetting
netsh interface tcp show supplemental template=internet
```

2. On B, run Clumsy 0.3 as administrator with both directions in the filter. Measure undelayed TCP handshake median `r`; enable Lag for Inbound and Outbound, each `(100 − r) / 2` ms. If baseline RTT exceeds 100 ms, choose a lower-delay link. Enable Drop only for Inbound at 2%: all matching A→B TCP packets, including SYN and pure ACK, are independently randomly dropped; replies B→A receive delay only. First enable Lag and calibrate 100 ms with SYN-to-SYN-ACK captures on A using new connections, then enable Drop. The filter does not change ICMP ping. [Clumsy manual](https://jagt.github.io/clumsy/manual)

```text
ip and tcp and ((inbound and ip.SrcAddr == 192.0.2.10 and ip.DstAddr == 192.0.2.20 and tcp.DstPort == 5201) or (outbound and ip.SrcAddr == 192.0.2.20 and ip.DstAddr == 192.0.2.10 and tcp.SrcPort == 5201))
```

3. Run at least five pairs, alternating A/B and B/A order, using new connections and separate JSON. In the native group stop the relay or ensure an empty allowlist and no draining flows. In the relay group start it, add B and wait for `targets` active. Read `/metrics` every second; use the original four-tuple or takeover totals to verify the iperf3 **data connection** entered BBR. The control connection also uses TCP 5201; distinguish it by acknowledged data. Retain and mark probe-loss bypasses; do not count them as takeover samples.

```powershell
# A: one pair; use distinct filenames for later pairs
iperf3 -c 192.0.2.20 -p 5201 -P 1 -t 60 -O 5 -J > native-01.json
.\bbr3-edge-relay.exe add-ip 192.0.2.20 --config .\config.toml
.\bbr3-edge-relay.exe status --config .\config.toml
iperf3 -c 192.0.2.20 -p 5201 -P 1 -t 60 -O 5 -J > relay-01.json
( Get-Content .\relay-01.json -Raw | ConvertFrom-Json ).end.sum_received.bits_per_second
```

4. Report median receiver goodput, each pair's difference and range, actual RTT, TCP retransmissions, A's relay and system CPU, B's Clumsy CPU, NIC drops, memory and versions. Calculate p50/p95/p99 from per-second TCP RTT samples. Map captured retransmissions using the WAN source port. Verify SHA-256 after a complete file transfer. Test lossless, delay-only, then full 100 ms / 2% conditions to identify Clumsy queue or single-core saturation. For fairness, add a second IPv4 and iperf3 on B, allowlist only the first IP and filter both flows competing at the same known bottleneck; save rates and Jain's index `(x+y)² / (2(x²+y²))`.

5. Disable Clumsy and confirm new connections below 50 ms increase only `bypassed_total`. Test a destination outside the allowlist and verify takeover counts do not rise. Also test MTU changes, NIC offload, multithreading, service restarts, sustained background load and repeated reconnections under pressure.

## Local benchmark results

On 2026-12-06, seven paired rounds of in-memory packet parsing and checksum had medians of 116.76 and 77.42 ns/packet (about 33.7% lower), and 401.42 and 269.03 cycles/packet. These are microbenchmarks, not physical-network throughput. IPv4 loopback verified the length and SHA-256 of 8 MiB per flow at 1 and 16 flows; idle measurements used an empty allowlist. [Replay results](benchmarks/results/packet-replay-continuation.json) · [Loopback](benchmarks/results/loopback-goodput.json) · [Idle](benchmarks/results/idle-current.json) · [Detailed validation](docs/data-plane.md)

The recorded host was Windows 11 26300, Intel Core i5-13600KF (20 logical processors), Rust 1.100.0. The recorded run passed 53 main-program tests, 228 `vendor/tcpip` unit and six integration tests, a Google C oracle differential test and WinDivert wrapper cancellation test. Intel I225-V Generic AF_XDP queue lifecycle passed; Native `XskBind` returned `0x80070490`. Defender logged events 1116/1117 for a previously downloaded driver package. Actual WinDivert receive/send and shutdown drain, Server Core SCM, two-host CUBIC/BBRv3 and physical-link throughput remain unvalidated. The 800 Gbps matrix entry is a design target, not a demonstrated result.

## Controller differential test

Install LLVM Clang with GNU C11 support and run in VS x64 Developer PowerShell. The original C oracle is `vendor/bbr/tests/reference/tcp_bbr3.c`. The Windows adapter maps two `unsigned long` declarations to Linux x86-64 64-bit types. The test file is only for comparison; the release EXE links the Rust controller.

```powershell
$env:CC = (Get-Command clang.exe).Source
$env:CARGO_MANIFEST_DIR = (Get-Item .\vendor\bbr).FullName
$oracle = Join-Path $env:TEMP 'bbr3-upstream-oracle.exe'
rustc --edition 2024 --test .\vendor\bbr\src\lib.rs -o $oracle
if ($LASTEXITCODE -eq 0) { & $oracle pinned_upstream_differential_traces }
```

## Source and licenses

`src/main.rs` and `src/service.rs` handle CLI/SCM; `src/runtime.rs` manages packet ownership, probes and deadlines. `src/interceptor/windivert_io.rs` implements the driver interface, IPv4/IPv6 TCP parser and checksum. `src/engine` contains the controller, flow table, pacer and TCP bridge; `src/telemetry/server.rs` serves JSON. `Cargo.lock` pins dependencies.

The project is [MIT licensed](LICENSE). `vendor/bbr` retains MIT/Apache-2.0 and the Google C oracle's separate BSD-3-Clause license and NOTICE. `vendor/tcpip` is MIT and includes packet-level accounting, fine-grained pacing and TIME_WAIT lookup changes. `vendor/windivert` is LGPL-3.0-or-later and includes handle-close and receive-cancellation fixes. WinDivert DLL and SYS licensing is supplied by upstream, including LGPL and commercial licensing options under upstream terms. Preserve original licenses, notices and corresponding rebuildable source when redistributing. [WinDivert](https://github.com/basil00/WinDivert) · [Rust wrapper](https://github.com/Rubensei/windivert-rust)

The source repository excludes the built EXE, WinDivert DLL and driver. `SHA256SUMS.txt` records the originally packaged EXE; a newly built binary may have a different hash. Obtain the approved driver separately as described above.
