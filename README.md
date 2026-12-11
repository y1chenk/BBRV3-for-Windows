[English](README.md) | [繁體中文](README.zh-TW.md)

# BBRv3 for Windows

![Rust 2024](https://img.shields.io/badge/Rust-2024-orange) ![Windows x64](https://img.shields.io/badge/platform-Windows%20x64-blue) ![License MIT](https://img.shields.io/badge/license-MIT-green)

Windows still doesn't ship BBRv3 in its native TCP stack. On high-latency international routes or links with occasional packet loss, traditional congestion control backs off aggressively and leaves a lot of bandwidth unused.

This project is a transparent local Split-TCP accelerator written in **Rust (Edition 2024)**, supporting both a **Hybrid XDP + MinimalWFP** data plane and a **WinDivert** compatibility backend. You don't need to modify remote servers or configure SOCKS/HTTP proxies per app — outbound TCP traffic from your Windows machine is transparently handed to **Google BBRv3 (`bbr-v3-2026-09-16-01`)**.

* **Current status**: `v0.1.1` preview. Unit/integration tests, C-oracle differential tests against Google's BBRv3 source, and real-world traffic on consumer NICs (e.g. Intel I225-V) over both `HybridGenericXDP+MinimalWFP` and `WinDivert` are up and running. Two-host 25–100 GbE Native XDP hardware stress testing is still waiting on lab hardware — if you have the gear or a high-latency link, give it a spin and open an issue if anything breaks.
* **Components**: Native Direct2D GUI (`bbr3-gui.exe`), background Windows Service & data plane (`bbr3-edge-relay.exe`), UAC elevation helper (`bbr3-helper.exe`), and installer (`bbr3-setup.exe`).

---

## 3-Step Quick Start

You don't need to compile anything to try it out:

### 1. Download the release archive
Grab the latest `bbr3-edge-relay-v0.1.1-windows-x64.zip` from [Releases](https://github.com/y1chenk/BBRV3-for-Windows/releases) and extract it to a permanent folder (e.g. `C:\BBR3`).

### 2. Add the signed driver
We don't redistribute third-party kernel drivers inside the zip — grab them directly from upstream:

* **Required**: Download the officially signed **`WinDivert64.sys`** from [WinDivert 2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2) and place it in the same folder as `bbr3-gui.exe` (used by both WinDivert mode and the MinimalWFP local capture path in Hybrid XDP mode).
* **Optional (for XDP mode)**: Install Microsoft's official [XDP for Windows (`xdp.sys`)](https://github.com/microsoft/xdp-for-windows/releases). If you skip this, `Auto` mode falls back to WinDivert automatically.

### 3. Launch the GUI
Double-click **`bbr3-gui.exe`**:
1. Approve the one-time UAC prompt on first launch — the GUI will install and start the background Windows Service for you.
2. Click **● Auto TCP BBRv3: ON** on the Overview page, and outbound high-latency WAN TCP connections will start using BBRv3 immediately.

---

## Using the GUI

`bbr3-gui.exe` is a native Win32 + Direct2D app (no Electron or embedded browser). It uses roughly 20–30 MB of RAM in the foreground and drops its render buffers to hibernate when minimized to the system tray.

* **Single instance & auto-managed service**: Launching the exe again brings back the existing window instead of spawning duplicates. On startup, it automatically starts the background service (or applies a staged service upgrade).
* **One-click backend switching (`Auto` / `XDP` / `WinDivert`)**: Switch engines right from the Overview header; the Service Info card shows which data plane is actually active (e.g. `BBRv3 (HybridGenericXDP+MinimalWFP)` or `BBRv3 (WinDivert)`).
* **Full-Auto mode & custom acceleration rules**:
  * **Auto TCP BBRv3**: Automatically accelerates public WAN unicast TCP while skipping loopback (`127.0.0.1`), LAN (RFC1918), and reserved ranges, with a live `AUTO` throughput row in Overview.
  * **+ Add Rule**: Opens a dialog where you can add custom **IP / CIDR / Domain** targets, port or port ranges (`443`, `8000-8100`, `*`), direction, and per-rule RTT thresholds (explicit rules take priority over `AUTO`).
* **Clickable Active Flows list**: Click the **Active Flows (`View ↗`)** KPI card on the Overview page to open a popup listing every connection currently running on BBRv3 — `Remote IP:Port`, `Local IP:Port`, matched rule (`AUTO` or `#id`), BBRv3 state, RTT, TX/RX rate, and CWND.
* **Live settings & diagnostics export**:
  * **Settings**: Pick a preset profile (Power Saver / Balanced / High Performance / Extreme) or click any parameter to edit it and hit **Apply**.
    > **Tip**: By default, `gate_mode = "rtt_gated"` with `rtt_gate_ms = 50` only takes over connections above 50 ms RTT so nearby local links stay untouched. If you want to force even low-latency connections through BBRv3 while testing, switch `gate_mode` to `direct` and click **Apply** — it hot-reloads without restarting the service.
  * **Logs → Export Diagnostics**: Opens a Save dialog to export a JSON bundle with service status, metrics, and recent logs (tokens automatically redacted) for bug reports.

---

## How It Works Under the Hood

### Packet Flow

```mermaid
flowchart TD
    A["Local app sends outbound TCP SYN"] --> B{"Matches a rule or Auto WAN?"}
    B -->|No| N["Native Windows TCP"]
    B -->|Yes| P["Hold original SYN and send a probe SYN from reserved port pool"]
    P -->|RTT below threshold / refused / timeout| R["RST probe and release original SYN to Windows TCP"]
    P -->|RTT above threshold or direct mode| L["User-mode local TCP endpoint answers app"]
    L <-->|Backpressured byte stream| W["WAN TCP sender (Google BBRv3 + microsecond Pacer)"]
    W <-->|IPv4 / IPv6 TCP| S["Remote server (no changes required)"]
```

1. **Transparent local Split-TCP + handshake RTT gate**
   When an app opens a new outbound TCP connection (`SYN`), the relay holds that `SYN` briefly and sends a probe `SYN` from a reserved source port block (default `40960..49151`), measuring the real handshake RTT with QPC:
   * **Low RTT (default ≤ 50 ms)**: The destination is already close, so the relay resets the probe and hands the original `SYN` back to Windows native TCP.
   * **High RTT (> 50 ms, or `direct` mode)**: The relay keeps that already-established WAN connection, answers the local app via its built-in user-mode TCP stack, and bridges the two sides with a backpressured byte stream. Outbound WAN packets are scheduled by our Rust port of Google's `bbr-v3-2026-09-16-01` (commit `6748597`) state machine (Startup / Drain / 4-phase ProbeBW / ProbeRTT) and a waitable-timer + adaptive-spin pacer.
2. **Hybrid XDP vs. WinDivert**
   * **WinDivert**: Both directions go through Windows WFP filtering. Maximum compatibility — drop in `WinDivert64.sys` and go.
   * **Hybrid XDP (`HybridGenericXDP / HybridNativeXDP + MinimalWFP`)**: Uses minimal WFP only to catch local host-originated packets, while external NIC RX/TX runs directly at L2 through Microsoft **AF_XDP (`XSK` + `UMEM` + multi-queue `XSKMAP`)**, cutting out kernel stack copies. Standalone dual-NIC XDP Gateway mode (L2 bridge / L3 router) is also implemented — see [docs/data-plane.md](docs/data-plane.md).
3. **An honest note on upload vs. download**
   TCP congestion control is driven by the **sender**. Running BBRv3 locally improves **outbound traffic from this Windows machine** (uploads, or server responses sent to external clients) over high-latency/lossy links. Pure download speed from a remote server still depends on whatever congestion controller that remote server uses.

---

## Building from Source & CLI / Service Usage

Requirements: **Stable Rust (Edition 2024, tested with `1.100.0`)**, **VS C++ Build Tools**, and the **Windows SDK**. From an **x64 Native Tools Command Prompt** or PowerShell:

```powershell
rustup target add x86_64-pc-windows-msvc

# Build and package release binaries into release-assets\
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-ReleasePackage.ps1

# Run workspace unit and integration tests
cargo test -p bbr3-ipc -p bbr3-edge-relay -p bbr3-helper -p bbr3-gui -p bbr3-setup --all-targets --target x86_64-pc-windows-msvc
```

For headless Windows Server Core deployments or scripted administration:

```powershell
# Install as an AutoStart Windows Service (add --headless on Server Core to omit GUI)
.\bbr3-setup.exe install --target-dir C:\BBR3

# Probe NIC and XDP / WinDivert capabilities
.\bbr3-edge-relay.exe probe --check-xdp --json | ConvertFrom-Json

# Inspect live status and JSON metrics
.\bbr3-edge-relay.exe status --config C:\BBR3\config.toml
Invoke-RestMethod http://127.0.0.1:9090/metrics | ConvertTo-Json -Depth 5

# Control the Windows Service directly
.\bbr3-edge-relay.exe service start --json
.\bbr3-edge-relay.exe service stop --json
```

Additional documentation:
* Data plane & XDP architecture: [docs/data-plane.md](docs/data-plane.md)
* Full configuration reference: [docs/configuration-reference.md](docs/configuration-reference.md)
* Local Named Pipe IPC protocol & security boundary: [docs/ipc-protocol.md](docs/ipc-protocol.md)
* PowerShell wrapper module: [scripts/Bbr3Relay.psm1](scripts/Bbr3Relay.psm1)
