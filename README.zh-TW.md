[English](README.md) | [繁體中文](README.zh-TW.md)

# BBRv3 for Windows

![Rust 2024](https://img.shields.io/badge/Rust-2024-orange) ![Windows x64](https://img.shields.io/badge/platform-Windows%20x64-blue) ![License MIT](https://img.shields.io/badge/license-MIT-green)

Windows 原生 TCP 沒內建 BBRv3，跑高延遲跨國流量常吃不滿頻寬。這專案用 Rust 2024 寫了個 user-mode (Ring 3) 的 selective Split TCP proxy，用 WinDivert 在 Ring 0 攔截指定 IPv4/IPv6 的外送 SYN，握手測出高 RTT 就接管並套上 Google BBRv3 (`bbr-v3-2026-09-16-01`)，遠端服務不用改任何東西。

* **目前狀態**：`v0.1.1` dev preview。本機 benchmark 跟 C 差分測試都過了，但**我沒錢買雙機實體環境**，還沒上真機跑過跨網壓測。手邊有兩台 Windows Server 或高延遲線路的大佬歡迎直接抓去測，有 issue 直接開。
* **核心架構**：TCP stack、pacing、BBRv3 狀態機全在 Ring 3 (`bbr3-edge-relay.exe`)；封包擷取與重注入走官方簽章的 `WinDivert64.sys` (WFP)。細節看 [docs/data-plane.md](docs/data-plane.md)。

## Todo / 還沒做的東西

- [ ] Gateway 轉發模式（目前只能跑 `local_host`）
- [ ] 真機雙機高延遲環境壓測（徵求好心人幫忙跑）
- [ ] ICMPv6 Packet Too Big 與實體 IPv6 路徑 MTU 驗證

## Quick Start

### 1. Build & Deploy

需要 Stable Rust（測過 `1.100.0`）、VS C++ Build Tools 和 Windows SDK。開 **x64 Native Tools Command Prompt** 編譯：

```powershell
rustup target add x86_64-pc-windows-msvc
cargo build --release --locked --target x86_64-pc-windows-msvc
cargo test --locked --all-targets --target x86_64-pc-windows-msvc
```

編完拿 `target/x86_64-pc-windows-msvc/release/bbr3-edge-relay.exe`、`config.example.toml`，再去 [WinDivert 2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2) 抓官方簽章的 `WinDivert64.sys` 放同個資料夾，用 Administrator 跑。

### 2. 跑起來 & 動態加 IP

先用空白名單啟動，確認能正常起停跟吐 metrics（`Ctrl+C` 會觸發 drain）：

```powershell
Copy-Item .\config.example.toml .\config.toml
.\bbr3-edge-relay.exe run --config .\config.toml
```

另開一個 PowerShell 視窗加目標 IP（以下 IP 為範例）：

```powershell
.\bbr3-edge-relay.exe status --config .\config.toml
.\bbr3-edge-relay.exe add-ip 192.0.2.20 --config .\config.toml
.\bbr3-edge-relay.exe add-ip 2001:db8::20 --config .\config.toml
Invoke-RestMethod http://127.0.0.1:9090/metrics | ConvertTo-Json -Depth 5
.\bbr3-edge-relay.exe remove-ip 192.0.2.20 --config .\config.toml
```

* `target_ips` 每秒 hot-reload 一次，改其他參數才需要重啟。CLI 改設定有加 file lock，會先寫暫存檔再 atomic replace。
* 執行中 `add-ip` 如果有部分 worker 開 handle 失敗，那些 port range 會先 fallback 回 Windows 原生 TCP，背景繼續重試。

## GUI / CLI / Windows Service

雙擊 `bbr3-edge-relay.exe` 或加 `--gui` 會開原生介面（Win11 24H2 / Server 2025 靠內嵌 manifest 不會多跳一個黑框出來）。

```powershell
# 探測網卡跟後端能力
.\bbr3-edge-relay.exe probe --json | ConvertFrom-Json
.\bbr3-edge-relay.exe probe --check-xdp --json | ConvertFrom-Json

# 裝成 Windows Service（假設放在 C:\BBR3）
& C:\BBR3\bbr3-edge-relay.exe service install --config C:\BBR3\config.toml --json
& C:\BBR3\bbr3-edge-relay.exe service start --json
& C:\BBR3\bbr3-edge-relay.exe service stop --json
& C:\BBR3\bbr3-edge-relay.exe service uninstall --json
```

習慣寫 PS 腳本的可以直接載 [scripts/Bbr3Relay.psm1](scripts/Bbr3Relay.psm1)，只是把 JSON CLI 包成物件而已：

```powershell
Import-Module .\scripts\Bbr3Relay.psm1
$exe = 'C:\BBR3\bbr3-edge-relay.exe'
Get-Bbr3NicCapability -ExePath $exe
Get-Bbr3Metrics -ExePath $exe -Endpoint 127.0.0.1:9090
```

## 封包怎麼走

```mermaid
flowchart TD
    A["本機程式發起 TCP 連線"] --> W{"WFP 遠端 IP 命中？"}
    W -->|否| N["Windows 原生 TCP"]
    W -->|是| S{"合格的新 SYN？"}
    S -->|否| P["按原方向重注入"]
    S -->|是| G["保留原始 SYN，以獨立來源埠探測"]
    G -->|低 RTT、拒絕或逾時| P
    G -->|RTT 高於門檻| L["本機 TCP 終點"]
    L <-->|位元組流與背壓| B["WAN TCP 發送端與 BBRv3"]
    B <-->|IPv4 或 IPv6 TCP| R["原始遠端服務"]
    B --> M["127.0.0.1 指標"]
```

* **篩選與 Bypass**：每個 worker 對每個目標 IP 開獨立的 `NETWORK` handle，切分不重疊的 local port range。UDP、loopback、inbound 連線、帶 IPv6 extension headers，或帶有 TFO / MPTCP / TCP-AO / MD5 選項的 SYN 全部直接原方向 re-inject 放行。IPv6 不吃帶 scope ID 的位址，也排除 `::1`、link-local 跟 IPv4-mapped。
* **Probe 握手決策**：攔到外送 SYN 先扣住，另外挑一個 local port 送 probe SYN，用 QPC 算發送到收到 SYN-ACK 的時間：
  * **RTT ≤ 50 ms（預設）**：直接 RST 掉 probe 連線，把原始 SYN 還給 Windows 原生 stack（低延遲連線首次建立會多這一次 probe RTT 延遲）。Probe 被拒或 timeout 也一樣放行。
  * **RTT > 50 ms（預設）**：直接拿這條握好的 WAN 連線來用，本機端由內建的 user-mode TCP stack 偽裝遠端 IP 回應原始 SYN，中間用帶 backpressure 的 byte stream 橋接。
* **Split TCP 行為**：接管後是兩條獨立的 TCP 連線，各自管 seq、window、SACK、FIN/RST 跟 `TIME_WAIT`（走完 `TIME_WAIT` 才釋放 port）。BBRv3 只管這台機器往 WAN 丟的 **Upload** 流量，下載還是看對端。
* **清理與逾時**：`remove-ip` 後舊連線繼續跑直到結束；正常關閉會放行還在 probe 的 SYN 並 RST 掉已接管連線；30 分鐘沒封包直接回收 flow，WAN 端 unacked data 超過 120 秒 user timeout 斷線。

## BBRv3 控制器與記憶體預算

對齊 Google `bbr-v3-2026-09-16-01` (commit `6748597`) 的 C 原始碼邏輯（`vendor/bbr` + `src/engine/bbrv3.rs`），底層資料面用 `tcpip` 的 ACK/SACK scoreboard、RACK/TLP 與 PRR。

* **Gain 與狀態機**：Startup pacing gain `710/256`，Drain `0.5`。ProbeBW 分 `DOWN` (`232/256`)、`CRUISE` (`1`)、`REFILL` (`1`)、`UP` (`1.25`) 四相。RTprop window 10 秒，ProbeRTT 每 5 秒檢查一次，降到 `0.5 BDP`（最少 4 packets）停留至少 200 ms + 1 round。
* **丟包與 ECN**：跟隨上游最新的 8-bit 定點 2% loss 判定邏輯（遙測的 `loss_rate` 另外用 `1/16` EMA 算，不影響控制決策）。上游這版拿掉了獨立 ECN 路徑，所以 Split TCP 會關掉 ECN 協商，`ecn_alpha` 固定回傳 `null`。
* **Pacing**：Worker 各自用 Windows waitable timer + queue event 排程，接近 deadline 時做 adaptive spin（預設上限 40 µs）。
* **Metrics (`GET http://127.0.0.1:9090/metrics`)**：無鎖原子讀取 JSON，吐 `btl_bw_bps`、`rtprop_us`、`handshake_rtt_us`、`pacing_rate_bps`、`throughput_bps`（250 ms 窗口，超過 1 秒沒新樣本歸 `0`）、`acked_payload_bytes`、`loss_rate`、`bbr_state`、`probe_bw_phase`、`cwnd_packets`、`inflight_hi_packets`。
* **Buffer 上限**：預設 `buffer_limit_mib=256`、`max_flows=64`、`per_flow_limit_mib=128`（另加 `io_limit_mib` 管封包 arena）。單向 BDP 估算公式：`頻寬(bps) × RTT(s) ÷ 8`（例如 2.5 Gbps / 100 ms 單流就需要 ~31.25 MB，高頻寬高延遲場景記得調高 `per_flow_limit_mib`）。
