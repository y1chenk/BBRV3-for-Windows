[English](README.md) | [繁體中文](README.zh-TW.md)

# BBRV3 for Windows

![Rust 2024](https://img.shields.io/badge/Rust-2024-orange) ![Windows x64](https://img.shields.io/badge/platform-Windows%20x64-blue) ![License MIT](https://img.shields.io/badge/license-MIT-green)

Windows Server x64 的選擇性 TCP 發送端加速器。適合由本機發起的異地備份、資料複寫與大檔上傳。只要在發送端部署，對端沿用原本的 TCP 服務與連接埠。程式接受手動指定的 IPv4 或 IPv6，依新連線的握手 RTT 決定是否使用 Google BBRv3。Rust 2024，開發預覽版 0.1.1。

主機加速使用 WinDivert。完整的收發路徑、效能變更與驗收範圍見 [資料面架構與驗證](docs/data-plane.md)。在實驗室完成非空白名單、SCM 與雙機傳輸驗收前，將此版本視為開發預覽版。

執行檔與 Cargo 套件名稱為 `bbr3-edge-relay`。

## 目錄

- [桌面與 CLI](#單檔桌面與-cli)
- [架構與封包流程](#封包怎麼走)
- [BBRv3 控制器](#控制器與單位)
- [部署至 Server Core](#在-server-core-執行)
- [指標與容量](#指標與容量)
- [雙機 A/B 基準](#雙機-ab-基準windows-cubic-對-bbrv3)
- [控制器差分測試](#重現控制器差分測試)
- [原始碼與授權](#原始碼與授權)

## 單檔桌面與 CLI

雙擊 `bbr3-edge-relay.exe` 或執行 `--gui` 開啟原生桌面工具。空白設定可用來驗證啟停與遙測。加入要接管的遠端 IP 後，封包加速需要組織核准的 x64 `WinDivert64.sys`。EXE 已靜態連結 WinDivert 使用者態程式庫，驅動由 Windows 獨立載入。 [WinDivert 2.2 部署與錯誤代碼](https://reqrypt.org/windivert-doc.html)

直接從 PowerShell 呼叫帶子命令的同一個 EXE。保留 Windows Console 子系統，使 PowerShell 可以等待前景指令、傳遞 Ctrl+C 並讀取輸出。Windows 11 24H2／Windows Server 2025 可透過內嵌資訊在雙擊時省略新主控台。 [Microsoft Console Allocation Policy](https://learn.microsoft.com/en-us/windows/console/console-allocation-policy)

在 EXE 所在目錄執行下列指令。前景執行時可用 Ctrl+C 排空，另一個 PowerShell 視窗可透過 `status` 查詢狀態。

```powershell
.\bbr3-edge-relay.exe probe --json | ConvertFrom-Json
.\bbr3-edge-relay.exe probe --check-xdp --json | ConvertFrom-Json
.\bbr3-edge-relay.exe run --config .\config.toml --mode local_host
.\bbr3-edge-relay.exe status --endpoint 127.0.0.1:9090 --json | ConvertFrom-Json
```

額外的 `--check-xdp` 嘗試綁定並關閉測試佇列。能力探測結果與 relay 目前使用的 WinDivert 主機後端各自顯示。Gateway 模式尚未提供。

有原始碼時可載入 [PowerShell 模組](scripts/Bbr3Relay.psm1)。核心操作可直接透過 EXE，PowerShell 模組提供同一組 JSON 介面的物件包裝。現有 `/metrics` 端點維持 JSON。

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

- **選流。** 每個遠端 IP 在每個工作者上各開一個 NETWORK handle。外送比對遠端目標與本機來源埠，入站比對遠端來源與本機目標埠。工作者各自持有互斥的埠區間，並從自己的區間保留 WAN 來源埠。空白名單開啟零個 handle。旁路封包使用原始封包和驅動中繼資料重注入。UDP、loopback、帶 IPv6 延伸標頭的封包以及本機被動接受的新連線沿用原生路徑。允許名單可混用 IPv4 和 IPv6。IPv6 只接受無作用域識別碼的遠端單播位址，排除 ::1、鏈路本地和 IPv4-mapped 位址。ICMPv6 Packet Too Big 與實體 IPv6 路徑 MTU 仍待驗收。
- **握手。** 遇到一般外送 SYN，先保存原始位元組與介面資訊，綁定一個獨立本機來源埠，再對相同的遠端 IP 與埠送出探測 SYN。用實際送出時的 QPC 與入站 SYN-ACK 的 WinDivert 擷取時間計算 RTT，檢查四元組與 ACK number。預設 ≤50 ms 會重設探測連線，釋放原始 SYN，交回 Windows 建立原生連線。低 RTT 首次連線多一次探測往返。探測遭拒、逾時或資源不足時同樣交回原始 SYN。保留原本的 TCP Fast Open 資料、MPTCP、TCP-AO、MD5 與未支援 SYN 選項的連線走原生路徑。
- **接管。** >50 ms 時沿用剛完成握手的 WAN 連線，另外在私有 TCP 堆疊中以遠端位址回應本機原始 SYN。兩邊各自維護序號、視窗、重傳、SACK、FIN/RST 與 TIME_WAIT。釋放來源埠前須等候四元組結束 TIME_WAIT。跨段移動的是應用程式位元組，包括既有 TLS 密文。遠端觀察到另一個來源埠。本機收到 TCP ACK 只能證明資料到達本機端點，備份的遠端寫入完成仍由應用協定確認。
- **方向。** BBRv3 控制從這台 Windows 主機往 WAN 傳的資料。若大檔由對端傳回，該方向的傳送速率由對端的擁塞控制決定。在對外提供下載的 HTTP 伺服器，被動進站連線仍由 Windows 處理。
- **停止與異常。** 移除 IP 會停止接管該 IP 的新流量，持續服務既有連線與等待已保留的來源埠到期。尚未決策的探測撤銷時，若 SYN 已提交，短期保留來源埠並隔離晚到的回應。關閉 relay 時會放行尚未決策的原始 SYN，並嘗試重設已分割的連線。程序崩潰後，已接管連線需要應用程式重連。逾 30 分鐘無封包會回收 flow，WAN TCP 的未確認資料另有 120 秒 user timeout。

## 控制器與單位

控制器鎖定 Google `bbr-v3-2026-09-16-01`，commit `674859761ded9f32690c7bdaf22ef585531452ed`。選定的規格為這次上游發行的 C 程式。Rust 固定點模型實作在 `vendor/bbr`，透過 `src/engine/bbrv3.rs` 與 TCP scoreboard 相接。[Google 原始碼](https://github.com/google/bbr/blob/674859761ded9f32690c7bdaf22ef585531452ed/net/ipv4/tcp_bbr3.c) · [Rust port](https://crates.io/crates/bbr/0.2.1)

| 項目 | 此版本的行為 |
| --- | --- |
| Startup / Drain | 啟動 pacing gain 為 710/256，Drain 為 0.5。依滿管判定、損失與實際在途量轉換。 |
| ProbeBW | 使用 DOWN、CRUISE、REFILL、UP 四個子階段。UP 為 1.25，DOWN 為 232/256，其他為 1。探測週期由交付回合及時間條件驅動。 |
| 頻寬 | 發送時保存已交付量、在途數、丟包與時間戳。ACK 或 SACK 首次確認才計入交付。在發送時間與 ACK 時間中取較長的區間，篩除無效與受應用程式限制的低速樣本。上游保留目前與前一次探測週期的頻寬峰值。 |
| RTprop / ProbeRTT | 最短 RTT 視窗 10 秒，ProbeRTT 有獨立 5 秒更新視窗。達到低在途目標後至少 200 ms 且經過一個回合。目標為 0.5 BDP，最低 4 個封包。 |
| 損失與 ECN | 上游對接近 2% 的損失門檻使用 8-bit 定點比率，配合探測與恢復狀態調整頻寬及 inflight 上下限。遙測用每回合 1/16 的 EMA，獨立於控制器決策。此發行版已移除先前版本的專用 ECN 控制路徑。分割連線關閉 ECN 協商，`ecn_alpha` 回傳 `null`。 |
| Pacing | 各工作者依自己持有的期限排程，使用 Windows 可等待計時器及佇列事件。接近期限時可在設定上限內自適應自旋，預設最多 40 µs。WAN 產生的封包立即提交。 |

Rust TCP 資料面使用 `tcpip` 的 ACK/SACK 記分板、RACK/TLP 損失復原與 PRR。整合層追蹤實際分段末端、首次交付以及重傳的在途數。傳給 BBR 的單位是封包。小寫 `bps` 表示 bits/s，TCP pacing API 內部使用 bytes/s。C 差分測試對照控制器決策。Windows 排程、驅動佇列、NIC 與 WAN 的行為需另外測量。[TCP 堆疊](https://crates.io/crates/tcpip/0.2.0) · [Windows QPC](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps)

## 在 Server Core 執行

1. 在管理主機建置 Windows x64。需要 stable Rust、Visual Studio C++ Build Tools、Windows SDK。測試版本為 Rust 1.100.0。部署時準備 EXE、設定範例與授權資訊。若 WinDivert 驅動尚未部署，將組織核准且簽章驗證成功的 WinDivert 2.2.2 x64 `WinDivert64.sys` 放在 EXE 同一目錄。啟用擷取及管理系統服務時在系統管理員工作階段執行。 [WinDivert 2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2) · [部署與錯誤代碼](https://reqrypt.org/windivert-doc.html)

```powershell
# 在原始碼目錄、x64 Native Tools 環境中執行
rustup target add x86_64-pc-windows-msvc
cargo build --release --locked --target x86_64-pc-windows-msvc
cargo test --locked --all-targets --target x86_64-pc-windows-msvc
```

建置產物在 `target/x86_64-pc-windows-msvc/release/bbr3-edge-relay.exe`。空白允許名單可直接啟動並檢查狀態。安裝路徑與設定檔的寫入權限限系統管理員與服務帳戶。

2. 在部署目錄複製範例，先驗證空白名單，然後用另一個 PowerShell 加入實際目的 IP。`192.0.2.20` 為文件示例。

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

動態更新每秒讀取 `target_ips`。同時執行的 CLI 編輯會透過檔案鎖序列化，完整 TOML 先寫入同目錄暫存檔再取代。其他設定在重啟生效。指標的 `targets` 顯示 `active`、`partial`、`draining` 或 `open_failed`。啟動時無法開啟設定的目標會回報錯誤並退出。執行中新增目標若有分片開啟失敗，未開啟的埠區間留給 Windows 原生 TCP，工作者會重試。`status` 從設定指定的 loopback HTTP 位址讀值。空白名單仍能使用控制介面。

3. 使用 Windows Service Control Manager 以服務模式啟動。以下固定安裝路徑為 `C:\BBR3`，請先停止該目錄的前景實例，確保 telemetry 埠可用。

```powershell
& C:\BBR3\bbr3-edge-relay.exe service install --config C:\BBR3\config.toml --json
& C:\BBR3\bbr3-edge-relay.exe service start --json
& C:\BBR3\bbr3-edge-relay.exe status --config C:\BBR3\config.toml --json
& C:\BBR3\bbr3-edge-relay.exe service stop --json
# 需要解除註冊時執行
& C:\BBR3\bbr3-edge-relay.exe service uninstall --json
```

## 指標與容量

`GET /metrics` 提供 JSON。`btl_bw_bps` 是上游最大交付速率估計，`rtprop_us` 是模型的最小往返時間，`handshake_rtt_us` 是接管決策的獨立觀測。`pacing_rate_bps` 是控制器目標值，`throughput_bps` 是最近一次至少 250 ms 區間的已確認有效負載速率，樣本超過一秒時呈現 0。`acked_payload_bytes` 是累計有效資料。`loss_rate` 是 0 到 1 的平滑比率。`bbr_state`、`probe_bw_phase`、`cwnd_packets`、`inflight_hi_packets` 說明控制器狀態。尚未取得的模型估計回傳 `null`。端點只能綁定 loopback，主機上的其他帳戶可以讀取連線四元組。每條連線由單一執行緒更新原子計數，HTTP 讀取不會鎖住 TCP 堆疊。

預設 `buffer_limit_mib=256`、`max_flows=64`、`per_flow_limit_mib=128`。TCP 預算先分配給工作者，每條已接管或探測中的連線從 512 KiB 租約起步，再按交付率、RTT、視窗與預算調整。每條連線的上限涵蓋兩段 TCP 與橋接暫存。估算單向最少在途資料可用 `鏈路 bits/s × RTT 秒 ÷ 8`。100 Mbps / 100 ms 是 1.25 MB，2.5 Gbps / 100 ms 是 31.25 MB。放大單流可用的預算時，同時考量工作者數及該流的 `per_flow_limit_mib`。封包 arena 有獨立的 `io_limit_mib`。程序工作集還包含執行緒、TCP 狀態、管理資料與其他元件。

## 雙機 A/B 基準：Windows CUBIC 對 BBRv3

使用兩台獨立 Windows 主機。A 為上傳端，安裝 relay。B 為接收端，執行 iperf3 與 Clumsy。兩端採同一個經組織驗證的 Windows iperf3 build，記錄版本。B 可使用含圖形介面的 Windows，A 可以是 Server Core。頻寬基準從 A、B 各自的實體鏈路協商速率開始。1 GbE 能驗證 100 Mbps 案例，2.5 Gbps 案例需要兩端及中間鏈路都支援該速率。[iperf3 使用說明](https://software.es.net/iperf/invoking.html) · [平台支援](https://software.es.net/iperf/faq.html)

1. 在 B 開接收服務。以下用 A = `192.0.2.10`、B = `192.0.2.20` 示範，換成實際位址。實驗網段須允許連入 TCP 5201。

```powershell
# B
iperf3 -s -B 192.0.2.20 -p 5201
# A，確認原生 TCP 範本
Get-NetTCPSetting | Select-Object SettingName,CongestionProvider
Get-NetAdapter | Select-Object Name,Status,LinkSpeed
iperf3 -c 192.0.2.20 -p 5201 -P 1 -t 60 -O 5 -J > clean-native.json
```

在傳送進行中，於 A 的另一視窗查驗實際 TCP 範本。若輸出是 Default 或範本未指向 CUBIC，先在**專用測試主機**查明該版本的實際 provider，記錄設定再把實驗範本設為 CUBIC，重新開連線驗證。範例 `netsh interface tcp set supplemental template=internet congestionprovider=cubic` 僅適用於該 flow 使用 Internet 範本的情形。測試後還原自行改動的範本與原先的 provider。Relay 本身不呼叫 netsh。[Microsoft TCP 範本命令](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface) · [AppliedSetting](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection)

```powershell
Get-NetTCPConnection -RemoteAddress 192.0.2.20 -RemotePort 5201 |
    Select-Object LocalPort,RemoteAddress,State,AppliedSetting
netsh interface tcp show supplemental template=internet
```

2. 在 B 以系統管理員權限啟動 Clumsy 0.3，篩選測試連線的兩個方向。量未加延遲的 TCP 握手中位數 `r`。Lag 同時勾選 Inbound 與 Outbound，每個方向填 `(100 − r) / 2` ms。若原始 RTT 已超過 100 ms，改用延遲較低的實驗鏈路。Drop 只勾 Inbound，Chance 填 2%。此條件是 A→B **所有匹配 TCP 封包**的獨立隨機丟棄，包含 SYN 與純 ACK。B→A 的回覆只加延遲。先單開 Lag，用新連線在 A 擷取 SYN 到 SYN-ACK 間隔校準 100 ms，再開 Drop。這個 TCP 篩選式不會改變 ICMP ping。[Clumsy 操作手冊](https://jagt.github.io/clumsy/manual)

```text
ip and tcp and ((inbound and ip.SrcAddr == 192.0.2.10 and ip.DstAddr == 192.0.2.20 and tcp.DstPort == 5201) or (outbound and ip.SrcAddr == 192.0.2.20 and ip.DstAddr == 192.0.2.10 and tcp.SrcPort == 5201))
```

3. 做至少五組配對，交替 A/B、B/A 順序，每次用新連線並輸出獨立 JSON。A 組停止 relay，或確認空白名單且沒有 draining 的舊 flow。B 組啟動 relay、加入 B 的 IP，等 `targets` 顯示 active。測試期間每秒讀一次 `/metrics`，用原始四元組或接管累計確認 iperf3 的**資料連線**進入 BBR。控制連線也使用 TCP 5201，請以已確認資料量辨識。遇到握手探測丟包而旁路，保留該次紀錄並標記，不要把該筆算作已接管樣本。

```powershell
# A；下列為一組。後續各組使用不同檔名
iperf3 -c 192.0.2.20 -p 5201 -P 1 -t 60 -O 5 -J > native-01.json
.\bbr3-edge-relay.exe add-ip 192.0.2.20 --config .\config.toml
.\bbr3-edge-relay.exe status --config .\config.toml
iperf3 -c 192.0.2.20 -p 5201 -P 1 -t 60 -O 5 -J > relay-01.json
( Get-Content .\relay-01.json -Raw | ConvertFrom-Json ).end.sum_received.bits_per_second
```

4. 報告各組接收端 goodput 的中位數、每組配對差值與範圍，附上實際 RTT、TCP 重傳、A 的 relay 與系統 CPU、B 的 Clumsy CPU、NIC 丟棄、記憶體和版本。用每秒 TCP RTT 樣本算 p50/p95/p99。以 TCP 擷取計算重傳時需按 WAN 端的來源埠還原 flow。接收端完整檔案傳輸再做一次 SHA-256 校驗，用來補足 iperf3 的速度數字。先跑無損、只加延遲、再跑完整 100 ms / 2%，辨識 Clumsy 佇列或單核心飽和造成的額外限制。公平性可在 B 加第二個測試 IPv4 並開第二個 iperf3；只把第一個 IP 加到名單，調整 Clumsy filter 涵蓋兩組流量，讓原生 CUBIC 與已接管的連線同時競爭同一個已知瓶頸。保存兩條流的速率與 Jain 指標 `(x+y)² / (2(x²+y²))`。
5. 關閉 Clumsy，確認低於 50 ms 的新連線只增加 `bypassed_total`。在另一個未列入名單的目的 IP 做控制傳輸，確認不會增加接管計數。驗收同時應涵蓋 MTU 變更、NIC offload、多執行緒、服務重新啟動、長時間背景負載與壓力下的連續重連。

## 本機基準結果與限制

2026-12-06 的 7 回合配對封包解析及 checksum 微基準中位數由 116.76 降至 77.42 ns/packet（約減少 33.7%）；這不是實體網路吞吐量。1 與 16 流 loopback 已核對長度及 SHA-256。實際 WinDivert 收發、Server Core SCM、雙機 CUBIC/BBRv3 與實體鏈路吞吐仍待驗收。詳見[資料面架構與驗證](docs/data-plane.md)。

## 重現控制器差分測試

安裝支援 GNU C11 的 LLVM Clang，在 VS x64 開發者 PowerShell 執行。C oracle 原檔保留在 `vendor/bbr/tests/reference/tcp_bbr3.c`。Windows 測試轉接層將兩個 unsigned long 宣告對應到 Linux x86-64 的 64-bit 型別。測試檔只用於比對。發行 EXE 連結 Rust 控制器。

```powershell
$env:CC = (Get-Command clang.exe).Source
$env:CARGO_MANIFEST_DIR = (Get-Item .\vendor\bbr).FullName
$oracle = Join-Path $env:TEMP 'bbr3-upstream-oracle.exe'
rustc --edition 2024 --test .\vendor\bbr\src\lib.rs -o $oracle
if ($LASTEXITCODE -eq 0) { & $oracle pinned_upstream_differential_traces }
```

## 原始碼與授權

`src/main.rs` 和 `src/service.rs` 處理 CLI/SCM，`src/runtime.rs` 管理封包所有權、探測與到期事件。`src/interceptor/windivert_io.rs` 實作驅動介面、IPv4/IPv6 TCP parser 與 checksum。`src/engine` 包含控制器、flow table、pacer 與 TCP bridge。`src/telemetry/server.rs` 發布 JSON。`Cargo.lock` 固定依賴版本。

專案本身使用 MIT。`vendor/bbr` 保留 MIT/Apache-2.0 與 Google C oracle 的獨立授權。`vendor/tcpip` 使用 MIT，本版加入封包級計量、精細 pacing 與 TIME_WAIT 查詢。`vendor/windivert` 為 LGPL-3.0-or-later，包含 handle 關閉與取消接收的修正。WinDivert DLL 及 SYS 的授權由 WinDivert 上游提供。散布時保留原始授權、NOTICE 與可重建的對應原始碼。[WinDivert](https://github.com/basil00/WinDivert) · [Rust wrapper](https://github.com/Rubensei/windivert-rust)

`SHA256SUMS.txt` 記錄原先打包的執行檔雜湊；本原始碼倉庫不包含該執行檔，重新建置的檔案未必符合此雜湊。請參閱各 vendored 目錄中的 LICENSE 與 NOTICE；WinDivert 上游的 LGPL 授權及商業授權選項依上游條款適用。
