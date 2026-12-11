[English](README.md) | [繁體中文](README.zh-TW.md)

# BBRv3 for Windows

![Rust 2024](https://img.shields.io/badge/Rust-2024-orange) ![Windows x64](https://img.shields.io/badge/platform-Windows%20x64-blue) ![License MIT](https://img.shields.io/badge/license-MIT-green)

Windows 原生 TCP 到現在都還沒內建 BBRv3，平常連跨國伺服器、海外 VPS 或高延遲容易掉包的線路時，傳統演算法只要掉幾個封包就把視窗縮死，頻寬常常吃不滿。

這個專案是用 **Rust (Edition 2024)** 寫的本機透明 Split-TCP 加速器，支援 **XDP + MinimalWFP 混合模式** 以及 **WinDivert 相容模式**。不用改遠端伺服器，也不用幫每個軟體掛 SOCKS/HTTP 代理，就能把這台 Windows 送往外網的 TCP 連線換成 **Google BBRv3 (`bbr-v3-2026-09-16-01`)** 來發包。

* **目前狀態**：`v0.1.1` 預覽版。本機測試、Google BBRv3 C 原始碼差分測試、以及消費級網卡（如 Intel I225-V）上的 `HybridGenericXDP+MinimalWFP` 與 `WinDivert` 都已經實測跑通；不過手邊沒有 25–100 GbE 企業級雙機實體環境，Native XDP 線速壓測還沒跑完。手邊有雙機或高延遲線路的朋友歡迎直接抓去測，遇到問題開 Issue 就好。
* **核心元件**：原生 Direct2D 圖形介面（`bbr3-gui.exe`）、背景 Windows 服務與資料平面（`bbr3-edge-relay.exe`）、UAC 提權小幫手（`bbr3-helper.exe`）、安裝工具（`bbr3-setup.exe`）。

---

## 三步驟快速上手

一般使用者不用自己編譯，照下面三步就能直接跑起來：

### 1. 下載壓縮檔
到 [Releases](https://github.com/y1chenk/BBRV3-for-Windows/releases) 下載最新版的 `bbr3-edge-relay-v0.1.1-windows-x64.zip`，解壓縮到一個固定資料夾（例如 `C:\BBR3`）。

### 2. 放進驅動程式
我們不打包來源不明的本機驅動檔案，請從官方上游下載：

* **必備**：去 [WinDivert 2.2.2 官方 Release](https://github.com/basil00/WinDivert/releases/tag/v2.2.2) 下載官方數位簽章的 **`WinDivert64.sys`**，直接放進跟 `bbr3-gui.exe` 同一個資料夾。（無論走 WinDivert 模式，或本機 XDP 混合模式攔截本機程式封包，都會用到它。）
* **選配（想開 XDP 資料平面）**：安裝微軟官方的 [XDP for Windows (`xdp.sys`)](https://github.com/microsoft/xdp-for-windows/releases)。沒裝也沒關係，預設 `Auto` 模式會自動降級用 WinDivert 跑。

### 3. 打開 GUI 開始加速
雙擊執行 **`bbr3-gui.exe`**：
1. 第一次打開會跳一次 UAC 權限視窗，按「是」之後，GUI 會自動把背景 Windows 服務裝好並啟動。
2. 在總覽下方點一下 **「● 全自動 TCP BBRv3：開啟」**，之後連往公網（WAN）的跨國 TCP 流量就會自動開始走 BBRv3。

---

## GUI 介面使用說明

`bbr3-gui.exe` 是純原生 Win32 + Direct2D 介面，沒有塞 Electron 或瀏覽器核心，平常大概佔 20–30 MB 記憶體，縮到右下角系統匣還會自動釋放繪圖資源休眠。

* **單一視窗 & 自動顧服務**：重複雙擊只會把原本的視窗叫出來，不會開一堆分身；每次開啟 GUI 若偵測到背景服務沒跑或有新版更新，會自動幫你啟動／套用。
* **後端引擎一鍵切換（`Auto` / `XDP` / `WinDivert`）**：總覽頂部可以隨時切換引擎，右側「服務資訊」會顯示目前實際跑在哪一個資料平面（例如 `BBRv3 (HybridGenericXDP+MinimalWFP)` 或 `BBRv3 (WinDivert)`）。
* **全自動模式 & 自訂加速規則**：
  * **全自動 TCP BBRv3**：自動接管所有連往公網的單播 TCP，自動略過本機 `127.0.0.1`、區網（RFC1918）與保留網段，並在總覽清單顯示一條 `AUTO` 即時吞吐量摘要。
  * **+ 新增加速規則**：點擊會跳出設定視窗，可以針對特定 **IP、CIDR 網段或網域**（如 `example.com`）、指定連接埠或範圍（`443`、`8000-8100`、`*`）、方向與個別 RTT 門檻建立規則（明確規則優先順序高於 `AUTO`）。
* **點擊「活躍連線」查看即時 BBRv3 IP 清單**：總覽上方的 **「活躍連線（查看 ↗）」** 卡片可以直接點下去，會彈出獨立視窗列出目前每一條正在走 BBRv3 的 `遠端 IP:Port`、`本機 IP:Port`、命中規則（或 `AUTO`）、BBRv3 狀態、RTT、TX/RX 速率與 CWND，方便直接確認流量到底有沒有進 BBRv3。
* **參數設定即時改**：左側「參數設定」可直接切換效能設定檔（節能／平衡／高效能／極限效能），也能直接點選欄位修改數值再按 **「套用設定」**。
  > **小提示**：預設是 `gate_mode = "rtt_gated"`、`rtt_gate_ms = 50`，只會接管 RTT > 50 ms 的跨國連線（台灣連台灣本來就夠快，沒必要多過一層）。如果你測試時想連本機低延遲連線也強制進 BBRv3，直接在「參數設定」把 `gate_mode` 切換成 `direct` 按套用即可，不用重啟服務立刻生效。
* **日誌 & 匯出診斷包**：左側「日誌」點「匯出診斷包」會跳出另存新檔視窗，把目前系統狀態、指標與近期日誌打包成 JSON（已自動遮罩敏感 token），回報 Bug 時附上去最快定位問題。

---

## 一點技術原理解說

### 封包是怎麼走的？

```mermaid
flowchart TD
    A["本機程式發起外送 TCP SYN"] --> B{"命中加速規則或全自動 WAN?"}
    B -->|否| N["直接走 Windows 原生 TCP"]
    B -->|是| P["扣住原始 SYN，改從保留埠池送出探測 SYN 測真實 RTT"]
    P -->|RTT 低於門檻 / 拒絕 / 逾時| R["RST 探測連線，將原 SYN 放回 Windows 原生 TCP"]
    P -->|RTT 高於門檻 或 direct 模式| L["User-mode 本機 TCP 終點回應原程式"]
    L <-->|帶背壓的 Byte Stream| W["WAN 端 TCP 發送端（Google BBRv3 + 微秒級 Pacer）"]
    W <-->|IPv4 / IPv6 TCP| S["遠端伺服器（無需任何修改）"]
```

1. **為什麼不用改任何應用程式？靠本機 Split-TCP**
   當本機程式發起一條新的外網 TCP 連線（`SYN`）時，程式會先暫時扣住這顆 `SYN`，改從保留來源埠區段（預設 `40960..49151`）送出一顆探測 `SYN`，並用 Windows 高精度計時器（QPC）量出收到 `SYN-ACK` 的真實握手延遲：
   * **低延遲（預設 RTT ≤ 50 ms）**：代表本來就很近、不需要繞路，直接把探測連線 `RST` 掉，把原本的 `SYN` 原封不動交還給 Windows 原生 TCP。
   * **高延遲（RTT > 50 ms，或設成 `direct`）**：直接沿用剛握好手的這條 WAN 連線；本機側由內建的 User-mode TCP Stack 回應原本的應用程式，中間用帶背壓（Backpressure）的記憶體通道串接。外網發送端全部交給對齊 Google `bbr-v3-2026-09-16-01`（commit `6748597`）的 BBRv3 狀態機（Startup / Drain / ProbeBW 四相 / ProbeRTT）搭配 Waitable Timer + Adaptive Spin Pacer 精準控速。
2. **XDP 混合模式跟 WinDivert 差在哪？**
   * **WinDivert 模式**：進出封包都透過 Windows WFP 核心過濾層處理，環境相容性最高，只要放好 `WinDivert64.sys` 就能用。
   * **XDP 混合模式（`HybridGenericXDP / HybridNativeXDP + MinimalWFP`）**：只用最小範圍的 WFP 接住本機程式剛送出的外送封包，真正跟外網網卡溝通的 L2 收發改走微軟 **AF_XDP (`XSK` + `UMEM` + 多佇列 `XSKMAP`)**，大幅減少傳統核心堆疊拷貝。另外也支援雙網卡純 XDP Gateway（L2 透明橋接 / L3 路由）模式，細部架構請看 [docs/data-plane.md](docs/data-plane.md)。
3. **關於上傳與下載的誠實提醒**
   TCP 壅塞控制是由**發送端**決定的。本機跑 BBRv3 改善的是**這台 Windows 往外發送資料（上傳、或是當伺服器回傳資料給外部連線）**在高延遲／微掉包下的頻寬利用率與抗抖動能力；如果你只是單純從海外伺服器下載大檔，下載速度上限還是取決於遠端伺服器用什麼演算法發包給你。

---

## 從原始碼編譯 & CLI / 服務指令

想自己編譯的話，準備好 **Rust Stable（Edition 2024，測過 `1.100.0`）**、**VS C++ Build Tools** 與 **Windows SDK**，開啟 **x64 Native Tools Command Prompt** 或 PowerShell：

```powershell
rustup target add x86_64-pc-windows-msvc

# 編譯並打包 Release 執行檔（產出在 release-assets\）
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-ReleasePackage.ps1

# 執行單元與整合測試
cargo test -p bbr3-ipc -p bbr3-edge-relay -p bbr3-helper -p bbr3-gui -p bbr3-setup --all-targets --target x86_64-pc-windows-msvc
```

習慣用命令列或 Windows Server Core（無 GUI 環境）也可以直接操作 CLI 或安裝工具：

```powershell
# 安裝為 Windows 自動啟動服務（Server Core 可加 --headless 略過 GUI）
.\bbr3-setup.exe install --target-dir C:\BBR3

# 探測網卡與 XDP / WinDivert 能力
.\bbr3-edge-relay.exe probe --check-xdp --json | ConvertFrom-Json

# 查詢背景服務即時狀態與 Prometheus/JSON 指標
.\bbr3-edge-relay.exe status --config C:\BBR3\config.toml
Invoke-RestMethod http://127.0.0.1:9090/metrics | ConvertTo-Json -Depth 5

# 手動控制 Windows 服務
.\bbr3-edge-relay.exe service start --json
.\bbr3-edge-relay.exe service stop --json
```

更多進階設定與技術文件：
* 資料平面與 XDP 架構：[docs/data-plane.md](docs/data-plane.md)
* 設定檔完整參考：[docs/configuration-reference.md](docs/configuration-reference.md)
* 本機 Named Pipe IPC 安全與協定：[docs/ipc-protocol.md](docs/ipc-protocol.md)
* PowerShell 封裝模組：[scripts/Bbr3Relay.psm1](scripts/Bbr3Relay.psm1)
