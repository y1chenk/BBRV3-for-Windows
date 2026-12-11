# WinDivert 資料面與驗證(ai編輯可能有錯誤歡迎幫我重新測試)

## 改版前

```mermaid
flowchart LR
    A["NIC 與 Windows TCP"] --> B["WFP NETWORK<br/>每個遠端 IP 一個 handle"]
    B -->|"逐包 Recv"| C["每個遠端 IP 一個擷取執行緒"]
    C -->|"逐包事件"| D["單一傳輸工作者"]
    D --> E["每條 flow 的本機與 WAN TCP"]
    E --> D
    D -->|"逐包 Send"| A
    F["BTreeSet 到期事件<br/>最後最多 2 ms 自旋"] --> D
```

## 改版後

```mermaid
flowchart LR
    A["一個或多個 NIC 與 Windows TCP"] --> B["WFP NETWORK<br/>按遠端 IP 與本機埠區間分片"]
    subgraph S["每個工作者分片"]
        B -->|"RecvEx 傳回當下可用的封包"| C["每個遠端 IP 一個有界擷取池"]
        C --> D["有界 MPSC<br/>一個事件傳一個封包批次"]
        D --> E["單一 WorkerShard<br/>兩組四元組索引、flow slab"]
        E --> F["原生旁路或兩段 TCP/BBRv3"]
        F --> G["SendEx TX arena<br/>WAN 產生的封包立即提交"]
        E -->|"回收 slab"| C
        H["索引式最小堆<br/>高解析計時器與喚醒事件"] <--> E
        E --> I["工作者計數器與 flow 指標"]
    end
    G --> A
```

- **收發與排序。** `WinDivertRecvEx` 直接填入預配置的連續 IPv4 或 IPv6 位元組與中繼資料陣列。接收上限按完成量調整，第一個封包即可完成擷取。每個 handle 可有一筆待完成的 overlapped RX，多個互斥分片可並行。正常關閉會排空，排空命令失敗則取消該筆 RX 並等待終止後釋放緩衝區。工作者借用 slab 內的封包，並在容量門檻、批次結尾或需要先處理到期事件時送出累積的 TX。若成功只送出完整封包的前綴，下一次只送未完成的後綴。若驅動報錯，保留錯誤並避免重送可能已提交的前綴。 [WinDivert 2.2 批次與錯誤語意](https://reqrypt.org/windivert-doc.html) · [Microsoft CancelIoEx](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex)
- **多核心。** 同一四元組的入站與外送依本機埠選到同一工作者。代用 WAN 來源埠也在該工作者區間。每條已接管 TCP 的狀態、SACK、FIN 與 pacing 由同一個執行緒維護。分片可跨 Windows Processor Groups，優先跨 NUMA 節點使用實體核心，再分配 SMT sibling。綁定後配置工作者的資源，讓 Windows 依 first touch 放置頁面。WinDivert 分片是埠區間，實體 NIC 的 RSS 佇列配置另需測量。
- **記憶體。** 擷取池、TX arena、隊列與 TCP 租約都有上限。工作者重用封包描述與 TCP 資料區塊，flow slot 回收到 slab。橋接大部分資料用 `Bytes` 移交，WinDivert 傳輸仍有連續 TX 序列化及核心複製。可用 I/O 預算約為每個工作者的 `io_limit_mib / workers`，單個 capture 的 payload arena 約為 `65,575 + (batch_packets − 1) × 1,536` bytes，另計位址與封包長度。每個「遠端 IP × 工作者」保留 `capture_pool_slots` 組 RX 及一組 TX。提高工作者數前須連同每個分片預算與 handle 數驗證。
- **單流。** TCP bridge 使用交付率、平滑 RTT、接收速率、cwnd 與對端視窗調整兩段租約，降載時保留已承諾的視窗與在途資料。工作者預留未使用 slot 的最低租約，避免已接管的大流吃完後續小流的入場預算。單流吞吐仍受它所屬核心、視窗、介面 MTU、WAN RTT 和驅動提交速率限制。兩個 TCP stack 目前跟隨該 flow 的生命週期。
- **排程與 offload。** 工作者用索引式最小堆追蹤每條 flow 的一個期限，閒置時等事件或維護期限。WAN pacing 按獨立 TCP 段，軟體 GSO 用在本機側的未 pacing 輸出，提交 WinDivert 前依 MSS 與 MTU 分段。軟體 checksum 支援 runtime AVX2 或 scalar，足夠長的 payload 在支援的核心使用 AVX-512BW。BBRv3 用 stack 的軟體送出時間與 ACK 樣本，探測 RTT 另比對 QPC 與 WinDivert 擷取時間。實體 NIC 的 departure timing 和硬體 offload 需要線上驗收。
- **失敗與回收。** 工作者壅塞時關閉新 flow 接管，允許原生 SYN 繼續。撤銷已送出的探測或中止已接管連線後，WAN 四元組和來源埠隔離 180 秒，避免晚到回應被交給其他 TCP 連線。隔離保留額用完時，新連線沿用原生 TCP。移除目標使分片進入排空。工作者自有維護期限，即使設定檔暫時無法讀取，也能清理過期保留與關閉 handle。已接管連線中斷時嘗試雙端重設，由應用程式重連。
- **XDP。** Windows AF_XDP 元件已具備 UMEM、描述環、frame 生命週期與 per-queue API。透明 Windows 主機服務仍走 WinDivert。投入 XDP 流量需另外驗收介面、RSS 隊列、redirect 規則與端點銜接。 [Microsoft XDP for Windows](https://github.com/microsoft/xdp-for-windows/blob/main/docs/usage.md)

## 基準與驗收範圍

| 測試 | 讀值與用途 |
| --- | --- |
| `benchmarks/loopback_goodput.py` | Windows IPv4 loopback 的單流與多流接收 goodput，逐流核對 SHA-256。涵蓋工作負載與完整性工具。 |
| `benchmarks/replay.py` | 同一輸入與相同編譯模式下，比較 packet parser 與 checksum 的 cycles、耗時及 allocation；使用 `--before` 指定保留的改版前原始碼。 |
| `benchmarks/idle.py` | 以空白名單啟動發行版，觀察程序 CPU 時間、cycles 與二進位 SHA-256。 |
| `benchmarks/Measure-Relay.ps1` 與 `summarize.py` | 雙機 iperf3 良吞吐率、NIC 計數、CPU、relay 指標、重傳、佇列高水位、排程延誤與可選 ETW。TCP 模板與實際 relay 接管都需要證據。 |
| `benchmarks/latency.py` | TCP 建連與 echo 的應用端延遲分位。 |

在原始碼根目錄可執行以下 smoke 與基準規劃。完整的雙機步驟見 [部署與 A/B 基準](../README.md)。

```powershell
python benchmarks/loopback_goodput.py --flows 1 16 --mib-per-flow 8 --output loopback.json
pwsh -NoProfile -File benchmarks/Measure-Relay.ps1 -Mode Matrix -OutputDirectory perf-matrix
```

## 2026-12-06 本機結果

- Windows 11 26300、Intel Core i5-13600KF（20 個邏輯處理器）、Rust 1.100.0。主程式與 WinDivert 包裝層的格式檢查通過。主程式 `x86_64-pc-windows-msvc` 全目標編譯、53 項測試與 Release 建置通過。AF_XDP 裝置測試預設略過，另行執行。
- `vendor/tcpip` 的 228 項單元與 6 項整合測試通過。Google BBRv3 C oracle 差分測試通過。WinDivert 包裝層以真實 Windows 命名管道驗證 overlapped 讀取可取消並收到 `ERROR_OPERATION_ABORTED`。
- Intel I225-V 的 Generic AF_XDP 佇列生命週期通過，範圍為綁定、配置與回收描述符、等待、關閉。Native 模式在同一介面的 `XskBind` 回傳 `0x80070490`。
- 7 回合配對的記憶體封包解析及 checksum 中位數從 116.76 降到 77.42 ns/packet，約少 33.7%。單執行緒 cycles 從 401.42 降到 269.03 cycles/packet。前後都處理同一輸入與驗證碼。 [封包微基準原始結果](../benchmarks/results/packet-replay-continuation.json)
- IPv4 loopback 的 1 流與 16 流皆核對每流 8 MiB 的接收長度及 SHA-256。此項驗證使用本機 TCP 與應用程式雜湊。空白名單 idle 另行量測發行版程序。 [Loopback 結果](../benchmarks/results/loopback-goodput.json) · [Idle 結果](../benchmarks/results/idle-current.json)
- 本機 Defender 對先前下載的 WinDivert 驅動套件記錄事件 1116／1117。實際 WinDivert 收發與停機排空、Windows Server Core SCM、雙機 CUBIC/BBRv3 與實體鏈路吞吐待驗收。

## 實機驗收

實機驗收須同時保留系統、NIC、驅動、CPU topology、pacer、RTT、loss 與檔案完整性。先使用同速率與 RTT 的單流和多流，交替量測原生 CUBIC 與有接管證據的 BBRv3，再跨 NIC、NUMA 及 Processor Groups 測 aggregate。使用 ETW 或 NIC/對端封包時間戳比對 PPS、context switches、pacing jitter、重傳及 p50/p95/p99/p99.9。另測連線暴增、拔線、MTU/PMTU、飽和、裝置恢復、驅動錯誤、名單重載、SCM 啟停與同瓶頸公平性。

目標矩陣涵蓋 2–256 個邏輯處理器、25–100 Gbps、1–300 ms RTT、0–5% loss。25–100 GbE 為設計定位，尚無實體線速驗收。逐 handle 多筆 overlapped I/O、NIC 硬體 RSS 綁定、共享傳輸 stack、GRO/LRO、主機 XDP steering 與實體鏈路零拷貝仍有實作或驗收缺口。

## P2 Native/Generic XDP 生產 Runtime（2026-12-09）

XDP Queue 所有者與 TCP logical flow 所有者分開。Gateway 使用固定的正規化雙向 Toeplitz 雜湊；LocalHost 使用保留 WAN 來源埠/WFP 埠區間分片。XSK 每個 Queue 仍由唯一 Worker 使用。

```mermaid
flowchart TD
    A["Ingress NIC / XSK Queue"] --> B{"Flow owner 在本 Queue？"}
    B -->|是| C["原 UMEM lease / TCP owner"]
    B -->|否| D["Owned Bytes + ingress NIC"]
    D --> E["有界 RX mailbox"]
    E --> C
    C --> F{"Egress NIC 在本 Queue？"}
    F -->|是| G["本地 TX UMEM"]
    F -->|否| H["Wire-ready Bytes"]
    H --> I["目的 Queue TX mailbox"]
    I --> J["目的 Worker TX UMEM"]
```

- 維持單一 TCP state/BBRv3 owner，不因 NIC RSS indirection 或 affinity drift 搬移狀態；硬體 steering 失效後使用 software dispatch。未支援 live NIC/Queue hotplug。
- Mailbox 以實際 XSK frame size 及記憶體配額限流，雙方向各自有界；RX 跨 Queue 時不共享 UMEM，TX 由目的 Queue 独佔提交。正常停機分兩階段排空。
- XSK async notification 與 mailbox event 共同喚醒，WFP 捕獲亦通知。未驗證實體 Native 效能或 idle CPU。 
- P2 軟體驗收：112 workspace + 234 TCP + 1 BBR oracle 通過，Strict Clippy 0。詳見 [enterprise-xdp-checkpoint.md](enterprise-xdp-checkpoint.md)。



## P3–P5 Gateway 與 LocalHost（2026-12-09）

- L2 gateway：明確 LAN/WAN pair、全 frame XDP raw bridge；FDB、TCP flow index 及 RTT 以 pair/VID 分隔。QinQ 走透明旁路。L3 gateway：雙向 TCP XDP、未接管 TCP 的 TTL/MTU/ICMP routing、Windows OS ARP/NDP 及非 TCP kernel forwarding；啟動只讀查驗 ForwardingEnabled。L3 未支援非 DF IPv4 fragmentation、完整 extension-header ICMP policy。
- Gateway / LocalInbound RTT admission 為被動歷史樣本；首次無樣本連線完整 bypass，direct policy 可立即接管。LocalOutbound 仍為獨立保留埠 active probe。取消 probe 不重新送已取消 SYN。
- LocalHost XDP 執行期失敗時須先 cleanup、join、解除 redirect；只在允許的 policy 下進入 legacy WinDivert。Gateway 不降級，既有 split flow 需要重連。
- 真實 production Queue + heap-backed MockXsk 四 Ring、雙 virtual NIC / Worker 的 L2/L3 Split-TCP 持續資料流與 loss/reorder/FIN，獨立雙腿 RST 測試；修正 Fill Ring 飽和時 RX lease 未歸還的回收問題。
- 本輪 359 項測試通過、Strict Clippy 0、release 編譯成功；無新增依賴或豁免。完整軟體／實體未完成邊界及驗收紀錄見 [enterprise-xdp-checkpoint.md](enterprise-xdp-checkpoint.md)。
