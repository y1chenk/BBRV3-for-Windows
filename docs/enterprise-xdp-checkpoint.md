# 25–100 GbE 軟體定義 TCP 加速器：XDP 實作與驗收紀錄 — 2026-12-09(ai編輯可能有錯誤歡迎幫我重新測試)

## 已核准設計契約

- 本機透明加速與獨立閘道同為主要產品；本機整合採 Native XDP WAN + 最小化 WFP，不新寫 Ring 0 驅動。閘道採純 XDP，支援 L3 路由與 L2 透明橋接。
- 本機出站與外部主動入站 TCP 都必須透明接管。非目標流量於核心層放行，所有應用層協定維持透明；不執行 TLS 解密。
- 設定支援直接接管與管理員指定 RTT 門檻；旁路應完整追蹤連線生命週期。WAN 來源埠必須保留、互斥持有與隔離回收。
- TCP/BBRv3、記憶體配置、排程與封包核心由各部署模式共用；硬體拓撲以實測 NIC、Queue、RSS Processor、Processor Group、NUMA 和獨占 worker 連結為基準。
- Native XDP 優先，Generic XDP 是相容性層；顯式 Native XDP 禁止靜默降級。資源配置依實際硬體、記憶體預算及 TCP tuple 限制決定。
- 主要效能指標為整機聚合 goodput、CPU cycles/Gbps、核心/Gbps、記憶體頻寬/Gbps、每包複製邊界、P99/P99.9 及排序正確性。有流量自適應排程，閒置事件等待。
- 官方 SDK v3/版本化 ABI 驗證、XSKMAP/eBPF 正式支援路徑優先；TX completion 時間與硬體 wire timestamp 分離。不以消費級硬體或 loopback 作 Native/企業效能驗收。

## 第一輪實際變更

- 修復前一輪未完成的 TCP Stack 測試 API、兩個同名測試模組及已移除的 WanPlane 測試方法，未刪除原有測試。
- UMEM FrameReturnQueue 移除 producer Mutex，以原子票號與 Release/Acquire 發布還回索引；維持最後 Bytes owner drop 才能回收的所有權不變量。新增多 producer 同時回收、消費者批次讀取與環回繞整合測試。
- TX partial submit 保留未提交後綴及其 metadata，限制 pending queue 容量；組裝失敗歸還 TX lease；正常停機嘗試限時排空，逾時回收僅未提交的 frame。
- 每個 TX frame 與 checksum metadata 一一對應；raw frame 明確使用 passthrough。重用描述符時重寫擴充欄位，拒絕 metadata 數量不符及越界 offset。新增 mock ring wrap/reuse 回歸測試，不能取代實體 offload 驗收。
- WFP 停機邊停收邊排空 bounded inbox，避免 capture thread 在 send() 阻塞時 join 死鎖。XDP worker 異常終止會通知主管停止；I/O flush/wait 錯誤不再於主迴圈靜默忽略；正常及異常退出共用 flow cleanup。
- Worker flow id 暫存陣列重用，減少各輪配置。XDP readiness 延後至所有 worker 回報就緒；停止時清除 operational；WinDivert fallback 不再遺失 readiness callback。

## 第一輪驗證分層（歷史紀錄）

| 層級 | 結果 |
| --- | --- |
| Rust 格式與 x64 Release | 通過；最後結果見 .agent-backup-20261209 內驗證日誌 |
| 嚴格 Clippy | 尚未通過；現有大量跨模組 Pedantic/Nursery 診斷，禁止忽略或刪除測試 |
| Hardware-independent TCP/BBRv3 | 主程式測試、TCP stack 228 單元 + 6 整合、Google BBRv3 C oracle 通過；10 個需建立介面的 TCP kernel 測試略過 |
| Generic XDP compatibility | I225-V ifIndex 17 的 XSK open/activate/allocate/cancel/wait/shutdown 通過，未附掛 redirect，也未驗證實體轉發 |
| Native XDP | Hardware Validation Pending；本開發機 XskBind 回傳 HRESULT 0x80070490 |
| 企業級 25/50/100 GbE | 未執行；不得宣稱 production ready 或線速 |

## 尚待完成的實作缺口

目前存在 XDP runtime、雙向 TCP 與 Gateway 的模擬測試，但不具備企業實機驗收證據。

1. 目前每 worker 持有單個 XSK，跨 NIC 的 egress 選擇必須真正交給目的 NIC queue owner；雙向 RSS 不保證對稱。需實作有界跨隊列流向轉派及排序/單 owner、RSS drift/reconfiguration 協議。這是 Gateway L2/L3 與多 NIC 生產可用的硬性前置條件。
2. 入站 RTT gate、allowed/bypass prefix、Gateway RTT gate 與完整 bypass TCP 生命周期尚需接管/原生放行協議。已被 redirect 的封包不能藉由回傳 false 恢復 XDP_PASS；需在核心匹配或合法的 reinject/forwarding 路徑處理。
3. Adaptive scheduling 目前重用掃描暫存空間但仍逐輪掃描所有 flow；應採 indexed deadlines + host/XSK event wake，繼續完善回壓與實際送出計時。
4. 現有 queue-local NUMA slab 仍使用 Mutex；需在安全所有權約束下移除熱路徑上的共享競爭，盤點每次剩餘 copy 與跨 NUMA transfer。
5. SDK v3 C shim 與 ABI 對照已有測試；正式 eBPF/XSKMAP queue redirect 的實物能力、完整 checksum/timestamp 模式、Large Pages/DMA/SG 驅動支援仍須按各 NIC 驗收。
6. 嚴格 Clippy、依賴稽核及完整企業安全驗收未結束。保留被測程式、基準資料、原始參考測試及所有失敗日誌。

## 可重現驗收

在專案根目錄執行 AGENTS.md 的 fmt、Clippy、test 與 deny/audit；再使用 x86_64-pc-windows-msvc Release。Google BBRv3 oracle 可設定 CC 為已安裝的 GNU C11-compatible clang，執行 cargo test --manifest-path vendor/bbr/Cargo.toml --all-features。

目前開發驗收使用 Mock XSK、虛擬時間、軟體 RSS、TCP endpoint 模擬及自動化測試，不要求購置 NIC 或建立實體雙機。軟體驗收與未來實體 NIC 效能量測分開；Native XDP Hardware Validation Pending。未來取得實體設備時，才使用既有 live_queue_lifecycle 與成對吞吐量量測，並記錄真實 wire timestamp、NIC/driver/RSS topology、goodput 與資源效率。
## 第一輪檢查點（歷史紀錄）

- cargo fmt --all -- --check: PASS.
- Strict workspace Clippy: FAIL (286 diagnostics, initial baseline 567); no new clippy allow attributes; no dependencies added. See .agent-backup-20261209/clippy-final.log.
- Workspace tests: 90 passed, 1 ignored (includes UMEM return concurrency and TX metadata reuse).
- Separate vendored TCP stack tests: 234 passed, 10 ignored.
- Pinned BBRv3 C differential oracle: 1 passed, using installed LLVM clang.
- cargo deny / cargo audit: neither installed.
- Windows x86_64-pc-windows-msvc Release: PASS; target/x86_64-pc-windows-msvc/release/bbr3-edge-relay.exe, 4464640 bytes, SHA-256 333613E52E2A3A91DB4BFA0659CD325D2C6CA2C680E080B81D38D87DBC712FCB.
- Intel I225-V ifIndex 17: Generic XSK lifecycle PASS; Native XskBind FAIL (0x80070490). Redirect and wire forwarding remain untested. Native status: Hardware Validation Pending.
- Public fallible APIs still need checked contracts: FlowTable::remove currently returns Flow directly and panics on invalid ID; approval for signature changes is required by AGENTS.md before replacing with a typed Result/Option and auditing callers. No panic-documentation workaround constitutes a safety fix.


## 第二輪：無實體硬體的開發與驗證

產品定位：25–100 GbE 軟體定義高效能邊緣 Split-TCP 加速器；此為工程目標，未量測實體線速。Native XDP 是主要架構，Generic XDP 僅用於相容性。本輪無 Native NIC、雙機或高延遲實體鏈路；採軟體驗證，不新增第三方依賴，不新增 Clippy 豁免。

### API 及所有權變更

| API | 第二輪契約 |
| --- | --- |
| FlowTable::get / get_mut | Option<&Flow> / Option<&mut Flow> |
| FlowTable::remove | Option<Flow>，無效 ID 不 panic |
| FlowTable::insert | io::Result<usize>，容量與重複 tuple 拒絕 |
| wire_ports | io::Result<RangeInclusive<u16>>，檢查 shard 範圍 |
| XskBackend::api_version / raw_socket_handle | Option<u32> / Option<HANDLE> |
| FrameReturnQueue::new / on_pin / push_returned | io::Result<Self> / io::Result<()> / io::Result<()>，拒絕非法 frame 狀態 |
| SoftwareFlowKey::new | 正規化雙向 tuple、拒絕混合 IP family |
| SoftwareRssRouter | new/reconfigure/owner_for/release：具容量限制及持續 flow ownership |

- FrameReturnQueue 使用原子 frame 狀態、MPSC ticket ring，直到 consumer 取得歸還索引才可重用。Bytes owner 最後一個引用釋放時歸還原 RX UMEM，flow 配額跨 TCP receive/send/retransmit 保留。
- 在 mock XSK / Arena 中驗證 RX frame -> TCP receive -> send -> retransmit -> ACK 的 payload pointer 不變，ACK 後 quota 回收。配額達上限時採 spill copy；獨立測試驗證不會重用仍有引用的 frame。
- 軟體 Toeplitz RSS 以正規雙向 key 維持 owner；四個真實 worker thread、256 flows、2048 events 驗證雙向分發、重配置、排序及隔離。實體 RSS drift 停止舊 steering，尚無 live owner migration。
- Gateway 將 near / WAN egress 分離，雙向封包以各自 TCP leg 狀態機處理；固定虛擬時間 L2/L3 Split-TCP 測試包含雙向 payload、15ms 單向延遲、掉包、40ms 額外亂序、BBR delivery 與 FIN；RST 測試驗證兩側 reset 及 flow 清理。模擬 WanPlane 不經 WinDivert。
- LocalHost fallback policy 24 組合測試：Auto/Hybrid/Generic 只有明確允許時才降級 WinDivert；Native 或 Gateway 不靜默降級。停止後的 live TCP connection migration 尚未實作。
- XSK overlapped cancel 等待完成或確認取消後才釋放記憶體；如果無法確認則保留資源，不釋放仍可能被 kernel 存取的記憶體。
- 實際 XSK TX 拒絕送至非該 socket 所屬 NIC，避免跨 NIC 封包錯送。多 NIC egress dispatch 尚未完成。

### 官方介面指導

- Microsoft NDIS RSS hash：https://learn.microsoft.com/en-us/windows-hardware/drivers/network/rss-hashing-functions
- Microsoft XDP for Windows AF_XDP SDK：https://github.com/microsoft/xdp-for-windows
- Microsoft eBPF for Windows：https://github.com/microsoft/ebpf-for-windows
- Windows CancelIoEx：https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex
- Windows GetOverlappedResultEx：https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-getoverlappedresultex

### 第二輪自動化驗證

| 驗證 | 結果 |
| --- | --- |
| cargo fmt --all -- --check | PASS |
| cargo check --workspace --all-targets --all-features | PASS |
| Strict Clippy | FAIL：lib 51、lib test 63；log 66 個 error 行（含 2 個編譯摘要），前輪報告 286 個診斷行。binary 尚未完整 lint。 |
| Workspace all-features | 100 passed / 0 failed / 1 ignored（live NIC lifecycle） |
| Vendored TCP Stack | 234 passed / 0 failed / 10 ignored（需實體/核心介面） |
| BBRv3 C differential oracle | 1 passed / 0 failed |
| cargo deny / cargo audit | 未安裝 |
| Native physical / 25–100 GbE throughput | 未執行；Hardware Validation Pending |

原始 log：.agent-backup-20261209-round2/clippy-final.log、tests-final.log、tcpip-test.log、bbr-test.log、release-final.log。現有 Clippy 局部豁免數 2，與第二輪前一致；無新增依賴。

### 尚未完成的軟體工程

1. Strict Clippy 尚有結構、cast、FFI alignment 等診斷；全 workspace 零警告門檻未通過。公開 API 仍需完整 fuzz/無效輸入審計。
2. TCP 佇列持有原 UMEM owner 已驗證；實際 TX assembly 仍需將封包寫入 TX frame，端到端 DMA zero-copy 未完成。
3. Software RSS 已通過併發 owner 驗證，生產環境仍需完整跨 NIC/queue 轉派、動態 affinity drift migration 及 per-queue ownership 協議。
4. Gateway L2/L3 使用模擬 WanPlane 驗證；四種 XSK rings 驗證與 Gateway E2E 尚未合為同一資料面 harness。完整 ARP/NDP/VLAN/MTU 與非目標旁路、RTT gate 仍待驗證。
5. LocalHost 異常 fallback policy 已驗證；尚未完成運行中已接管 TCP 的異常恢復或透明遷移。
6. 所有軟體測試現有結果可重現，不能將其標記為完整 Native XDP driver 或硬體吞吐量驗收。
第二輪 Windows x86_64-pc-windows-msvc Release: PASS，4488192 bytes，SHA-256 9BC7F091A295BC14DC36EF5F10E50611149DB56039ADCD2F870685FE32F84349。
追加 hardening：TCP checksum 不再 unwrap IPv4 header 或截斷長度，Legacy XDP API entry 缺失改傳回 io::Error；拓撲 record、RX refill/TX allocation、waitable timer 與 mixed IP flow RST 移除未受檢查的 unwrap。最終 workspace 所有啟用測試與 x64 Release 重新通過。

## 第三輪 P0 — 2026-12-09
- 接手時其他 AI 已修改多個模組但留下 9 個 lib、14 個 lib-test 編譯/Clippy 錯誤；修正所有呼叫端後恢復編譯。
- 完成 Strict Clippy 全 workspace、all-targets、all-features：0 診斷。沒有新增第三方依賴或 lint 豁免。
- 將 NegotiatedOffloads 的 checksum 與 timestamp 功能分組（serde flatten 保持 JSON 欄位）；QueueProbe::Active 的 socket 改為 Box<XskBackend>（啟動探測冷路徑）。
- XSK 非同步 OVERLAPPED 使用固定地址的獨佔配置，向作業系統傳遞 raw pointer，不在等待期間建立 Rust 排他引用。完成或取消確認後回收；未確認時保留。
- 修正 GUI 控制項未初始化錯誤，移除 expect；檢查數值轉換與執行緒參數。拆分 WAN 入站/閘道接管、WinDivert 出入站、啟動監督及測試流程，保留各階段功能與測試斷言。
- 驗證：fmt PASS、Strict Clippy PASS、workspace 100 passed / 0 failed / 1 ignored；vendor TCP 234 passed / 0 failed / 10 ignored；BBRv3 C differential oracle 1 passed。cargo deny/audit 未安裝。
- Windows x64 Release PASS，4449280 bytes，SHA-256 C97950469ED495663DBE326DFBB828514CB7E9160B3D554B264C8A8DFD55DB68。
- 程式碼及驗證日誌：.agent-backup-20261209-round3。Native XDP Hardware Validation Pending。

## 第三輪 P1 — UMEM 所有權與複製量 checkpoint（2026-12-09）

本節更新前述第二輪 / P0 歷史紀錄的目前驗收結果。

- NumaSlabPool 的 free index 由共用 Mutex<Vec<u32>> 改為預先配置的 bounded MPMC channel（既有 crossbeam-channel 依賴）；非阻塞取得及歸還 slot。SlabSliceOwner 保留 backing allocation 及 return sender，最後一個 Bytes 引用釋放才歸還 slot；pool 先 drop 時仍有效。冷路徑的全域記憶體預算鎖保留。
- 保留第二輪 RX UMEM 原子 frame ownership、每 Flow 持有配額、TCP receive / retransmission 引用及 ACK 歸還規則。Spillback 可區分 NUMA slab 與 heap fallback。
- CopyBoundaryCounters 增加使用者態 byte counters：RX UMEM pinned、spillback、cross-NUMA、heap spill；TX assembled、payload copy、raw copy；Host WFP capture/inject。XSK byte/packet counters 在 queue-local 更新，週期性和正常關閉時將 delta 聚合至全域 telemetry，避免每封包跨 worker 競爭。跨 NUMA 與 heap fallback 是不同分類維度，可重疊；pinned 是引用的 byte 數，不是 memcpy。舊 driver-to-UMEM / generic-bounce 名稱保留相容性，其計數為軟體觀測事件，不是 DMA 或 kernel memcpy 證據。
- TX L2 assembly 使用 checked length arithmetic；raw TX buffer 取得失敗時取消 reservation。XSK ring publish/consume 過大 count 改為 io::Result<()>，拒絕非法推進，不觸發 debug assertion。
- 新增五個測試：八執行緒、1024 次 slab lease 最後引用歸還與排他性；slab Bytes 可活過 pool；heap spill 精確計數；queue counter delta 不重複聚合；oversized ring publish 不推進 counter。原有 TCP 跨 ACK / quota、雙向 gateway、RSS、fallback 與 BBR oracle 測試保留。
- Vendored Microsoft SDK afxdp.h 的 XSK_FRAME_DESCRIPTOR 只提供單一 XSK_BUFFER_DESCRIPTOR；xdp/framefragment.h 為 driver-facing fragment metadata，不據此推論 AF_XDP 使用者 TX 多緩衝組裝支援。現有 TX 仍需在 TX UMEM 內組裝 L2 + TCP header + payload，不能宣稱端到端 DMA zero-copy。剩餘 Gateway raw forwarding 中間複製、Host bypass 計數及跨 NIC 轉派邊界待後續整合。

### 最新實測驗證

| 驗證 | 結果 |
| --- | --- |
| cargo fmt --all -- --check | PASS |
| Strict Clippy (workspace / all-targets / all-features / pedantic / nursery / -D warnings) | PASS，0 診斷 |
| Workspace all-features | 105 passed / 0 failed / 1 ignored |
| Vendor TCP | 234 passed / 0 failed / 10 ignored |
| BBRv3 C differential oracle | 1 passed / 0 failed |
| cargo deny / cargo audit | 未安裝 |
| Windows x86_64-pc-windows-msvc Release | PASS，4483584 bytes |
| Release SHA-256 | EAC59CB14933D40359549CB7BCE759848C3C662107B9EFFD6FFA5F39C5FF8E3B |
| Native NIC / 25–100 GbE throughput | Hardware Validation Pending |

第三輪共 340 項啟用測試通過；11 項原本標記 ignored。第三輪未新增第三方依賴或 Clippy 豁免。記錄：.agent-backup-20261209-round3/clippy-p1-final.log、tests-p1-final.log、tcpip-test.log、bbr-test.log、release-p1-final.log。

### 後續尚未完成
- P1：真實 TX scatter/gather 或 RX-to-TX DMA reuse 僅能依正式 XSK ABI 與 driver 能力實現；目前未量測實體 NIC copy bandwidth。補齊 Gateway 中間複製與 Host bypass 計數。
- P2：production 跨 NIC/queue bounded egress dispatch、RSS drift owner handoff（含 ordering、quiesce 與回收）尚未整合。不可將不同介面的 TX 放在舊 XSK 發送。
- P3–P5：將 Mock XSK 四 rings、可程式化虛擬鏈路、Gateway L2/L3 與 Host fallback 整合為共同端對端資料面 harness；完整 ARP/NDP/VLAN/MTU、RTT bypass、異常恢復與 Native/Generic 驗收邊界仍需繼續開發。


## 第四輪 P2 — 生產 Runtime 單一所有者與跨 NIC/Queue 轉派（2026-12-09）

本節更新第三輪 P2 尚未整合的歷史紀錄。本輪僅使用授權工作目錄及軟體驗證，未使用實體 Native XDP NIC。

### 實作

- 新增私有 runtime/xdp_dispatch.rs：每個已驗證 (NIC, Queue) 有唯一 Worker、獨立有界 RX/TX 信箱及事件。啟動拒絕重複 Queue 或不一致 Worker ID。硬體 Queue ID 不作 TCP 所有者推導。
- Gateway 對 IPv4/IPv6 TCP 使用正規化雙向 tuple + 本次啟動固定的隨機 Toeplitz key 選擇 logical flow owner。LocalHost wire reply 以保留來源埠 modulo 分片，external client SYN 依 client port 精確反算 WFP inbound reply 的埠區間，確保兩端進入同一 Worker。已在同一 Worker 的活躍 Flow 不需再算 hash。TCP 狀態及 BBRv3 仍只由該 Worker 操作。
- 當 RX 物理 Queue 與 logical owner 不同，來源 Worker 先複製為 owned Bytes，並保留實際 ingress interface；原 RX UMEM 立即歸還，目的 Flow 不接觸外部 Queue 的 descriptor 或 UMEM。跨 Queue RX copy 以 queue-local delta 統計。
- 跨 NIC TX 依實際目的 NIC 選擇其穩定 Queue owner：來源組裝含正確軟體 checksum 的 wire-ready Bytes，目的 Worker 才取得本地 TX UMEM reserve/submit。原 NIC 的 XSK 不發送其他介面的封包。L2 非目標封包透過明確的 bridge egress 查詢轉派，包含非 TCP L3 封包，不再直接回送 ingress NIC。raw forwarding 中間 Bytes 不再重複複製進 TX 信箱。
- RX/TX 信箱各自有界，容量由已開啟 XSK frame chunk、Worker 數、queue_batches、batch_packets 與 buffer_limit_mib 的 1/8 配額決定；TCP transport budget 保留其餘 7/8。信箱為 worst-case payload 配額，channel metadata、既有 UMEM ring/arena 及 WFP capture 預算分開。滿載回傳 WouldBlock 或計數丟棄，禁止阻塞等待另一個 Queue。目的 TX 暫時塞滿時保留尚未提交的單一 head，先於後續封包重試。
- NIC 的硬體 steering 只在啟動驗證有效時使用；跨 NIC flow 或 steering 候選來源埠不足時使用同一 Worker 的保留埠，由軟體路由正確回收回應。RX affinity drift 或 affinity 查詢失敗會永久失效該 NIC 本次啟動的 steering；監督執行緒每秒檢查已驗證 RSS 設定，偵測 key/hash/indirection 等變更或查詢失敗即停用該 NIC 的 steering。其他 NIC 獨立運行。未加入跨 Queue dispatch 的 XSK 消費者仍保留 fail-closed 契約。
- RSS 重配置不移動 TCP 狀態：已建立 Flow 的 logical owner 固定，將新硬體 Queue 收到的封包導回原 owner，避免跨執行緒狀態鎖及所有權交接競態。支援同一已開啟 Queue 集合上的 RSS drift；新增/移除硬體 Queue、NIC hotplug、worker 數變更、動態 CPU 繫結重建尚未實作，不宣稱 live topology resize。信箱保證每 producer 的 FIFO，跨硬體 Queue 的封包總到達順序不可由軟體推知；TCP sequence/reassembly 處理合法亂序。
- XSK async notification + Worker mailbox auto-reset Windows event 使用 arm/recheck pending latch，WFP capture 亦會通知；無 async API 時使用最長 1ms 的相容等待。正常關閉先終止 Flow 產生新封包，再以有期限的 producer marker 排空本地及轉派 TX，最後才關閉 XSK。
- WFP outbound target filters 排除 inbound service source ports，兩類 Handle 不重複截取；對輸入 peer/port 去重。每個 Worker 的 wildcard WAN port reservation 涵蓋所有啟用 NIC 的地址家族，不只其本地 NIC。
- 新增 telemetry rx_dispatch_copy_bytes 與 tx_dispatch_copy_bytes。前者為 RX owned copy（包含 raw bridge）；後者為跨 NIC TCP wire-ready 組裝。目的 NIC 的 TX UMEM copy 另由 tx_raw_copy_bytes 計量。接受 TX 信箱與實際 wire departure 分離；跨 NIC 探測 QPC 是 software enqueue time，不能當硬體發送時間。

### P2 API

| API | 變更 |
| --- | --- |
| hybrid_host_outbound_filters | 新增 inbound_ports: &[u16]，排除 inbound reply filter 所擁有的來源埠 |
| XskBackend::enable_affinity_drift_dispatch | 明確選擇由軟體 ownership 負責 RX affinity drift |
| XskBackend::startup_affinity_valid | bool，失效後不重新啟用舊驗證 |
| VerifiedToeplitzSteerer::matches_rss | 比對完整啟動 RSS snapshot |
| 私有 Dispatch / Mailbox / RxInput | 強型別隔離跨 Queue owned packet 與原始 PacketFrame lease |

### P2 新增自動化測試（7 項）

1. 三 Worker IPv4/IPv6 canonical Toeplitz owner 在 NIC RSS invalidation 後不變。
2. 全 65,536 個 WFP client port 的三 Worker 邊界及所有配置 wire port 的 reservation owner 驗證。
3. 目的 NIC 隊列選擇、滿載、未知 NIC、過大 frame 與 receiver 消失。
4. 四執行緒 512 封包 per-producer FIFO、無跨 Queue 重複或錯送。
5. Windows event 實際喚醒、pending latch 與 producer shutdown 狀態。
6. Gateway Split-TCP SYN / SYN-ACK 跨兩個 NIC mailbox：重傳 SYN 及 RSS drift 不重複建立 Flow，VLAN 及目標 NIC 保持正確。
7. LocalHost 外部 SYN 於錯配物理 RX Queue 收到，轉到相同 WFP reply shard，回應從原 ingress NIC 的 TX 信箱發送。

既有 WinDivert 過濾器編譯、RSS 驗證（增加 snapshot drift assertion）、TCP 正確性、BBRv3 C Oracle、P1 UMEM、Gateway loss/reorder/FIN/RST 模擬測試全部保留。

### 最終驗收結果（P2）

| 驗證 | 結果 |
| --- | --- |
| cargo fmt --all -- --check | PASS |
| Strict Clippy 全 Workspace / All targets / All features | PASS，0 診斷 |
| Workspace tests | 112 passed / 0 failed / 1 ignored |
| Vendor TCP Stack | 234 passed / 0 failed / 10 ignored |
| BBRv3 C differential oracle | 1 passed / 0 failed |
| cargo deny / cargo audit | 未安裝 |
| Windows x86_64-pc-windows-msvc Release | PASS，4587008 bytes |
| Release SHA-256 | FBAFC28A93C5AF4C5F9AA5AFB6C55B452472E20F7E84176B76A3997D926836EC |
| Native NIC / 25–100 GbE throughput | Hardware Validation Pending |

共 347 項啟用測試通過，11 項既有 ignored；無新增依賴與 Clippy 豁免（2 項既有規則未變更）。日誌及修改前快照：.agent-backup-20261209-p2。

官方接口依據：Microsoft AF_XDP shared-memory SPSC rings 與通知介面 https://github.com/microsoft/xdp-for-windows/blob/main/docs/afxdp.md 。軟體轉派不共享硬體 ring producer/consumer ownership。

### 下一階段

P3 Gateway：補完整 L2/L3 forwarding、跨 VLAN routing domain、ARP/NDP、MTU/PMTU、清晰非目標 kernel/XDP bypass 與長連線 RTT lifecycle。P4/P5：Host fallback 異常恢復、Mock XSK 四 rings + 可程式化鏈路的完整多 Queue E2E，包含持續傳輸、FIN/RST 與 loss/reorder。保留 Native Hardware Validation Pending 與 throughput 未量測；本階段不要求購置實體網卡。



## 第五輪 P3–P5 — Gateway 路徑、LocalHost 故障恢復與四 Ring 端對端驗證（2026-12-09）

本輪在授權的 repository 中實際修改、編譯及測試；使用軟體與 Mock XSK，不要求購置任何實體 NIC。25–100 GbE 仍為部署設計定位，並未量測實體鏈路吞吐。

### P3：Gateway

- 官方版本化規則介面沒有對稱來源 CIDR 規則。L3 規則改為雙向 TCP IP-next-header redirect，避免只匹配目的 prefix 而漏掉回程；產品在 XDP user-space forwarding 路徑對未接管 TCP 做轉送，非 TCP 則留在 Windows kernel forwarding。啟動藉 GetIpInterfaceEntry 依 NIC LUID 及已配置 IP family 查驗 ForwardingEnabled，不擅自改動 Windows 設定。
- L3 支援最長前綴優先的 static route、Windows IP Helper fallback、ARP/NDP 鄰居解析、實際 egress NIC 與 MTU；未註冊 NIC 不再使用零 MAC 假路由。未選 TCP 保留 L4 與 payload，重寫 L2/VLAN，減少 TTL / Hop Limit，重算 IPv4 header checksum。對 TTL 過期及 IPv4 DF/IPv6 MTU 超限產生 ICMPv4/v6 回應，依反向路由發送。封包組裝只配置一次目的 Ethernet frame；跨 queue 的複製仍按既有統計邊界處理。
- L2 必須選明確互斥的 LAN/WAN pair、xdp_l2_bridge 旁路及 VLAN preservation，不允許無配對 NIC 或重複／模糊 selector。FDB、雙向 TCP state 索引、RTT 樣本與 telemetry 按 pair + 單層 VID 隔離，相同 TCP tuple 在不同 VLAN 可以獨立接管。非目標 Ethernet、ARP/NDP、QinQ 走 raw bridge，不剝除 stacked tags；同 ingress 學習到的目的 MAC 不轉回另一 pair。
- Route/neighbor cache、FDB 與 passive gate 每 Worker 依 max_flows 配額設限並在維護週期清除過期資料。CIDR、route VLAN、next hop IP family 及 egress selector 不再默默接受無效輸入；不同 leg 使用已註冊 NIC MTU 與管理員上限。
- Gateway/LocalInbound 的 RTT-gated 新 flow 先完整走 native bypass；Gateway 記錄客戶 SYN 到伺服器 SYN-ACK 的被動 RTT，LocalInbound 記錄 Windows SYN-ACK 到外部 ACK。只有後續新 flow 且有效樣本嚴格高於管理員門檻才接管；直接指定的 prefix / IP 不需要等待樣本。既有 bypass flow 堅持原 TCP lifecycle、同 SYN 重傳不重複探測，雙 FIN/RST 保留 retry tombstone，無流量以 idle expiry 回收；模糊重傳樣本不計 RTT。滿載延後新 admission，避免追蹤表無界增長。

### P4：LocalHost Hybrid

- inbound allowed / bypass / direct CIDR 與 RTT gate 已接入實際 admission；未選中或 admission 預算不足的服務埠 TCP 以原始 L3 封包重新注入 Windows，由同一 WFP shard 放行 Windows reply；無主保留 WAN port 不注入本機。
- 本機 outbound active probe 的 bypass 記錄改為每 tuple + 原始 SYN sequence，活動更新 idle expiry、有界容量；本機取消時不釋放已取消 SYN，原始 SYN 的正常 timeout/shutdown bypass 保持 bytes 完整。低 RTT 時只完成獨立 probe leg 再 abort，WAN / near reset 與原始 SYN release 都會嘗試，不因單側錯誤跳過另一側。
- XDP attempt stop 與全域 supervisor stop 分離。XDP worker 或 I/O 失敗後先嘗試 reset / flush、排空 TX、join workers、解除 XDP attachment；只在 LocalHost Auto/Hybrid/GenericXdp 且 AllowWindivert、未要求 stop、readiness callback 未失敗時降級 legacy WinDivert。Gateway/explicit Native/FailClosed 不降級。既有 Split-TCP flow 必須重新連線；未承諾無縫搬移 TCP 狀態。
- 修正 Host outbound I/O error 原本被忽略的路徑，讓錯誤經 supervisor 處理。

### P5：確定性測試框架與記憶體正確性

- 新增 interceptor/xdp_io/simulation.rs 的 MockXsk：heap-backed Arena + production Queue、正式四個 mapped SPSC rings、generation lease、真實 Bytes/UMEM reference ownership、TX completion 與 fill refill；不使用實體網卡/driver、不宣稱 DMA zero-copy。RX 多 descriptor 不再都錯誤對應第一封包，TX 滿載驗證 WouldBlock，completion 後再回收 frame。
- 四 Ring 壓力測試發現 production Queue::release 先 replenish spare frame 造成 Fill Ring 飽和時釋放有效 RX lease 回傳 0，Runtime 原先可能遺失剩餘 lease。修正為先將 UserRx 交回有界 refill backlog，之後才補入 Fill；仍阻止 stale / duplicate / pinned frame 回收。
- 既有 Gateway L2/L3 的真實 TcpBridge、BBRv3 往返資料流測試已改用 production Queue / MockXsk；兩個 virtual NIC、兩個 Worker、soft RSS 固定 owner、跨 NIC RX/TX mailbox、每方向 32 KiB、15ms 單程虛擬延遲、指定 loss + reorder、完整 FIN/half-close，以及獨立的兩腿 RST 測試。保留 P2 多執行緒 FIFO / affinity drift 測試。
- 本輪新增 12 項通過測試（config prefix/模式、L2 FDB pair/VLAN、IPv4/IPv6 route/ICMP checksum、四 Ring refill/stale/pin/TX 飽和、被動 RTT lifecycle/重傳、同 tuple VLAN 隔離、L3 未選 TCP、inbound native bypass、local probe cancel/shutdown、runtime fallback policy）；原測試均保留。

### 公開 API 摘要

| API | 新增／改動 |
| --- | --- |
| RoutedIp::parse(&[u8]) -> Option<RoutedIp> | 解析且驗證 IPv4/IPv6 長度與 IPv4 checksum |
| RoutedIp::forward(self, &[u8], &ResolvedEgress) -> io::Result<Vec<u8>> | 產生 TTL/Hop Limit 更新且正確 VLAN/MAC 的 wire frame |
| RoutedIp::rejection(self, &[u8], u32) -> Option<RouteRejection> | 具型別的 HopLimit / Mtu 原因 |
| RoutedIp::error_reply(self, &[u8], RouteRejection, &ResolvedEgress) -> Option<Vec<u8>> | ICMPv4/v6 control 異常回應 |
| RouteNeighborCache::set_capacity / expire / interface_mtu | 有界鄰居暫存及實際 NIC MTU |
| L2BridgeTable::set_capacity | 有界 FDB；lookup_egress 依 pair/VLAN 隔離 |
| telemetry::server::FlowDomain / ScopedFlowKey / Metrics::gateway_flows | L2 pair/VLAN scope；JSON flows 增加 bridge_pair、vlan |
| xdp_io::simulation::MockXsk | new / post_rx / receive / payload / extract / release / submit / depart，全為 Result |
| PacketIoBackend::release_rx | 簽章不變；RX ownership 可回到有界 refill backlog，即使 Fill Ring 已滿 |

### 最終驗收（實測）

| 驗證 | 結果 |
| --- | --- |
| cargo fmt --all -- --check | PASS |
| Strict Clippy workspace/all-targets/all-features | PASS，0 診斷 |
| Workspace tests | 124 passed / 0 failed / 1 ignored |
| Vendor TCP Stack | 234 passed / 0 failed / 10 ignored |
| BBRv3 C differential oracle | 1 passed / 0 failed |
| cargo deny / cargo audit | 未安裝；本輪未執行 |
| Windows x86_64-pc-windows-msvc Release | PASS，4,659,200 bytes |
| Release SHA-256 | 5AE8A3491141265649405E71C691052EA9A5ADC7F41209D4C041CB35599E3164 |
| Native physical NIC / aggregate throughput | Hardware Validation Pending，未測量 |

合計 359 passed / 0 failed / 11 ignored。Cargo.toml、Cargo.lock SHA-256 與修改前完全一致；既有 Clippy allow 數量 2 → 2，零新增第三方依賴及豁免。原始快照與各輪日誌位於 .agent-backup-20261209-p3-p5。

### 尚未完成的軟體/實機邊界

- P3 完整路由器規格尚有 IPv4 非 DF fragmentation/refragmentation、IPv6 extension-header 細部 ICMP 規則及 route-unreachable ICMP；本輪拒絕不能安全轉發的封包，沒有聲稱完整 RFC router。ARP/NDP 由 Windows IP Helper 委派，cache miss 目前仍同步查詢；未完成非阻塞 neighbor control plane。選中單 VLAN TCP 重組保留 VID；PCP/DEI 未保證逐封包保持；QinQ 維持 raw bypass。
- 官方 legacy rule API 的 Gateway L3 雙向 TCP redirect 為現行相容策略；非選中 TCP 由 XDP forwarding，非 TCP kernel pass。未完成獨立可驗證的 eBPF policy map loader；外部 eBPF 程式及 Windows 實際 NIC/driver redirect 行為未驗收。LocalInbound service port 下的 excluded-client 由軟體 reinject，仍須未來 kernel policy map 才能避免該部分 Ring3 攔截。
- LocalOutbound native bypass 的反向封包不屬於現有最小 WFP filter；以 outbound activity/RST/idle tracking 管理，不假稱可觀察雙向 FIN。P4 已驗證軟體 policy、mock flow drain 及原 SYN 恢復，未驗證真實 WinDivert driver runtime 接續；P5 已驗證雙 Worker 持續資料流與故障/回復核心，不把模擬時間或 TX Completion 冒充 Wire Departure Timestamp。
- 所有未完成的軟體行為與實體硬體 acceptance 分開追蹤。Native XDP、實際 DMA scatter/gather/offloads/timestamp、25–100 GbE aggregate throughput、每 Gbps CPU/記憶體頻寬仍 Hardware Validation Pending。

官方依據（本輪查閱）：Microsoft GetIpInterfaceEntry（https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getipinterfaceentry）、Microsoft XDP for Windows rules API FAQ（https://github.com/microsoft/xdp-for-windows/blob/main/docs/faq.md）、RFC 1812（https://www.rfc-editor.org/info/rfc1812/）、RFC 8200（https://www.rfc-editor.org/info/rfc8200/）。
