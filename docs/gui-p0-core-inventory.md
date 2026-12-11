# BBR3 Edge Relay — GUI P0 核心盤點與基準驗證報告

**日期：** 2026-12-10  
**對應規格：** `BBR3-GUI-Development-Plan.md`（GUI 規格 v1.0，第 8 節 P0 核心盤點）  
**工具鏈與目標：** `rustc 1.100.0 (0ef1bc386 2026-11-09)` / `x86_64-pc-windows-msvc` / Rust Edition 2024

---

## 1. 現有基準編譯、靜態分析與實機硬體探測結果

| 檢查項目 | 執行命令 | 退出碼與實測結果 |
|---|---|---|
| 格式檢查 | `cargo fmt --all -- --check` | `0`（全數通過） |
| 嚴格 Clippy | `cargo clippy --all-targets --all-features --target x86_64-pc-windows-msvc -- -D warnings` | `0`（0 警告、0 錯誤） |
| 自動化測試 | `cargo test --locked --all-targets --target x86_64-pc-windows-msvc` | `0`（共 **124 項通過**、0 失敗、1 略過：lib 80、bin 40、`software_rss` 2、`umem_return_concurrency` 2） |
| Release 建置 | `cargo build --release --locked --target x86_64-pc-windows-msvc` | `0`（產出 `bbr3-edge-relay.exe`） |
| 硬體與 XDP 探測 | `.\bbr3-edge-relay.exe probe --check-xdp --json` | `0`（XDP SDK ABI v3、`xdp` 系統驅動 `Running`） |

### 本機實測硬體與驅動現況
- **CPU / NUMA 拓撲**：14 實體核心、20 邏輯處理器、1 個 Processor Group（Group 0，遮罩 `0xFFFFF`）、單一 NUMA 節點（Node 0）。
- **實體網卡**：`if_index = 16`（`乙太網路 2` / `Intel(R) Ethernet Controller (3) I225-V #2`），連線狀態 `Up`，速率 `1 Gbps`，MTU `1500`。
  - **Generic XDP**：`xsk_bind_ok_unattached`（Queue 0 綁定與 RX/TX Hook 驗證通過，API v3）。
  - **Native XDP**：`bind_unavailable`（`HRESULT 0x80070490`，I225-V 消費級驅動未實作 Native XDP 介面；實體 Native XDP 維持 `Hardware Validation Pending`）。
- **服務與驅動狀態**：系統 `xdp` 驅動服務為 `Running (System)`；`bbr3-edge-relay` Windows Service 尚未註冊；本機目錄未附帶 `WinDivert64.sys`（依發佈規範由首次啟動檢查引導使用者確認部署官方簽章驅動）。

---

## 2. 現有核心配置欄位完整支持表（共 10 區段 + 新增 GUI 擴充區段）

以下盤點 `src/config.rs` 現有全部欄位之型別、預設值、驗證限制、生效方式與 GUI 分頁對應：

### 2.1 頂層准入與全域流量控制 (`Config`)

| TOML 欄位 | 型別 | 預設值 | 驗證條件／跨欄限制 | 生效方式 | GUI 呈現位置 |
|---|---|---|---|---|---|
| `target_ips` | `BTreeSet<IpAddr>` | `[]` | 禁止 unspecified / loopback / multicast / broadcast / IPv6 link-local / IPv4-mapped | **熱更新**（向下相容映射至有序規則） | 加速規則／基本設定 |
| `direct_takeover_ips` | `BTreeSet<IpAddr>` | `[]` | 同 `target_ips` | **熱更新**（映射為 `Direct` 規則） | 加速規則／進階 |
| `gate_mode` | `TakeoverGateMode` | `"rtt_gated"` | `"rtt_gated"` \| `"direct"` | **熱更新**（新連線生效） | 基本設定／BBRv3 & TCP |
| `rtt_gate_ms` | `u32` | `50` | `rtt_gate_ms < probe_timeout_ms`；`0` 等同直接接管 | **熱更新**（新連線生效） | 基本設定／BBRv3 & TCP |
| `probe_timeout_ms` | `u32` | `1000` | `1..=30_000` 且 `> rtt_gate_ms` | **熱更新**（新連線生效） | 進階：TCP |
| `max_flows` | `usize` | `1024`（範例 `4096`） | `>= 1` 且若 `runtime.workers > 0` 須 `>= runtime.workers` | **需重啟**（涉及 Slab 與預算切分） | 基本／進階：記憶體 |
| `buffer_limit_mib` | `u32` | `512`（範例 `1024`） | `>= 8` | **需重啟**（Worker 記憶體池上限） | 基本／進階：記憶體 |
| `per_flow_limit_mib` | `u32` | `128` | `>= 1` | **需重啟**（單流 TCP 租約上限） | 進階：記憶體 |

### 2.2 資料平面後端 (`[backend]`)

| TOML 欄位 | 型別 | 預設值 | 驗證條件／跨欄限制 | 生效方式 | GUI 呈現位置 |
|---|---|---|---|---|---|
| `backend.kind` | `BackendKind` | `"auto"` | `"auto"` \| `"native_xdp"` \| `"generic_xdp"` \| `"windivert"` \| `"hybrid"` | **需重啟**（切換需提示既有連線中斷） | 總覽／基本設定 |
| `backend.mode` | `RelayMode` | `"local_host"` | `"local_host"` \| `"gateway"`（`gateway` 禁用 `windivert`） | **需重啟** | 基本／進階：後端 |
| `backend.fallback_policy` | `FallbackPolicy` | `"fail_closed"` | `"fail_closed"` \| `"allow_generic_xdp"` \| `"allow_windivert"`（`native_xdp` 強制 `fail_closed`） | **需重啟** | 進階：XDP／WinDivert |
| `backend.wire_port_start` | `u16` | `40960` | `>= 1024` 且與 `wire_port_end` 跨度 `>= 64`，不可與 `inbound.ports` 重疊 | **需重啟** | 進階：TCP |
| `backend.wire_port_end` | `u16` | `49151` | `>= wire_port_start`，跨度 `>= 64` | **需重啟** | 進階：TCP |
| `backend.max_wfp_handles_per_numa` | `usize` | `4` | `>= 1` | **需重啟** | 進階：XDP／WinDivert |

### 2.3 入站加速 (`[inbound]`)

| TOML 欄位 | 型別 | 預設值 | 驗證條件／跨欄限制 | 生效方式 | GUI 呈現位置 |
|---|---|---|---|---|---|
| `inbound.enabled` | `bool` | `false` | 啟用時需搭配 XDP / Hybrid 後端 | **熱更新／需重啟**（依 XDP Redirect 狀態） | 加速規則／進階 |
| `inbound.ports` | `BTreeSet<u16>` | `[]` | 不含 `0`，且不與 `wire_port_start..=wire_port_end` 重疊 | **熱更新**（Hybrid WFP + 規則快照） | 加速規則／進階 |
| `inbound.gate_mode` | `TakeoverGateMode` | `"direct"` | `"rtt_gated"` \| `"direct"` | **熱更新** | 進階：TCP |
| `inbound.rtt_gate_ms` | `Option<u32>` | `None` | 若有值須 `< probe_timeout_ms` | **熱更新** | 進階：TCP |
| `inbound.allowed_client_prefixes` | `Vec<String>` | `[]` | 合法 IPv4/IPv6 CIDR | **熱更新** | 加速規則／進階 |
| `inbound.direct_client_prefixes` | `Vec<String>` | `[]` | 合法 IPv4/IPv6 CIDR | **熱更新** | 加速規則／進階 |
| `inbound.bypass_client_prefixes` | `Vec<String>` | `[]`（範例 RFC1918） | 合法 IPv4/IPv6 CIDR | **熱更新** | 加速規則／進階 |

### 2.4 獨立閘道器 (`[gateway]`)

| TOML 欄位 | 型別 | 預設值 | 驗證條件／跨欄限制 | 生效方式 | GUI 呈現位置 |
|---|---|---|---|---|---|
| `gateway.topology` | `GatewayTopology` | `"l3_router"` | `"l3_router"` \| `"l2_bridge"` | **需重啟** | 進階：Gateway |
| `gateway.lan_interfaces` | `Vec<String>` | `[]` | `l2_bridge` 時非空且數量須等於 `wan_interfaces` | **需重啟** | 網路介面／進階 |
| `gateway.wan_interfaces` | `Vec<String>` | `[]` | 同上 | **需重啟** | 網路介面／進階 |
| `gateway.accelerated_prefixes` | `Vec<String>` | `[]` | 合法 CIDR | **熱更新** | 加速規則／進階 |
| `gateway.direct_takeover_prefixes` | `Vec<String>` | `[]` | 合法 CIDR | **熱更新** | 加速規則／進階 |
| `gateway.unselected_forwarding` | `UnselectedForwarding` | `"kernel_pass"` | `l3_router` 強制 `kernel_pass`；`l2_bridge` 強制 `xdp_l2_bridge` | **需重啟** | 進階：Gateway |
| `gateway.preserve_vlan_tags` | `bool` | `true` | `l2_bridge` 時必須為 `true` | **需重啟** | 進階：Gateway |
| `gateway.routes` | `Vec<GatewayRouteConfig>` | `[]` | `prefix` 合法 CIDR、`egress_interface` 非空、`vlan_id` `1..=4094`、`next_hop` 同位址族 | **需重啟** | 進階：Gateway |

### 2.5 網卡與佇列 (`[nics]`)

| TOML 欄位 | 型別 | 預設值 | 驗證條件／跨欄限制 | 生效方式 | GUI 呈現位置 |
|---|---|---|---|---|---|
| `nics.allowlist` | `Vec<String>` | `[]` | Index / Name / Description / GUID / MAC 選擇器 | **需重啟** | 網路介面 |
| `nics.denylist` | `Vec<String>` | `[]` | 同上 | **需重啟** | 網路介面 |
| `nics.queue_ids` | `Vec<u32>` | `[]` | 佇列索引清單（空代表自動全部佇列） | **需重啟** | 網路介面／進階 |
| `nics.rss_strategy` | `RssStrategy` | `"toeplitz_port_steering"` | `"toeplitz_port_steering"` \| `"symmetric_hash"` \| `"shard_pinned"` | **需重啟** | 網路介面／進階 |
| `nics.vlans` | `Vec<u16>` | `[]` | `1..=4094` | **需重啟** | 網路介面／進階 |
| `nics.mtu_override` | `Option<u32>` | `None` | `68..=65_535` | **需重啟** | 網路介面／進階 |
| `nics.gateway_routes` | `Vec<GatewayRouteConfig>` | `[]` | 同 `gateway.routes` | **需重啟** | 進階：Gateway |

### 2.6 NUMA 與核心綁定 (`[numa]`)

| TOML 欄位 | 型別 | 預設值 | 驗證條件／跨欄限制 | 生效方式 | GUI 呈現位置 |
|---|---|---|---|---|---|
| `numa.placement` | `NumaPlacementPolicy` | `"nic_local"` | `"nic_local"` \| `"explicit"` \| `"round_robin"` | **需重啟** | 進階：工作執行緒 |
| `numa.nodes` | `Vec<u32>` | `[]` | NUMA 節點編號 | **需重啟** | 進階：工作執行緒 |
| `numa.cpu_affinity` | `Vec<String>` | `[]` | `<flat>` 或 `<group>:<cpu>`（`cpu < 64`） | **需重啟** | 進階：工作執行緒 |
| `numa.dedicated_polling_cores` | `bool` | `false` | 布林值 | **需重啟** | 進階：工作執行緒 |
| `numa.prefer_physical_cores` | `bool` | `true` | 布林值 | **需重啟** | 進階：工作執行緒 |
| `numa.rx_tx_split` | `bool` | `false` | 布林值 | **需重啟** | 進階：工作執行緒 |

### 2.7 AF_XDP 與 UMEM 幾何 (`[xdp]`)

| TOML 欄位 | 型別 | 預設值 | 驗證條件／跨欄限制 | 生效方式 | GUI 呈現位置 |
|---|---|---|---|---|---|
| `xdp.redirect_mechanism` | `XdpRedirectMechanism` | `"auto"` | `"auto"` \| `"ebpf_xsk_map"` \| `"xsk_map_program"` \| `"per_queue_rule"` | **需重啟** | 進階：XDP／WinDivert |
| `xdp.ebpf_program_path` | `Option<String>` | `None` | 檔案路徑（選填） | **需重啟** | 進階：XDP／WinDivert |
| `xdp.umem_frames_per_queue` | `u32` | `8192` | `>= 256` 且為 2 的次方 | **需重啟** | 進階：記憶體 & XDP |
| `xdp.max_umem_frames_per_flow` | `u32` | `128` | `1..=(umem_frames_per_queue / 2)` | **需重啟** | 進階：記憶體 & XDP |
| `xdp.frame_size` | `u32` | `0` | `0`（依 MTU 自動）\| `2048` \| `4096` \| `8192` \| `16384` | **需重啟** | 進階：XDP／WinDivert |
| `xdp.headroom` | `u16` | `128` | `0..=1024` | **需重啟** | 進階：XDP／WinDivert |
| `xdp.rx_ring_size` | `u32` | `2048` | `>= 64` 且為 2 的次方 | **需重啟** | 進階：XDP／WinDivert |
| `xdp.tx_ring_size` | `u32` | `2048` | `>= 64` 且為 2 的次方 | **需重啟** | 進階：XDP／WinDivert |
| `xdp.fill_ring_size` | `u32` | `4096` | `>= 64` 且為 2 的次方 | **需重啟** | 進階：XDP／WinDivert |
| `xdp.completion_ring_size` | `u32` | `2048` | `>= 64` 且為 2 的次方 | **需重啟** | 進階：XDP／WinDivert |
| `xdp.batch_packets` | `usize` | `64` | 封包批次大小 | **需重啟** | 進階：XDP／WinDivert |
| `xdp.umem_spill_threshold_pct` | `u8` | `25` | `5..=90` | **需重啟** | 進階：記憶體 |
| `xdp.large_pages` | `LargePagesPolicy` | `"auto"` | `"auto"` \| `"required"` \| `"disabled"` | **需重啟** | 進階：記憶體 |
| `xdp.tx_checksum_offload` | `FeatureToggle` | `"auto"` | `"auto"` \| `"enabled"` \| `"disabled"` | **需重啟** | 網路介面／進階 |
| `xdp.rx_checksum_offload` | `FeatureToggle` | `"auto"` | `"auto"` \| `"enabled"` \| `"disabled"` | **需重啟** | 網路介面／進階 |
| `xdp.hw_timestamps` | `FeatureToggle` | `"auto"` | `"auto"` \| `"enabled"` \| `"disabled"` | **需重啟** | 進階：XDP／WinDivert |
| `xdp.poll_mode` | `PollMode` | `"adaptive"` | `"adaptive"` \| `"busy_poll"` \| `"event_driven"` | **需重啟** | 基本方案／進階 |

### 2.8 工作執行緒與封包擷取池 (`[runtime]`)

| TOML 欄位 | 型別 | 預設值 | 驗證條件／跨欄限制 | 生效方式 | GUI 呈現位置 |
|---|---|---|---|---|---|
| `runtime.workers` | `usize` | `0`（自動） | `0` 或 `1..=max_flows` | **需重啟** | 基本方案／進階：工作執行緒 |
| `runtime.pin_cores` | `bool` | `true` | 布林值 | **需重啟** | 進階：工作執行緒 |
| `runtime.batch_packets` | `usize` | `64` | `>= 1`；WinDivert 模式須 `<= 255` | **需重啟** | 進階：工作執行緒 |
| `runtime.capture_pool_slots` | `usize` | `3` | `>= 2` | **需重啟** | 進階：記憶體 |
| `runtime.queue_batches` | `usize` | `32` | `>= 1` | **需重啟** | 進階：工作執行緒 |
| `runtime.io_limit_mib` | `u32` | `512` | `>= 1` | **需重啟** | 進階：記憶體 |

### 2.9 Pacer 排程器 (`[pacer]`)

| TOML 欄位 | 型別 | 預設值 | 驗證條件／跨欄限制 | 生效方式 | GUI 呈現位置 |
|---|---|---|---|---|---|
| `pacer.spin_window_us` | `u32` | `40` | `0..=10_000` | **需重啟** | 基本方案／進階：BBRv3 |
| `pacer.mode` | `PacingMode` | `"adaptive"` | `"adaptive"` \| `"tsc_busy"` \| `"hybrid_timer"` | **需重啟** | 進階：BBRv3 |
| `pacer.quantum_bytes` | `u32` | `0` | `0`（自動）或自訂位元組 | **需重啟** | 進階：BBRv3 |
| `pacer.hw_pacing` | `FeatureToggle` | `"auto"` | `"auto"` \| `"enabled"` \| `"disabled"`（目前硬體未支援時標示硬體不支援） | **需重啟** | 進階：BBRv3 |

### 2.10 遙測與監控 (`[telemetry]`)

| TOML 欄位 | 型別 | 預設值 | 驗證條件／跨欄限制 | 生效方式 | GUI 呈現位置 |
|---|---|---|---|---|---|
| `telemetry.listen` | `SocketAddr` | `127.0.0.1:9090` | 必須為 Loopback IP 且 `port != 0`（保留 CLI/腳本相容；GUI 改走 Named Pipe） | **需重啟** | 進階：其他核心配置 |
| `telemetry.sample_interval_ms` | `u32` | `100` | `10..=60_000` | **熱更新** | 進階：其他核心配置 |
| `telemetry.detailed_queues` | `bool` | `true` | 布林值 | **熱更新** | 進階：其他核心配置 |

---

## 3. 核心能力缺口與 P1–P7 實作對映表

| 規格需求 | 現有核心狀態 | 處置計畫 |
|---|---|---|
| 獨立一般權限 GUI 與 AutoStart 背景服務分離 | 單一 EXE 耦合，`ServiceStartType::OnDemand` | **P1/P2**：拆分為 `bbr3-gui.exe`（無驅動連結、`asInvoker`）、`bbr3-edge-relay.exe`（無頭服務 `AutoStart` + CLI）、`bbr3-helper.exe`（UAC 白名單輔助） |
| 本機 Named Pipe 安全 IPC | 僅有唯讀 Loopback HTTP `/metrics` | **P2**：新增 `\\.\pipe\Bbr3EdgeRelay.Control.v1`（`PIPE_REJECT_REMOTE_CLIENTS`、SDDL ACL、讀取／管理寫入分離與 Token 提權驗證） |
| 有序加速規則（IP / CIDR / Port / Port 範圍 / 網域 DNS） | 僅無序 `target_ips` 集合與固定 `inbound.ports` | **P3**：新增有序 `[[rules]]`、`DnsTracker`（`DnsQuery_W` 真實 TTL 與失敗暫停）、`CompiledRuleSet` 原子熱切換（WinDivert 分塊過濾器 + XDP 控制訊號），保留既有 TCP 連線不中斷 |
| 配置交易、版本控制與保留未知欄位 | `#[serde(deny_unknown_fields)]` 會拒絕未知欄位 | **P3/P5**：改為 `toml::Table` 差異合併持久化、樂觀 `ConfigVersion`、快照備份與失敗回滾、多組配置匯入匯出 |
| 每流雙向吞吐（TX/RX）、逐規則吞吐與 10 分鐘歷史 | `FlowStats` 僅輸出 WAN TX `throughput_bps`，無歷史緩衝與日誌查詢 | **P4**：於 `TcpBridge::tune` 無鎖發布 WAN `rx_goodput_bps` / `rx_bytes` 與 `rule_id`；服務端建立 600 點環形緩衝、按需分頁 `QueryFlows` 與結構化事件／稽核環形日誌 |
| BBRv3 ECN Alpha | 上游 BBRv3 關閉獨立 ECN，`ecn_alpha` 固定 `null` | **誠實標示**：於 GUI 即時監控明細明確顯示 `不可用 (上游 BBRv3 未啟用 ECN)`，絕不填零偽裝 |
| 25–100 GbE 實體 Native XDP 與線速零拷貝驗收 | 本機為 Intel I225-V 1GbE（支援 Generic XDP，無 Native XDP 驅動 Hook） | **誠實標示**：軟體模擬與 Generic XDP 佇列可於本機實測；實體 Native XDP 與 25–100 GbE 線速列為 `未驗證（無對應硬體）` |
