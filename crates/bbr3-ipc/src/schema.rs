use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct ConfigVersion(pub u64);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerformanceProfileKind {
    PowerSaver,
    #[default]
    Balanced,
    HighPerformance,
    Extreme,
    Custom,
}

impl PerformanceProfileKind {
    #[must_use]
    pub const fn label_zh_tw(self) -> &'static str {
        match self {
            Self::PowerSaver => "節能",
            Self::Balanced => "平衡",
            Self::HighPerformance => "高效能",
            Self::Extreme => "極限效能",
            Self::Custom => "自訂",
        }
    }

    #[must_use]
    pub const fn label_zh_cn(self) -> &'static str {
        match self {
            Self::PowerSaver => "节能",
            Self::Balanced => "平衡",
            Self::HighPerformance => "高性能",
            Self::Extreme => "极限性能",
            Self::Custom => "自定义",
        }
    }

    #[must_use]
    pub const fn label_en(self) -> &'static str {
        match self {
            Self::PowerSaver => "Power Saver",
            Self::Balanced => "Balanced",
            Self::HighPerformance => "High Performance",
            Self::Extreme => "Extreme",
            Self::Custom => "Custom",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyEffect {
    HotReload,
    RestartRequired,
    HardwareUnsupported,
    ReadOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldCategory {
    Basic,
    BbrV3,
    Tcp,
    DataPlane,
    WorkersNuma,
    Memory,
    GatewayInbound,
    Telemetry,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FieldValueKind {
    Bool,
    UInt { min: u64, max: u64 },
    Enum { options: Vec<String> },
    StringList,
    OptionalUInt { min: u64, max: u64 },
    OptionalString,
    Text,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ConfigFieldMeta {
    pub path: String,
    pub category: FieldCategory,
    pub title_zh_tw: String,
    pub title_zh_cn: String,
    pub title_en: String,
    pub desc_zh_tw: String,
    pub desc_zh_cn: String,
    pub desc_en: String,
    pub unit: Option<String>,
    pub default_repr: String,
    pub kind: FieldValueKind,
    pub effect: ApplyEffect,
    pub depends_on: Option<String>,
    pub requires_admin: bool,
}

struct SpecRow<'a> {
    path: &'a str,
    cat: FieldCategory,
    tw: (&'a str, &'a str),
    cn: (&'a str, &'a str),
    en: (&'a str, &'a str),
    unit: Option<&'a str>,
    def: &'a str,
    kind: FieldValueKind,
    effect: ApplyEffect,
    dep: Option<&'a str>,
}

fn enum_opts(items: &[&str]) -> FieldValueKind {
    FieldValueKind::Enum {
        options: items.iter().map(|s| (*s).to_owned()).collect(),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "Authoritative catalog of all 64 core TOML configuration fields mapped in P0"
)]
#[must_use]
pub fn builtin_field_schemas() -> Vec<ConfigFieldMeta> {
    use ApplyEffect::{HardwareUnsupported, HotReload, RestartRequired};
    use FieldCategory::{
        Basic, BbrV3, DataPlane, GatewayInbound, Memory, Tcp, Telemetry, WorkersNuma,
    };

    let rows: Vec<SpecRow<'_>> = vec![
        // Top-level admission & TCP gate (9)
        SpecRow {
            path: "auto_accelerate_tcp",
            cat: Basic,
            tw: (
                "全自動 TCP BBRv3 加速",
                "自動判斷所有外網 TCP 連線並依 RTT 閘門自動啟用 BBRv3（略過本機與區網）",
            ),
            cn: (
                "全自动 TCP BBRv3 加速",
                "自动判断所有外网 TCP 连接并按 RTT 闸门自动启用 BBRv3（跳过本机与局域网）",
            ),
            en: (
                "Full-Auto TCP BBRv3",
                "Automatically evaluate all public WAN TCP flows via RTT gate and accelerate with BBRv3 (skips LAN/loopback)",
            ),
            unit: None,
            def: "false",
            kind: FieldValueKind::Bool,
            effect: HotReload,
            dep: None,
        },
        SpecRow {
            path: "target_ips",
            cat: Basic,
            tw: ("相容目標 IP 清單", "舊版 CLI 相容的遠端加速單播 IP 集合"),
            cn: ("兼容目标 IP 列表", "旧版 CLI 兼容的远端加速单播 IP 集合"),
            en: (
                "Legacy Target IPs",
                "Backward-compatible unicast peer IP allowlist",
            ),
            unit: None,
            def: "[]",
            kind: FieldValueKind::StringList,
            effect: HotReload,
            dep: None,
        },
        SpecRow {
            path: "direct_takeover_ips",
            cat: Tcp,
            tw: (
                "直接接管 IP 清單",
                "略過 RTT 探測直接啟用 Split-TCP 的遠端 IP",
            ),
            cn: (
                "直接接管 IP 列表",
                "跳过 RTT 探测直接启用 Split-TCP 的远端 IP",
            ),
            en: (
                "Direct Takeover IPs",
                "Peer IPs admitted without waiting for RTT gate",
            ),
            unit: None,
            def: "[]",
            kind: FieldValueKind::StringList,
            effect: HotReload,
            dep: None,
        },
        SpecRow {
            path: "gate_mode",
            cat: Basic,
            tw: ("准入閘門模式", "決定新連線需先探測 RTT 或立即接管"),
            cn: ("准入闸门模式", "决定新连接需先探测 RTT 或立即接管"),
            en: (
                "Takeover Gate Mode",
                "Probe WAN RTT before takeover or admit immediately",
            ),
            unit: None,
            def: "rtt_gated",
            kind: enum_opts(&["rtt_gated", "direct"]),
            effect: HotReload,
            dep: None,
        },
        SpecRow {
            path: "rtt_gate_ms",
            cat: Basic,
            tw: ("RTT 加速門檻", "僅當握手 RTT 高於此毫秒數才接管至 BBRv3"),
            cn: ("RTT 加速门槛", "仅当握手 RTT 高于此毫秒数才接管至 BBRv3"),
            en: (
                "RTT Gate Threshold",
                "Minimum handshake RTT required for BBRv3 takeover",
            ),
            unit: Some("ms"),
            def: "50",
            kind: FieldValueKind::UInt {
                min: 0,
                max: 29_999,
            },
            effect: HotReload,
            dep: Some("rtt_gate_ms < probe_timeout_ms"),
        },
        SpecRow {
            path: "probe_timeout_ms",
            cat: Tcp,
            tw: (
                "SYN 探測逾時",
                "外送探測等待 SYN-ACK 的上限，逾時則退回原生 TCP",
            ),
            cn: (
                "SYN 探测超时",
                "外发探测等待 SYN-ACK 的上限，超时则退回原生 TCP",
            ),
            en: (
                "SYN Probe Timeout",
                "Maximum wait for probe SYN-ACK before native fallback",
            ),
            unit: Some("ms"),
            def: "1000",
            kind: FieldValueKind::UInt {
                min: 1,
                max: 30_000,
            },
            effect: HotReload,
            dep: Some("probe_timeout_ms > rtt_gate_ms"),
        },
        SpecRow {
            path: "max_flows",
            cat: Memory,
            tw: (
                "最大並行加速連線數",
                "所有工作分片允許同時維持的 Split-TCP 連線總數",
            ),
            cn: (
                "最大并发加速连接数",
                "所有工作分片允许同时维持的 Split-TCP 连接总数",
            ),
            en: (
                "Max Concurrent Flows",
                "Total active Split-TCP flows across all workers",
            ),
            unit: Some("flows"),
            def: "1024",
            kind: FieldValueKind::UInt {
                min: 1,
                max: 1_048_576,
            },
            effect: RestartRequired,
            dep: Some("max_flows >= runtime.workers"),
        },
        SpecRow {
            path: "buffer_limit_mib",
            cat: Memory,
            tw: (
                "TCP 總緩衝區上限",
                "分配給所有加速連線的雙段 TCP 記憶體池總額",
            ),
            cn: (
                "TCP 总缓冲区上限",
                "分配给所有加速连接的双段 TCP 内存池总额",
            ),
            en: (
                "Total TCP Buffer Limit",
                "Aggregate memory budget for all Split-TCP buffers",
            ),
            unit: Some("MiB"),
            def: "512",
            kind: FieldValueKind::UInt {
                min: 8,
                max: 262_144,
            },
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "per_flow_limit_mib",
            cat: Memory,
            tw: (
                "單條連線緩衝上限",
                "單一高頻寬高延遲（BDP）連線可租借的最大緩衝區",
            ),
            cn: (
                "单条连接缓冲上限",
                "单一高带宽高延迟（BDP）连接可租借的最大缓冲区",
            ),
            en: (
                "Per-Flow Buffer Limit",
                "Maximum buffer lease granted to a single elephant flow",
            ),
            unit: Some("MiB"),
            def: "128",
            kind: FieldValueKind::UInt {
                min: 1,
                max: 16_384,
            },
            effect: RestartRequired,
            dep: None,
        },
        // Backend (6)
        SpecRow {
            path: "backend.kind",
            cat: Basic,
            tw: (
                "資料平面後端引擎",
                "自動選擇、Native XDP、Generic XDP、Hybrid 或 WinDivert",
            ),
            cn: (
                "数据平面后端引擎",
                "自动选择、Native XDP、Generic XDP、Hybrid 或 WinDivert",
            ),
            en: ("Data-Plane Backend", "Packet interception engine selection"),
            unit: None,
            def: "auto",
            kind: enum_opts(&["auto", "native_xdp", "generic_xdp", "hybrid", "windivert"]),
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "backend.mode",
            cat: Basic,
            tw: (
                "部署運作模式",
                "本機透明加速（local_host）或獨立 XDP 閘道器（gateway）",
            ),
            cn: (
                "部署运行模式",
                "本机透明加速（local_host）或独立 XDP 网关（gateway）",
            ),
            en: (
                "Deployment Mode",
                "Transparent local host relay or standalone XDP gateway",
            ),
            unit: None,
            def: "local_host",
            kind: enum_opts(&["local_host", "gateway"]),
            effect: RestartRequired,
            dep: Some("gateway requires XDP backend"),
        },
        SpecRow {
            path: "backend.fallback_policy",
            cat: DataPlane,
            tw: (
                "後端降級策略",
                "指定 XDP 不可用時立即失敗或允許降級至 Generic XDP／WinDivert",
            ),
            cn: (
                "后端降级策略",
                "指定 XDP 不可用时立即失败或允许降级至 Generic XDP／WinDivert",
            ),
            en: (
                "Backend Fallback Policy",
                "Action taken when primary XDP backend cannot attach",
            ),
            unit: None,
            def: "fail_closed",
            kind: enum_opts(&["fail_closed", "allow_generic_xdp", "allow_windivert"]),
            effect: RestartRequired,
            dep: Some("native_xdp requires fail_closed"),
        },
        SpecRow {
            path: "backend.wire_port_start",
            cat: Tcp,
            tw: (
                "WAN 保留來源埠起點",
                "與 Windows 動態埠隔離的 WAN 代用來源埠區間起點",
            ),
            cn: (
                "WAN 保留源端口起点",
                "与 Windows 动态端口隔离的 WAN 代用源端口区间起点",
            ),
            en: (
                "Reserved Wire Port Start",
                "First WAN source port reserved for Split-TCP legs",
            ),
            unit: Some("port"),
            def: "40960",
            kind: FieldValueKind::UInt {
                min: 1024,
                max: 65_471,
            },
            effect: RestartRequired,
            dep: Some("span >= 64 and disjoint from inbound.ports"),
        },
        SpecRow {
            path: "backend.wire_port_end",
            cat: Tcp,
            tw: (
                "WAN 保留來源埠終點",
                "WAN 代用來源埠區間終點（跨度至少 64 埠）",
            ),
            cn: (
                "WAN 保留源端口终点",
                "WAN 代用源端口区间终点（跨度至少 64 端口）",
            ),
            en: (
                "Reserved Wire Port End",
                "Last WAN source port reserved for Split-TCP legs",
            ),
            unit: Some("port"),
            def: "49151",
            kind: FieldValueKind::UInt {
                min: 1087,
                max: 65_535,
            },
            effect: RestartRequired,
            dep: Some("wire_port_end >= wire_port_start + 63"),
        },
        SpecRow {
            path: "backend.max_wfp_handles_per_numa",
            cat: DataPlane,
            tw: (
                "每 NUMA 最大 WFP 控制代碼數",
                "LocalHost 混合模式下每個 NUMA 節點的 WFP handle 上限",
            ),
            cn: (
                "每 NUMA 最大 WFP 句柄数",
                "LocalHost 混合模式下每个 NUMA 节点的 WFP 句柄上限",
            ),
            en: (
                "Max WFP Handles per NUMA",
                "Maximum WFP handles opened per NUMA node",
            ),
            unit: Some("handles"),
            def: "4",
            kind: FieldValueKind::UInt { min: 1, max: 256 },
            effect: RestartRequired,
            dep: None,
        },
        // Inbound (7)
        SpecRow {
            path: "inbound.enabled",
            cat: GatewayInbound,
            tw: (
                "啟用本機入站加速",
                "加速外部客戶端連入本機伺服器監聽連接埠的回程流量",
            ),
            cn: (
                "启用本机入站加速",
                "加速外部客户端连入本机服务器监听端口的回程流量",
            ),
            en: (
                "Enable Inbound Server Relay",
                "Accelerate external clients connecting to local ports",
            ),
            unit: None,
            def: "false",
            kind: FieldValueKind::Bool,
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "inbound.ports",
            cat: GatewayInbound,
            tw: (
                "入站保護連接埠清單",
                "需進行 BBRv3 加速的本機伺服器 TCP 連接埠",
            ),
            cn: ("入站保护端口列表", "需进行 BBRv3 加速的本机服务器 TCP 端口"),
            en: (
                "Inbound Listening Ports",
                "Local TCP server ports accelerated for external clients",
            ),
            unit: Some("port"),
            def: "[]",
            kind: FieldValueKind::StringList,
            effect: HotReload,
            dep: Some("must not overlap wire_port_start..=wire_port_end"),
        },
        SpecRow {
            path: "inbound.gate_mode",
            cat: GatewayInbound,
            tw: ("入站准入模式", "入站連線採被動歷史 RTT 判斷或直接接管"),
            cn: ("入站准入模式", "入站连接采被动历史 RTT 判断或直接接管"),
            en: (
                "Inbound Gate Mode",
                "Passive RTT gate or direct takeover for inbound flows",
            ),
            unit: None,
            def: "direct",
            kind: enum_opts(&["rtt_gated", "direct"]),
            effect: HotReload,
            dep: None,
        },
        SpecRow {
            path: "inbound.rtt_gate_ms",
            cat: GatewayInbound,
            tw: ("入站 RTT 門檻覆寫", "留空則沿用全域 rtt_gate_ms"),
            cn: ("入站 RTT 门槛覆盖", "留空则沿用全局 rtt_gate_ms"),
            en: (
                "Inbound RTT Threshold Override",
                "Optional inbound RTT gate threshold",
            ),
            unit: Some("ms"),
            def: "none",
            kind: FieldValueKind::OptionalUInt {
                min: 0,
                max: 29_999,
            },
            effect: HotReload,
            dep: Some("< probe_timeout_ms"),
        },
        SpecRow {
            path: "inbound.allowed_client_prefixes",
            cat: GatewayInbound,
            tw: ("允許入站客戶端網段", "空清單代表允許所有非旁路外部來源"),
            cn: ("允许入站客户端网段", "空列表代表允许所有非旁路外部来源"),
            en: (
                "Allowed Inbound Client CIDRs",
                "Client prefixes eligible for inbound acceleration",
            ),
            unit: None,
            def: "[]",
            kind: FieldValueKind::StringList,
            effect: HotReload,
            dep: None,
        },
        SpecRow {
            path: "inbound.direct_client_prefixes",
            cat: GatewayInbound,
            tw: (
                "入站直接接管網段",
                "命中此網段之外部客戶端不需等待被動 RTT 樣本",
            ),
            cn: (
                "入站直接接管网段",
                "命中此网段之外部客户端无需等待被动 RTT 样本",
            ),
            en: (
                "Direct Inbound Client CIDRs",
                "Client prefixes admitted immediately",
            ),
            unit: None,
            def: "[]",
            kind: FieldValueKind::StringList,
            effect: HotReload,
            dep: None,
        },
        SpecRow {
            path: "inbound.bypass_client_prefixes",
            cat: GatewayInbound,
            tw: (
                "入站旁路內網網段",
                "維持原生 Windows TCP 不進行接管的來源網段",
            ),
            cn: (
                "入站旁路内网网段",
                "维持原生 Windows TCP 不进行接管的来源网段",
            ),
            en: (
                "Bypassed Inbound Client CIDRs",
                "LAN/internal client prefixes excluded from takeover",
            ),
            unit: None,
            def: "[]",
            kind: FieldValueKind::StringList,
            effect: HotReload,
            dep: None,
        },
        // Gateway (8)
        SpecRow {
            path: "gateway.topology",
            cat: GatewayInbound,
            tw: ("閘道器拓撲模式", "L3 路由器或 L2 透明橋接配對模式"),
            cn: ("网关拓扑模式", "L3 路由器或 L2 透明桥接配对模式"),
            en: (
                "Gateway Topology",
                "Standalone L3 router or L2 transparent bridge",
            ),
            unit: None,
            def: "l3_router",
            kind: enum_opts(&["l3_router", "l2_bridge"]),
            effect: RestartRequired,
            dep: Some("backend.mode == gateway"),
        },
        SpecRow {
            path: "gateway.lan_interfaces",
            cat: GatewayInbound,
            tw: ("閘道器 LAN 介面", "面向內網側之網卡選擇器清單"),
            cn: ("网关 LAN 接口", "面向内网侧之网卡选择器列表"),
            en: ("Gateway LAN Interfaces", "LAN-facing adapter selectors"),
            unit: None,
            def: "[]",
            kind: FieldValueKind::StringList,
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "gateway.wan_interfaces",
            cat: GatewayInbound,
            tw: ("閘道器 WAN 介面", "面向外網側之網卡選擇器清單"),
            cn: ("网关 WAN 接口", "面向外网侧之网卡选择器列表"),
            en: ("Gateway WAN Interfaces", "WAN-facing adapter selectors"),
            unit: None,
            def: "[]",
            kind: FieldValueKind::StringList,
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "gateway.accelerated_prefixes",
            cat: GatewayInbound,
            tw: ("閘道器加速目的網段", "穿越閘道器時納入 BBRv3 評估之 CIDR"),
            cn: ("网关加速目的网段", "穿越网关时纳入 BBRv3 评估之 CIDR"),
            en: (
                "Gateway Accelerated Prefixes",
                "Transit destination prefixes eligible for BBRv3",
            ),
            unit: None,
            def: "[]",
            kind: FieldValueKind::StringList,
            effect: HotReload,
            dep: None,
        },
        SpecRow {
            path: "gateway.direct_takeover_prefixes",
            cat: GatewayInbound,
            tw: ("閘道器直接接管網段", "穿越閘道器時直接接管之目的 CIDR"),
            cn: ("网关直接接管网段", "穿越网关时直接接管之目的 CIDR"),
            en: (
                "Gateway Direct Prefixes",
                "Transit prefixes admitted without passive RTT sample",
            ),
            unit: None,
            def: "[]",
            kind: FieldValueKind::StringList,
            effect: HotReload,
            dep: None,
        },
        SpecRow {
            path: "gateway.unselected_forwarding",
            cat: GatewayInbound,
            tw: (
                "未匹配流量轉發方式",
                "交由核心轉發（kernel_pass）或 XDP L2 直通橋接",
            ),
            cn: (
                "未匹配流量转发方式",
                "交由内核转发（kernel_pass）或 XDP L2 直通桥接",
            ),
            en: (
                "Unselected Traffic Forwarding",
                "Forwarding path for non-accelerated packets",
            ),
            unit: None,
            def: "kernel_pass",
            kind: enum_opts(&["kernel_pass", "xdp_l2_bridge"]),
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "gateway.preserve_vlan_tags",
            cat: GatewayInbound,
            tw: ("保留 802.1Q VLAN 標籤", "轉發與橋接時維持原始 VLAN ID 隔離"),
            cn: ("保留 802.1Q VLAN 标签", "转发与桥接时维持原始 VLAN ID 隔离"),
            en: (
                "Preserve VLAN Tags",
                "Keep IEEE 802.1Q VLAN tags across transit legs",
            ),
            unit: None,
            def: "true",
            kind: FieldValueKind::Bool,
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "gateway.routes",
            cat: GatewayInbound,
            tw: (
                "閘道器靜態路由表",
                "L3 閘道器外送介面與下一跳定義（TOML 表格陣列）",
            ),
            cn: (
                "网关静态路由表",
                "L3 网关外发接口与下一跳定义（TOML 表格数组）",
            ),
            en: ("Gateway Static Routes", "Static L3 next-hop route entries"),
            unit: None,
            def: "[]",
            kind: FieldValueKind::Text,
            effect: RestartRequired,
            dep: None,
        },
        // NICs (7)
        SpecRow {
            path: "nics.allowlist",
            cat: DataPlane,
            tw: ("允許綁定網卡清單", "空白代表自動納管所有可用硬體網卡"),
            cn: ("允许绑定网卡列表", "空白代表自动纳管所有可用硬件网卡"),
            en: (
                "NIC Allowlist",
                "Adapter names, GUIDs, MACs, or indices allowed",
            ),
            unit: None,
            def: "[]",
            kind: FieldValueKind::StringList,
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "nics.denylist",
            cat: DataPlane,
            tw: ("排除網卡清單", "明確排除不掛載加速器的網卡選擇器"),
            cn: ("排除网卡列表", "明确排除不挂载加速器的网卡选择器"),
            en: (
                "NIC Denylist",
                "Adapters explicitly excluded from interception",
            ),
            unit: None,
            def: "[]",
            kind: FieldValueKind::StringList,
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "nics.queue_ids",
            cat: DataPlane,
            tw: ("指定硬體 RSS 佇列", "空白代表自動綁定網卡全部可用佇列"),
            cn: ("指定硬件 RSS 队列", "空白代表自动绑定网卡全部可用队列"),
            en: (
                "Explicit Queue IDs",
                "Restrict XDP binding to specific RSS queue indices",
            ),
            unit: None,
            def: "[]",
            kind: FieldValueKind::StringList,
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "nics.rss_strategy",
            cat: DataPlane,
            tw: ("RSS 分流策略", "硬體 Toeplitz 埠導向、對稱雜湊或固定分片"),
            cn: ("RSS 分流策略", "硬件 Toeplitz 端口导向、对称哈希或固定分片"),
            en: (
                "RSS Steering Strategy",
                "Hardware queue-to-worker flow steering policy",
            ),
            unit: None,
            def: "toeplitz_port_steering",
            kind: enum_opts(&["toeplitz_port_steering", "symmetric_hash", "shard_pinned"]),
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "nics.vlans",
            cat: DataPlane,
            tw: ("允許 VLAN ID 清單", "限制處理特定 VLAN（1..=4094）"),
            cn: ("允许 VLAN ID 列表", "限制处理特定 VLAN（1..=4094）"),
            en: (
                "Allowed VLAN IDs",
                "Optional VLAN ID filter list (1..=4094)",
            ),
            unit: None,
            def: "[]",
            kind: FieldValueKind::StringList,
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "nics.mtu_override",
            cat: DataPlane,
            tw: ("MTU 手動覆寫", "留空則自動讀取 Windows 網卡實際 MTU"),
            cn: ("MTU 手动覆盖", "留空则自动读取 Windows 网卡实际 MTU"),
            en: (
                "MTU Override",
                "Override detected interface MTU (68..=65535)",
            ),
            unit: Some("bytes"),
            def: "none",
            kind: FieldValueKind::OptionalUInt {
                min: 68,
                max: 65_535,
            },
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "nics.gateway_routes",
            cat: GatewayInbound,
            tw: ("網卡層級靜態路由", "介面專屬路由覆寫項"),
            cn: ("网卡层级静态路由", "接口专属路由覆盖项"),
            en: (
                "Per-NIC Gateway Routes",
                "Interface-scoped gateway route entries",
            ),
            unit: None,
            def: "[]",
            kind: FieldValueKind::Text,
            effect: RestartRequired,
            dep: None,
        },
        // NUMA (6)
        SpecRow {
            path: "numa.placement",
            cat: WorkersNuma,
            tw: (
                "NUMA 放置策略",
                "優先網卡同節點（nic_local）、手動指定或輪詢",
            ),
            cn: (
                "NUMA 放置策略",
                "优先网卡同节点（nic_local）、手动指定或轮询",
            ),
            en: (
                "NUMA Placement Policy",
                "Worker thread NUMA affinity policy",
            ),
            unit: None,
            def: "nic_local",
            kind: enum_opts(&["nic_local", "explicit", "round_robin"]),
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "numa.nodes",
            cat: WorkersNuma,
            tw: ("指定 NUMA 節點清單", "explicit 模式下允許使用的 NUMA 節點"),
            cn: ("指定 NUMA 节点列表", "explicit 模式下允许使用的 NUMA 节点"),
            en: (
                "Explicit NUMA Nodes",
                "NUMA node indices used when placement is explicit",
            ),
            unit: None,
            def: "[]",
            kind: FieldValueKind::StringList,
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "numa.cpu_affinity",
            cat: WorkersNuma,
            tw: ("CPU 親和性清單", "支援跨 Processor Group 格式（如 0:2）"),
            cn: ("CPU 亲和性列表", "支持跨 Processor Group 格式（如 0:2）"),
            en: (
                "CPU Affinity List",
                "Explicit processor specs (<flat> or <group>:<cpu>)",
            ),
            unit: None,
            def: "[]",
            kind: FieldValueKind::StringList,
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "numa.dedicated_polling_cores",
            cat: WorkersNuma,
            tw: ("獨佔輪詢實體核心", "避免多個高負載佇列共用同一實體核心"),
            cn: ("独占轮询物理核心", "避免多个高负载队列共用同一物理核心"),
            en: (
                "Dedicated Polling Cores",
                "Reserve exclusive physical cores for polling workers",
            ),
            unit: None,
            def: "false",
            kind: FieldValueKind::Bool,
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "numa.prefer_physical_cores",
            cat: WorkersNuma,
            tw: ("優先使用實體核心", "先分配實體核心再使用 SMT 超執行緒"),
            cn: ("优先使用物理核心", "先分配物理核心再使用 SMT 超线程"),
            en: (
                "Prefer Physical Cores",
                "Assign primary physical cores before SMT siblings",
            ),
            unit: None,
            def: "true",
            kind: FieldValueKind::Bool,
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "numa.rx_tx_split",
            cat: WorkersNuma,
            tw: (
                "RX／TX 執行緒分離",
                "將收包與發包拆至相鄰邏輯核心（實驗性）",
            ),
            cn: ("RX／TX 线程分离", "将收包与发包拆至相邻逻辑核心（实验性）"),
            en: (
                "RX/TX Thread Split",
                "Separate RX and TX processing onto sibling threads",
            ),
            unit: None,
            def: "false",
            kind: FieldValueKind::Bool,
            effect: RestartRequired,
            dep: None,
        },
        // XDP (17)
        SpecRow {
            path: "xdp.redirect_mechanism",
            cat: DataPlane,
            tw: ("XDP 導流機制", "自動優先 eBPF -> XSKMAP -> 逐佇列規則"),
            cn: ("XDP 导流机制", "自动优先 eBPF -> XSKMAP -> 逐队列规则"),
            en: ("XDP Redirect Mechanism", "XDP program attachment strategy"),
            unit: None,
            def: "auto",
            kind: enum_opts(&["auto", "ebpf_xsk_map", "xsk_map_program", "per_queue_rule"]),
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "xdp.ebpf_program_path",
            cat: DataPlane,
            tw: ("自訂 eBPF 程式路徑", "選填外部簽章 eBPF 物件或釘選路徑"),
            cn: ("自定义 eBPF 程序路径", "选填外部签名 eBPF 对象或钉选路径"),
            en: (
                "Custom eBPF Program Path",
                "Optional path to eBPF object or pinned handle",
            ),
            unit: None,
            def: "none",
            kind: FieldValueKind::OptionalString,
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "xdp.umem_frames_per_queue",
            cat: Memory,
            tw: ("每佇列 UMEM 頁框數", "必須為 2 的次方且 >= 256"),
            cn: ("每队列 UMEM 页框数", "必须为 2 的次方且 >= 256"),
            en: (
                "UMEM Frames per Queue",
                "Power-of-two AF_XDP UMEM frame count (>= 256)",
            ),
            unit: Some("frames"),
            def: "8192",
            kind: FieldValueKind::UInt {
                min: 256,
                max: 262_144,
            },
            effect: RestartRequired,
            dep: Some("power of two"),
        },
        SpecRow {
            path: "xdp.max_umem_frames_per_flow",
            cat: Memory,
            tw: (
                "單流最大 UMEM 釘選框數",
                "防止單一慢速連線耗盡佇列零拷貝緩衝",
            ),
            cn: (
                "单流最大 UMEM 钉选框数",
                "防止单一慢速连接耗尽队列零拷贝缓冲",
            ),
            en: (
                "Max UMEM Frames per Flow",
                "Per-flow UMEM pin cap (<= umem_frames_per_queue / 2)",
            ),
            unit: Some("frames"),
            def: "128",
            kind: FieldValueKind::UInt {
                min: 1,
                max: 131_072,
            },
            effect: RestartRequired,
            dep: Some("<= xdp.umem_frames_per_queue / 2"),
        },
        SpecRow {
            path: "xdp.frame_size",
            cat: DataPlane,
            tw: (
                "UMEM 頁框大小",
                "0 為依 MTU 自動推導，或指定 2048/4096/8192/16384",
            ),
            cn: (
                "UMEM 页框大小",
                "0 为依 MTU 自动推导，或指定 2048/4096/8192/16384",
            ),
            en: (
                "UMEM Frame Size",
                "0 for auto MTU derivation, or 2048/4096/8192/16384",
            ),
            unit: Some("bytes"),
            def: "0",
            kind: enum_opts(&["0", "2048", "4096", "8192", "16384"]),
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "xdp.headroom",
            cat: DataPlane,
            tw: ("封包前置預留空間", "供 L2/VLAN 封裝重寫使用的前置位元組"),
            cn: ("数据包前置预留空间", "供 L2/VLAN 封装重写使用的前置字节"),
            en: (
                "Packet Headroom",
                "Bytes reserved ahead of frame payload (0..=1024)",
            ),
            unit: Some("bytes"),
            def: "128",
            kind: FieldValueKind::UInt { min: 0, max: 1024 },
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "xdp.rx_ring_size",
            cat: DataPlane,
            tw: ("XSK RX Ring 容量", "接收描述符環大小（2 的次方，>= 64）"),
            cn: ("XSK RX Ring 容量", "接收描述符环大小（2 的次方，>= 64）"),
            en: (
                "XSK RX Ring Size",
                "Power-of-two receive ring capacity (>= 64)",
            ),
            unit: Some("descriptors"),
            def: "2048",
            kind: FieldValueKind::UInt {
                min: 64,
                max: 65_536,
            },
            effect: RestartRequired,
            dep: Some("power of two"),
        },
        SpecRow {
            path: "xdp.tx_ring_size",
            cat: DataPlane,
            tw: ("XSK TX Ring 容量", "傳送描述符環大小（2 的次方，>= 64）"),
            cn: ("XSK TX Ring 容量", "发送描述符环大小（2 的次方，>= 64）"),
            en: (
                "XSK TX Ring Size",
                "Power-of-two transmit ring capacity (>= 64)",
            ),
            unit: Some("descriptors"),
            def: "2048",
            kind: FieldValueKind::UInt {
                min: 64,
                max: 65_536,
            },
            effect: RestartRequired,
            dep: Some("power of two"),
        },
        SpecRow {
            path: "xdp.fill_ring_size",
            cat: DataPlane,
            tw: (
                "XSK Fill Ring 容量",
                "供網卡填充接收框之描述符環大小（2 的次方）",
            ),
            cn: (
                "XSK Fill Ring 容量",
                "供网卡填充接收框之描述符环大小（2 的次方）",
            ),
            en: (
                "XSK Fill Ring Size",
                "Power-of-two fill ring capacity (>= 64)",
            ),
            unit: Some("descriptors"),
            def: "4096",
            kind: FieldValueKind::UInt {
                min: 64,
                max: 65_536,
            },
            effect: RestartRequired,
            dep: Some("power of two"),
        },
        SpecRow {
            path: "xdp.completion_ring_size",
            cat: DataPlane,
            tw: ("XSK Completion Ring 容量", "傳送完成回收環大小（2 的次方）"),
            cn: ("XSK Completion Ring 容量", "发送完成回收环大小（2 的次方）"),
            en: (
                "XSK Completion Ring Size",
                "Power-of-two TX completion ring capacity (>= 64)",
            ),
            unit: Some("descriptors"),
            def: "2048",
            kind: FieldValueKind::UInt {
                min: 64,
                max: 65_536,
            },
            effect: RestartRequired,
            dep: Some("power of two"),
        },
        SpecRow {
            path: "xdp.batch_packets",
            cat: DataPlane,
            tw: ("XDP 收發批次封包數", "單次佇列輪詢處理的封包批次上限"),
            cn: ("XDP 收发批次包数", "单次队列轮询处理的数据包批次上限"),
            en: ("XDP Batch Packets", "Packets processed per XSK ring burst"),
            unit: Some("packets"),
            def: "64",
            kind: FieldValueKind::UInt { min: 1, max: 1024 },
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "xdp.umem_spill_threshold_pct",
            cat: Memory,
            tw: (
                "UMEM 溢位複製門檻",
                "可用頁框低於此百分比時改複製至 NUMA Slab",
            ),
            cn: (
                "UMEM 溢出复制门槛",
                "可用页框低于此百分比时改复制至 NUMA Slab",
            ),
            en: (
                "UMEM Spill Threshold",
                "Free UMEM percentage below which RX copies to slab",
            ),
            unit: Some("%"),
            def: "25",
            kind: FieldValueKind::UInt { min: 5, max: 90 },
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "xdp.large_pages",
            cat: Memory,
            tw: ("2 MiB 大頁面配置", "啟用 Windows Large Pages 降低 TLB Miss"),
            cn: (
                "2 MiB 大页内存分配",
                "启用 Windows Large Pages 降低 TLB Miss",
            ),
            en: (
                "Large Pages Policy",
                "Use 2 MiB large pages for UMEM allocation",
            ),
            unit: None,
            def: "auto",
            kind: enum_opts(&["auto", "required", "disabled"]),
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "xdp.tx_checksum_offload",
            cat: DataPlane,
            tw: (
                "TX 硬體總和檢查碼卸載",
                "由網卡硬體計算傳送端 IP/TCP Checksum",
            ),
            cn: ("TX 硬件校验和卸载", "由网卡硬件计算发送端 IP/TCP Checksum"),
            en: (
                "TX Checksum Offload",
                "Use NIC hardware transmit checksum offload",
            ),
            unit: None,
            def: "auto",
            kind: enum_opts(&["auto", "enabled", "disabled"]),
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "xdp.rx_checksum_offload",
            cat: DataPlane,
            tw: ("RX 硬體總和檢查碼卸載", "信任網卡硬體已驗證之接收 Checksum"),
            cn: ("RX 硬件校验和卸载", "信任网卡硬件已验证之接收 Checksum"),
            en: (
                "RX Checksum Offload",
                "Use NIC hardware receive checksum validation",
            ),
            unit: None,
            def: "auto",
            kind: enum_opts(&["auto", "enabled", "disabled"]),
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "xdp.hw_timestamps",
            cat: DataPlane,
            tw: ("網卡硬體時間戳", "使用 NIC 硬體時間戳輔助 RTT 量測"),
            cn: ("网卡硬件时间戳", "使用 NIC 硬件时间戳辅助 RTT 测量"),
            en: (
                "Hardware Timestamps",
                "Use NIC hardware packet timestamps when supported",
            ),
            unit: None,
            def: "auto",
            kind: enum_opts(&["auto", "enabled", "disabled"]),
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "xdp.poll_mode",
            cat: DataPlane,
            tw: (
                "XSK 佇列輪詢模式",
                "自適應混合、純忙輪詢（最低延遲）或事件喚醒（最省電）",
            ),
            cn: (
                "XSK 队列轮询模式",
                "自适应混合、纯忙轮询（最低延迟）或事件唤醒（最省电）",
            ),
            en: (
                "XSK Queue Poll Mode",
                "Adaptive hybrid, busy poll, or OS event-driven wake",
            ),
            unit: None,
            def: "adaptive",
            kind: enum_opts(&["adaptive", "busy_poll", "event_driven"]),
            effect: RestartRequired,
            dep: None,
        },
        // Runtime (6)
        SpecRow {
            path: "runtime.workers",
            cat: WorkersNuma,
            tw: ("工作執行緒數", "0 代表依實體核心與網卡佇列自動配置"),
            cn: ("工作线程数", "0 代表依物理核心与网卡队列自动配置"),
            en: (
                "Worker Threads",
                "0 to auto-scale to physical cores and NIC queues",
            ),
            unit: Some("threads"),
            def: "0",
            kind: FieldValueKind::UInt { min: 0, max: 1024 },
            effect: RestartRequired,
            dep: Some("workers == 0 or workers <= max_flows"),
        },
        SpecRow {
            path: "runtime.pin_cores",
            cat: WorkersNuma,
            tw: (
                "綁定工作執行緒核心",
                "固定 Worker 至指定核心以維持快取局部性",
            ),
            cn: ("绑定工作线程核心", "固定 Worker 至指定核心以维持缓存局部性"),
            en: (
                "Pin Worker Cores",
                "Bind each worker thread to its assigned CPU core",
            ),
            unit: None,
            def: "true",
            kind: FieldValueKind::Bool,
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "runtime.batch_packets",
            cat: WorkersNuma,
            tw: ("執行期封包批次大小", "WinDivert 模式下上限為 255"),
            cn: ("运行时数据包批次大小", "WinDivert 模式下上限为 255"),
            en: (
                "Runtime Batch Size",
                "Packets per capture batch (<= 255 on WinDivert)",
            ),
            unit: Some("packets"),
            def: "64",
            kind: FieldValueKind::UInt { min: 1, max: 255 },
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "runtime.capture_pool_slots",
            cat: Memory,
            tw: (
                "擷取緩衝池槽位數",
                "每個擷取器的預先配置封包批次槽數（>= 2）",
            ),
            cn: (
                "捕获缓冲池槽位数",
                "每个捕获器的预先分配数据包批次槽数（>= 2）",
            ),
            en: (
                "Capture Pool Slots",
                "Pre-allocated capture batch buffers per reader (>= 2)",
            ),
            unit: Some("slots"),
            def: "3",
            kind: FieldValueKind::UInt { min: 2, max: 256 },
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "runtime.queue_batches",
            cat: WorkersNuma,
            tw: ("工作者通道批次深度", "擷取執行緒送往工作者之有界佇列深度"),
            cn: ("工作者通道批次深度", "捕获线程送往工作者之有界队列深度"),
            en: (
                "Worker Queue Depth",
                "Bounded MPSC batch capacity per worker",
            ),
            unit: Some("batches"),
            def: "32",
            kind: FieldValueKind::UInt { min: 1, max: 4096 },
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "runtime.io_limit_mib",
            cat: Memory,
            tw: (
                "封包 I/O Arena 記憶體上限",
                "WinDivert 收發封包緩衝池總預算",
            ),
            cn: (
                "数据包 I/O Arena 内存上限",
                "WinDivert 收发数据包缓冲池总预算",
            ),
            en: (
                "Packet I/O Arena Limit",
                "Total packet capture/TX arena memory budget",
            ),
            unit: Some("MiB"),
            def: "512",
            kind: FieldValueKind::UInt {
                min: 1,
                max: 65_536,
            },
            effect: RestartRequired,
            dep: None,
        },
        // Pacer (4)
        SpecRow {
            path: "pacer.spin_window_us",
            cat: BbrV3,
            tw: (
                "高精度 Pacer 自旋視窗",
                "接近發包期限時使用 QPC 微秒級自旋提高平滑度",
            ),
            cn: (
                "高精度 Pacer 自旋窗口",
                "接近发包期限时使用 QPC 微秒级自旋提高平滑度",
            ),
            en: (
                "Pacer Spin Window",
                "Microsecond spin window near BBRv3 pacing deadlines",
            ),
            unit: Some("µs"),
            def: "40",
            kind: FieldValueKind::UInt {
                min: 0,
                max: 10_000,
            },
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "pacer.mode",
            cat: BbrV3,
            tw: (
                "BBRv3 發包排程模式",
                "自適應計時器、純 TSC 忙自旋或混合計時",
            ),
            cn: (
                "BBRv3 发包调度模式",
                "自适应计时器、纯 TSC 忙自旋或混合计时",
            ),
            en: (
                "Pacer Scheduling Mode",
                "Adaptive waitable timer, TSC spin, or hybrid",
            ),
            unit: None,
            def: "adaptive",
            kind: enum_opts(&["adaptive", "tsc_busy", "hybrid_timer"]),
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "pacer.quantum_bytes",
            cat: BbrV3,
            tw: (
                "Pacer 發送量子覆寫",
                "0 為依 BBRv3 速率與 MSS 自動計算量子大小",
            ),
            cn: (
                "Pacer 发送量子覆盖",
                "0 为依 BBRv3 速率与 MSS 自动计算量子大小",
            ),
            en: (
                "Pacer Quantum Override",
                "0 for automatic BBRv3 rate-derived send quantum",
            ),
            unit: Some("bytes"),
            def: "0",
            kind: FieldValueKind::UInt {
                min: 0,
                max: 65_535,
            },
            effect: RestartRequired,
            dep: None,
        },
        SpecRow {
            path: "pacer.hw_pacing",
            cat: BbrV3,
            tw: ("網卡硬體 Pacing 卸載", "需要支援硬體速率整形的伺服器網卡"),
            cn: ("网卡硬件 Pacing 卸载", "需要支持硬件速率整形的服务器网卡"),
            en: (
                "NIC Hardware Pacing",
                "Offload BBRv3 pacing rate to NIC hardware shaper",
            ),
            unit: None,
            def: "auto",
            kind: enum_opts(&["auto", "enabled", "disabled"]),
            effect: HardwareUnsupported,
            dep: Some("requires NIC hardware TX rate offload"),
        },
        // Telemetry (3)
        SpecRow {
            path: "telemetry.listen",
            cat: Telemetry,
            tw: (
                "本機 CLI 指標端點",
                "相容 CLI／PowerShell 查詢之 Loopback 位址",
            ),
            cn: (
                "本机 CLI 指标端点",
                "兼容 CLI／PowerShell 查询之 Loopback 地址",
            ),
            en: (
                "Loopback Metrics Endpoint",
                "Loopback HTTP /metrics address for CLI scripts",
            ),
            unit: None,
            def: "127.0.0.1:9090",
            kind: FieldValueKind::Text,
            effect: RestartRequired,
            dep: Some("must be loopback IP with non-zero port"),
        },
        SpecRow {
            path: "telemetry.sample_interval_ms",
            cat: Telemetry,
            tw: ("核心統計取樣間隔", "控制面聚合計數器之最小內部間隔"),
            cn: ("核心统计采样间隔", "控制面聚合计数器之最小内部间隔"),
            en: (
                "Telemetry Sample Interval",
                "Internal metrics sampling interval",
            ),
            unit: Some("ms"),
            def: "100",
            kind: FieldValueKind::UInt {
                min: 10,
                max: 60_000,
            },
            effect: HotReload,
            dep: None,
        },
        SpecRow {
            path: "telemetry.detailed_queues",
            cat: Telemetry,
            tw: (
                "匯出逐佇列詳細指標",
                "於即時監控與診斷包含 XSK 四環與 UMEM 明細",
            ),
            cn: (
                "导出逐队列详细指标",
                "在实时监控与诊断包含 XSK 四环与 UMEM 明细",
            ),
            en: (
                "Detailed Queue Telemetry",
                "Expose per-queue ring watermarks and UMEM counters",
            ),
            unit: None,
            def: "true",
            kind: FieldValueKind::Bool,
            effect: HotReload,
            dep: None,
        },
    ];

    rows.into_iter()
        .map(|r| ConfigFieldMeta {
            path: r.path.to_owned(),
            category: r.cat,
            title_zh_tw: r.tw.0.to_owned(),
            desc_zh_tw: r.tw.1.to_owned(),
            title_zh_cn: r.cn.0.to_owned(),
            desc_zh_cn: r.cn.1.to_owned(),
            title_en: r.en.0.to_owned(),
            desc_en: r.en.1.to_owned(),
            unit: r.unit.map(str::to_owned),
            default_repr: r.def.to_owned(),
            kind: r.kind,
            effect: r.effect,
            depends_on: r.dep.map(str::to_owned),
            requires_admin: true,
        })
        .collect()
}
