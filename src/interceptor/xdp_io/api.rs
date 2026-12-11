//! Official Microsoft XDP for Windows v1.4.0 API bindings.
//!
//! Primary enterprise fast-path uses **XDP API Version 3** compiled directly from
//! the vendored official Microsoft SDK headers (`src/interceptor/xdp_io/shim/xdp_v3_shim.c`),
//! never hand-coding IOCTL numbers or internal kernel structures.
//! Legacy `xdpapi.dll` (`XdpOpenApi` v2/v1) is retained exclusively as an isolated
//! compatibility/test fallback when an explicit DLL path is supplied or an older
//! driver lacks `\Device\xdpapi\*`.
use super::super::{Cpu, DriverRssState, cleanup_error, invalid, topology::system_dir};
use serde::Serialize;
use std::{
    ffi::{OsStr, c_void},
    io,
    mem::{offset_of, size_of, transmute},
    net::IpAddr,
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr::{NonNull, null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, FreeLibrary, HANDLE, HMODULE, INVALID_HANDLE_VALUE},
    System::{
        IO::{CancelIoEx, GetOverlappedResultEx, OVERLAPPED},
        LibraryLoader::{GetProcAddress, LoadLibraryW},
    },
};

pub(super) type H = HANDLE;

pub(super) mod option {
    pub const UMEM: u32 = 1;
    pub const RX_SIZE: u32 = 2;
    pub const FILL_SIZE: u32 = 3;
    pub const TX_SIZE: u32 = 4;
    pub const COMPLETION_SIZE: u32 = 5;
    pub const RING_INFO: u32 = 6;
    pub const STATISTICS: u32 = 7;
    pub const RX_HOOK_ID: u32 = 8;
    pub const TX_HOOK_ID: u32 = 9;
    pub const RX_ERROR: u32 = 10;
    pub const FILL_ERROR: u32 = 11;
    pub const TX_ERROR: u32 = 12;
    pub const COMPLETION_ERROR: u32 = 13;
    pub const RX_PROCESSOR_AFFINITY: u32 = 14;
    pub const TX_PROCESSOR_AFFINITY: u32 = 15;
    pub const POLL_MODE: u32 = 1000;
    pub const TX_FRAME_LAYOUT_EXT: u32 = 1001;
    pub const TX_FRAME_CHECKSUM_EXT: u32 = 1002;
    pub const TX_OFFLOAD_CHECKSUM: u32 = 1003;
    pub const TX_OFFLOAD_CURRENT_CHECKSUM: u32 = 1004;
    pub const RX_FRAME_CHECKSUM_EXT: u32 = 1005;
    pub const RX_FRAME_LAYOUT_EXT: u32 = 1006;
    pub const RX_OFFLOAD_CHECKSUM: u32 = 1007;
    pub const RX_OFFLOAD_CURRENT_CHECKSUM: u32 = 1010;
    pub const RX_OFFLOAD_TIMESTAMP: u32 = 1011;
    pub const RX_FRAME_TIMESTAMP_EXT: u32 = 1012;
    pub const TX_OFFLOAD_TIMESTAMP: u32 = 1013;
    pub const TX_FRAME_TIMESTAMP_EXT: u32 = 1014;
}

pub(super) mod flags {
    pub const BIND_RX: u32 = 1;
    pub const BIND_TX: u32 = 2;
    pub const BIND_GENERIC: u32 = 4;
    pub const BIND_NATIVE: u32 = 8;
    pub const PROGRAM_GENERIC: u32 = 1;
    pub const PROGRAM_NATIVE: u32 = 2;
    pub const PROGRAM_ALL_QUEUES: u32 = 4;
    pub const RING_ERROR: u32 = 1;
    pub const NEED_POKE: u32 = 2;
    pub const AFFINITY_CHANGED: u32 = 4;
    pub const OFFLOAD_CHANGED: u32 = 8;
    pub const POKE_RX: u32 = 1;
    pub const POKE_TX: u32 = 2;
    pub const WAIT_RX: u32 = 4;
    pub const WAIT_TX: u32 = 8;
    pub const RESULT_RX_AVAILABLE: u32 = 1;
    pub const RESULT_TX_COMP_AVAILABLE: u32 = 2;
}

pub(super) mod match_type {
    pub const ALL: u32 = 0;
    pub const IPV4_DST_MASK: u32 = 3;
    pub const IPV6_DST_MASK: u32 = 4;
    pub const IPV4_TCP_PORT_SET: u32 = 12;
    pub const IPV6_TCP_PORT_SET: u32 = 13;
    pub const TCP_DST: u32 = 14;
    pub const TCP_CONTROL_DST: u32 = 17;
    pub const IP_NEXT_HEADER: u32 = 18;
}

pub(super) mod rule_action {
    pub const DROP: u32 = 0;
    pub const PASS: u32 = 1;
    pub const REDIRECT: u32 = 2;
    pub const L2FWD: u32 = 3;
    pub const EBPF: u32 = 4;
}

pub(super) mod redirect_target {
    pub const XSK: u32 = 0;
    pub const XSKMAP_BY_QUEUEID: u32 = 1;
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Bbr3XdpAbi {
    pub api_version: u32,
    pub sizeof_umem_reg: u32,
    pub offsetof_umem_reg_address: u32,
    pub sizeof_ring_info: u32,
    pub sizeof_ring_info_set: u32,
    pub offsetof_ring_info_set_rx: u32,
    pub offsetof_ring_info_flags: u32,
    pub sizeof_buffer_descriptor: u32,
    pub sizeof_statistics: u32,
    pub sizeof_hook_id: u32,
    pub sizeof_processor_number: u32,
    pub sizeof_rss_capabilities: u32,
    pub sizeof_rss_configuration: u32,
    pub offsetof_rss_capabilities_queues: u32,
    pub sizeof_checksum_configuration: u32,
    pub sizeof_frame_layout: u32,
    pub sizeof_frame_checksum: u32,
    pub sizeof_frame_timestamp: u32,
    pub sizeof_overlapped: u32,
    pub port_set_buffer_size: u32,
    pub sockopt_umem_reg: u32,
    pub sockopt_rx_ring_size: u32,
    pub sockopt_fill_ring_size: u32,
    pub sockopt_tx_ring_size: u32,
    pub sockopt_completion_ring_size: u32,
    pub sockopt_ring_info: u32,
    pub sockopt_statistics: u32,
    pub sockopt_rx_hook_id: u32,
    pub sockopt_tx_hook_id: u32,
    pub sockopt_rx_error: u32,
    pub sockopt_fill_error: u32,
    pub sockopt_tx_error: u32,
    pub sockopt_completion_error: u32,
    pub sockopt_rx_processor_affinity: u32,
    pub sockopt_tx_processor_affinity: u32,
    pub sockopt_poll_mode: u32,
    pub sockopt_tx_frame_layout_extension: u32,
    pub sockopt_tx_frame_checksum_extension: u32,
    pub sockopt_tx_offload_checksum: u32,
    pub sockopt_tx_offload_current_config_checksum: u32,
    pub sockopt_rx_frame_checksum_extension: u32,
    pub sockopt_rx_frame_layout_extension: u32,
    pub sockopt_rx_offload_checksum: u32,
    pub sockopt_rx_offload_current_config_checksum: u32,
    pub sockopt_rx_offload_timestamp: u32,
    pub sockopt_rx_frame_timestamp_extension: u32,
    pub sockopt_tx_offload_timestamp: u32,
    pub sockopt_tx_frame_timestamp_extension: u32,
    pub bind_rx: u32,
    pub bind_tx: u32,
    pub bind_generic: u32,
    pub bind_native: u32,
    pub notify_poke_rx: u32,
    pub notify_poke_tx: u32,
    pub notify_wait_rx: u32,
    pub notify_wait_tx: u32,
    pub notify_result_rx_available: u32,
    pub notify_result_tx_comp_available: u32,
    pub ring_flag_error: u32,
    pub ring_flag_need_poke: u32,
    pub ring_flag_affinity_changed: u32,
    pub ring_flag_offload_changed: u32,
    pub program_flag_generic: u32,
    pub program_flag_native: u32,
    pub program_flag_all_queues: u32,
    pub match_all: u32,
    pub match_ipv4_dst_mask: u32,
    pub match_ipv6_dst_mask: u32,
    pub match_ipv4_tcp_port_set: u32,
    pub match_ipv6_tcp_port_set: u32,
    pub match_tcp_dst: u32,
    pub match_tcp_control_dst: u32,
    pub match_ip_next_header: u32,
    pub action_drop: u32,
    pub action_pass: u32,
    pub action_redirect: u32,
    pub action_l2fwd: u32,
    pub action_ebpf: u32,
    pub redirect_target_xsk: u32,
    pub redirect_target_xskmap_by_queueid: u32,
    pub map_type_xskmap: u32,
    pub poll_mode_default: u32,
    pub poll_mode_busy: u32,
    pub poll_mode_socket: u32,
    pub rss_hash_tcp_ipv4: u32,
    pub rss_hash_tcp_ipv6: u32,
    pub rss_flag_disabled: u32,
    pub hook_layer_l2: u32,
    pub hook_direction_rx: u32,
    pub hook_direction_tx: u32,
    pub hook_sublayer_inspect: u32,
    pub hook_sublayer_inject: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Bbr3XdpRuleSpec {
    pub match_type: u32,
    pub action: u32,
    pub target_type: u32,
    pub port: u16,
    pub next_header: u8,
    pub _pad: u8,
    pub address: [u8; 16],
    pub mask: [u8; 16],
    pub port_set: *const u8,
    pub target: H,
}

unsafe extern "C" {
    fn bbr3_xdp_abi(abi: *mut Bbr3XdpAbi);
    fn bbr3_xsk_create(socket: *mut H) -> i32;
    fn bbr3_xsk_bind(socket: H, if_index: u32, queue_id: u32, flags: u32) -> i32;
    fn bbr3_xsk_activate(socket: H, flags: u32) -> i32;
    fn bbr3_xsk_set_sockopt(socket: H, option: u32, value: *const c_void, length: u32) -> i32;
    fn bbr3_xsk_get_sockopt(socket: H, option: u32, value: *mut c_void, length: *mut u32) -> i32;
    fn bbr3_xsk_notify(socket: H, flags: u32, timeout_ms: u32, result: *mut u32) -> i32;
    fn bbr3_xsk_notify_async(socket: H, flags: u32, overlapped: *mut OVERLAPPED) -> i32;
    fn bbr3_xsk_get_notify_async_result(overlapped: *mut OVERLAPPED, result: *mut u32) -> i32;
    fn bbr3_xdp_interface_open(if_index: u32, iface: *mut H) -> i32;
    fn bbr3_xdp_rss_get_capabilities(iface: H, caps: *mut c_void, size: *mut u32) -> i32;
    fn bbr3_xdp_rss_get(iface: H, config: *mut c_void, size: *mut u32) -> i32;
    fn bbr3_xdp_xskmap_create(map: *mut H) -> i32;
    fn bbr3_xdp_xskmap_insert(map: H, queue_id: u32, xsk: H) -> i32;
    #[allow(dead_code)]
    fn bbr3_xdp_xskmap_delete(map: H, queue_id: u32) -> i32;
    fn bbr3_xdp_create_program(
        if_index: u32,
        queue_id: u32,
        program_flags: u32,
        specs: *const Bbr3XdpRuleSpec,
        rule_count: u32,
        program: *mut H,
    ) -> i32;
}

#[repr(C)]
pub(super) struct Registration {
    pub size: u64,
    pub chunk: u32,
    pub headroom: u32,
    pub base: *mut u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct RingInfo {
    pub base: *mut u8,
    pub descriptors: u32,
    pub producer: u32,
    pub consumer: u32,
    pub flags: u32,
    pub count: u32,
    pub stride: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Default)]
pub(super) struct InfoSet {
    pub fill: RingInfo,
    pub completion: RingInfo,
    pub rx: RingInfo,
    pub tx: RingInfo,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct Descriptor {
    pub address: u64,
    pub length: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct XskStatistics {
    pub rx_dropped: u64,
    pub rx_truncated: u64,
    pub rx_invalid_descriptors: u64,
    pub tx_invalid_descriptors: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct HookId {
    pub layer: u32,
    pub direction: u32,
    pub sublayer: u32,
}

impl HookId {
    #[must_use]
    pub const fn is_valid_rx_inspect(self) -> bool {
        self.layer == 0 && self.direction == 0 && self.sublayer == 0
    }
    #[must_use]
    pub const fn is_valid_tx_inject(self) -> bool {
        self.layer == 0 && self.direction == 1 && self.sublayer == 1
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ProcessorNumber {
    pub group: u16,
    pub number: u8,
    pub reserved: u8,
}

impl From<ProcessorNumber> for Cpu {
    fn from(p: ProcessorNumber) -> Self {
        Self {
            group: p.group,
            number: p.number,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ObjectHeader {
    pub revision: u32,
    pub size: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct RssCapabilities {
    pub header: ObjectHeader,
    pub flags: u32,
    pub hash_types: u32,
    pub hash_secret_key_size: u32,
    pub number_of_receive_queues: u32,
    pub number_of_indirection_table_entries: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct RssConfigurationHeader {
    pub header: ObjectHeader,
    pub flags: u32,
    pub hash_type: u32,
    pub hash_secret_key_offset: u16,
    pub hash_secret_key_size: u16,
    pub indirection_table_offset: u16,
    pub indirection_table_size: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ChecksumConfiguration {
    pub header: ObjectHeader,
    pub enabled: u8,
    pub tcp_options: u8,
    pub _pad: [u8; 2],
}

impl ChecksumConfiguration {
    pub const fn initialized() -> Self {
        Self {
            header: ObjectHeader {
                revision: 1,
                size: 10, // XDP_SIZEOF_CHECKSUM_CONFIGURATION_REVISION_1
            },
            enabled: 0,
            tcp_options: 0,
            _pad: [0; 2],
        }
    }
}

/// Packed 5-byte `XDP_FRAME_LAYOUT` descriptor extension.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FrameLayoutExtension {
    pub bytes: [u8; 5],
}

impl FrameLayoutExtension {
    #[must_use]
    pub fn ethernet_ip_tcp(l2_len: u8, ipv6: bool, l3_len: u16, tcp_hdr_len: u8) -> Self {
        let word0 = (u16::from(l2_len) & 0x7f) | ((l3_len & 0x1ff) << 7);
        let b0 = (word0 & 0xff) as u8;
        let b1 = (word0 >> 8) as u8;
        let b2 = tcp_hdr_len;
        // Layer2Type: Ethernet = 2. Layer3Type: IPv4NoOptions = 3, IPv4WithOptions = 2, IPv6NoExt = 6.
        let l2_type: u8 = 2;
        let l3_type: u8 = if ipv6 {
            6
        } else if l3_len == 20 {
            3
        } else {
            2
        };
        let b3 = (l2_type & 0x0f) | ((l3_type & 0x0f) << 4);
        // Layer4Type: Tcp = 1.
        let b4 = 1u8;
        Self {
            bytes: [b0, b1, b2, b3, b4],
        }
    }
}

/// 1-byte `XDP_FRAME_CHECKSUM` descriptor extension.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FrameChecksumExtension(pub u8);

impl FrameChecksumExtension {
    #[must_use]
    pub fn tx_require(require_l3: bool, require_l4: bool) -> Self {
        let l3 = u8::from(require_l3);
        let l4 = u8::from(require_l4) << 2;
        Self(l3 | l4)
    }
    #[must_use]
    pub const fn rx_l3_succeeded(self) -> bool {
        (self.0 & 0x03) == 1
    }
    #[must_use]
    pub const fn rx_l4_succeeded(self) -> bool {
        ((self.0 >> 2) & 0x03) == 1
    }
}

// Legacy v2/v1 DLL function table structures (isolated strictly for compatibility fallback).
type Open = unsafe extern "system" fn(u32, *mut *const Table) -> i32;
type Close = unsafe extern "system" fn(*const Table);
type Create = unsafe extern "system" fn(*mut H) -> i32;
type Bind = unsafe extern "system" fn(H, u32, u32, u32) -> i32;
type Activate = unsafe extern "system" fn(H, u32) -> i32;
type Notify = unsafe extern "system" fn(H, u32, u32, *mut u32) -> i32;
type Set = unsafe extern "system" fn(H, u32, *const c_void, u32) -> i32;
type Get = unsafe extern "system" fn(H, u32, *mut c_void, *mut u32) -> i32;
type Attach =
    unsafe extern "system" fn(u32, *const [u32; 3], u32, u32, *const Rule, u32, *mut H) -> i32;

#[repr(C)]
struct Table {
    open: Option<Open>,
    close: Option<Close>,
    get_routine: *const c_void,
    program: Option<Attach>,
    interface_open: *const c_void,
    create: Option<Create>,
    bind: Option<Bind>,
    activate: Option<Activate>,
    notify: Option<Notify>,
    notify_async: *const c_void,
    async_result: *const c_void,
    set: Option<Set>,
    get: Option<Get>,
    ioctl: *const c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IpPorts {
    address: [u8; 16],
    port_set: *const u8,
    reserved: *const c_void,
}
#[repr(C)]
union Pattern {
    ip_ports: IpPorts,
    storage: [u64; 5],
}
#[repr(C)]
struct Redirect {
    kind: u32,
    target: H,
}
#[repr(C)]
struct Rule {
    kind: u32,
    pattern: Pattern,
    action: u32,
    redirect: Redirect,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<Table>() == 112);
    assert!(size_of::<Registration>() == 24);
    assert!(size_of::<RingInfo>() == 40);
    assert!(size_of::<InfoSet>() == 160);
    assert!(size_of::<Descriptor>() == 16);
    assert!(size_of::<XskStatistics>() == 32);
    assert!(size_of::<HookId>() == 12);
    assert!(size_of::<ProcessorNumber>() == 4);
    assert!(size_of::<RssCapabilities>() == 28);
    assert!(size_of::<RssConfigurationHeader>() == 24);
    assert!(size_of::<ChecksumConfiguration>() == 12);
    assert!(size_of::<FrameLayoutExtension>() == 5);
    assert!(size_of::<FrameChecksumExtension>() == 1);
    assert!(size_of::<Rule>() == 72);
    assert!(
        offset_of!(Table, create) == 40
            && offset_of!(Table, set) == 88
            && offset_of!(Table, get) == 96
    );
    assert!(offset_of!(Registration, base) == 16 && offset_of!(RingInfo, flags) == 20);
    assert!(offset_of!(InfoSet, rx) == 80 && offset_of!(Descriptor, length) == 8);
    assert!(
        offset_of!(Rule, pattern) == 8
            && offset_of!(Rule, action) == 48
            && offset_of!(Rule, redirect) == 56
    );
    assert!(offset_of!(IpPorts, port_set) == 16);
};

/// Verify every Rust mirror struct and constant against the official compiled XDP v3 SDK headers.
///
/// # Errors
/// The SDK ABI and Rust layout do not match.
pub fn verify_sdk_abi() -> io::Result<Bbr3XdpAbi> {
    let mut abi = Bbr3XdpAbi::default();
    unsafe { bbr3_xdp_abi(&raw mut abi) };
    let ok = abi.api_version == 3
        && abi.sizeof_umem_reg as usize == size_of::<Registration>()
        && abi.offsetof_umem_reg_address as usize == offset_of!(Registration, base)
        && abi.sizeof_ring_info as usize == size_of::<RingInfo>()
        && abi.sizeof_ring_info_set as usize == size_of::<InfoSet>()
        && abi.offsetof_ring_info_set_rx as usize == offset_of!(InfoSet, rx)
        && abi.offsetof_ring_info_flags as usize == offset_of!(RingInfo, flags)
        && abi.sizeof_buffer_descriptor as usize == size_of::<Descriptor>()
        && abi.sizeof_statistics as usize == size_of::<XskStatistics>()
        && abi.sizeof_hook_id as usize == size_of::<HookId>()
        && abi.sizeof_processor_number as usize == size_of::<ProcessorNumber>()
        && abi.sizeof_rss_capabilities as usize == size_of::<RssCapabilities>()
        && abi.sizeof_rss_configuration as usize == size_of::<RssConfigurationHeader>()
        && abi.offsetof_rss_capabilities_queues as usize
            == offset_of!(RssCapabilities, number_of_receive_queues)
        && abi.sizeof_checksum_configuration as usize == size_of::<ChecksumConfiguration>()
        && abi.sizeof_frame_layout as usize == size_of::<FrameLayoutExtension>()
        && abi.sizeof_frame_checksum as usize == size_of::<FrameChecksumExtension>()
        && abi.sizeof_frame_timestamp == 8
        && abi.sizeof_overlapped as usize == size_of::<OVERLAPPED>()
        && abi.port_set_buffer_size == 8192
        && abi.sockopt_umem_reg == option::UMEM
        && abi.sockopt_rx_ring_size == option::RX_SIZE
        && abi.sockopt_fill_ring_size == option::FILL_SIZE
        && abi.sockopt_tx_ring_size == option::TX_SIZE
        && abi.sockopt_completion_ring_size == option::COMPLETION_SIZE
        && abi.sockopt_ring_info == option::RING_INFO
        && abi.sockopt_statistics == option::STATISTICS
        && abi.sockopt_rx_hook_id == option::RX_HOOK_ID
        && abi.sockopt_tx_hook_id == option::TX_HOOK_ID
        && abi.sockopt_rx_error == option::RX_ERROR
        && abi.sockopt_fill_error == option::FILL_ERROR
        && abi.sockopt_tx_error == option::TX_ERROR
        && abi.sockopt_completion_error == option::COMPLETION_ERROR
        && abi.sockopt_rx_processor_affinity == option::RX_PROCESSOR_AFFINITY
        && abi.sockopt_tx_processor_affinity == option::TX_PROCESSOR_AFFINITY
        && abi.sockopt_poll_mode == option::POLL_MODE
        && abi.sockopt_tx_frame_layout_extension == option::TX_FRAME_LAYOUT_EXT
        && abi.sockopt_tx_frame_checksum_extension == option::TX_FRAME_CHECKSUM_EXT
        && abi.sockopt_tx_offload_checksum == option::TX_OFFLOAD_CHECKSUM
        && abi.sockopt_tx_offload_current_config_checksum == option::TX_OFFLOAD_CURRENT_CHECKSUM
        && abi.sockopt_rx_frame_checksum_extension == option::RX_FRAME_CHECKSUM_EXT
        && abi.sockopt_rx_frame_layout_extension == option::RX_FRAME_LAYOUT_EXT
        && abi.sockopt_rx_offload_checksum == option::RX_OFFLOAD_CHECKSUM
        && abi.sockopt_rx_offload_current_config_checksum == option::RX_OFFLOAD_CURRENT_CHECKSUM
        && abi.sockopt_rx_offload_timestamp == option::RX_OFFLOAD_TIMESTAMP
        && abi.sockopt_rx_frame_timestamp_extension == option::RX_FRAME_TIMESTAMP_EXT
        && abi.sockopt_tx_offload_timestamp == option::TX_OFFLOAD_TIMESTAMP
        && abi.sockopt_tx_frame_timestamp_extension == option::TX_FRAME_TIMESTAMP_EXT
        && abi.bind_rx == flags::BIND_RX
        && abi.bind_tx == flags::BIND_TX
        && abi.bind_generic == flags::BIND_GENERIC
        && abi.bind_native == flags::BIND_NATIVE
        && abi.notify_poke_rx == flags::POKE_RX
        && abi.notify_poke_tx == flags::POKE_TX
        && abi.notify_wait_rx == flags::WAIT_RX
        && abi.notify_wait_tx == flags::WAIT_TX
        && abi.notify_result_rx_available == flags::RESULT_RX_AVAILABLE
        && abi.notify_result_tx_comp_available == flags::RESULT_TX_COMP_AVAILABLE
        && abi.ring_flag_error == flags::RING_ERROR
        && abi.ring_flag_need_poke == flags::NEED_POKE
        && abi.ring_flag_affinity_changed == flags::AFFINITY_CHANGED
        && abi.ring_flag_offload_changed == flags::OFFLOAD_CHANGED
        && abi.program_flag_generic == flags::PROGRAM_GENERIC
        && abi.program_flag_native == flags::PROGRAM_NATIVE
        && abi.program_flag_all_queues == flags::PROGRAM_ALL_QUEUES
        && abi.match_all == match_type::ALL
        && abi.match_ipv4_dst_mask == match_type::IPV4_DST_MASK
        && abi.match_ipv6_dst_mask == match_type::IPV6_DST_MASK
        && abi.match_ipv4_tcp_port_set == match_type::IPV4_TCP_PORT_SET
        && abi.match_ipv6_tcp_port_set == match_type::IPV6_TCP_PORT_SET
        && abi.match_tcp_dst == match_type::TCP_DST
        && abi.match_tcp_control_dst == match_type::TCP_CONTROL_DST
        && abi.match_ip_next_header == match_type::IP_NEXT_HEADER
        && abi.action_drop == rule_action::DROP
        && abi.action_pass == rule_action::PASS
        && abi.action_redirect == rule_action::REDIRECT
        && abi.action_l2fwd == rule_action::L2FWD
        && abi.action_ebpf == rule_action::EBPF
        && abi.redirect_target_xsk == redirect_target::XSK
        && abi.redirect_target_xskmap_by_queueid == redirect_target::XSKMAP_BY_QUEUEID;
    if !ok {
        return Err(invalid("XDP SDK v3 ABI layout mismatch"));
    }
    Ok(abi)
}

pub(super) fn check(op: &'static str, hr: i32) -> io::Result<()> {
    if hr >= 0 {
        return Ok(());
    }
    let code = u32::from_ne_bytes(hr.to_ne_bytes());
    let detail = if code >> 16 == 0x8007 {
        io::Error::from_raw_os_error(i32::from(u16::from_le_bytes([
            code.to_le_bytes()[0],
            code.to_le_bytes()[1],
        ])))
    } else {
        io::Error::from_raw_os_error(hr)
    };
    Err(io::Error::new(
        detail.kind(),
        format!("{op}: HRESULT 0x{code:08X} ({detail})"),
    ))
}

pub(super) struct Handle(H);
// SAFETY: Windows kernel object HANDLEs for XSK/program/map/interface are process-wide
// kernel handles safe to transfer across threads when exclusively owned.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    pub(super) fn new(h: H) -> io::Result<Self> {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            Err(invalid("XDP returned invalid handle"))
        } else {
            Ok(Self(h))
        }
    }
    pub const fn raw(&self) -> H {
        self.0
    }
    pub fn close(&mut self) -> io::Result<()> {
        if !self.0.is_null() {
            if unsafe { CloseHandle(self.0) } == 0 {
                return Err(io::Error::last_os_error());
            }
            self.0 = null_mut();
        }
        Ok(())
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        if let Err(e) = self.close() {
            cleanup_error("CloseHandle", &e);
        }
    }
}

struct Module(HMODULE);
unsafe impl Send for Module {}
unsafe impl Sync for Module {}
impl Drop for Module {
    fn drop(&mut self) {
        if unsafe { FreeLibrary(self.0) } == 0 {
            cleanup_error("FreeLibrary", &io::Error::last_os_error());
        }
    }
}

struct LegacyDll {
    ptr: NonNull<Table>,
    close: Close,
    _module: Module,
    version: u32,
}
unsafe impl Send for LegacyDll {}
unsafe impl Sync for LegacyDll {}

impl LegacyDll {
    fn load(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(invalid("XDP DLL path must be absolute"));
        }
        let mut wide: Vec<u16> = OsStr::new(path).encode_wide().collect();
        if wide.contains(&0) {
            return Err(invalid("NUL in DLL path"));
        }
        wide.push(0);
        let h = unsafe { LoadLibraryW(wide.as_ptr()) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        let module = Module(h);
        let open = unsafe { GetProcAddress(h, c"XdpOpenApi".as_ptr().cast()) }
            .ok_or_else(io::Error::last_os_error)?;
        let close = unsafe { GetProcAddress(h, c"XdpCloseApi".as_ptr().cast()) }
            .ok_or_else(io::Error::last_os_error)?;
        let open: Open = unsafe { transmute(open) };
        let close: Close = unsafe { transmute(close) };
        let mut last = 0;
        for version in [2, 1] {
            let mut t = null();
            last = unsafe { open(version, &raw mut t) };
            if last < 0 {
                continue;
            }
            let ptr = NonNull::new(t.cast_mut())
                .ok_or_else(|| invalid("XdpOpenApi returned null table"))?;
            let legacy = Self {
                ptr,
                close,
                _module: module,
                version,
            };
            let tab = legacy.table();
            if tab.create.is_none()
                || tab.bind.is_none()
                || tab.activate.is_none()
                || tab.set.is_none()
                || tab.get.is_none()
                || tab.notify.is_none()
                || tab.program.is_none()
            {
                return Err(invalid("incomplete XDP function table"));
            }
            return Ok(legacy);
        }
        check("XdpOpenApi", last)?;
        Err(invalid("no usable XDP API version"))
    }
    const fn table(&self) -> &Table {
        unsafe { self.ptr.as_ref() }
    }
}
impl Drop for LegacyDll {
    fn drop(&mut self) {
        unsafe { (self.close)(self.ptr.as_ptr()) };
    }
}

enum Dispatch {
    /// Primary enterprise fast-path: official XDP API v3 header-only direct kernel interface.
    V3,
    /// Isolated compatibility fallback when an explicit DLL path is requested or v3 unavailable.
    Legacy(LegacyDll),
}

pub(super) struct Api {
    dispatch: Dispatch,
    pub version: u32,
}

impl Api {
    pub fn load(path: Option<&Path>) -> io::Result<Self> {
        verify_sdk_abi()?;
        if let Some(custom_dll) = path {
            let legacy = LegacyDll::load(custom_dll)?;
            let version = legacy.version;
            return Ok(Self {
                dispatch: Dispatch::Legacy(legacy),
                version,
            });
        }
        // When no custom DLL override is supplied, use official XDP API v3 directly.
        // Verify the XDP driver device is present by probing XskCreate once, or fall
        // back to system32\xdpapi.dll only if \Device\xdpapi is absent on an older build.
        let mut probe_h: H = null_mut();
        let hr = unsafe { bbr3_xsk_create(&raw mut probe_h) };
        if hr >= 0 {
            let _ = Handle::new(probe_h);
            return Ok(Self {
                dispatch: Dispatch::V3,
                version: 3,
            });
        }
        // Check if system32\xdpapi.dll exists and supports v2/v1; if not, report v3 error.
        let default_dll = system_dir()?.join("xdpapi.dll");
        if let Ok(legacy) = LegacyDll::load(&default_dll) {
            let version = legacy.version;
            return Ok(Self {
                dispatch: Dispatch::Legacy(legacy),
                version,
            });
        }
        check("XskCreate(v3)", hr)?;
        Err(invalid("XDP driver unavailable"))
    }

    pub const fn is_v3(&self) -> bool {
        matches!(self.dispatch, Dispatch::V3)
    }

    pub fn socket(&self) -> io::Result<Handle> {
        let mut h = null_mut();
        match &self.dispatch {
            Dispatch::V3 => check("XskCreate", unsafe { bbr3_xsk_create(&raw mut h) })?,
            Dispatch::Legacy(d) => {
                check("XskCreate", unsafe {
                    (d.table()
                        .create
                        .ok_or_else(|| invalid("legacy XDP create entry missing"))?)(
                        &raw mut h
                    )
                })?;
            }
        }
        Handle::new(h)
    }

    pub fn set<T>(&self, h: H, id: u32, value: &T) -> io::Result<()> {
        let hr = match &self.dispatch {
            Dispatch::V3 => unsafe {
                bbr3_xsk_set_sockopt(
                    h,
                    id,
                    std::ptr::from_ref::<T>(value).cast(),
                    u32::try_from(size_of::<T>()).map_err(io::Error::other)?,
                )
            },
            Dispatch::Legacy(d) => unsafe {
                (d.table()
                    .set
                    .ok_or_else(|| invalid("legacy XDP set entry missing"))?)(
                    h,
                    id,
                    std::ptr::from_ref::<T>(value).cast(),
                    u32::try_from(size_of::<T>()).map_err(io::Error::other)?,
                )
            },
        };
        check("XskSetSockopt", hr)
    }

    pub fn bind(&self, h: H, nic: u32, q: u32, mode: u32) -> io::Result<()> {
        let f = flags::BIND_RX | flags::BIND_TX | mode;
        let hr = match &self.dispatch {
            Dispatch::V3 => unsafe { bbr3_xsk_bind(h, nic, q, f) },
            Dispatch::Legacy(d) => unsafe {
                (d.table()
                    .bind
                    .ok_or_else(|| invalid("legacy XDP bind entry missing"))?)(
                    h, nic, q, f
                )
            },
        };
        check("XskBind", hr)
    }

    pub fn activate(&self, h: H) -> io::Result<()> {
        let hr = match &self.dispatch {
            Dispatch::V3 => unsafe { bbr3_xsk_activate(h, 0) },
            Dispatch::Legacy(d) => unsafe {
                (d.table()
                    .activate
                    .ok_or_else(|| invalid("legacy XDP activate entry missing"))?)(
                    h, 0
                )
            },
        };
        check("XskActivate", hr)
    }

    pub fn get_initialized<T>(&self, h: H, id: u32, mut v: T) -> io::Result<T> {
        let mut n = u32::try_from(size_of::<T>()).map_err(io::Error::other)?;
        let hr = match &self.dispatch {
            Dispatch::V3 => unsafe { bbr3_xsk_get_sockopt(h, id, (&raw mut v).cast(), &raw mut n) },
            Dispatch::Legacy(d) => unsafe {
                (d.table()
                    .get
                    .ok_or_else(|| invalid("legacy XDP get entry missing"))?)(
                    h,
                    id,
                    (&raw mut v).cast(),
                    &raw mut n,
                )
            },
        };
        check("XskGetSockopt", hr)?;
        if n as usize > size_of::<T>() || n == 0 {
            return Err(invalid("XskGetSockopt returned unexpected size"));
        }
        Ok(v)
    }

    pub fn get<T: Default>(&self, h: H, id: u32) -> io::Result<T> {
        let mut v = T::default();
        let mut n = u32::try_from(size_of::<T>()).map_err(io::Error::other)?;
        let hr = match &self.dispatch {
            Dispatch::V3 => unsafe { bbr3_xsk_get_sockopt(h, id, (&raw mut v).cast(), &raw mut n) },
            Dispatch::Legacy(d) => unsafe {
                (d.table()
                    .get
                    .ok_or_else(|| invalid("legacy XDP get entry missing"))?)(
                    h,
                    id,
                    (&raw mut v).cast(),
                    &raw mut n,
                )
            },
        };
        check("XskGetSockopt", hr)?;
        if n as usize != size_of::<T>() {
            return Err(invalid("XskGetSockopt returned unexpected size"));
        }
        Ok(v)
    }

    #[inline]
    pub fn notify(&self, h: H, flags_in: u32, timeout: u32) -> io::Result<u32> {
        let mut result = 0;
        let hr = match &self.dispatch {
            Dispatch::V3 => unsafe { bbr3_xsk_notify(h, flags_in, timeout, &raw mut result) },
            Dispatch::Legacy(d) => unsafe {
                (d.table()
                    .notify
                    .ok_or_else(|| invalid("legacy XDP notify entry missing"))?)(
                    h,
                    flags_in,
                    timeout,
                    &raw mut result,
                )
            },
        };
        // Win32 wait, general, and semaphore timeout forms.
        if flags_in & (flags::WAIT_RX | flags::WAIT_TX) != 0
            && matches!(
                u32::from_ne_bytes(hr.to_ne_bytes()),
                0x8007_0102 | 0x8007_05b4 | 0x8007_0079
            )
        {
            return Ok(0);
        }
        check("XskNotifySocket", hr)?;
        Ok(result)
    }

    pub fn notify_async(
        &self,
        h: H,
        flags_in: u32,
        overlapped: NonNull<OVERLAPPED>,
    ) -> io::Result<bool> {
        match &self.dispatch {
            Dispatch::V3 => {
                let hr = unsafe { bbr3_xsk_notify_async(h, flags_in, overlapped.as_ptr()) };
                // HRESULT_FROM_WIN32(ERROR_IO_PENDING == 997) == 0x800703E5
                if u32::from_ne_bytes(hr.to_ne_bytes()) == 0x8007_03e5 {
                    return Ok(false); // pending asynchronously
                }
                check("XskNotifyAsync", hr)?;
                Ok(true) // completed synchronously
            }
            Dispatch::Legacy(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "XskNotifyAsync requires XDP API v3",
            )),
        }
    }

    pub fn async_result(&self, overlapped: NonNull<OVERLAPPED>) -> io::Result<u32> {
        if !self.is_v3() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "async notify requires XDP v3",
            ));
        }
        let mut out = 0u32;
        let hr = unsafe { bbr3_xsk_get_notify_async_result(overlapped.as_ptr(), &raw mut out) };
        check("XskGetNotifyAsyncResult", hr)?;
        Ok(out)
    }

    pub fn cancel_async(&self, h: H, overlapped: NonNull<OVERLAPPED>) -> io::Result<()> {
        if !self.is_v3() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "async notify requires XDP v3",
            ));
        }
        // SAFETY: the live socket owns this pinned, outstanding OVERLAPPED.
        // CancelIoEx merely requests cancellation. Do not recycle or free its
        // storage until the corresponding operation has actually completed.
        if unsafe { CancelIoEx(h, overlapped.as_ptr()) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(1168) {
                return Err(error);
            }
        }
        let mut transferred = 0;
        if unsafe { GetOverlappedResultEx(h, overlapped.as_ptr(), &raw mut transferred, 250, 0) }
            != 0
        {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(995) {
            Ok(())
        } else {
            Err(error)
        }
    }

    pub fn create_xskmap(&self) -> io::Result<Handle> {
        if !self.is_v3() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "XSKMAP requires XDP API v3",
            ));
        }
        let mut map = null_mut();
        check("XdpMapCreate(XSKMAP)", unsafe {
            bbr3_xdp_xskmap_create(&raw mut map)
        })?;
        Handle::new(map)
    }

    pub fn xskmap_insert(&self, map: H, queue_id: u32, xsk: H) -> io::Result<()> {
        if !self.is_v3() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "XSKMAP requires XDP v3",
            ));
        }
        check("XdpMapInsert", unsafe {
            bbr3_xdp_xskmap_insert(map, queue_id, xsk)
        })
    }

    #[allow(dead_code)]
    pub fn xskmap_delete(&self, map: H, queue_id: u32) -> io::Result<()> {
        if !self.is_v3() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "XSKMAP requires XDP v3",
            ));
        }
        check("XdpMapDelete", unsafe {
            bbr3_xdp_xskmap_delete(map, queue_id)
        })
    }

    pub fn create_program(
        &self,
        nic: u32,
        queue_id: u32,
        program_flags: u32,
        specs: &[Bbr3XdpRuleSpec],
    ) -> io::Result<Handle> {
        if specs.is_empty() {
            return Err(invalid("at least one XDP rule is required"));
        }
        match &self.dispatch {
            Dispatch::V3 => {
                let mut program = null_mut();
                check("XdpCreateProgram", unsafe {
                    bbr3_xdp_create_program(
                        nic,
                        queue_id,
                        program_flags,
                        specs.as_ptr(),
                        u32::try_from(specs.len()).map_err(io::Error::other)?,
                        &raw mut program,
                    )
                })?;
                Handle::new(program)
            }
            Dispatch::Legacy(d) => {
                if specs.len() != 1
                    || !matches!(
                        specs[0].match_type,
                        match_type::IPV4_TCP_PORT_SET | match_type::IPV6_TCP_PORT_SET
                    )
                    || specs[0].action != rule_action::REDIRECT
                    || specs[0].target_type != redirect_target::XSK
                {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "multi-rule / XSKMAP program requires XDP API v3",
                    ));
                }
                let mut pattern = Pattern { storage: [0; 5] };
                pattern.ip_ports = IpPorts {
                    address: specs[0].address,
                    port_set: specs[0].port_set,
                    reserved: null(),
                };
                let rule = Rule {
                    kind: specs[0].match_type,
                    pattern,
                    action: rule_action::REDIRECT,
                    redirect: Redirect {
                        kind: redirect_target::XSK,
                        target: specs[0].target,
                    },
                };
                let mut program = null_mut();
                check("XdpCreateProgram", unsafe {
                    (d.table()
                        .program
                        .ok_or_else(|| invalid("legacy XDP program entry missing"))?)(
                        nic,
                        &[0, 0, 0],
                        queue_id,
                        program_flags,
                        &raw const rule,
                        1,
                        &raw mut program,
                    )
                })?;
                Handle::new(program)
            }
        }
    }

    pub fn attach(
        &self,
        h: H,
        nic: u32,
        q: u32,
        mode: u32,
        ip: IpAddr,
        set: &[u8; 8192],
    ) -> io::Result<Handle> {
        let mut address = [0u8; 16];
        let kind = match ip {
            IpAddr::V4(v) => {
                address[..4].copy_from_slice(&v.octets());
                match_type::IPV4_TCP_PORT_SET
            }
            IpAddr::V6(v) => {
                address = v.octets();
                match_type::IPV6_TCP_PORT_SET
            }
        };
        let spec = Bbr3XdpRuleSpec {
            match_type: kind,
            action: rule_action::REDIRECT,
            target_type: redirect_target::XSK,
            port: 0,
            next_header: 0,
            _pad: 0,
            address,
            mask: [0; 16],
            port_set: set.as_ptr(),
            target: h,
        };
        self.create_program(nic, q, mode, &[spec])
    }
}

/// Query authoritative RSS capabilities, Toeplitz hash key, and `PROCESSOR_NUMBER[]`
/// indirection table directly from the XDP v3 interface driver object.
///
/// # Errors
/// The driver cannot provide a valid RSS configuration.
pub fn query_interface_rss(if_index: u32) -> io::Result<DriverRssState> {
    verify_sdk_abi()?;
    let mut raw_iface: H = null_mut();
    check("XdpInterfaceOpen", unsafe {
        bbr3_xdp_interface_open(if_index, &raw mut raw_iface)
    })?;
    let iface = Handle::new(raw_iface)?;

    let mut caps = RssCapabilities::default();
    let mut caps_size = u32::try_from(size_of::<RssCapabilities>()).map_err(io::Error::other)?;
    let hr_caps = unsafe {
        bbr3_xdp_rss_get_capabilities(iface.raw(), (&raw mut caps).cast(), &raw mut caps_size)
    };
    if hr_caps < 0 {
        // Fallback to revision 1 size (24 bytes) if an older driver rejects revision 2.
        caps = RssCapabilities::default();
        caps.header.revision = 1;
        caps.header.size = 24;
        caps_size = 24;
        check("XdpRssGetCapabilities", unsafe {
            bbr3_xdp_rss_get_capabilities(iface.raw(), (&raw mut caps).cast(), &raw mut caps_size)
        })?;
    }

    let mut buf = vec![0u8; 2048];
    let mut cfg_size = u32::try_from(buf.len()).map_err(io::Error::other)?;
    let mut hr =
        unsafe { bbr3_xdp_rss_get(iface.raw(), buf.as_mut_ptr().cast(), &raw mut cfg_size) };
    if hr < 0 && cfg_size as usize > buf.len() && cfg_size <= 65536 {
        buf.resize(cfg_size as usize, 0);
        hr = unsafe { bbr3_xdp_rss_get(iface.raw(), buf.as_mut_ptr().cast(), &raw mut cfg_size) };
    }
    check("XdpRssGet", hr)?;
    if (cfg_size as usize) < size_of::<RssConfigurationHeader>() {
        return Err(invalid("short XDP_RSS_CONFIGURATION reply"));
    }
    let hdr: RssConfigurationHeader =
        unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<RssConfigurationHeader>()) };

    let key_start = hdr.hash_secret_key_offset as usize;
    let key_end = key_start.saturating_add(hdr.hash_secret_key_size as usize);
    if key_end > cfg_size as usize || key_end > buf.len() {
        return Err(invalid("RSS secret key span exceeds buffer"));
    }
    let secret_key = buf[key_start..key_end].to_vec();

    let ind_start = hdr.indirection_table_offset as usize;
    let ind_bytes = hdr.indirection_table_size as usize;
    let ind_end = ind_start.saturating_add(ind_bytes);
    if ind_end > cfg_size as usize
        || ind_end > buf.len()
        || !ind_bytes.is_multiple_of(size_of::<ProcessorNumber>())
    {
        return Err(invalid("RSS indirection table span invalid"));
    }
    let mut indirection_processors = Vec::with_capacity(ind_bytes / size_of::<ProcessorNumber>());
    for chunk in buf[ind_start..ind_end]
        .as_chunks::<{ size_of::<ProcessorNumber>() }>()
        .0
    {
        let pn = ProcessorNumber {
            group: u16::from_ne_bytes([chunk[0], chunk[1]]),
            number: chunk[2],
            reserved: chunk[3],
        };
        indirection_processors.push(Cpu::from(pn));
    }

    Ok(DriverRssState {
        flags: hdr.flags,
        hash_type: hdr.hash_type,
        secret_key,
        indirection_processors,
        hardware_receive_queues: caps.number_of_receive_queues.max(1),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xdp_abi_v3_matches_compiled_official_headers() {
        let abi = verify_sdk_abi().expect("XDP v3 C shim ABI must match Rust mirrors");
        assert_eq!(abi.api_version, 3);
        assert_eq!(abi.port_set_buffer_size, 8192);
    }
}
