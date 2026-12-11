// Thin C ABI over the official Microsoft XDP for Windows API version 3.
//
// Every XDP object, IOCTL and structure used here comes from the vendored,
// versioned SDK headers in vendor/xdp-for-windows/include. API version 3 is
// header-only: the SDK's inline helpers open \Device\xdpapi\{xsk,program,
// interface,map} (falling back to \Device\xdp on older drivers) with
// NtCreateFile and issue NtDeviceIoControlFile. Rust never hand-codes those.
//
// bbr3_xdp_abi() exports sizeof/offsetof facts so Rust #[repr(C)] mirrors are
// verified against the exact compilation of the official headers.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#define WIN32_NO_STATUS
#include <winsock2.h>
#include <ws2ipdef.h>
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <winioctl.h>
#include <winternl.h>
#include <stddef.h>

#define XDP_API_VERSION 3
#include <xdpapi.h>
#include <afxdp.h>
#include <xdpapi_experimental.h>
#include <afxdp_experimental.h>

#pragma comment(lib, "ntdll.lib")

typedef struct BBR3_XDP_ABI {
    UINT32 api_version;
    UINT32 sizeof_umem_reg;
    UINT32 offsetof_umem_reg_address;
    UINT32 sizeof_ring_info;
    UINT32 sizeof_ring_info_set;
    UINT32 offsetof_ring_info_set_rx;
    UINT32 offsetof_ring_info_flags;
    UINT32 sizeof_buffer_descriptor;
    UINT32 sizeof_statistics;
    UINT32 sizeof_hook_id;
    UINT32 sizeof_processor_number;
    UINT32 sizeof_rss_capabilities;
    UINT32 sizeof_rss_configuration;
    UINT32 offsetof_rss_capabilities_queues;
    UINT32 sizeof_checksum_configuration;
    UINT32 sizeof_frame_layout;
    UINT32 sizeof_frame_checksum;
    UINT32 sizeof_frame_timestamp;
    UINT32 sizeof_overlapped;
    UINT32 port_set_buffer_size;
    UINT32 sockopt_umem_reg;
    UINT32 sockopt_rx_ring_size;
    UINT32 sockopt_fill_ring_size;
    UINT32 sockopt_tx_ring_size;
    UINT32 sockopt_completion_ring_size;
    UINT32 sockopt_ring_info;
    UINT32 sockopt_statistics;
    UINT32 sockopt_rx_hook_id;
    UINT32 sockopt_tx_hook_id;
    UINT32 sockopt_rx_error;
    UINT32 sockopt_fill_error;
    UINT32 sockopt_tx_error;
    UINT32 sockopt_completion_error;
    UINT32 sockopt_rx_processor_affinity;
    UINT32 sockopt_tx_processor_affinity;
    UINT32 sockopt_poll_mode;
    UINT32 sockopt_tx_frame_layout_extension;
    UINT32 sockopt_tx_frame_checksum_extension;
    UINT32 sockopt_tx_offload_checksum;
    UINT32 sockopt_tx_offload_current_config_checksum;
    UINT32 sockopt_rx_frame_checksum_extension;
    UINT32 sockopt_rx_frame_layout_extension;
    UINT32 sockopt_rx_offload_checksum;
    UINT32 sockopt_rx_offload_current_config_checksum;
    UINT32 sockopt_rx_offload_timestamp;
    UINT32 sockopt_rx_frame_timestamp_extension;
    UINT32 sockopt_tx_offload_timestamp;
    UINT32 sockopt_tx_frame_timestamp_extension;
    UINT32 bind_rx;
    UINT32 bind_tx;
    UINT32 bind_generic;
    UINT32 bind_native;
    UINT32 notify_poke_rx;
    UINT32 notify_poke_tx;
    UINT32 notify_wait_rx;
    UINT32 notify_wait_tx;
    UINT32 notify_result_rx_available;
    UINT32 notify_result_tx_comp_available;
    UINT32 ring_flag_error;
    UINT32 ring_flag_need_poke;
    UINT32 ring_flag_affinity_changed;
    UINT32 ring_flag_offload_changed;
    UINT32 program_flag_generic;
    UINT32 program_flag_native;
    UINT32 program_flag_all_queues;
    UINT32 match_all;
    UINT32 match_ipv4_dst_mask;
    UINT32 match_ipv6_dst_mask;
    UINT32 match_ipv4_tcp_port_set;
    UINT32 match_ipv6_tcp_port_set;
    UINT32 match_tcp_dst;
    UINT32 match_tcp_control_dst;
    UINT32 match_ip_next_header;
    UINT32 action_drop;
    UINT32 action_pass;
    UINT32 action_redirect;
    UINT32 action_l2fwd;
    UINT32 action_ebpf;
    UINT32 redirect_target_xsk;
    UINT32 redirect_target_xskmap_by_queueid;
    UINT32 map_type_xskmap;
    UINT32 poll_mode_default;
    UINT32 poll_mode_busy;
    UINT32 poll_mode_socket;
    UINT32 rss_hash_tcp_ipv4;
    UINT32 rss_hash_tcp_ipv6;
    UINT32 rss_flag_disabled;
    UINT32 hook_layer_l2;
    UINT32 hook_direction_rx;
    UINT32 hook_direction_tx;
    UINT32 hook_sublayer_inspect;
    UINT32 hook_sublayer_inject;
} BBR3_XDP_ABI;

__declspec(noinline) void bbr3_xdp_abi(BBR3_XDP_ABI *abi)
{
    RtlZeroMemory(abi, sizeof(*abi));
    abi->api_version = XDP_API_VERSION;
    abi->sizeof_umem_reg = sizeof(XSK_UMEM_REG);
    abi->offsetof_umem_reg_address = (UINT32)offsetof(XSK_UMEM_REG, Address);
    abi->sizeof_ring_info = sizeof(XSK_RING_INFO);
    abi->sizeof_ring_info_set = sizeof(XSK_RING_INFO_SET);
    abi->offsetof_ring_info_set_rx = (UINT32)offsetof(XSK_RING_INFO_SET, Rx);
    abi->offsetof_ring_info_flags = (UINT32)offsetof(XSK_RING_INFO, FlagsOffset);
    abi->sizeof_buffer_descriptor = sizeof(XSK_BUFFER_DESCRIPTOR);
    abi->sizeof_statistics = sizeof(XSK_STATISTICS);
    abi->sizeof_hook_id = sizeof(XDP_HOOK_ID);
    abi->sizeof_processor_number = sizeof(PROCESSOR_NUMBER);
    abi->sizeof_rss_capabilities = sizeof(XDP_RSS_CAPABILITIES);
    abi->sizeof_rss_configuration = sizeof(XDP_RSS_CONFIGURATION);
    abi->offsetof_rss_capabilities_queues =
        (UINT32)offsetof(XDP_RSS_CAPABILITIES, NumberOfReceiveQueues);
    abi->sizeof_checksum_configuration = sizeof(XDP_CHECKSUM_CONFIGURATION);
    abi->sizeof_frame_layout = sizeof(XDP_FRAME_LAYOUT);
    abi->sizeof_frame_checksum = sizeof(XDP_FRAME_CHECKSUM);
    abi->sizeof_frame_timestamp = sizeof(XDP_FRAME_TIMESTAMP);
    abi->sizeof_overlapped = sizeof(XDP_OVERLAPPED);
    abi->port_set_buffer_size = XDP_PORT_SET_BUFFER_SIZE;
    abi->sockopt_umem_reg = XSK_SOCKOPT_UMEM_REG;
    abi->sockopt_rx_ring_size = XSK_SOCKOPT_RX_RING_SIZE;
    abi->sockopt_fill_ring_size = XSK_SOCKOPT_RX_FILL_RING_SIZE;
    abi->sockopt_tx_ring_size = XSK_SOCKOPT_TX_RING_SIZE;
    abi->sockopt_completion_ring_size = XSK_SOCKOPT_TX_COMPLETION_RING_SIZE;
    abi->sockopt_ring_info = XSK_SOCKOPT_RING_INFO;
    abi->sockopt_statistics = XSK_SOCKOPT_STATISTICS;
    abi->sockopt_rx_hook_id = XSK_SOCKOPT_RX_HOOK_ID;
    abi->sockopt_tx_hook_id = XSK_SOCKOPT_TX_HOOK_ID;
    abi->sockopt_rx_error = XSK_SOCKOPT_RX_ERROR;
    abi->sockopt_fill_error = XSK_SOCKOPT_RX_FILL_ERROR;
    abi->sockopt_tx_error = XSK_SOCKOPT_TX_ERROR;
    abi->sockopt_completion_error = XSK_SOCKOPT_TX_COMPLETION_ERROR;
    abi->sockopt_rx_processor_affinity = XSK_SOCKOPT_RX_PROCESSOR_AFFINITY;
    abi->sockopt_tx_processor_affinity = XSK_SOCKOPT_TX_PROCESSOR_AFFINITY;
    abi->sockopt_poll_mode = XSK_SOCKOPT_POLL_MODE;
    abi->sockopt_tx_frame_layout_extension = XSK_SOCKOPT_TX_FRAME_LAYOUT_EXTENSION;
    abi->sockopt_tx_frame_checksum_extension = XSK_SOCKOPT_TX_FRAME_CHECKSUM_EXTENSION;
    abi->sockopt_tx_offload_checksum = XSK_SOCKOPT_TX_OFFLOAD_CHECKSUM;
    abi->sockopt_tx_offload_current_config_checksum =
        XSK_SOCKOPT_TX_OFFLOAD_CURRENT_CONFIG_CHECKSUM;
    abi->sockopt_rx_frame_checksum_extension = XSK_SOCKOPT_RX_FRAME_CHECKSUM_EXTENSION;
    abi->sockopt_rx_frame_layout_extension = XSK_SOCKOPT_RX_FRAME_LAYOUT_EXTENSION;
    abi->sockopt_rx_offload_checksum = XSK_SOCKOPT_RX_OFFLOAD_CHECKSUM;
    abi->sockopt_rx_offload_current_config_checksum =
        XSK_SOCKOPT_RX_OFFLOAD_CURRENT_CONFIG_CHECKSUM;
    abi->sockopt_rx_offload_timestamp = XSK_SOCKOPT_RX_OFFLOAD_TIMESTAMP;
    abi->sockopt_rx_frame_timestamp_extension = XSK_SOCKOPT_RX_FRAME_TIMESTAMP_EXTENSION;
    abi->sockopt_tx_offload_timestamp = XSK_SOCKOPT_TX_OFFLOAD_TIMESTAMP;
    abi->sockopt_tx_frame_timestamp_extension = XSK_SOCKOPT_TX_FRAME_TIMESTAMP_EXTENSION;
    abi->bind_rx = XSK_BIND_FLAG_RX;
    abi->bind_tx = XSK_BIND_FLAG_TX;
    abi->bind_generic = XSK_BIND_FLAG_GENERIC;
    abi->bind_native = XSK_BIND_FLAG_NATIVE;
    abi->notify_poke_rx = XSK_NOTIFY_FLAG_POKE_RX;
    abi->notify_poke_tx = XSK_NOTIFY_FLAG_POKE_TX;
    abi->notify_wait_rx = XSK_NOTIFY_FLAG_WAIT_RX;
    abi->notify_wait_tx = XSK_NOTIFY_FLAG_WAIT_TX;
    abi->notify_result_rx_available = XSK_NOTIFY_RESULT_FLAG_RX_AVAILABLE;
    abi->notify_result_tx_comp_available = XSK_NOTIFY_RESULT_FLAG_TX_COMP_AVAILABLE;
    abi->ring_flag_error = XSK_RING_FLAG_ERROR;
    abi->ring_flag_need_poke = XSK_RING_FLAG_NEED_POKE;
    abi->ring_flag_affinity_changed = XSK_RING_FLAG_AFFINITY_CHANGED;
    abi->ring_flag_offload_changed = XSK_RING_FLAG_OFFLOAD_CHANGED;
    abi->program_flag_generic = XDP_CREATE_PROGRAM_FLAG_GENERIC;
    abi->program_flag_native = XDP_CREATE_PROGRAM_FLAG_NATIVE;
    abi->program_flag_all_queues = XDP_CREATE_PROGRAM_FLAG_ALL_QUEUES;
    abi->match_all = XDP_MATCH_ALL;
    abi->match_ipv4_dst_mask = XDP_MATCH_IPV4_DST_MASK;
    abi->match_ipv6_dst_mask = XDP_MATCH_IPV6_DST_MASK;
    abi->match_ipv4_tcp_port_set = XDP_MATCH_IPV4_TCP_PORT_SET;
    abi->match_ipv6_tcp_port_set = XDP_MATCH_IPV6_TCP_PORT_SET;
    abi->match_tcp_dst = XDP_MATCH_TCP_DST;
    abi->match_tcp_control_dst = XDP_MATCH_TCP_CONTROL_DST;
    abi->match_ip_next_header = XDP_MATCH_IP_NEXT_HEADER;
    abi->action_drop = XDP_PROGRAM_ACTION_DROP;
    abi->action_pass = XDP_PROGRAM_ACTION_PASS;
    abi->action_redirect = XDP_PROGRAM_ACTION_REDIRECT;
    abi->action_l2fwd = XDP_PROGRAM_ACTION_L2FWD;
    abi->action_ebpf = XDP_PROGRAM_ACTION_EBPF;
    abi->redirect_target_xsk = XDP_REDIRECT_TARGET_TYPE_XSK;
    abi->redirect_target_xskmap_by_queueid = XDP_REDIRECT_TARGET_TYPE_XSKMAP_BY_QUEUEID;
    abi->map_type_xskmap = XDP_MAP_TYPE_XSKMAP;
    abi->poll_mode_default = XSK_POLL_MODE_DEFAULT;
    abi->poll_mode_busy = XSK_POLL_MODE_BUSY;
    abi->poll_mode_socket = XSK_POLL_MODE_SOCKET;
    abi->rss_hash_tcp_ipv4 = XDP_RSS_HASH_TYPE_TCP_IPV4;
    abi->rss_hash_tcp_ipv6 = XDP_RSS_HASH_TYPE_TCP_IPV6;
    abi->rss_flag_disabled = XDP_RSS_FLAG_DISABLED;
    abi->hook_layer_l2 = XDP_HOOK_L2;
    abi->hook_direction_rx = XDP_HOOK_RX;
    abi->hook_direction_tx = XDP_HOOK_TX;
    abi->hook_sublayer_inspect = XDP_HOOK_INSPECT;
    abi->hook_sublayer_inject = XDP_HOOK_INJECT;
}

HRESULT bbr3_xsk_create(HANDLE *socket) { return XskCreate(socket); }

HRESULT bbr3_xsk_bind(HANDLE socket, UINT32 if_index, UINT32 queue_id, UINT32 flags)
{
    return XskBind(socket, if_index, queue_id, (XSK_BIND_FLAGS)flags);
}

HRESULT bbr3_xsk_activate(HANDLE socket, UINT32 flags)
{
    return XskActivate(socket, (XSK_ACTIVATE_FLAGS)flags);
}

HRESULT bbr3_xsk_set_sockopt(HANDLE socket, UINT32 option, const VOID *value, UINT32 length)
{
    return XskSetSockopt(socket, option, value, length);
}

HRESULT bbr3_xsk_get_sockopt(HANDLE socket, UINT32 option, VOID *value, UINT32 *length)
{
    return XskGetSockopt(socket, option, value, length);
}

HRESULT bbr3_xsk_notify(HANDLE socket, UINT32 flags, UINT32 timeout_ms, UINT32 *result)
{
    XSK_NOTIFY_RESULT_FLAGS out = XSK_NOTIFY_RESULT_FLAG_NONE;
    HRESULT hr = XskNotifySocket(socket, (XSK_NOTIFY_FLAGS)flags, timeout_ms, &out);
    *result = (UINT32)out;
    return hr;
}

HRESULT bbr3_xsk_notify_async(HANDLE socket, UINT32 flags, OVERLAPPED *overlapped)
{
    return XskNotifyAsync(socket, (XSK_NOTIFY_FLAGS)flags, overlapped);
}

HRESULT bbr3_xsk_get_notify_async_result(OVERLAPPED *overlapped, UINT32 *result)
{
    XSK_NOTIFY_RESULT_FLAGS out = XSK_NOTIFY_RESULT_FLAG_NONE;
    HRESULT hr = XskGetNotifyAsyncResult(overlapped, &out);
    *result = (UINT32)out;
    return hr;
}

HRESULT bbr3_xdp_interface_open(UINT32 if_index, HANDLE *iface)
{
    return XdpInterfaceOpen(if_index, iface);
}

HRESULT bbr3_xdp_rss_get_capabilities(HANDLE iface, VOID *caps, UINT32 *size)
{
    XDP_RSS_CAPABILITIES *out = (XDP_RSS_CAPABILITIES *)caps;
    if (out != NULL && *size >= sizeof(XDP_RSS_CAPABILITIES)) {
        XdpInitializeRssCapabilities(out);
        out->Header.Revision = XDP_RSS_CAPABILITIES_REVISION_2;
        out->Header.Size = XDP_SIZEOF_RSS_CAPABILITIES_REVISION_2;
    }
    return XdpRssGetCapabilities(iface, out, size);
}

HRESULT bbr3_xdp_rss_get(HANDLE iface, VOID *config, UINT32 *size)
{
    XDP_RSS_CONFIGURATION *out = (XDP_RSS_CONFIGURATION *)config;
    if (out != NULL && *size >= sizeof(XDP_RSS_CONFIGURATION)) {
        XdpInitializeRssConfiguration(out, *size);
    }
    return XdpRssGet(iface, out, size);
}

HRESULT bbr3_xdp_xskmap_create(HANDLE *map)
{
    return XdpMapCreate(map, XDP_MAP_TYPE_XSKMAP);
}

HRESULT bbr3_xdp_xskmap_insert(HANDLE map, UINT32 queue_id, HANDLE xsk)
{
    return XdpMapInsert(map, &queue_id, &xsk);
}

HRESULT bbr3_xdp_xskmap_delete(HANDLE map, UINT32 queue_id)
{
    return XdpMapDelete(map, &queue_id);
}

typedef struct BBR3_XDP_RULE_SPEC {
    UINT32 match_type;      // XDP_MATCH_TYPE value
    UINT32 action;          // XDP_RULE_ACTION value
    UINT32 target_type;     // XDP_REDIRECT_TARGET_TYPE value (for REDIRECT)
    UINT16 port;            // network-order port for TCP_DST / TCP_CONTROL_DST
    UINT8 next_header;      // IPPROTO_* for IP_NEXT_HEADER
    UINT8 _pad;
    UINT8 address[16];      // network order; IPv4 uses first four bytes
    UINT8 mask[16];         // network order mask for IPV4/IPV6_DST_MASK
    const UINT8 *port_set;  // XDP_PORT_SET_BUFFER_SIZE bytes for *_PORT_SET
    HANDLE target;          // XSK, XSKMAP, or eBPF program handle
} BBR3_XDP_RULE_SPEC;

#define BBR3_MAX_RULES 256

HRESULT bbr3_xdp_create_program(
    UINT32 if_index,
    UINT32 queue_id,
    UINT32 program_flags,
    const BBR3_XDP_RULE_SPEC *specs,
    UINT32 rule_count,
    HANDLE *program)
{
    XDP_RULE xdp_rules[BBR3_MAX_RULES];
    XDP_HOOK_ID hook;
    UINT32 i;

    if (rule_count == 0 || rule_count > BBR3_MAX_RULES || specs == NULL) {
        return E_INVALIDARG;
    }
    RtlZeroMemory(xdp_rules, sizeof(XDP_RULE) * rule_count);
    for (i = 0; i < rule_count; i++) {
        XDP_RULE *r = &xdp_rules[i];
        const BBR3_XDP_RULE_SPEC *s = &specs[i];
        r->Match = (XDP_MATCH_TYPE)s->match_type;
        r->Action = (XDP_RULE_ACTION)s->action;
        switch (r->Match) {
        case XDP_MATCH_ALL:
            break;
        case XDP_MATCH_IPV4_TCP_PORT_SET:
            if (s->port_set == NULL) {
                return E_INVALIDARG;
            }
            RtlCopyMemory(&r->Pattern.IpPortSet.Address.Ipv4, s->address, 4);
            r->Pattern.IpPortSet.PortSet.PortSet = s->port_set;
            break;
        case XDP_MATCH_IPV6_TCP_PORT_SET:
            if (s->port_set == NULL) {
                return E_INVALIDARG;
            }
            RtlCopyMemory(&r->Pattern.IpPortSet.Address.Ipv6, s->address, 16);
            r->Pattern.IpPortSet.PortSet.PortSet = s->port_set;
            break;
        case XDP_MATCH_IPV4_DST_MASK:
            RtlCopyMemory(&r->Pattern.IpMask.Mask.Ipv4, s->mask, 4);
            RtlCopyMemory(&r->Pattern.IpMask.Address.Ipv4, s->address, 4);
            break;
        case XDP_MATCH_IPV6_DST_MASK:
            RtlCopyMemory(&r->Pattern.IpMask.Mask.Ipv6, s->mask, 16);
            RtlCopyMemory(&r->Pattern.IpMask.Address.Ipv6, s->address, 16);
            break;
        case XDP_MATCH_TCP_DST:
        case XDP_MATCH_TCP_CONTROL_DST:
            r->Pattern.Port = s->port;
            break;
        case XDP_MATCH_IP_NEXT_HEADER:
            r->Pattern.NextHeader = s->next_header;
            break;
        default:
            return E_INVALIDARG;
        }
        if (r->Action == XDP_PROGRAM_ACTION_REDIRECT) {
            r->Redirect.TargetType = (XDP_REDIRECT_TARGET_TYPE)s->target_type;
            r->Redirect.Target = s->target;
        } else if (r->Action == XDP_PROGRAM_ACTION_EBPF) {
            r->Ebpf.Target = s->target;
        }
    }
    hook.Layer = XDP_HOOK_L2;
    hook.Direction = XDP_HOOK_RX;
    hook.SubLayer = XDP_HOOK_INSPECT;
    return XdpCreateProgram(
        if_index, &hook, queue_id, (XDP_CREATE_PROGRAM_FLAGS)program_flags,
        xdp_rules, rule_count, program);
}
