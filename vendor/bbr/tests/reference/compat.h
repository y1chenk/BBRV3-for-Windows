/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright 2025-2026 Zk2u
 *
 * Test-only transport environment for Google's unmodified TCP BBRv3.
 * HZ and jiffies are trace inputs; all other timestamps are microseconds.
 */
#ifndef BBR_ORACLE_COMPAT_H
#define BBR_ORACLE_COMPAT_H
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;
typedef int64_t s64;
#define __bpf_kfunc
#define USEC_PER_SEC 1000000U
#define USEC_PER_MSEC 1000U
#define MSEC_PER_SEC 1000U
#define NSEC_PER_USEC 1000U
#define GSO_LEGACY_MAX_SIZE 65536U
#define BITS_PER_TYPE(t) (sizeof(t) * 8)
#define TCP_INFINITE_SSTHRESH 0x7fffffffU
#define SK_PACING_NONE 0
#define SK_PACING_NEEDED 1
#define HZ oracle_hz
static u32 oracle_hz = 1000000;
static u32 tcp_jiffies32;
#define msecs_to_jiffies(ms) ((u32)(((u64)(ms) * HZ + 999) / 1000))
#define min(a,b) ({ __auto_type _a = (a); __auto_type _b = (b); _a < _b ? _a : _b; })
#define max(a,b) ({ __auto_type _a = (a); __auto_type _b = (b); _a > _b ? _a : _b; })
#define min_t(t,a,b) min((t)(a),(t)(b))
#define max_t(t,a,b) max((t)(a),(t)(b))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x) = (v))
#define unlikely(x) (x)
#define likely(x) (x)
#define before(a,b) ((s32)((u32)(a) - (u32)(b)) < 0)
#define after(a,b) before(b,a)
#define do_div(n,d) ((n) /= (d))
#define div_u64(n,d) ((u64)(n) / (d))
#define DIV_ROUND_UP_ULL(n,d) (((u64)(n) + (d) - 1) / (d))
#define WARN_ONCE(c,...) ((bool)(c))
#define WARN_ON_ONCE(c) ((bool)(c))
#define cmpxchg(p,old,new_value) (*(p) == (old) ? (*(p) = (new_value)) : *(p))
enum { TCP_CA_Open, TCP_CA_Disorder, TCP_CA_CWR, TCP_CA_Recovery, TCP_CA_Loss };
enum tcp_ca_event { CA_EVENT_TLP_RECOVERY };
struct rate_sample {
    s64 delivered, interval_us, rtt_us;
    u32 prior_delivered, acked_sacked, losses, prior_in_flight, tx_in_flight, lost;
    bool is_app_limited, is_ack_delayed, is_acking_tlp_retrans_seq;
};
struct tcp_skb_cb {
    struct { u64 delivered_mstamp; u32 in_flight, lost; bool is_app_limited; } tx;
    u32 sacked, seq, end_seq;
};
struct sk_buff { struct tcp_skb_cb cb; u32 pcount; };
#define TCP_SKB_CB(skb) (&((struct sk_buff *)(skb))->cb)
struct tcp_sock {
    u32 snd_cwnd, snd_cwnd_clamp, prior_cwnd, snd_ssthresh, mss_cache, srtt_us;
    u32 delivered, app_limited, lost, packets_out, lost_out, in_flight, min_rtt;
    u64 tcp_mstamp, delivered_mstamp, tcp_clock_cache, tcp_wstamp_ns;
    bool is_cwnd_limited, tlp_orig_data_app_limited, is_sack_reneg;
    int fast_ack_mode;
};
struct inet_connection_sock { u8 icsk_ca_state; };
struct net { struct { u32 sysctl_tcp_min_tso_segs; } ipv4; };
struct sock {
    struct tcp_sock tcp;
    struct inet_connection_sock inet;
    struct net net;
    u64 sk_pacing_rate, sk_max_pacing_rate;
    u32 sk_pacing_shift, sk_pacing_status;
    /* malloc provides alignment suitable for the private congestion state. */
    void *ca;
};
#define tcp_sk(sk) (&(sk)->tcp)
#define inet_csk(sk) (&(sk)->inet)
#define inet_csk_ca(sk) ((sk)->ca)
#define sock_net(sk) (&(sk)->net)
static u32 tcp_snd_cwnd(const struct tcp_sock *tp) { return tp->snd_cwnd; }
static void tcp_snd_cwnd_set(struct tcp_sock *tp, u32 cwnd) { tp->snd_cwnd = cwnd; }
static u32 tcp_packets_in_flight(const struct tcp_sock *tp) { return tp->in_flight; }
static u32 tcp_min_rtt(const struct tcp_sock *tp) { return tp->min_rtt; }
static u32 tcp_stamp_us_delta(u64 a, u64 b) { return max_t(s64, a - b, 0); }
static u32 tcp_skb_pcount(const struct sk_buff *skb) { return skb->pcount; }
static bool tcp_skb_tx_in_flight_is_suspicious(u32 count, u32 sacked, u32 flight) {
    (void)sacked; return count > flight;
}
static bool oracle_randomize;
static u32 oracle_random_state;
static u32 get_random_u32_below(u32 bound) {
    if (!oracle_randomize) return 0;
    oracle_random_state = oracle_random_state * 1664525U + 1013904223U;
    return oracle_random_state % bound;
}
#endif
