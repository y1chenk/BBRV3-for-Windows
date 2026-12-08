/* SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright 2025-2026 Zk2u
 *
 * The generated include contains the vendored source without kernel headers,
 * diagnostics and module registration. No congestion-control code is changed.
 */
#include "compat.h"
#include "algorithm.inc"

static void snapshot(struct sock *sk, u32 undo_result)
{
    struct bbr3 *b = inet_csk_ca(sk);
    u64 values[] = {
        sk->tcp.snd_cwnd, sk->sk_pacing_rate, b->mode, b->cycle_idx,
        b->pacing_gain, b->cwnd_gain, b->min_rtt_us, b->full_bw,
        b->full_bw_cnt, b->full_bw_reached, b->full_bw_now,
        b->bw_hi[0], b->bw_hi[1], b->bw_lo, b->inflight_hi, b->inflight_lo,
        b->bw_latest, b->inflight_latest, b->next_rtt_delivered,
        b->loss_round_delivered, b->ack_phase, b->undo_state, b->prior_cwnd,
        b->undo_bw_lo, b->undo_inflight_lo, b->undo_inflight_hi,
        b->try_fast_path, b->round_start, b->probe_rtt_done_stamp,
        b->probe_rtt_round_done, b->drain_rounds,
        b->probe_rtt_min_us, b->probe_rtt_min_stamp, b->min_rtt_stamp,
        b->loss_in_round, b->loss_round_start, b->loss_events_in_round,
        b->loss_yet_in_recovery, b->bw_probe_samples, b->rounds_since_probe,
        b->probe_wait_us, b->bw_probe_up_cnt, b->bw_probe_up_acks,
        b->bw_probe_up_rounds, b->prev_probe_too_high, b->stopped_risky_probe,
        b->extra_acked[0], b->extra_acked[1], b->ack_epoch_acked,
        b->ack_epoch_mstamp, b->extra_acked_win_idx, b->extra_acked_win_rtts,
        b->idle_restart, b->has_seen_rtt, b->prev_ca_state,
        sk->tcp.app_limited, sk->tcp.fast_ack_mode, sk->tcp.snd_ssthresh,
        undo_result
    };
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i)
        printf("%s%" PRIu64, i ? " " : "", values[i]);
    putchar('\n');
}

int main(void)
{
    const char *randomize = getenv("BBR_ORACLE_RANDOM");
    oracle_randomize = randomize && strcmp(randomize, "1") == 0;
    struct sock sk = {0};
    sk.ca = calloc(1, sizeof(struct bbr3));
    if (!sk.ca) return 2;
    u64 v[35];
    while (scanf("%" SCNu64, &v[0]) == 1) {
        for (size_t i = 1; i < 35; ++i)
            if (scanf("%" SCNu64, &v[i]) != 1) return 3;
        struct tcp_sock *tp = tcp_sk(&sk);
        tp->tcp_mstamp = tp->delivered_mstamp = v[1];
        tp->tcp_clock_cache = v[1] * 1000;
        tp->delivered = v[2]; tp->in_flight = v[3];
        if (v[4]) tp->snd_cwnd = v[4];
        tp->mss_cache = v[5]; sk.sk_max_pacing_rate = v[6];
        tp->is_cwnd_limited = v[7];
        tp->srtt_us = v[8] == UINT32_MAX ? 0 : (v[8] ? v[8] * 8 : 1);
        tp->min_rtt = v[9]; sk.inet.icsk_ca_state = v[10];
        tp->app_limited = v[11]; tp->snd_cwnd_clamp = v[12];
        tp->prior_cwnd = v[13]; sk.net.ipv4.sysctl_tcp_min_tso_segs = v[14];
        sk.sk_pacing_shift = 10; tp->tcp_wstamp_ns = v[15] * 1000;
        tcp_jiffies32 = v[16]; oracle_hz = v[17];
        struct rate_sample rs = {
            .delivered = v[18] == UINT64_MAX ? -1 : (s64)v[18],
            .interval_us = v[19] ? (s64)v[19] : -1,
            .prior_delivered = v[20],
            .rtt_us = v[21] == UINT32_MAX ? -1 : (s64)v[21],
            .acked_sacked = v[22], .losses = v[23],
            .prior_in_flight = v[24], .tx_in_flight = v[25], .lost = v[26],
            .is_app_limited = v[27], .is_ack_delayed = v[28],
            .is_acking_tlp_retrans_seq = v[29]
        };
        u32 undo_result = 0;
        switch (v[0]) {
        case 0: bbr3_init(&sk); break;
        case 1: bbr3_main(&sk, 0, 0, &rs); break;
        case 2: {
            struct sk_buff skb = {.pcount = v[30]};
            skb.cb.tx.delivered_mstamp = v[30] ? 1 : 0;
            skb.cb.tx.in_flight = v[31];
            tp->lost = v[32]; skb.cb.tx.lost = 0;
            skb.cb.tx.is_app_limited = v[33];
            bbr3_skb_marked_lost(&sk, &skb); break;
        }
        case 3: bbr3_set_state(&sk, v[10]); break;
        case 4: undo_result = bbr3_undo_cwnd(&sk); break;
        case 5: bbr3_cwnd_event_tx_start(&sk); break;
        case 6:
            tp->tlp_orig_data_app_limited = v[34];
            bbr3_cwnd_event(&sk, CA_EVENT_TLP_RECOVERY); break;
        case 7: ((struct bbr3 *)sk.ca)->try_fast_path = 0; break;
        default: return 4;
        }
        snapshot(&sk, undo_result);
    }
    free(sk.ca);
    return 0;
}
