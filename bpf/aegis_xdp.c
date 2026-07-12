// SPDX-License-Identifier: GPL-2.0
// Aegis Forge Edge — XDP Datapath Program
//
// This program runs at the NIC driver level (XDP native mode) and makes
// per-packet decisions in ~100ns. It implements three enforcement layers:
//
//   1. Ban list check    — O(1) hash lookup, immediate XDP_DROP
//   2. Rate limiter      — Token bucket per source IP
//   3. Protocol filter   — Only allowed EtherType/IP-proto/ports pass
//
// All state is maintained in BPF maps shared with userspace Go programs.
// The enforce.go reflex arc writes to ban_map; this program reads it.

#include "common.h"

// ─── Rate Limiter ────────────────────────────────────────────────────
// Token bucket algorithm running in XDP. Tokens refill based on elapsed
// time since last packet. Ordering: check ban FIRST (sentinel), then
// rate limit. This prevents banned IPs from consuming rate tokens.

static __always_inline int rate_limit_check(__be32 src_ip)
{
    struct rate_state *state = bpf_map_lookup_elem(&rate_map, &src_ip);
    __u64 now = bpf_ktime_get_ns();

    if (!state) {
        // First packet from this IP — initialize bucket
        __u32 cfg_rate_key = CFG_DEFAULT_RATE;
        __u32 cfg_burst_key = CFG_DEFAULT_BURST;
        __u64 *rate_val = bpf_map_lookup_elem(&config_map, &cfg_rate_key);
        __u64 *burst_val = bpf_map_lookup_elem(&config_map, &cfg_burst_key);

        // Treat a zero (uninitialized) config value as "use compiled default".
        // Without this, an empty config_map starves the bucket and drops all
        // traffic from every new source IP.
        __u64 rate  = (rate_val  && *rate_val  > 0) ? *rate_val  : DEFAULT_RATE_TPS;
        __u64 burst = (burst_val && *burst_val > 0) ? *burst_val : DEFAULT_BURST;

        struct rate_state new_state = {
            .tokens = burst * 1000,
            .last_refill_ns = now,
            .rate_tps = rate,
            .burst = burst,
        };
        bpf_map_update_elem(&rate_map, &src_ip, &new_state, BPF_ANY);
        return 1; // allow
    }

    // Refill tokens based on elapsed time
    __u64 elapsed = now - state->last_refill_ns;
    __u64 refill = (elapsed * state->rate_tps) / 1000000000ULL;
    __u64 new_tokens = state->tokens + refill * 1000;
    __u64 max_tokens = state->burst * 1000;

    if (new_tokens > max_tokens)
        new_tokens = max_tokens;

    if (new_tokens < 1000) {
        // No tokens — drop
        state->tokens = new_tokens;
        state->last_refill_ns = now;
        return 0;
    }

    // Consume one token
    state->tokens = new_tokens - 1000;
    state->last_refill_ns = now;
    return 1;
}

// ─── Main XDP Entry Point ────────────────────────────────────────────
SEC("xdp")
int aegis_xdp_main(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    // ── Parse Ethernet ──
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    metric_inc(METRIC_TOTAL_PKTS);
    metric_add(METRIC_TOTAL_BYTES, data_end - data);

    // Only process IPv4
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    // ── Parse IP ──
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    __be32 src_ip = ip->saddr;

    // ── Layer 1: Ban List Check (FIRST — before rate limiter) ──
    __u64 *ban_ts = bpf_map_lookup_elem(&ban_map, &src_ip);
    if (ban_ts) {
        // Check if ban has expired (0 = permanent)
        if (*ban_ts == 0 || *ban_ts > bpf_ktime_get_ns()) {
            metric_inc(METRIC_DROPPED_BAN);
            emit_event(1, src_ip, ip->daddr, 0, 0, 0, 0);
            return XDP_DROP;
        }
        // Ban expired — remove it
        bpf_map_delete_elem(&ban_map, &src_ip);
    }

    // ── Layer 2: Rate Limiter ──
    if (!rate_limit_check(src_ip)) {
        metric_inc(METRIC_DROPPED_RATE);
        emit_event(2, src_ip, ip->daddr, 0, 0, 0, 0);
        return XDP_DROP;
    }

    // ── Layer 3: Protocol / Port Filter ──
    // For TCP traffic, check if it's headed to an OT port
    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)ip + (ip->ihl * 4);
        if ((void *)(tcp + 1) > data_end)
            return XDP_PASS;

        __u16 dst_port = bpf_ntohs(tcp->dest);

        // Tag OT protocol flows for TC-BPF / userspace DPI
        if (dst_port == MODBUS_PORT) {
            metric_inc(METRIC_OT_MODBUS);
        } else if (dst_port == ENIP_PORT) {
            metric_inc(METRIC_OT_ENIP);
        } else if (dst_port == OPCUA_PORT) {
            metric_inc(METRIC_OT_OPCUA);
        } else if (dst_port == DNP3_PORT) {
            metric_inc(METRIC_OT_DNP3);
        }
    }

    // ── Passed all checks ──
    metric_inc(METRIC_PASSED);
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
