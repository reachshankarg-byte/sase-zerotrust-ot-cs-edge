// SPDX-License-Identifier: GPL-2.0
// Aegis Forge Edge — TC-BPF OT Protocol Classifier
//
// Attached to the OT-facing interface (tc ingress). Classifies flows by
// OT protocol type and updates the ot_flow_map for userspace inspection.
// This runs after XDP (which handles ban/rate/drop) — TC-BPF only sees
// packets that XDP passed through.

#include "common.h"

SEC("tc")
int aegis_tc_classify(struct __sk_buff *skb)
{
    void *data     = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;

    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return TC_ACT_OK;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return TC_ACT_OK;

    if (ip->protocol != IPPROTO_TCP)
        return TC_ACT_OK;

    struct tcphdr *tcp = (void *)ip + (ip->ihl * 4);
    if ((void *)(tcp + 1) > data_end)
        return TC_ACT_OK;

    __u16 dst_port = bpf_ntohs(tcp->dest);
    __u16 src_port = bpf_ntohs(tcp->source);
    __u8 ot_proto = 0;

    // Classify by destination port
    switch (dst_port) {
    case MODBUS_PORT:
        ot_proto = 1;
        break;
    case ENIP_PORT:
        ot_proto = 2;
        break;
    case OPCUA_PORT:
        ot_proto = 3;
        break;
    case DNP3_PORT:
        ot_proto = 4;
        break;
    default:
        // Also check source port (responses from OT devices)
        switch (src_port) {
        case MODBUS_PORT:  ot_proto = 1; break;
        case ENIP_PORT:    ot_proto = 2; break;
        case OPCUA_PORT:   ot_proto = 3; break;
        case DNP3_PORT:    ot_proto = 4; break;
        default:           return TC_ACT_OK;
        }
    }

    // Build flow key and update stats
    struct ot_flow_key key = {
        .src_ip   = ip->saddr,
        .dst_ip   = ip->daddr,
        .src_port = tcp->source,
        .dst_port = tcp->dest,
        .protocol = IPPROTO_TCP,
        .ot_proto = ot_proto,
    };

    struct ot_flow_stats *stats = bpf_map_lookup_elem(&ot_flow_map, &key);
    __u64 now = bpf_ktime_get_ns();

    if (stats) {
        __sync_fetch_and_add(&stats->packets, 1);
        __sync_fetch_and_add(&stats->bytes, skb->len);
        stats->last_seen_ns = now;
    } else {
        struct ot_flow_stats new_stats = {
            .packets       = 1,
            .bytes         = skb->len,
            .first_seen_ns = now,
            .last_seen_ns  = now,
            .inspected     = 0,
            .verdict       = 0,  // pending
        };
        bpf_map_update_elem(&ot_flow_map, &key, &new_stats, BPF_NOEXIST);
    }

    return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
