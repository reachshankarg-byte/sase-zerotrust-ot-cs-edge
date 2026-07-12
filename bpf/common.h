// SPDX-License-Identifier: GPL-2.0
// Aegis Forge Edge — Shared BPF Map Definitions
// These maps are the kernel-userspace interface. Go programs read/write
// these maps to implement the OPA → kernel enforcement reflex arc.

#ifndef __AEGIS_COMMON_H
#define __AEGIS_COMMON_H

#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// ─── Constants ───────────────────────────────────────────────────────
#define MAX_BANNED_IPS    65536
#define MAX_RATE_ENTRIES  65536
#define MAX_OT_FLOWS     16384
#define MODBUS_PORT       502
#define ENIP_PORT         44818
#define OPCUA_PORT        4840
#define DNP3_PORT         20000

// Rate limiter: tokens per second (configurable via userspace)
#define DEFAULT_RATE_TPS  10000
#define DEFAULT_BURST     20000

// ─── Map: Ban List ───────────────────────────────────────────────────
// Key: __be32 (IPv4 address in network byte order)
// Value: __u64 (ban timestamp in nanoseconds, 0 = permanent)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_BANNED_IPS);
    __type(key, __be32);
    __type(value, __u64);
} ban_map SEC(".maps");

// ─── Map: Rate Limiter ───────────────────────────────────────────────
struct rate_state {
    __u64 tokens;          // Current token count (fixed-point: x1000)
    __u64 last_refill_ns;  // Last refill timestamp
    __u64 rate_tps;        // Tokens per second for this entry
    __u64 burst;           // Max burst size
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_RATE_ENTRIES);
    __type(key, __be32);
    __type(value, struct rate_state);
} rate_map SEC(".maps");

// ─── Map: OT Flow Classification ────────────────────────────────────
// Flows tagged by TC-BPF for userspace DPI inspection
struct ot_flow_key {
    __be32 src_ip;
    __be32 dst_ip;
    __be16 src_port;
    __be16 dst_port;
    __u8   protocol;       // IPPROTO_TCP / IPPROTO_UDP
    __u8   ot_proto;       // 1=Modbus, 2=EtherNet/IP, 3=OPC UA, 4=DNP3
    __u16  pad;
};

struct ot_flow_stats {
    __u64 packets;
    __u64 bytes;
    __u64 first_seen_ns;
    __u64 last_seen_ns;
    __u8  inspected;       // 1 = userspace has inspected this flow
    __u8  verdict;         // 0=pending, 1=allow, 2=deny, 3=rate_limit
    __u16 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_OT_FLOWS);
    __type(key, struct ot_flow_key);
    __type(value, struct ot_flow_stats);
} ot_flow_map SEC(".maps");

// ─── Map: Metrics Counters ───────────────────────────────────────────
enum metric_key {
    METRIC_TOTAL_PKTS = 0,
    METRIC_TOTAL_BYTES,
    METRIC_DROPPED_BAN,
    METRIC_DROPPED_RATE,
    METRIC_DROPPED_PROTO,
    METRIC_PASSED,
    METRIC_OT_MODBUS,
    METRIC_OT_ENIP,
    METRIC_OT_OPCUA,
    METRIC_OT_DNP3,
    METRIC_MAX,
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, METRIC_MAX);
    __type(key, __u32);
    __type(value, __u64);
} metrics_map SEC(".maps");

// ─── Map: Config ─────────────────────────────────────────────────────
// Userspace-writable config values
enum config_key {
    CFG_DEFAULT_RATE = 0,
    CFG_DEFAULT_BURST,
    CFG_ENFORCE_MODE,      // 0=monitor, 1=enforce
    CFG_MAX,
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, CFG_MAX);
    __type(key, __u32);
    __type(value, __u64);
} config_map SEC(".maps");

// ─── Map: Event Ring Buffer ──────────────────────────────────────────
// Enforcement events streamed to userspace
struct aegis_event {
    __u64 timestamp_ns;
    __be32 src_ip;
    __be32 dst_ip;
    __be16 src_port;
    __be16 dst_port;
    __u8   action;         // 0=pass, 1=drop_ban, 2=drop_rate, 3=drop_proto
    __u8   ot_proto;
    __u16  detail;         // e.g., Modbus function code
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);  // 1MB ring buffer
} events SEC(".maps");

// ─── Helpers ─────────────────────────────────────────────────────────
static __always_inline void metric_inc(__u32 key)
{
    __u64 *val = bpf_map_lookup_elem(&metrics_map, &key);
    if (val)
        __sync_fetch_and_add(val, 1);
}

static __always_inline void metric_add(__u32 key, __u64 amount)
{
    __u64 *val = bpf_map_lookup_elem(&metrics_map, &key);
    if (val)
        __sync_fetch_and_add(val, amount);
}

static __always_inline void emit_event(__u8 action, __be32 sip, __be32 dip,
                                        __be16 sport, __be16 dport,
                                        __u8 ot_proto, __u16 detail)
{
    struct aegis_event *evt;
    evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return;
    evt->timestamp_ns = bpf_ktime_get_ns();
    evt->src_ip = sip;
    evt->dst_ip = dip;
    evt->src_port = sport;
    evt->dst_port = dport;
    evt->action = action;
    evt->ot_proto = ot_proto;
    evt->detail = detail;
    bpf_ringbuf_submit(evt, 0);
}

#endif // __AEGIS_COMMON_H
