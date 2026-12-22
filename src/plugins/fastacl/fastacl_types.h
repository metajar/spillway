/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 FastNetMon (fastnetmon.com)
 * Modified for Spillway: added actions (police, redirect, shadow), rule TTL,
 * named IP sets, negation, TTL/IP-ID/VLAN/substring matchers, and active scrub types.
 */

#ifndef __included_fastacl_types_h__
#define __included_fastacl_types_h__

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ethernet/ethernet.h>
#include <linux/psample.h>

typedef struct fastacl_main_t_ fastacl_main_t;

#define foreach_fastacl_match_flag                                                                 \
  _ (0, DST_PREFIX, "dst-prefix")                                                                  \
  _ (1, SRC_PREFIX, "src-prefix")                                                                  \
  _ (2, PROTO, "proto")                                                                            \
  _ (3, DST_PORT, "dst-port")                                                                      \
  _ (4, SRC_PORT, "src-port")                                                                      \
  _ (5, EITHER_PORT, "either-port")                                                                \
  _ (6, ICMP_TYPE, "icmp-type")                                                                    \
  _ (7, ICMP_CODE, "icmp-code")                                                                    \
  _ (8, TCP_FLAGS, "tcp-flags")                                                                    \
  _ (9, PKT_LEN, "pkt-len")                                                                        \
  _ (10, DSCP, "dscp")                                                                             \
  _ (11, FRAGMENT, "fragment")                                                                     \
  _ (12, OFFSET, "offset")                                                                         \
  _ (13, DST_IPSET, "dst-set")                                                                     \
  _ (14, SRC_IPSET, "src-set")                                                                     \
  _ (15, IS_IP6, "is-ip6")                                                                         \
  _ (16, TTL, "ttl")                                                                               \
  _ (17, IP_ID, "ip-id")                                                                           \
  _ (18, VLAN, "vlan")                                                                             \
  _ (19, SUBSTR, "substr")

typedef enum
{
#define _(bit, name, str) FASTACL_MATCH_##name = (1u << (bit)),
  foreach_fastacl_match_flag
#undef _
} fastacl_match_flag_t;

#define FASTACL_FRAG_DF	 (1 << 0)
#define FASTACL_FRAG_ISF (1 << 1)
#define FASTACL_FRAG_FF	 (1 << 2)
#define FASTACL_FRAG_LF	 (1 << 3)

#define FASTACL_L4_PORTS_BYTES	   4
#define FASTACL_L4_ICMP_TYPE_BYTES 1
#define FASTACL_L4_ICMP_CODE_BYTES 2
#define FASTACL_L4_TCP_FLAGS_BYTES 14
#define FASTACL_L4_UDP_HDR_BYTES   8
#define FASTACL_L4_ICMP_HDR_BYTES  8
#define FASTACL_L4_TCP_MIN_BYTES   20

#define FASTACL_MAX_OFFSET_TERMS 4
#define FASTACL_OFFSET_MAX_BITS	 64
#define FASTACL_SUBSTR_MAX_LEN	 32
#define FASTACL_SUBSTR_DEF_DEPTH 256
#define FASTACL_SUBSTR_MAX_DEPTH 2048
#define FASTACL_MAX_IPSETS	 256
#define FASTACL_IPSET_NAME_LEN	 64
#define FASTACL_IPSET_NONE	 (~0u)

typedef enum
{
  FASTACL_OFFSET_BASE_L3 = 0,
  FASTACL_OFFSET_BASE_L4 = 1,
  FASTACL_OFFSET_BASE_PAYLOAD = 2,
} fastacl_offset_base_t;

typedef struct
{
  u8 base;
  u8 bit_offset;
  u8 bit_len;
  u8 _pad;
  u16 byte_offset;
  u64 value;
  u64 mask;
} fastacl_offset_term_t;

typedef struct
{
  u32 flags;
  u32 negate_flags;

  ip46_address_t dst_addr;
  ip46_address_t src_addr;
  u8 dst_prefix_len;
  u8 src_prefix_len;

  u8 proto;

  u16 dst_port_min;
  u16 dst_port_max;
  u16 src_port_min;
  u16 src_port_max;

  u16 either_port_min;
  u16 either_port_max;

  u8 icmp_type;
  u8 icmp_code;

  u8 tcp_flags_value;
  u8 tcp_flags_mask;

  u16 pkt_len_min;
  u16 pkt_len_max;

  u8 dscp;

  u8 fragment_flags;
  u8 fragment_mask;

  u8 n_offset_terms;
  fastacl_offset_term_t offset_terms[FASTACL_MAX_OFFSET_TERMS];

  u32 dst_ipset_id;
  u32 src_ipset_id;

  u8 ttl_min;
  u8 ttl_max;
  u16 ip_id_min;
  u16 ip_id_max;
  u16 vlan_id;

  u8 substr_len;
  u16 substr_max_depth;
  u8 substr[FASTACL_SUBSTR_MAX_LEN];
} fastacl_match_t;

#define foreach_fastacl_match_scalar_field                                                         \
  _ (u32, negate_flags)                                                                            \
  _ (u8, proto)                                                                                    \
  _ (u16, dst_port_min)                                                                            \
  _ (u16, dst_port_max)                                                                            \
  _ (u16, src_port_min)                                                                            \
  _ (u16, src_port_max)                                                                            \
  _ (u16, either_port_min)                                                                         \
  _ (u16, either_port_max)                                                                         \
  _ (u8, icmp_type)                                                                                \
  _ (u8, icmp_code)                                                                                \
  _ (u8, tcp_flags_value)                                                                          \
  _ (u8, tcp_flags_mask)                                                                           \
  _ (u16, pkt_len_min)                                                                             \
  _ (u16, pkt_len_max)                                                                             \
  _ (u8, dscp)                                                                                     \
  _ (u8, fragment_flags)                                                                           \
  _ (u8, fragment_mask)                                                                            \
  _ (u32, dst_ipset_id)                                                                            \
  _ (u32, src_ipset_id)                                                                            \
  _ (u8, ttl_min)                                                                                  \
  _ (u8, ttl_max)                                                                                  \
  _ (u16, ip_id_min)                                                                               \
  _ (u16, ip_id_max)                                                                               \
  _ (u16, vlan_id)                                                                                 \
  _ (u8, substr_len)                                                                               \
  _ (u16, substr_max_depth)

static_always_inline u8
fastacl_max_prefix_len (int is_ip6)
{
  return is_ip6 ? 128 : 32;
}

struct nl_sock;

#define FASTACL_NL_MAX_MCAST_GROUP 32

#define FASTACL_PSAMPLE_FAMILY "psample"
#define FASTACL_PSAMPLE_GROUP  "packets"

typedef struct
{
  struct nl_sock *sk;
  u16 family_id;
  u32 group_id;
  u32 seq;
} fastacl_psample_worker_t;

typedef struct
{
  u16 family_id;
  u32 group_id;
} fastacl_psample_main_t;

typedef enum
{
  FASTACL_ACTION_TYPE_DROP = 0,
  FASTACL_ACTION_TYPE_POLICE = 1,
  FASTACL_ACTION_TYPE_REDIRECT = 2,
  FASTACL_ACTION_TYPE_PERMIT = 3,
} fastacl_action_type_t;

typedef struct
{
  u8 type;
  u8 shadow;
  u8 set_dscp_valid;
  u8 set_dscp;
  u32 sample_ratio;
  u32 sample_group;
  u64 rate_pps;
  u64 rate_bps;
  u32 burst_packets;
  u32 burst_bytes;
  u32 per_src_pps;
  u32 per_src_burst;
  u32 redirect_sw_if_index;
  u32 ttl_sec;
} fastacl_action_t;

#define foreach_fastacl_action_field                                                               \
  _ (type)                                                                                         \
  _ (shadow)                                                                                       \
  _ (set_dscp_valid)                                                                               \
  _ (set_dscp)                                                                                     \
  _ (sample_ratio)                                                                                 \
  _ (sample_group)                                                                                 \
  _ (rate_pps)                                                                                     \
  _ (rate_bps)                                                                                     \
  _ (burst_packets)                                                                                \
  _ (burst_bytes)                                                                                  \
  _ (per_src_pps)                                                                                  \
  _ (per_src_burst)                                                                                \
  _ (redirect_sw_if_index)                                                                         \
  _ (ttl_sec)

typedef struct
{
  f64 time;
  u64 packets;
  u64 bytes;
  f64 pps;
  f64 l3_bps;
  f64 l1_bps;
} fastacl_rate_snapshot_t;

typedef struct fastacl_rule_t_
{
  u32 index;
  u32 order;
  fastacl_match_t match;
  fastacl_action_t action;
  f64 created_at;
  f64 expires_at;
  u64 packet_count;
  u64 byte_count;
  fastacl_rate_snapshot_t rate_snap;
  u32 tuple_index[2];
} fastacl_rule_t;

#define FASTACL_TSS_BUCKETS_DEFAULT (64 * 1024)
#define FASTACL_TSS_BUCKETS_MIN	    1024

#define FASTACL_L1_OVERHEAD_BYTES 38

typedef struct
{
  f64 last_time;
  f64 pkt_tokens;
  f64 byte_tokens;
  u8 initialized;
} fastacl_policer_state_t;

#define FASTACL_SRC_RL_BITS  16
#define FASTACL_SRC_RL_SLOTS (1u << FASTACL_SRC_RL_BITS)
#define FASTACL_SRC_RL_MASK  (FASTACL_SRC_RL_SLOTS - 1u)

typedef struct
{
  u64 key_hash;
  f64 last_time;
  f64 tokens;
} fastacl_src_rl_slot_t;

#define FASTACL_VERIFIED_BITS  16
#define FASTACL_VERIFIED_SLOTS (1u << FASTACL_VERIFIED_BITS)
#define FASTACL_VERIFIED_MASK  (FASTACL_VERIFIED_SLOTS - 1u)

typedef struct
{
  u64 key_hash;
  f64 expires_at;
} fastacl_verified_slot_t;

typedef struct
{
  u64 key_hash;
  f64 first_seen;
} fastacl_knock_slot_t;

#define foreach_fastacl_per_worker_rule_vec                                                        \
  _ (rule_sample_count)                                                                            \
  _ (rule_sample_missed)                                                                           \
  _ (rule_sample_credit)                                                                           \
  _ (rule_policer)

typedef struct
{
  u64 total_processed;
  u64 total_dropped;
  u64 total_bytes_processed;
  u64 total_bytes_dropped;
  u64 total_policed;
  u64 total_per_src_rl;
  u64 total_shadow;
  u64 total_redirected;
  u64 syn_challenges_sent;
  u64 syn_cookies_passed;
  u64 syn_cookies_failed;
  u64 dns_tc_sent;
  u64 udp_knock_dropped;
  u64 udp_knock_verified;
  u64 *rule_sample_count;
  u64 *rule_sample_missed;
  u32 *rule_sample_credit;
  fastacl_policer_state_t *rule_policer;
  fastacl_src_rl_slot_t *src_rl_table;
  fastacl_verified_slot_t *verified_table;
  fastacl_knock_slot_t *knock_table;
  fastacl_psample_worker_t psample;
} fastacl_per_worker_t;

typedef struct
{
  u8 syn_cookie_enabled;
  u8 dns_tc_enabled;
  u8 udp_knock_enabled;
  u8 tunnel_decap_enabled;
  u32 verified_ttl_sec;
  u32 syn_dst_ipset_id;
  u32 dns_dst_ipset_id;
  u32 udp_knock_dst_ipset_id;
  u32 udp_knock_window_ms;
} fastacl_scrub_cfg_t;

typedef struct
{
  u64 total_processed;
  u64 total_dropped;
  u64 total_bytes_processed;
  u64 total_bytes_dropped;
  fastacl_rate_snapshot_t processed_rate;
  fastacl_rate_snapshot_t dropped_rate;
} fastacl_aggregate_counters_t;

typedef struct
{
  u32 rule_index;
  u32 rule_order;
  u8 action_type;
  u8 shadow;
  u32 next_index;
  u64 pkt_count;
} fastacl_trace_t;

typedef struct
{
  ip4_header_t *ip0;
  u8 *l4;
  u16 l4_bytes;
  u16 l3_avail;
  u16 *outer_csum; /* outer UDP/GRE checksum covering a decapped ip0, or NULL */
  u8 pkt_proto;
  u8 is_ip6;
  u8 unparseable;
  u8 decapped;	/* ip0 is the inner header of a tunnelled packet */
  u8 l4_hidden; /* IPv6 headers go on past the part of the chain that was parsed */
  u8 pkt_ttl;
  u16 pkt_ip_id;
  u16 pkt_vlan_id;
  u8 has_vlan;
  u16 l4_src_port;
  u16 l4_dst_port;
  u16 pkt_len;
  u16 ip_len;
  u8 pkt_dscp;
  u8 pkt_frag_flags;
} fastacl_parsed_t;

#define foreach_fastacl_error                                                                      \
  _ (MATCHED, "packets matched a rule")                                                            \
  _ (DROPPED, "packets dropped")                                                                   \
  _ (PASSED, "packets passed (no match)")                                                          \
  _ (UNPARSEABLE, "packets passed (IP version not 4 or 6)")                                        \
  _ (SAMPLED, "packets sampled to psample")                                                        \
  _ (SAMPLE_FAIL, "sample sends that failed (netlink backpressure)")                               \
  _ (POLICED, "packets dropped by rate policer")                                                   \
  _ (PER_SRC_RL, "packets dropped by per-source rate limiter")                                     \
  _ (SHADOW, "packets matched shadow (dry-run) rule")                                              \
  _ (REDIRECTED, "packets redirected or DSCP-remarked")                                            \
  _ (SCRUB_CHALLENGED, "packets answered with active scrub challenge")                             \
  _ (SCRUB_DROPPED, "packets dropped by active scrub challenge")                                   \
  _ (SCRUB_TUNNELLED, "scrub challenge skipped (tunnelled)")                                       \
  _ (L4_HIDDEN, "packets dropped (IPv6 header chain too long)")

typedef enum
{
#define _(sym, str) FASTACL_ERROR_##sym,
  foreach_fastacl_error
#undef _
    FASTACL_N_ERROR,
} fastacl_error_t;

#define FASTACL_RATE_MIN_INTERVAL 0.5

#endif
