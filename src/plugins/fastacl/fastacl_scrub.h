/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Spillway contributors
 * Active DDoS scrubbing: token-bucket policing, per-source rate limiting,
 * DSCP remarking, stateless TCP SYN cookies, DNS TC=1 challenge, and UDP knock verification.
 */

#ifndef __included_fastacl_scrub_h__
#define __included_fastacl_scrub_h__

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/udp/udp_packet.h>
#include <fastacl/fastacl_types.h>

typedef enum
{
  FASTACL_SCRUB_PASS = 0,    /* continue normal rule classification */
  FASTACL_SCRUB_DROP = 1,    /* drop packet (e.g. knock first-pkt or bad SYN/ACK) */
  FASTACL_SCRUB_RESPOND = 2, /* buffer rewritten in-place as challenge reply -> tx out RX if */
} fastacl_scrub_verdict_t;

void fastacl_scrub_init (fastacl_main_t *fsm);
void fastacl_scrub_worker_init (fastacl_per_worker_t *pw);
void fastacl_scrub_worker_clear (fastacl_per_worker_t *pw);
int fastacl_scrub_config_set (const fastacl_scrub_cfg_t *cfg);

int fastacl_policer_check (fastacl_main_t *fsm, fastacl_per_worker_t *pw, u32 rule_index,
			   const fastacl_action_t *action, u32 pkt_bytes, f64 now);

int fastacl_per_src_rl_check (fastacl_per_worker_t *pw, u32 rule_index,
			      const fastacl_action_t *action, const ip4_header_t *ip0, int is_ip6,
			      f64 now);

void fastacl_rewrite_dscp (ip4_header_t *ip0, int is_ip6, u8 dscp, u16 l3_avail, u16 *outer_csum);

fastacl_scrub_verdict_t fastacl_scrub_active_check (fastacl_main_t *fsm, fastacl_per_worker_t *pw,
						    vlib_buffer_t *b0, const fastacl_parsed_t *p,
						    int is_l2, f64 now, u32 *n_tunnelled);

#endif
