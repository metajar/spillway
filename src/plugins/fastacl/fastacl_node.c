/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 FastNetMon (fastnetmon.com)
 * Modified for Spillway: VLAN/TTL/IP-ID parsing, GRE/IPIP/VXLAN tunnel peeling,
 * policing/per-src rate limit/DSCP remark/redirect/shadow actions, and active scrubbing.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vlib/buffer_node.h>
#include <vnet/ip/ip4.h>
#include <vnet/ip/ip6.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/udp/udp_packet.h>
#include <fastacl/fastacl.h>
#include <fastacl/fastacl_format.h>

#ifndef CLIB_MARCH_VARIANT
static u8 *
format_fastacl_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  fastacl_trace_t *t = va_arg (*args, fastacl_trace_t *);

  if (t->rule_index == ~0u)
    return format (s, "fastacl: no match, next %u", t->next_index);
  return format (s, "fastacl: rule %u (order %u) action %s%s next %u pkts %llu", t->rule_index,
		 t->rule_order, fastacl_action_type_name (t->action_type),
		 t->shadow ? " [shadow]" : "", t->next_index, t->pkt_count);
}
#endif

#ifndef CLIB_MARCH_VARIANT
static char *fastacl_error_strings[] = {
#define _(sym, str) str,
  foreach_fastacl_error
#undef _
};
#endif

static_always_inline u8
fastacl_compute_frag_flags (int mf, u16 frag_off)
{
  u8 flags = 0;
  if (frag_off)
    flags |= FASTACL_FRAG_ISF;
  if (mf && !frag_off)
    flags |= FASTACL_FRAG_FF;
  if (!mf && frag_off)
    flags |= FASTACL_FRAG_LF;
  return flags;
}

static_always_inline void
fastacl_sample_psample (fastacl_main_t *fsm, vlib_buffer_t *b0, u32 pkt_bytes, u32 rule_index,
			const fastacl_rule_t *rule, fastacl_per_worker_t *per_worker,
			u32 *n_sampled, u32 *n_sample_fail)
{
  u32 ratio = rule->action.sample_ratio;
  if (PREDICT_TRUE (ratio == 0) || !fsm->psample_enabled)
    return;
  if (PREDICT_FALSE (rule_index >= vec_len (per_worker->rule_sample_credit)))
    return;

  if (++per_worker->rule_sample_credit[rule_index] < ratio)
    return;
  per_worker->rule_sample_credit[rule_index] = 0;

  u8 *data = vlib_buffer_get_current (b0);
  u32 len = b0->current_length;
  u32 back = 0;

  if (b0->current_data >= (i16) sizeof (ethernet_header_t))
    {
      back = sizeof (ethernet_header_t);
      data -= back;
      len += back;
    }

  u32 iif = vnet_buffer (b0)->sw_if_index[VLIB_RX];
  u32 origsize = pkt_bytes + back;

  if (PREDICT_FALSE (fastacl_psample_send (&per_worker->psample, rule->action.sample_group, ratio,
					   iif, origsize, data, len) < 0))
    {
      per_worker->rule_sample_missed[rule_index]++;
      (*n_sample_fail)++;
      return;
    }
  per_worker->rule_sample_count[rule_index]++;
  (*n_sampled)++;
}

typedef enum
{
  FASTACL_APPLY_FORWARD = 0,
  FASTACL_APPLY_DROP = 1,
  FASTACL_APPLY_REDIRECT = 2,
} fastacl_apply_result_t;

static_always_inline fastacl_apply_result_t
fastacl_apply_rule (fastacl_main_t *fsm, u32 rule_index, u8 action_type, int is_traced,
		    vlib_main_t *vm, vlib_buffer_t *b0, int is_l2, f64 now, u32 pkt_bytes,
		    ip4_header_t *pkt_ip, int is_ip6, u16 l3_avail, u16 *outer_csum, u32 *n_matched,
		    u32 *n_dropped, u32 *n_shadow, u32 *n_redirected, u32 *trace_rule_index,
		    u32 *trace_rule_order, u8 *trace_action_type, u8 *trace_shadow,
		    u16 *drop_err_out, fastacl_per_worker_t *per_worker)
{
  if (PREDICT_TRUE (fsm->rule_stats_enabled) && PREDICT_TRUE (rule_index < fsm->rule_counter_len))
    vlib_increment_combined_counter (&fsm->rule_counters, vm->thread_index, rule_index, 1,
				     pkt_bytes);
  (*n_matched)++;
  *trace_rule_index = rule_index;
  *trace_action_type = action_type;
  *trace_shadow = 0;
  *drop_err_out = FASTACL_ERROR_DROPPED;

  fastacl_rule_t *rule = pool_elt_at_index (fsm->rules, rule_index);
  *trace_rule_order = rule->order;

  if (PREDICT_FALSE (rule->action.shadow))
    {
      *trace_shadow = 1;
      (*n_shadow)++;
      per_worker->total_shadow++;
      return FASTACL_APPLY_FORWARD;
    }

  switch (action_type)
    {
    case FASTACL_ACTION_TYPE_DROP:
      (*n_dropped)++;
      return FASTACL_APPLY_DROP;

    case FASTACL_ACTION_TYPE_POLICE:
      if (!fastacl_policer_check (fsm, per_worker, rule_index, &rule->action, pkt_bytes, now))
	{
	  (*n_dropped)++;
	  per_worker->total_policed++;
	  *drop_err_out = FASTACL_ERROR_POLICED;
	  return FASTACL_APPLY_DROP;
	}
      if (rule->action.per_src_pps &&
	  !fastacl_per_src_rl_check (per_worker, rule_index, &rule->action, pkt_ip, is_ip6, now))
	{
	  (*n_dropped)++;
	  per_worker->total_per_src_rl++;
	  *drop_err_out = FASTACL_ERROR_PER_SRC_RL;
	  return FASTACL_APPLY_DROP;
	}
      if (rule->action.set_dscp_valid)
	fastacl_rewrite_dscp (pkt_ip, is_ip6, rule->action.set_dscp, l3_avail, outer_csum);
      return FASTACL_APPLY_FORWARD;

    case FASTACL_ACTION_TYPE_REDIRECT:
      if (rule->action.set_dscp_valid)
	fastacl_rewrite_dscp (pkt_ip, is_ip6, rule->action.set_dscp, l3_avail, outer_csum);
      (*n_redirected)++;
      per_worker->total_redirected++;
      if (rule->action.redirect_sw_if_index != ~0u)
	{
	  if (!is_l2)
	    {
	      i16 rewind = (i16) sizeof (ethernet_header_t);
	      if ((b0->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID) &&
		  b0->current_data > vnet_buffer (b0)->l2_hdr_offset)
		rewind = (i16) (b0->current_data - vnet_buffer (b0)->l2_hdr_offset);
	      if (b0->current_data >= rewind)
		vlib_buffer_advance (b0, -rewind);
	    }
	  vnet_buffer (b0)->sw_if_index[VLIB_TX] = rule->action.redirect_sw_if_index;
	  return FASTACL_APPLY_REDIRECT;
	}
      return FASTACL_APPLY_FORWARD;

    case FASTACL_ACTION_TYPE_PERMIT:
      if (PREDICT_FALSE (rule->action.per_src_pps != 0) &&
	  !fastacl_per_src_rl_check (per_worker, rule_index, &rule->action, pkt_ip, is_ip6, now))
	{
	  (*n_dropped)++;
	  per_worker->total_per_src_rl++;
	  *drop_err_out = FASTACL_ERROR_PER_SRC_RL;
	  return FASTACL_APPLY_DROP;
	}
      if (PREDICT_FALSE (rule->action.set_dscp_valid))
	fastacl_rewrite_dscp (pkt_ip, is_ip6, rule->action.set_dscp, l3_avail, outer_csum);
      return FASTACL_APPLY_FORWARD;

    default:
      return FASTACL_APPLY_FORWARD;
    }
}

static_always_inline void
fastacl_record_trace (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b0,
		      fastacl_main_t *fsm, u32 rule_index, u32 rule_order, u8 action_type,
		      u8 shadow, u32 next_index)
{
  fastacl_trace_t *t = vlib_add_trace (vm, node, b0, sizeof (*t));
  t->rule_index = rule_index;
  t->rule_order = rule_order;
  t->action_type = action_type;
  t->shadow = shadow;
  t->next_index = next_index;
  t->pkt_count = (rule_index != ~0u) ? pool_elt_at_index (fsm->rules, rule_index)->packet_count : 0;
}

static_always_inline void
fastacl_parse_ip4 (fastacl_parsed_t *p, ip4_header_t *ip4, u16 avail, u32 chain_avail)
{
  u16 frag_off = ip4_get_fragment_offset (ip4);
  int mf = !!ip4_get_fragment_more (ip4);
  int df =
    !!(ip4->flags_and_fragment_offset & clib_host_to_net_u16 (IP4_HEADER_FLAG_DONT_FRAGMENT));
  u16 claimed = clib_net_to_host_u16 (ip4->length);
  u16 ip_bytes = ip4_header_bytes (ip4);

  p->is_ip6 = 0;
  p->pkt_proto = ip4->protocol;
  p->pkt_ttl = ip4->ttl;
  p->pkt_ip_id = clib_net_to_host_u16 (ip4->fragment_id);
  p->pkt_len = clib_min (claimed, avail);
  p->ip_len = (u16) clib_min ((u32) claimed, chain_avail);
  p->pkt_dscp = ip4_header_get_dscp (ip4);
  p->pkt_frag_flags = fastacl_compute_frag_flags (mf, frag_off);
  if (df)
    p->pkt_frag_flags |= FASTACL_FRAG_DF;

  p->l4 = (frag_off == 0 && ip_bytes >= sizeof (ip4_header_t) && ip_bytes < p->pkt_len) ?
	    (u8 *) ip4 + ip_bytes :
	    NULL;
}

/* The walk ended at the header at offset. Does the packet go on behind it? The walk
 * stops after IP6_EXT_HDR_MAX headers or IP6_EXT_HDR_MAX_DEPTH bytes. A first fragment
 * has to hold the whole chain and the transport header (RFC 7112). */
static_always_inline u8
fastacl_ip6_l4_hidden (const fastacl_parsed_t *p, ip6_header_t *ip6, u8 proto, u32 offset)
{
  u8 *eh = (u8 *) ip6 + offset;
  int first_fragment = !!(p->pkt_frag_flags & FASTACL_FRAG_FF);

  if (!ip6_ext_hdr (proto) && proto != IP_PROTOCOL_IPV6_FRAGMENTATION &&
      proto != IP_PROTOCOL_IPSEC_AH)
    return first_fragment && offset + ip6_ext_header_len_s (proto, eh) > p->ip_len;
  if (offset + sizeof (ip6_ext_header_t) > p->pkt_len)
    return p->ip_len > p->pkt_len;
  return ((ip6_ext_header_t *) eh)->next_hdr != IP_PROTOCOL_IP6_NONXT &&
	 (first_fragment || offset + ip6_ext_header_len_s (proto, eh) < p->ip_len);
}

static_always_inline void
fastacl_parse_ip6 (fastacl_parsed_t *p, vlib_buffer_t *b, ip6_header_t *ip6, u16 avail,
		   u32 chain_avail)
{
  ip6_ext_hdr_chain_t chain;
  u32 claimed = (u32) clib_net_to_host_u16 (ip6->payload_length) + sizeof (ip6_header_t);

  p->is_ip6 = 1;
  p->pkt_ttl = ip6->hop_limit;
  p->pkt_ip_id = 0;
  p->pkt_dscp = ip6_dscp_network_order (ip6);
  p->pkt_len = clib_min (claimed, (u32) avail);
  p->ip_len = (u16) clib_min (clib_min (claimed, chain_avail), (u32) 0xffff);
  p->pkt_proto = ip6->protocol;
  p->pkt_frag_flags = 0;
  p->l4 = NULL;
  p->l4_hidden = 0;

  if (p->pkt_len <= sizeof (ip6_header_t))
    {
      /* Nothing follows the fixed header, unless this is a jumbogram: some receivers
       * then take the length from the frame. */
      p->l4_hidden = ip6->payload_length == 0 &&
		     ip6->protocol == IP_PROTOCOL_IP6_HOP_BY_HOP_OPTIONS &&
		     chain_avail > sizeof (ip6_header_t);
      return;
    }

  /* ip6_ext_header_walk is bounded by the buffer, not by pkt_len. For a decapped
   * packet the outer length can end first, so apply the same limits here. */
  if (sizeof (ip6_header_t) + ip6_ext_header_len_s (ip6->protocol, ip6 + 1) > p->pkt_len)
    {
      p->l4_hidden = fastacl_ip6_l4_hidden (p, ip6, ip6->protocol, sizeof (ip6_header_t));
      return;
    }

  int last = ip6_ext_header_walk (b, ip6, IP_PROTOCOL_IPV6_FRAGMENTATION, &chain);
  if (last < 0)
    {
      p->l4_hidden = fastacl_ip6_l4_hidden (p, ip6, ip6->protocol, sizeof (ip6_header_t));
      return;
    }
  while (chain.length > 1 && chain.eh[chain.length - 1].offset >= p->pkt_len)
    chain.length--;

  if (chain.eh[last].protocol == IP_PROTOCOL_IPV6_FRAGMENTATION &&
      (u32) chain.eh[last].offset + sizeof (ip6_frag_hdr_t) <= p->pkt_len)
    {
      ip6_frag_hdr_t *fh = (ip6_frag_hdr_t *) ((u8 *) ip6 + chain.eh[last].offset);
      u16 frag_off = ip6_frag_hdr_offset (fh);

      p->pkt_frag_flags = fastacl_compute_frag_flags (ip6_frag_hdr_more (fh), frag_off);

      if (frag_off != 0)
	{
	  p->pkt_proto = fh->next_hdr;
	  return;
	}
    }

  u32 l4_offset = chain.eh[chain.length - 1].offset;

  p->pkt_proto = chain.eh[chain.length - 1].protocol;
  p->l4_hidden = fastacl_ip6_l4_hidden (p, ip6, p->pkt_proto, l4_offset);
  if (l4_offset < p->pkt_len)
    p->l4 = (u8 *) ip6 + l4_offset;
}

static_always_inline void
fastacl_parse_l4_ports (fastacl_parsed_t *p)
{
  p->l4_bytes = p->l4 ? (u16) (p->pkt_len - (u16) ((u8 *) p->l4 - (u8 *) p->ip0)) : 0;
  p->l4_src_port = 0;
  p->l4_dst_port = 0;

  if ((p->pkt_proto == IP_PROTOCOL_TCP || p->pkt_proto == IP_PROTOCOL_UDP) &&
      p->l4_bytes >= FASTACL_L4_PORTS_BYTES)
    {
      udp_header_t *udp = (udp_header_t *) p->l4;
      p->l4_src_port = clib_net_to_host_u16 (udp->src_port);
      p->l4_dst_port = clib_net_to_host_u16 (udp->dst_port);
    }
}

static_always_inline void
fastacl_extract_vlan (vlib_buffer_t *b, fastacl_parsed_t *p, int is_l2, u16 l2_ofs)
{
  const u8 *l2_ptr = 0;
  u32 l2_len = 0;

  if (is_l2)
    {
      l2_ptr = vlib_buffer_get_current (b);
      l2_len = l2_ofs;
    }
  else if ((b->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID) &&
	   b->current_data > vnet_buffer (b)->l2_hdr_offset)
    {
      l2_ptr = b->data + vnet_buffer (b)->l2_hdr_offset;
      l2_len = (u32) (b->current_data - vnet_buffer (b)->l2_hdr_offset);
    }

  if (l2_ptr && l2_len >= sizeof (ethernet_header_t) + sizeof (ethernet_vlan_header_t))
    {
      const ethernet_header_t *eth = (const ethernet_header_t *) l2_ptr;
      u16 etype = clib_net_to_host_u16 (eth->type);
      if (etype == ETHERNET_TYPE_VLAN || etype == ETHERNET_TYPE_DOT1AD)
	{
	  const ethernet_vlan_header_t *vh = (const ethernet_vlan_header_t *) (eth + 1);
	  p->has_vlan = 1;
	  p->pkt_vlan_id = clib_net_to_host_u16 (vh->priority_cfi_and_id) & 0x0FFFu;
	}
    }
}

static_always_inline void
fastacl_peel_tunnel (vlib_main_t *vm, vlib_buffer_t *b, fastacl_parsed_t *p)
{
  if (!p->l4 || p->l4_bytes < sizeof (ip4_header_t))
    return;

  const u8 *inner = 0;
  u16 *outer_csum = 0;
  u16 inner_avail = 0;

  if (p->pkt_proto == IP_PROTOCOL_IP_IN_IP || p->pkt_proto == IP_PROTOCOL_IPV6)
    {
      inner = p->l4;
      inner_avail = p->l4_bytes;
    }
  else if (p->pkt_proto == IP_PROTOCOL_GRE)
    {
      if (p->l4_bytes < 4)
	return;
      u16 flags_ver = (u16) (((u16) p->l4[0] << 8) | p->l4[1]);
      if (flags_ver & 0x4000u)
	return; /* routing/SRE present: the header length is not static */
      u16 proto = (u16) (((u16) p->l4[2] << 8) | p->l4[3]);
      u16 hdr_len = 4;
      if (flags_ver & 0x8000u)
	hdr_len += 4;
      if (flags_ver & 0x2000u)
	hdr_len += 4;
      if (flags_ver & 0x1000u)
	hdr_len += 4;
      if ((proto == ETHERNET_TYPE_IP4 || proto == ETHERNET_TYPE_IP6) &&
	  p->l4_bytes >= hdr_len + sizeof (ip4_header_t))
	{
	  inner = p->l4 + hdr_len;
	  if (flags_ver & 0x8000u)
	    outer_csum = (u16 *) (p->l4 + 4);
	  inner_avail = (u16) (p->l4_bytes - hdr_len);
	}
    }
  else if (p->pkt_proto == IP_PROTOCOL_UDP && p->l4_dst_port == 4789)
    {
      /* UDP (8) + VXLAN (8) + inner Ethernet (14+) */
      u16 ofs = 8 + 8;
      if (p->l4_bytes < ofs + sizeof (ethernet_header_t) + sizeof (ip4_header_t))
	return;
      const ethernet_header_t *ieth = (const ethernet_header_t *) (p->l4 + ofs);
      u16 etype = clib_net_to_host_u16 (ieth->type);
      ofs += sizeof (ethernet_header_t);
      if ((etype == ETHERNET_TYPE_VLAN || etype == ETHERNET_TYPE_DOT1AD) &&
	  p->l4_bytes >= ofs + sizeof (ethernet_vlan_header_t) + sizeof (ip4_header_t))
	{
	  const ethernet_vlan_header_t *vh = (const ethernet_vlan_header_t *) (p->l4 + ofs);
	  if (!p->has_vlan)
	    {
	      p->has_vlan = 1;
	      p->pkt_vlan_id = clib_net_to_host_u16 (vh->priority_cfi_and_id) & 0x0FFFu;
	    }
	  etype = clib_net_to_host_u16 (vh->type);
	  ofs += sizeof (ethernet_vlan_header_t);
	}
      if ((etype == ETHERNET_TYPE_IP4 || etype == ETHERNET_TYPE_IP6) &&
	  p->l4_bytes >= ofs + sizeof (ip4_header_t))
	{
	  inner = p->l4 + ofs;
	  udp_header_t *udp = (udp_header_t *) p->l4;
	  if (udp->checksum) /* zero: the sender did not compute one */
	    outer_csum = &udp->checksum;
	  inner_avail = (u16) (p->l4_bytes - ofs);
	}
    }

  if (!inner)
    return;

  /* inner_avail is the readable first-segment part; the inner packet itself may
   * continue into chained buffers, as far as the outer packet does. */
  u32 inner_chain_avail = p->ip_len - (u32) (inner - (const u8 *) p->ip0);
  u8 ver = inner[0] >> 4;
  if (ver == 4 && inner_avail >= sizeof (ip4_header_t))
    {
      p->ip0 = (ip4_header_t *) inner;
      p->l3_avail = inner_avail;
      p->decapped = 1;
      p->outer_csum = outer_csum;
      fastacl_parse_ip4 (p, p->ip0, inner_avail, inner_chain_avail);
      fastacl_parse_l4_ports (p);
    }
  else if (ver == 6 && inner_avail >= sizeof (ip6_header_t))
    {
      p->ip0 = (ip4_header_t *) inner;
      p->l3_avail = inner_avail;
      p->decapped = 1;
      p->outer_csum = outer_csum;
      fastacl_parse_ip6 (p, b, (ip6_header_t *) inner, inner_avail, inner_chain_avail);
      fastacl_parse_l4_ports (p);
    }
}

static_always_inline void
fastacl_parse_packet (vlib_main_t *vm, fastacl_main_t *fsm, vlib_buffer_t *b, fastacl_parsed_t *p,
		      int is_l2, u16 l2_ofs)
{
  ip4_header_t *ip0 = (ip4_header_t *) ((u8 *) vlib_buffer_get_current (b) + l2_ofs);
  u16 avail = (b->current_length > l2_ofs) ? (u16) (b->current_length - l2_ofs) : 0;
  u32 chain_len = vlib_buffer_length_in_chain (vm, b);
  u32 chain_avail = (chain_len > l2_ofs) ? chain_len - l2_ofs : 0;

  clib_memset (p, 0, sizeof (*p));
  p->ip0 = ip0;
  p->l3_avail = avail;

  fastacl_extract_vlan (b, p, is_l2, l2_ofs);

  if (PREDICT_FALSE (avail < sizeof (ip4_header_t)))
    {
      p->unparseable = 1;
      return;
    }

  u8 version = (ip0->ip_version_and_header_length >> 4);

  if (PREDICT_TRUE (version == 4))
    fastacl_parse_ip4 (p, ip0, avail, chain_avail);
  else if (version == 6)
    {
      if (PREDICT_FALSE (avail < sizeof (ip6_header_t)))
	{
	  p->unparseable = 1;
	  return;
	}
      fastacl_parse_ip6 (p, b, (ip6_header_t *) ip0, avail, chain_avail);
    }
  else
    {
      p->unparseable = 1;
      return;
    }

  fastacl_parse_l4_ports (p);

  if (PREDICT_FALSE (fsm->scrub.tunnel_decap_enabled))
    fastacl_peel_tunnel (vm, b, p);
}

static_always_inline u32
fastacl_classify_one (fastacl_main_t *fsm, const fastacl_parsed_t *p, f64 now, u8 *action_out)
{
  if (PREDICT_FALSE (p->is_ip6))
    return fastacl_tss_lookup_ip6 (fsm, p, now, action_out);

  return fastacl_tss_lookup_ip4 (fsm, p, now, action_out);
}

static_always_inline uword
fastacl_node_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame, int is_l2)
{
  fastacl_main_t *fsm = &fastacl_main;
  fastacl_per_worker_t *per_worker = &fsm->per_worker[vm->thread_index];
  f64 now = vlib_time_now (vm);
  int active_scrub_on =
    fsm->scrub.syn_cookie_enabled || fsm->scrub.dns_tc_enabled || fsm->scrub.udp_knock_enabled;
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 n_matched = 0, n_dropped = 0, n_passed = 0, n_unparseable = 0;
  u32 n_sampled = 0, n_sample_fail = 0;
  u32 n_shadow = 0, n_redirected = 0;
  u32 n_scrub_challenged = 0, n_scrub_tunnelled = 0;
  u64 n_bytes_processed = 0, n_bytes_dropped = 0;

  vlib_get_buffers (vm, from, bufs, n_left);

  fastacl_parsed_t p_cur, p_next;
  if (n_left > 0)
    fastacl_parse_packet (vm, fsm, b[0], &p_cur, is_l2, is_l2 ? vnet_buffer (b[0])->l2.l2_len : 0);

  while (n_left > 0)
    {
      if (PREDICT_TRUE (n_left >= 5))
	{
	  vlib_prefetch_buffer_header (b[4], LOAD);
	  CLIB_PREFETCH (b[4]->data, 2 * CLIB_CACHE_LINE_BYTES, LOAD);
	}

      u16 next0;
      vnet_feature_next_u16 (&next0, b[0]);

      if (PREDICT_TRUE (n_left >= 2))
	{
	  fastacl_parse_packet (vm, fsm, b[1], &p_next, is_l2,
				is_l2 ? vnet_buffer (b[1])->l2.l2_len : 0);
	  if (PREDICT_TRUE (!p_next.unparseable))
	    {
	      if (PREDICT_FALSE (p_next.is_ip6))
		fastacl_tss_prefetch_ip6 (fsm, (ip6_header_t *) p_next.ip0, p_next.pkt_proto);
	      else
		fastacl_tss_prefetch_ip4 (fsm, p_next.ip0, p_next.pkt_proto, p_next.pkt_len);
	    }
	}

      u32 trace_ri = ~0u, trace_order = 0;
      u8 trace_action = 0, trace_shadow = 0;

      u32 b0_bytes = vlib_buffer_length_in_chain (vm, b[0]);
      int is_traced = (b[0]->flags & VLIB_BUFFER_IS_TRACED) != 0;

      if (PREDICT_FALSE (p_cur.unparseable))
	n_unparseable++;
      else if (PREDICT_FALSE (p_cur.l4_hidden))
	{
	  /* Ahead of the rules: a wide permit or police rule would pass a port that an
	   * earlier rule drops. */
	  next0 = FASTACL_NEXT_DROP;
	  b[0]->error = node->errors[FASTACL_ERROR_L4_HIDDEN];
	  n_dropped++;
	}
      else
	{
	  u8 action_type = 0;
	  u32 ri = fastacl_classify_one (fsm, &p_cur, now, &action_type);
	  if (ri != ~0u)
	    {
	      if (PREDICT_FALSE (fsm->n_sample_rules != 0))
		{
		  fastacl_rule_t *sr = pool_elt_at_index (fsm->rules, ri);
		  fastacl_sample_psample (fsm, b[0], b0_bytes, ri, sr, per_worker, &n_sampled,
					  &n_sample_fail);
		}
	      u16 drop_err = FASTACL_ERROR_DROPPED;
	      fastacl_apply_result_t res = fastacl_apply_rule (
		fsm, ri, action_type, is_traced, vm, b[0], is_l2, now, b0_bytes, p_cur.ip0,
		p_cur.is_ip6, p_cur.l3_avail, p_cur.outer_csum, &n_matched, &n_dropped, &n_shadow,
		&n_redirected, &trace_ri, &trace_order, &trace_action, &trace_shadow, &drop_err,
		per_worker);
	      if (res == FASTACL_APPLY_DROP)
		{
		  next0 = FASTACL_NEXT_DROP;
		  b[0]->error = node->errors[drop_err];
		}
	      else if (res == FASTACL_APPLY_REDIRECT)
		{
		  next0 = FASTACL_NEXT_INTERFACE_OUTPUT;
		}
	    }
	  else if (PREDICT_FALSE (active_scrub_on) &&
		   !clib_bitmap_get (fsm->scrub_disabled_interfaces,
				     vnet_buffer (b[0])->sw_if_index[VLIB_RX]))
	    {
	      fastacl_scrub_verdict_t sv = fastacl_scrub_active_check (
		fsm, per_worker, b[0], &p_cur, is_l2, now, &n_scrub_tunnelled);
	      if (sv == FASTACL_SCRUB_RESPOND)
		{
		  next0 = FASTACL_NEXT_INTERFACE_OUTPUT;
		  n_scrub_challenged++;
		}
	      else if (sv == FASTACL_SCRUB_DROP)
		{
		  next0 = FASTACL_NEXT_DROP;
		  b[0]->error = node->errors[FASTACL_ERROR_SCRUB_DROPPED];
		  n_dropped++;
		}
	      else
		n_passed++;
	    }
	  else
	    n_passed++;
	}

      if (PREDICT_FALSE (is_traced))
	fastacl_record_trace (vm, node, b[0], fsm, trace_ri, trace_order, trace_action,
			      trace_shadow, next0);

      n_bytes_processed += b0_bytes;
      if (next0 == FASTACL_NEXT_DROP)
	n_bytes_dropped += b0_bytes;

      next[0] = next0;

      p_cur = p_next;
      b += 1;
      next += 1;
      n_left -= 1;
    }

  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);

  per_worker->total_processed += frame->n_vectors;
  per_worker->total_dropped += n_dropped;
  per_worker->total_bytes_processed += n_bytes_processed;
  per_worker->total_bytes_dropped += n_bytes_dropped;

  vlib_node_increment_counter (vm, node->node_index, FASTACL_ERROR_MATCHED, n_matched);
  vlib_node_increment_counter (vm, node->node_index, FASTACL_ERROR_PASSED, n_passed);
  vlib_node_increment_counter (vm, node->node_index, FASTACL_ERROR_UNPARSEABLE, n_unparseable);
  vlib_node_increment_counter (vm, node->node_index, FASTACL_ERROR_SAMPLED, n_sampled);
  vlib_node_increment_counter (vm, node->node_index, FASTACL_ERROR_SAMPLE_FAIL, n_sample_fail);
  vlib_node_increment_counter (vm, node->node_index, FASTACL_ERROR_SHADOW, n_shadow);
  vlib_node_increment_counter (vm, node->node_index, FASTACL_ERROR_REDIRECTED, n_redirected);
  vlib_node_increment_counter (vm, node->node_index, FASTACL_ERROR_SCRUB_CHALLENGED,
			       n_scrub_challenged);
  vlib_node_increment_counter (vm, node->node_index, FASTACL_ERROR_SCRUB_TUNNELLED,
			       n_scrub_tunnelled);

  return frame->n_vectors;
}

VLIB_NODE_FN (fastacl_filter_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return fastacl_node_inline (vm, node, frame, 0);
}

VLIB_NODE_FN (fastacl_filter_l2_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return fastacl_node_inline (vm, node, frame, 1);
}

#ifndef CLIB_MARCH_VARIANT
VLIB_REGISTER_NODE (fastacl_filter_node) = {
  .name = "fastacl-filter",
  .vector_size = sizeof (u32),
  .format_trace = format_fastacl_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = FASTACL_N_ERROR,
  .error_strings = fastacl_error_strings,
  .n_next_nodes = FASTACL_N_NEXT,
  .next_nodes = {
    [FASTACL_NEXT_DROP] = "error-drop",
    [FASTACL_NEXT_INTERFACE_OUTPUT] = "interface-output",
  },
};

VLIB_REGISTER_NODE (fastacl_filter_l2_node) = {
  .name = "fastacl-filter-l2",
  .vector_size = sizeof (u32),
  .format_trace = format_fastacl_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = FASTACL_N_ERROR,
  .error_strings = fastacl_error_strings,
  .n_next_nodes = FASTACL_N_NEXT,
  .next_nodes = {
    [FASTACL_NEXT_DROP] = "error-drop",
    [FASTACL_NEXT_INTERFACE_OUTPUT] = "interface-output",
  },
};
#endif
