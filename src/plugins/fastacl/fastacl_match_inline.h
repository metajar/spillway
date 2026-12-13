/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 FastNetMon (fastnetmon.com)
 * Modified for Spillway: added arbitrary byte/bit offset matching, negation,
 * named IP set lookups, TTL/IP-ID/VLAN matchers, and bounded payload substring scan.
 */

#ifndef __included_fastacl_match_inline_h__
#define __included_fastacl_match_inline_h__

#include <vnet/ip/icmp46_packet.h>
#include <vnet/tcp/tcp_packet.h>
#include <fastacl/fastacl_types.h>
#include <fastacl/fastacl_ipset.h>

static_always_inline u32
fastacl_ip4_mask (u8 plen)
{
  ASSERT (plen <= 32);
  return ip4_main.fib_masks[plen];
}

static_always_inline int
fastacl_apply_neg (u32 negate_flags, u32 flag, int matched)
{
  return (negate_flags & flag) ? !matched : matched;
}

static_always_inline int
fastacl_ip4_prefix_match (u32 flags, u32 negate_flags, u32 want_flag, const ip4_address_t *pkt,
			  const ip4_address_t *rule, u8 plen)
{
  if (!(flags & want_flag))
    return 1;
  ASSERT (plen <= 32);
  int m = ip4_destination_matches_route (&ip4_main, pkt, rule, plen);
  return fastacl_apply_neg (negate_flags, want_flag, m);
}

static_always_inline int
fastacl_ip6_prefix_match (u32 flags, u32 negate_flags, u32 want_flag, const ip6_address_t *pkt,
			  const ip6_address_t *rule, u8 plen)
{
  if (!(flags & want_flag))
    return 1;
  ASSERT (plen <= 128);
  int m = ip6_unaligned_destination_matches_route (&ip6_main, (ip6_address_t *) pkt,
						   (ip6_address_t *) rule, plen);
  return fastacl_apply_neg (negate_flags, want_flag, m);
}

static_always_inline void
fastacl_ip6_apply_mask (const ip6_address_t *addr, u8 plen, u64 *hi, u64 *lo)
{
  ASSERT (plen <= 128);
  const ip6_address_t *m = &ip6_main.fib_masks[plen];

  *hi = clib_mem_unaligned (&addr->as_u64[0], u64) & m->as_u64[0];
  *lo = clib_mem_unaligned (&addr->as_u64[1], u64) & m->as_u64[1];
}

static_always_inline u64
fastacl_offset_len_mask (u8 bit_len)
{
  return (bit_len >= 64) ? ~0ull : ((1ull << bit_len) - 1ull);
}

static_always_inline int
fastacl_locate_payload (const u8 *l4, u16 l4_bytes, u8 pkt_proto, const u8 **ptr_out, u16 *len_out)
{
  if (!l4 || l4_bytes == 0)
    return 0;

  if (pkt_proto == IP_PROTOCOL_UDP)
    {
      if (l4_bytes <= FASTACL_L4_UDP_HDR_BYTES)
	return 0;
      *ptr_out = l4 + FASTACL_L4_UDP_HDR_BYTES;
      *len_out = l4_bytes - FASTACL_L4_UDP_HDR_BYTES;
      return 1;
    }
  if (pkt_proto == IP_PROTOCOL_TCP)
    {
      if (l4_bytes < FASTACL_L4_TCP_MIN_BYTES)
	return 0;
      u16 tcp_hdr_bytes = (u16) ((((const tcp_header_t *) l4)->data_offset_and_reserved >> 4) * 4);
      if (tcp_hdr_bytes < FASTACL_L4_TCP_MIN_BYTES || tcp_hdr_bytes >= l4_bytes)
	return 0;
      *ptr_out = l4 + tcp_hdr_bytes;
      *len_out = l4_bytes - tcp_hdr_bytes;
      return 1;
    }
  if (pkt_proto == IP_PROTOCOL_ICMP || pkt_proto == IP_PROTOCOL_ICMP6)
    {
      if (l4_bytes <= FASTACL_L4_ICMP_HDR_BYTES)
	return 0;
      *ptr_out = l4 + FASTACL_L4_ICMP_HDR_BYTES;
      *len_out = l4_bytes - FASTACL_L4_ICMP_HDR_BYTES;
      return 1;
    }

  *ptr_out = l4;
  *len_out = l4_bytes;
  return 1;
}

static_always_inline int
fastacl_match_offset_term (const fastacl_offset_term_t *term, const u8 *l3, u16 l3_avail,
			   const u8 *l4, u16 l4_bytes, u8 pkt_proto)
{
  const u8 *base_ptr = 0;
  u16 base_avail = 0;

  switch (term->base)
    {
    case FASTACL_OFFSET_BASE_L3:
      base_ptr = l3;
      base_avail = l3_avail;
      break;
    case FASTACL_OFFSET_BASE_L4:
      base_ptr = l4;
      base_avail = l4_bytes;
      break;
    case FASTACL_OFFSET_BASE_PAYLOAD:
      if (!fastacl_locate_payload (l4, l4_bytes, pkt_proto, &base_ptr, &base_avail))
	return 0;
      break;
    default:
      return 0;
    }

  if (!base_ptr || term->bit_len == 0 || term->bit_len > FASTACL_OFFSET_MAX_BITS ||
      term->bit_offset > 7)
    return 0;

  u32 total_bits = (u32) term->bit_offset + (u32) term->bit_len;
  u32 bytes_needed = (total_bits + 7) >> 3;

  if ((u32) term->byte_offset + bytes_needed > (u32) base_avail)
    return 0;

  const u8 *p = base_ptr + term->byte_offset;
  u64 extracted = 0;

  if (PREDICT_TRUE (term->bit_offset == 0))
    {
      u32 nbytes = (term->bit_len + 7) >> 3;
      for (u32 j = 0; j < nbytes; j++)
	extracted = (extracted << 8) | p[j];
      u32 trailing = (nbytes << 3) - term->bit_len;
      if (trailing)
	extracted >>= trailing;
    }
  else
    {
      u32 shift_l = term->bit_offset;
      u32 shift_r = 8 - shift_l;
      u32 full_bytes = term->bit_len >> 3;
      u32 rem_bits = term->bit_len & 7;

      for (u32 j = 0; j < full_bytes; j++)
	{
	  u8 b = (u8) ((p[j] << shift_l) | (p[j + 1] >> shift_r));
	  extracted = (extracted << 8) | b;
	}
      if (rem_bits)
	{
	  u8 b = (u8) (p[full_bytes] << shift_l);
	  if (shift_l + rem_bits > 8)
	    b |= (u8) (p[full_bytes + 1] >> shift_r);
	  extracted = (extracted << rem_bits) | (b >> (8 - rem_bits));
	}
    }

  u64 len_mask = fastacl_offset_len_mask (term->bit_len);
  u64 eff_mask = (term->mask ? term->mask : len_mask) & len_mask;

  return (extracted & eff_mask) == (term->value & eff_mask);
}

static_always_inline int
fastacl_match_substr (const fastacl_match_t *m, const u8 *l4, u16 l4_bytes, u8 pkt_proto)
{
  const u8 *payload = 0;
  u16 payload_len = 0;

  if (m->substr_len == 0 || m->substr_len > FASTACL_SUBSTR_MAX_LEN)
    return 0;
  if (!fastacl_locate_payload (l4, l4_bytes, pkt_proto, &payload, &payload_len))
    return 0;

  u16 max_depth = m->substr_max_depth ? m->substr_max_depth : FASTACL_SUBSTR_DEF_DEPTH;
  if (payload_len > max_depth)
    payload_len = max_depth;
  if (payload_len < m->substr_len)
    return 0;

  u16 last_start = payload_len - m->substr_len;
  u8 first = m->substr[0];

  for (u16 i = 0; i <= last_start; i++)
    {
      if (payload[i] == first &&
	  (m->substr_len == 1 || clib_memcmp (payload + i, m->substr, m->substr_len) == 0))
	return 1;
    }
  return 0;
}

static_always_inline int
fastacl_match_fields (const fastacl_main_t *fsm, const fastacl_match_t *m,
		      const fastacl_parsed_t *p)
{
  u32 flags = m->flags;
  u32 neg = m->negate_flags;
  u8 pkt_proto = p->pkt_proto;
  u8 *l4 = p->l4;
  u16 l4_bytes = p->l4_bytes;

  if (flags & FASTACL_MATCH_PROTO)
    {
      if (!fastacl_apply_neg (neg, FASTACL_MATCH_PROTO, pkt_proto == m->proto))
	return 0;
    }

  if (flags & (FASTACL_MATCH_DST_PORT | FASTACL_MATCH_SRC_PORT | FASTACL_MATCH_EITHER_PORT))
    {
      int has_ports = ((pkt_proto == IP_PROTOCOL_TCP || pkt_proto == IP_PROTOCOL_UDP) &&
		       l4_bytes >= FASTACL_L4_PORTS_BYTES);
      if (flags & FASTACL_MATCH_DST_PORT)
	{
	  int ok =
	    has_ports && p->l4_dst_port >= m->dst_port_min && p->l4_dst_port <= m->dst_port_max;
	  if (!fastacl_apply_neg (neg, FASTACL_MATCH_DST_PORT, ok))
	    return 0;
	}
      if (flags & FASTACL_MATCH_SRC_PORT)
	{
	  int ok =
	    has_ports && p->l4_src_port >= m->src_port_min && p->l4_src_port <= m->src_port_max;
	  if (!fastacl_apply_neg (neg, FASTACL_MATCH_SRC_PORT, ok))
	    return 0;
	}
      if (flags & FASTACL_MATCH_EITHER_PORT)
	{
	  int src_in = has_ports && p->l4_src_port >= m->either_port_min &&
		       p->l4_src_port <= m->either_port_max;
	  int dst_in = has_ports && p->l4_dst_port >= m->either_port_min &&
		       p->l4_dst_port <= m->either_port_max;
	  if (!fastacl_apply_neg (neg, FASTACL_MATCH_EITHER_PORT, src_in || dst_in))
	    return 0;
	}
    }

  if (flags & (FASTACL_MATCH_ICMP_TYPE | FASTACL_MATCH_ICMP_CODE))
    {
      int is_icmp = (pkt_proto == IP_PROTOCOL_ICMP || pkt_proto == IP_PROTOCOL_ICMP6) && l4 != 0;
      const icmp46_header_t *icmp = (const icmp46_header_t *) l4;
      if (flags & FASTACL_MATCH_ICMP_TYPE)
	{
	  int ok = is_icmp && l4_bytes >= FASTACL_L4_ICMP_TYPE_BYTES && icmp->type == m->icmp_type;
	  if (!fastacl_apply_neg (neg, FASTACL_MATCH_ICMP_TYPE, ok))
	    return 0;
	}
      if (flags & FASTACL_MATCH_ICMP_CODE)
	{
	  int ok = is_icmp && l4_bytes >= FASTACL_L4_ICMP_CODE_BYTES && icmp->code == m->icmp_code;
	  if (!fastacl_apply_neg (neg, FASTACL_MATCH_ICMP_CODE, ok))
	    return 0;
	}
    }

  if (flags & FASTACL_MATCH_TCP_FLAGS)
    {
      int ok = (pkt_proto == IP_PROTOCOL_TCP && l4 && l4_bytes >= FASTACL_L4_TCP_FLAGS_BYTES &&
		((((const tcp_header_t *) l4)->flags & m->tcp_flags_mask) == m->tcp_flags_value));
      if (!fastacl_apply_neg (neg, FASTACL_MATCH_TCP_FLAGS, ok))
	return 0;
    }

  if (flags & FASTACL_MATCH_PKT_LEN)
    {
      int ok = (p->ip_len >= m->pkt_len_min && p->ip_len <= m->pkt_len_max);
      if (!fastacl_apply_neg (neg, FASTACL_MATCH_PKT_LEN, ok))
	return 0;
    }

  if (flags & FASTACL_MATCH_DSCP)
    {
      if (!fastacl_apply_neg (neg, FASTACL_MATCH_DSCP, p->pkt_dscp == m->dscp))
	return 0;
    }

  if (flags & FASTACL_MATCH_FRAGMENT)
    {
      u8 fmask = m->fragment_mask ? m->fragment_mask : m->fragment_flags;
      int ok = ((p->pkt_frag_flags & fmask) == m->fragment_flags);
      if (!fastacl_apply_neg (neg, FASTACL_MATCH_FRAGMENT, ok))
	return 0;
    }

  if (PREDICT_FALSE (flags & FASTACL_MATCH_TTL))
    {
      int ok = (p->pkt_ttl >= m->ttl_min && p->pkt_ttl <= m->ttl_max);
      if (!fastacl_apply_neg (neg, FASTACL_MATCH_TTL, ok))
	return 0;
    }

  if (PREDICT_FALSE (flags & FASTACL_MATCH_IP_ID))
    {
      int ok = (!p->is_ip6 && p->pkt_ip_id >= m->ip_id_min && p->pkt_ip_id <= m->ip_id_max);
      if (!fastacl_apply_neg (neg, FASTACL_MATCH_IP_ID, ok))
	return 0;
    }

  if (PREDICT_FALSE (flags & FASTACL_MATCH_VLAN))
    {
      int ok = (p->has_vlan && p->pkt_vlan_id == m->vlan_id);
      if (!fastacl_apply_neg (neg, FASTACL_MATCH_VLAN, ok))
	return 0;
    }

  if (PREDICT_FALSE (flags & FASTACL_MATCH_DST_IPSET))
    {
      int ok = p->is_ip6 ? fastacl_ipset_match_ip6 (fsm, m->dst_ipset_id,
						    &((const ip6_header_t *) p->ip0)->dst_address) :
			   fastacl_ipset_match_ip4 (fsm, m->dst_ipset_id, &p->ip0->dst_address);
      if (!fastacl_apply_neg (neg, FASTACL_MATCH_DST_IPSET, ok))
	return 0;
    }

  if (PREDICT_FALSE (flags & FASTACL_MATCH_SRC_IPSET))
    {
      int ok = p->is_ip6 ? fastacl_ipset_match_ip6 (fsm, m->src_ipset_id,
						    &((const ip6_header_t *) p->ip0)->src_address) :
			   fastacl_ipset_match_ip4 (fsm, m->src_ipset_id, &p->ip0->src_address);
      if (!fastacl_apply_neg (neg, FASTACL_MATCH_SRC_IPSET, ok))
	return 0;
    }

  if (PREDICT_FALSE (flags & FASTACL_MATCH_OFFSET))
    {
      u8 n = clib_min (m->n_offset_terms, (u8) FASTACL_MAX_OFFSET_TERMS);
      int all_ok = 1;
      for (u8 i = 0; i < n; i++)
	{
	  if (!fastacl_match_offset_term (&m->offset_terms[i], (const u8 *) p->ip0, p->pkt_len, l4,
					  l4_bytes, pkt_proto))
	    {
	      all_ok = 0;
	      break;
	    }
	}
      if (!fastacl_apply_neg (neg, FASTACL_MATCH_OFFSET, all_ok))
	return 0;
    }

  if (PREDICT_FALSE (flags & FASTACL_MATCH_SUBSTR))
    {
      int ok = fastacl_match_substr (m, l4, l4_bytes, pkt_proto);
      if (!fastacl_apply_neg (neg, FASTACL_MATCH_SUBSTR, ok))
	return 0;
    }

  return 1;
}

#endif
