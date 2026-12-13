/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Spillway contributors
 * Active DDoS scrubbing: token-bucket policing, per-source rate limiting,
 * DSCP remarking, stateless TCP SYN cookies, DNS TC=1 challenge, and UDP knock verification.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/udp/udp_packet.h>
#include <fastacl/fastacl.h>
#include <fastacl/fastacl_ipset.h>
#include <fastacl/fastacl_scrub.h>

static_always_inline u64
fastacl_mix64 (u64 k)
{
  k ^= k >> 33;
  k *= 0xff51afd7ed558ccdULL;
  k ^= k >> 33;
  k *= 0xc4ceb9fe1a85ec53ULL;
  k ^= k >> 33;
  return k;
}

static_always_inline u64
fastacl_src_key_hash (const ip4_header_t *ip0, int is_ip6, u64 salt)
{
  if (!is_ip6)
    return fastacl_mix64 (((u64) ip0->src_address.as_u32 << 32) ^ salt);
  const ip6_header_t *ip6 = (const ip6_header_t *) ip0;
  /* Use /64 source prefix for IPv6 per-source tracking to prevent /64 rotation evasion */
  return fastacl_mix64 (ip6->src_address.as_u64[0] ^ (salt * 0x9e3779b97f4a7c15ULL));
}

void
fastacl_scrub_init (fastacl_main_t *fsm)
{
  clib_memset (&fsm->scrub, 0, sizeof (fsm->scrub));
  fsm->scrub.verified_ttl_sec = 300;
  fsm->scrub.syn_dst_ipset_id = FASTACL_IPSET_NONE;
  fsm->scrub.dns_dst_ipset_id = FASTACL_IPSET_NONE;
  fsm->scrub.udp_knock_dst_ipset_id = FASTACL_IPSET_NONE;
  fsm->scrub.udp_knock_window_ms = 5000;
  fsm->scrub.syn_cookie_secret = (u32) (clib_cpu_time_now () ^ 0x5a17c0deU);
  if (fsm->scrub.syn_cookie_secret == 0)
    fsm->scrub.syn_cookie_secret = 0x5a17c0deU;
}

void
fastacl_scrub_worker_init (fastacl_per_worker_t *pw)
{
  vec_validate (pw->src_rl_table, FASTACL_SRC_RL_SLOTS - 1);
  vec_validate (pw->verified_table, FASTACL_VERIFIED_SLOTS - 1);
  vec_validate (pw->knock_table, FASTACL_VERIFIED_SLOTS - 1);
}

void
fastacl_scrub_worker_clear (fastacl_per_worker_t *pw)
{
  if (pw->src_rl_table)
    vec_zero (pw->src_rl_table);
  if (pw->verified_table)
    vec_zero (pw->verified_table);
  if (pw->knock_table)
    vec_zero (pw->knock_table);
  pw->total_policed = 0;
  pw->total_per_src_rl = 0;
  pw->total_shadow = 0;
  pw->total_redirected = 0;
  pw->syn_challenges_sent = 0;
  pw->syn_cookies_passed = 0;
  pw->syn_cookies_failed = 0;
  pw->dns_tc_sent = 0;
  pw->udp_knock_dropped = 0;
  pw->udp_knock_verified = 0;
}

int
fastacl_scrub_config_set (const fastacl_scrub_cfg_t *cfg)
{
  fastacl_main_t *fsm = &fastacl_main;

  if (cfg->syn_dst_ipset_id != FASTACL_IPSET_NONE &&
      !fastacl_ipset_exists (cfg->syn_dst_ipset_id, 0))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  if (cfg->dns_dst_ipset_id != FASTACL_IPSET_NONE &&
      !fastacl_ipset_exists (cfg->dns_dst_ipset_id, 0))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  if (cfg->udp_knock_dst_ipset_id != FASTACL_IPSET_NONE &&
      !fastacl_ipset_exists (cfg->udp_knock_dst_ipset_id, 0))
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  u32 secret = fsm->scrub.syn_cookie_secret;
  fsm->scrub = *cfg;
  fsm->scrub.syn_cookie_secret = secret;
  if (fsm->scrub.verified_ttl_sec == 0)
    fsm->scrub.verified_ttl_sec = 300;
  if (fsm->scrub.udp_knock_window_ms == 0)
    fsm->scrub.udp_knock_window_ms = 5000;
  return 0;
}

int
fastacl_policer_check (fastacl_main_t *fsm, fastacl_per_worker_t *pw, u32 rule_index,
		       const fastacl_action_t *action, u32 pkt_bytes, f64 now)
{
  if (action->rate_pps == 0 && action->rate_bps == 0)
    return 1;
  if (PREDICT_FALSE (rule_index >= vec_len (pw->rule_policer)))
    return 1;

  u32 n_workers = clib_max (1u, vlib_num_workers ());
  fastacl_policer_state_t *st = &pw->rule_policer[rule_index];

  f64 pps_rate = (f64) action->rate_pps / (f64) n_workers;
  f64 bps_rate = ((f64) action->rate_bps / 8.0) / (f64) n_workers;
  f64 p_burst = action->burst_packets ? (f64) action->burst_packets : clib_max (1.0, pps_rate);
  f64 b_burst = action->burst_bytes ? (f64) action->burst_bytes : clib_max (1500.0, bps_rate);

  if (PREDICT_FALSE (!st->initialized))
    {
      st->last_time = now;
      st->pkt_tokens = p_burst;
      st->byte_tokens = b_burst;
      st->initialized = 1;
    }
  else
    {
      f64 dt = now - st->last_time;
      if (dt > 0.0)
	{
	  st->last_time = now;
	  if (action->rate_pps)
	    {
	      st->pkt_tokens += dt * pps_rate;
	      if (st->pkt_tokens > p_burst)
		st->pkt_tokens = p_burst;
	    }
	  if (action->rate_bps)
	    {
	      st->byte_tokens += dt * bps_rate;
	      if (st->byte_tokens > b_burst)
		st->byte_tokens = b_burst;
	    }
	}
    }

  if (action->rate_pps && st->pkt_tokens < 1.0)
    return 0;
  if (action->rate_bps && st->byte_tokens < (f64) pkt_bytes)
    return 0;

  if (action->rate_pps)
    st->pkt_tokens -= 1.0;
  if (action->rate_bps)
    st->byte_tokens -= (f64) pkt_bytes;
  return 1;
}

int
fastacl_per_src_rl_check (fastacl_per_worker_t *pw, u32 rule_index, const fastacl_action_t *action,
			  const ip4_header_t *ip0, int is_ip6, f64 now)
{
  if (action->per_src_pps == 0 || !pw->src_rl_table)
    return 1;

  u64 kh = fastacl_src_key_hash (ip0, is_ip6, ((u64) rule_index + 1) * 0x517cc1b727220a95ULL);
  if (kh == 0)
    kh = 1;
  fastacl_src_rl_slot_t *slot = &pw->src_rl_table[kh & FASTACL_SRC_RL_MASK];
  f64 rate = (f64) action->per_src_pps;
  f64 burst = action->per_src_burst ? (f64) action->per_src_burst : clib_max (1.0, rate);

  if (slot->key_hash != kh)
    {
      slot->key_hash = kh;
      slot->last_time = now;
      slot->tokens = burst - 1.0;
      return 1;
    }

  f64 dt = now - slot->last_time;
  if (dt > 0.0)
    {
      slot->last_time = now;
      slot->tokens += dt * rate;
      if (slot->tokens > burst)
	slot->tokens = burst;
    }

  if (slot->tokens < 1.0)
    return 0;

  slot->tokens -= 1.0;
  return 1;
}

void
fastacl_rewrite_dscp (ip4_header_t *ip0, int is_ip6, u8 dscp)
{
  u8 clean_dscp = dscp & 0x3f;
  if (!is_ip6)
    {
      u8 old_tos = ip0->tos;
      u8 new_tos = (u8) ((clean_dscp << 2) | (old_tos & 0x03));
      if (old_tos == new_tos)
	return;
      ip0->tos = new_tos;
      ip0->checksum = ip4_header_checksum (ip0);
    }
  else
    {
      ip6_header_t *ip6 = (ip6_header_t *) ip0;
      u32 vtcfl = clib_net_to_host_u32 (ip6->ip_version_traffic_class_and_flow_label);
      vtcfl = (vtcfl & ~(0x3fu << 22)) | ((u32) clean_dscp << 22);
      ip6->ip_version_traffic_class_and_flow_label = clib_host_to_net_u32 (vtcfl);
    }
}

/* --------------------------------------------------------------------------
 * Active scrubbing helpers (Verified source cache, SYN cookie, DNS TC, Knock)
 * -------------------------------------------------------------------------- */

static_always_inline int
scrub_src_is_verified (fastacl_per_worker_t *pw, u64 src_hash, f64 now)
{
  if (!pw->verified_table)
    return 0;
  fastacl_verified_slot_t *slot = &pw->verified_table[src_hash & FASTACL_VERIFIED_MASK];
  return slot->key_hash == src_hash && now < slot->expires_at;
}

static_always_inline void
scrub_src_mark_verified (fastacl_per_worker_t *pw, u64 src_hash, f64 now, u32 ttl_sec)
{
  if (!pw->verified_table)
    return;
  fastacl_verified_slot_t *slot = &pw->verified_table[src_hash & FASTACL_VERIFIED_MASK];
  slot->key_hash = src_hash;
  slot->expires_at = now + (f64) ttl_sec;
}

static_always_inline int
scrub_dst_in_scope (const fastacl_main_t *fsm, u32 ipset_id, const fastacl_parsed_t *p)
{
  if (ipset_id == FASTACL_IPSET_NONE)
    return 1;
  if (p->is_ip6)
    return fastacl_ipset_match_ip6 (fsm, ipset_id, &((const ip6_header_t *) p->ip0)->dst_address);
  return fastacl_ipset_match_ip4 (fsm, ipset_id, &p->ip0->dst_address);
}

static_always_inline u32
scrub_compute_syn_cookie (u32 secret, const ip4_header_t *ip0, int is_ip6, u16 sport_net,
			  u16 dport_net, u64 epoch)
{
  u64 h = ((u64) secret << 32) ^ epoch ^ ((u64) sport_net << 16) ^ dport_net;
  if (!is_ip6)
    {
      h ^= ((u64) ip0->src_address.as_u32 << 32) | ip0->dst_address.as_u32;
    }
  else
    {
      const ip6_header_t *ip6 = (const ip6_header_t *) ip0;
      h ^= ip6->src_address.as_u64[0] ^ ip6->src_address.as_u64[1];
      h = fastacl_mix64 (h);
      h ^= ip6->dst_address.as_u64[0] ^ ip6->dst_address.as_u64[1];
    }
  u32 cookie = (u32) fastacl_mix64 (h);
  return cookie ? cookie : 1;
}

static_always_inline int
scrub_prepare_reply_l2 (vlib_buffer_t *b0, int is_l2)
{
  if (!is_l2)
    {
      if (b0->current_data < (i16) sizeof (ethernet_header_t))
	return 0;
      vlib_buffer_advance (b0, -(i16) sizeof (ethernet_header_t));
    }
  ethernet_header_t *eth = vlib_buffer_get_current (b0);
  u8 tmp[6];
  clib_memcpy_fast (tmp, eth->src_address, 6);
  clib_memcpy_fast (eth->src_address, eth->dst_address, 6);
  clib_memcpy_fast (eth->dst_address, tmp, 6);
  vnet_buffer (b0)->sw_if_index[VLIB_TX] = vnet_buffer (b0)->sw_if_index[VLIB_RX];
  return 1;
}

static_always_inline u16
scrub_l4_checksum_ip4 (const ip4_header_t *ip4, const u8 *l4, u16 l4_len, u8 proto)
{
  ip_csum_t sum = 0;
  sum = ip_csum_with_carry (sum, ip4->src_address.as_u32);
  sum = ip_csum_with_carry (sum, ip4->dst_address.as_u32);
  sum = ip_csum_with_carry (sum, clib_host_to_net_u32 ((u32) proto + ((u32) l4_len << 16)));
  sum = ip_incremental_checksum (sum, (void *) l4, l4_len);
  return (u16) (~ip_csum_fold (sum));
}

static_always_inline u16
scrub_l4_checksum_ip6 (const ip6_header_t *ip6, const u8 *l4, u16 l4_len, u8 proto)
{
  ip_csum_t sum = 0;
  for (int i = 0; i < 4; i++)
    {
      sum = ip_csum_with_carry (sum, ip6->src_address.as_u32[i]);
      sum = ip_csum_with_carry (sum, ip6->dst_address.as_u32[i]);
    }
  sum = ip_csum_with_carry (sum, clib_host_to_net_u32 (l4_len));
  sum = ip_csum_with_carry (sum, clib_host_to_net_u32 (proto));
  sum = ip_incremental_checksum (sum, (void *) l4, l4_len);
  return (u16) (~ip_csum_fold (sum));
}

static_always_inline void
scrub_swap_ip_addrs (ip4_header_t *ip0, int is_ip6)
{
  if (!is_ip6)
    {
      ip4_address_t tmp = ip0->src_address;
      ip0->src_address = ip0->dst_address;
      ip0->dst_address = tmp;
      ip0->ttl = 64;
      ip0->checksum = ip4_header_checksum (ip0);
    }
  else
    {
      ip6_header_t *ip6 = (ip6_header_t *) ip0;
      ip6_address_t tmp = ip6->src_address;
      ip6->src_address = ip6->dst_address;
      ip6->dst_address = tmp;
      ip6->hop_limit = 64;
    }
}

static fastacl_scrub_verdict_t
scrub_handle_syn_cookie (fastacl_main_t *fsm, fastacl_per_worker_t *pw, vlib_buffer_t *b0,
			 const fastacl_parsed_t *p, int is_l2, u64 src_hash, f64 now)
{
  if (!p->l4 || p->l4_bytes < FASTACL_L4_TCP_MIN_BYTES)
    return FASTACL_SCRUB_PASS;

  tcp_header_t *tcp = (tcp_header_t *) p->l4;
  u8 fl = tcp->flags;
  u64 epoch = (u64) (now / 30.0);

  /* Case 1: Pure SYN from unverified client -> reply with cryptographic SYN-ACK cookie */
  if ((fl & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == TCP_FLAG_SYN)
    {
      u32 cookie = scrub_compute_syn_cookie (fsm->scrub.syn_cookie_secret, p->ip0, p->is_ip6,
					     tcp->src_port, tcp->dst_port, epoch);
      u32 client_seq = clib_net_to_host_u32 (tcp->seq_number);

      if (!scrub_prepare_reply_l2 (b0, is_l2))
	return FASTACL_SCRUB_DROP;

      /* Trim to minimal 20-byte TCP header (no options) for clean stateless SYN-ACK */
      u16 ip_hdr_len = (u16) ((u8 *) p->l4 - (u8 *) p->ip0);
      u16 new_ip_len = ip_hdr_len + FASTACL_L4_TCP_MIN_BYTES;
      u16 l2_len = (u16) ((u8 *) p->ip0 - (u8 *) vlib_buffer_get_current (b0));
      b0->current_length = l2_len + new_ip_len;

      if (!p->is_ip6)
	p->ip0->length = clib_host_to_net_u16 (new_ip_len);
      else
	((ip6_header_t *) p->ip0)->payload_length = clib_host_to_net_u16 (FASTACL_L4_TCP_MIN_BYTES);

      scrub_swap_ip_addrs (p->ip0, p->is_ip6);

      u16 tmp_port = tcp->src_port;
      tcp->src_port = tcp->dst_port;
      tcp->dst_port = tmp_port;
      tcp->seq_number = clib_host_to_net_u32 (cookie);
      tcp->ack_number = clib_host_to_net_u32 (client_seq + 1);
      tcp->data_offset_and_reserved = (FASTACL_L4_TCP_MIN_BYTES / 4) << 4;
      tcp->flags = TCP_FLAG_SYN | TCP_FLAG_ACK;
      tcp->window = clib_host_to_net_u16 (65535);
      tcp->urgent_pointer = 0;
      tcp->checksum = 0;
      tcp->checksum =
	p->is_ip6 ?
	  scrub_l4_checksum_ip6 ((ip6_header_t *) p->ip0, (u8 *) tcp, FASTACL_L4_TCP_MIN_BYTES,
				 IP_PROTOCOL_TCP) :
	  scrub_l4_checksum_ip4 (p->ip0, (u8 *) tcp, FASTACL_L4_TCP_MIN_BYTES, IP_PROTOCOL_TCP);

      pw->syn_challenges_sent++;
      return FASTACL_SCRUB_RESPOND;
    }

  /* Case 2: ACK (without SYN) from unverified client -> validate cookie! */
  if ((fl & (TCP_FLAG_ACK | TCP_FLAG_SYN | TCP_FLAG_RST)) == TCP_FLAG_ACK)
    {
      u32 got_ack = clib_net_to_host_u32 (tcp->ack_number);
      u32 expect_cur = scrub_compute_syn_cookie (fsm->scrub.syn_cookie_secret, p->ip0, p->is_ip6,
						 tcp->src_port, tcp->dst_port, epoch);
      u32 expect_prev =
	scrub_compute_syn_cookie (fsm->scrub.syn_cookie_secret, p->ip0, p->is_ip6, tcp->src_port,
				  tcp->dst_port, epoch ? epoch - 1 : 0);

      if (got_ack == expect_cur + 1 || got_ack == expect_prev + 1)
	{
	  scrub_src_mark_verified (pw, src_hash, now, fsm->scrub.verified_ttl_sec);
	  pw->syn_cookies_passed++;

	  /* Send clean RST so client reconnects immediately with verified IP (no seq offset) */
	  if (!scrub_prepare_reply_l2 (b0, is_l2))
	    return FASTACL_SCRUB_DROP;

	  u16 ip_hdr_len = (u16) ((u8 *) p->l4 - (u8 *) p->ip0);
	  u16 new_ip_len = ip_hdr_len + FASTACL_L4_TCP_MIN_BYTES;
	  u16 l2_len = (u16) ((u8 *) p->ip0 - (u8 *) vlib_buffer_get_current (b0));
	  b0->current_length = l2_len + new_ip_len;
	  if (!p->is_ip6)
	    p->ip0->length = clib_host_to_net_u16 (new_ip_len);
	  else
	    ((ip6_header_t *) p->ip0)->payload_length =
	      clib_host_to_net_u16 (FASTACL_L4_TCP_MIN_BYTES);

	  scrub_swap_ip_addrs (p->ip0, p->is_ip6);

	  u16 tmp_port = tcp->src_port;
	  tcp->src_port = tcp->dst_port;
	  tcp->dst_port = tmp_port;
	  tcp->seq_number = clib_host_to_net_u32 (got_ack);
	  tcp->ack_number = 0;
	  tcp->data_offset_and_reserved = (FASTACL_L4_TCP_MIN_BYTES / 4) << 4;
	  tcp->flags = TCP_FLAG_RST;
	  tcp->window = 0;
	  tcp->urgent_pointer = 0;
	  tcp->checksum = 0;
	  tcp->checksum =
	    p->is_ip6 ?
	      scrub_l4_checksum_ip6 ((ip6_header_t *) p->ip0, (u8 *) tcp, FASTACL_L4_TCP_MIN_BYTES,
				     IP_PROTOCOL_TCP) :
	      scrub_l4_checksum_ip4 (p->ip0, (u8 *) tcp, FASTACL_L4_TCP_MIN_BYTES, IP_PROTOCOL_TCP);

	  return FASTACL_SCRUB_RESPOND;
	}

      /* Unsolicited / spoofed ACK flood -> drop! */
      pw->syn_cookies_failed++;
      return FASTACL_SCRUB_DROP;
    }

  return FASTACL_SCRUB_PASS;
}

static fastacl_scrub_verdict_t
scrub_handle_dns_tc (fastacl_per_worker_t *pw, vlib_buffer_t *b0, const fastacl_parsed_t *p,
		     int is_l2)
{
  /* DNS header is 12 bytes immediately after 8-byte UDP header */
  if (!p->l4 || p->l4_bytes < FASTACL_L4_UDP_HDR_BYTES + 12)
    return FASTACL_SCRUB_PASS;

  u8 *dns = p->l4 + FASTACL_L4_UDP_HDR_BYTES;
  /* Only challenge queries (QR bit == 0) */
  if (dns[2] & 0x80)
    return FASTACL_SCRUB_PASS;

  if (!scrub_prepare_reply_l2 (b0, is_l2))
    return FASTACL_SCRUB_DROP;

  scrub_swap_ip_addrs (p->ip0, p->is_ip6);

  udp_header_t *udp = (udp_header_t *) p->l4;
  u16 tmp_port = udp->src_port;
  udp->src_port = udp->dst_port;
  udp->dst_port = tmp_port;

  /* Set QR=1 (response) and TC=1 (truncated) -> legitimate resolvers retry over TCP */
  dns[2] |= 0x82;
  /* Zero ANCOUNT, NSCOUNT, ARCOUNT so we echo a clean minimal truncated reply */
  dns[6] = 0;
  dns[7] = 0;
  dns[8] = 0;
  dns[9] = 0;
  dns[10] = 0;
  dns[11] = 0;

  udp->checksum = 0;
  if (p->is_ip6)
    {
      u16 csum =
	scrub_l4_checksum_ip6 ((ip6_header_t *) p->ip0, (u8 *) udp, p->l4_bytes, IP_PROTOCOL_UDP);
      udp->checksum = csum ? csum : 0xffff;
    }

  pw->dns_tc_sent++;
  return FASTACL_SCRUB_RESPOND;
}

static fastacl_scrub_verdict_t
scrub_handle_udp_knock (fastacl_main_t *fsm, fastacl_per_worker_t *pw, const fastacl_parsed_t *p,
			u64 src_hash, f64 now)
{
  if (!pw->knock_table)
    return FASTACL_SCRUB_PASS;

  u64 k = fastacl_mix64 (src_hash ^ ((u64) p->l4_dst_port << 16) ^ 0x4b4e4f434bULL);
  if (k == 0)
    k = 1;
  fastacl_knock_slot_t *slot = &pw->knock_table[k & FASTACL_VERIFIED_MASK];
  f64 window = (f64) fsm->scrub.udp_knock_window_ms / 1000.0;

  if (slot->key_hash == k && (now - slot->first_seen) <= window)
    {
      /* Retransmitted within knock window -> mark source verified and pass! */
      slot->key_hash = 0;
      scrub_src_mark_verified (pw, src_hash, now, fsm->scrub.verified_ttl_sec);
      pw->udp_knock_verified++;
      return FASTACL_SCRUB_PASS;
    }

  /* First packet from unseen source -> record timestamp and drop */
  slot->key_hash = k;
  slot->first_seen = now;
  pw->udp_knock_dropped++;
  return FASTACL_SCRUB_DROP;
}

fastacl_scrub_verdict_t
fastacl_scrub_active_check (fastacl_main_t *fsm, fastacl_per_worker_t *pw, vlib_buffer_t *b0,
			    const fastacl_parsed_t *p, int is_l2, f64 now)
{
  u64 src_hash = fastacl_src_key_hash (p->ip0, p->is_ip6, 0x243f6a8885a308d3ULL);
  if (src_hash == 0)
    src_hash = 1;

  if (scrub_src_is_verified (pw, src_hash, now))
    return FASTACL_SCRUB_PASS;

  if (fsm->scrub.syn_cookie_enabled && p->pkt_proto == IP_PROTOCOL_TCP &&
      scrub_dst_in_scope (fsm, fsm->scrub.syn_dst_ipset_id, p))
    return scrub_handle_syn_cookie (fsm, pw, b0, p, is_l2, src_hash, now);

  if (fsm->scrub.dns_tc_enabled && p->pkt_proto == IP_PROTOCOL_UDP && p->l4_dst_port == 53 &&
      scrub_dst_in_scope (fsm, fsm->scrub.dns_dst_ipset_id, p))
    return scrub_handle_dns_tc (pw, b0, p, is_l2);

  if (fsm->scrub.udp_knock_enabled && p->pkt_proto == IP_PROTOCOL_UDP &&
      scrub_dst_in_scope (fsm, fsm->scrub.udp_knock_dst_ipset_id, p))
    return scrub_handle_udp_knock (fsm, pw, p, src_hash, now);

  return FASTACL_SCRUB_PASS;
}
