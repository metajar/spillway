/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 FastNetMon (fastnetmon.com)
 * Modified for Spillway: encode/decode offsets, IP sets, negation, TTL/IP-ID/VLAN/substr,
 * police/redirect/shadow actions, rule TTL, IP set RPCs, and active scrub config RPCs.
 */

#include <vnet/vnet.h>
#include <vlibapi/api.h>
#include <vlibmemory/api.h>
#include <vnet/ip/ip_types_api.h>
#include <fastacl/fastacl.h>

#include <fastacl.api_enum.h>
#include <fastacl.api_types.h>

#define REPLY_MSG_ID_BASE (fastacl_main.msg_id_base)
#include <vlibapi/api_helper_macros.h>

/* Validate the wire byte before reading it as a C bool. */
#define FASTACL_API_VALID_BOOL(mp, field) (*(const u8 *) &(mp)->field <= 1)

static int
fastacl_api_valid_af (vl_api_address_family_t af)
{
  return af == ADDRESS_IP4 || af == ADDRESS_IP6;
}

static int
fastacl_api_match_decode (const vl_api_fastacl_match_t *in, fastacl_match_t *out)
{
  vl_api_address_family_t af = in->flags & FASTACL_MATCH_IS_IP6 ? ADDRESS_IP6 : ADDRESS_IP4;
#define _(bit, name, str) | FASTACL_MATCH_##name
  const u32 match_bits = 0 foreach_fastacl_match_flag;
#undef _
  const u8 frag_bits = FASTACL_FRAG_DF | FASTACL_FRAG_ISF | FASTACL_FRAG_FF | FASTACL_FRAG_LF;

  if ((in->flags & ~match_bits) || (in->negate_flags & ~(in->flags & ~FASTACL_MATCH_IS_IP6)) ||
      ((in->flags & FASTACL_MATCH_DST_PORT) && in->dst_port_min > in->dst_port_max) ||
      ((in->flags & FASTACL_MATCH_SRC_PORT) && in->src_port_min > in->src_port_max) ||
      ((in->flags & FASTACL_MATCH_EITHER_PORT) && in->either_port_min > in->either_port_max) ||
      ((in->flags & FASTACL_MATCH_PKT_LEN) && in->pkt_len_min > in->pkt_len_max) ||
      ((in->flags & FASTACL_MATCH_DSCP) && in->dscp > 63) ||
      ((in->flags & FASTACL_MATCH_FRAGMENT) && (in->fragment_flags & ~frag_bits)))
    return VNET_API_ERROR_INVALID_VALUE;

  if (!fastacl_api_valid_af (in->dst_addr.af) || !fastacl_api_valid_af (in->src_addr.af) ||
      ((in->flags & FASTACL_MATCH_DST_PREFIX) && in->dst_addr.af != af) ||
      ((in->flags & FASTACL_MATCH_SRC_PREFIX) && in->src_addr.af != af))
    return VNET_API_ERROR_INVALID_VALUE;

  clib_memset (out, 0, sizeof (*out));
  out->flags = in->flags;
  ip_address_decode (&in->dst_addr, &out->dst_addr);
  ip_address_decode (&in->src_addr, &out->src_addr);

  out->dst_prefix_len = in->dst_prefix_len;
  out->src_prefix_len = in->src_prefix_len;

#define _(t, f) out->f = in->f;
  foreach_fastacl_match_scalar_field
#undef _

    out->n_offset_terms = in->n_offset_terms;
  u8 n = clib_min (in->n_offset_terms, (u8) FASTACL_MAX_OFFSET_TERMS);
  for (u8 i = 0; i < n; i++)
    {
      out->offset_terms[i].base = in->offset_terms[i].base;
      out->offset_terms[i].bit_offset = in->offset_terms[i].bit_offset;
      out->offset_terms[i].bit_len = in->offset_terms[i].bit_len;
      out->offset_terms[i].byte_offset = in->offset_terms[i].byte_offset;
      out->offset_terms[i].value = in->offset_terms[i].value;
      out->offset_terms[i].mask = in->offset_terms[i].mask;
    }

  clib_memcpy (out->substr, in->substr, FASTACL_SUBSTR_MAX_LEN);
  return 0;
}

static void
fastacl_api_match_encode (const fastacl_match_t *in, vl_api_fastacl_match_t *out)
{
  ip46_type_t type = (in->flags & FASTACL_MATCH_IS_IP6) ? IP46_TYPE_IP6 : IP46_TYPE_IP4;

  clib_memset (out, 0, sizeof (*out));
  out->flags = in->flags;

  ip_address_encode (&in->dst_addr, type, &out->dst_addr);
  ip_address_encode (&in->src_addr, type, &out->src_addr);

  out->dst_prefix_len = in->dst_prefix_len;
  out->src_prefix_len = in->src_prefix_len;

#define _(t, f) out->f = in->f;
  foreach_fastacl_match_scalar_field
#undef _

    out->n_offset_terms = in->n_offset_terms;
  u8 n = clib_min (in->n_offset_terms, (u8) FASTACL_MAX_OFFSET_TERMS);
  for (u8 i = 0; i < n; i++)
    {
      out->offset_terms[i].base = in->offset_terms[i].base;
      out->offset_terms[i].bit_offset = in->offset_terms[i].bit_offset;
      out->offset_terms[i].bit_len = in->offset_terms[i].bit_len;
      out->offset_terms[i].byte_offset = in->offset_terms[i].byte_offset;
      out->offset_terms[i].value = in->offset_terms[i].value;
      out->offset_terms[i].mask = in->offset_terms[i].mask;
    }

  clib_memcpy (out->substr, in->substr, FASTACL_SUBSTR_MAX_LEN);
}

static void
fastacl_api_action_decode (const vl_api_fastacl_action_t *in, fastacl_action_t *out)
{
  clib_memset (out, 0, sizeof (*out));
#define _(f) out->f = in->f;
  foreach_fastacl_action_field
#undef _
}

static void
fastacl_api_action_encode (const fastacl_action_t *in, vl_api_fastacl_action_t *out)
{
#define _(f) out->f = in->f;
  foreach_fastacl_action_field
#undef _
}

static void
vl_api_fastacl_interface_enable_disable_t_handler (vl_api_fastacl_interface_enable_disable_t *mp)
{
  vl_api_fastacl_interface_enable_disable_reply_t *rmp;
  int rv = 0;

  if (!vnet_sw_if_index_is_api_valid (mp->sw_if_index))
    rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
  else if (!FASTACL_API_VALID_BOOL (mp, enable_disable))
    rv = VNET_API_ERROR_INVALID_VALUE;
  else
    rv = fastacl_interface_enable_disable (mp->sw_if_index, mp->enable_disable);

  REPLY_MACRO_END (VL_API_FASTACL_INTERFACE_ENABLE_DISABLE_REPLY);
}

static void
vl_api_fastacl_interface_scrub_set_t_handler (vl_api_fastacl_interface_scrub_set_t *mp)
{
  vl_api_fastacl_interface_scrub_set_reply_t *rmp;
  int rv = 0;

  if (!vnet_sw_if_index_is_api_valid (mp->sw_if_index))
    rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
  else if (!FASTACL_API_VALID_BOOL (mp, scrub_enable))
    rv = VNET_API_ERROR_INVALID_VALUE;
  else
    fastacl_interface_scrub_set (mp->sw_if_index, mp->scrub_enable);

  REPLY_MACRO_END (VL_API_FASTACL_INTERFACE_SCRUB_SET_REPLY);
}

static void
vl_api_fastacl_interface_scrub_get_t_handler (vl_api_fastacl_interface_scrub_get_t *mp)
{
  vl_api_fastacl_interface_scrub_get_reply_t *rmp;
  fastacl_main_t *fsm = &fastacl_main;
  int rv = 0;

  if (!vnet_sw_if_index_is_api_valid (mp->sw_if_index))
    rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;

  REPLY_MACRO2_END (VL_API_FASTACL_INTERFACE_SCRUB_GET_REPLY, ({
		      rmp->scrub_enable =
			!rv && !clib_bitmap_get (fsm->scrub_disabled_interfaces, mp->sw_if_index);
		    }));
}

static void
vl_api_fastacl_psample_enable_t_handler (vl_api_fastacl_psample_enable_t *mp)
{
  vl_api_fastacl_psample_enable_reply_t *rmp;
  int rv = FASTACL_API_VALID_BOOL (mp, enable) ? fastacl_psample_enable_disable (mp->enable) :
						 VNET_API_ERROR_INVALID_VALUE;
  REPLY_MACRO_END (VL_API_FASTACL_PSAMPLE_ENABLE_REPLY);
}

static int
fastacl_api_rule_decode (const vl_api_fastacl_match_t *wire_match,
			 const vl_api_fastacl_action_t *wire_action, fastacl_match_t *match,
			 fastacl_action_t *action)
{
  int rv = fastacl_api_match_decode (wire_match, match);
  if (rv)
    return rv;
  fastacl_api_action_decode (wire_action, action);
  if (action->shadow > 1 || action->set_dscp_valid > 1)
    return VNET_API_ERROR_INVALID_VALUE;
  return 0;
}

static void
vl_api_fastacl_rule_add_t_handler (vl_api_fastacl_rule_add_t *mp)
{
  vl_api_fastacl_rule_add_reply_t *rmp;
  fastacl_match_t match;
  fastacl_action_t action;
  int rv = fastacl_api_rule_decode (&mp->match, &mp->action, &match, &action);
  if (!rv)
    rv = fastacl_rule_add (mp->order, &match, &action, 0);

  REPLY_MACRO_END (VL_API_FASTACL_RULE_ADD_REPLY);
}

static int
fastacl_api_batch_decode (vl_api_fastacl_rule_add_batch_t *mp, u32 count, u32 **orders,
			  fastacl_match_t **matches, fastacl_action_t **actions)
{
  for (u32 i = 0; i < count; i++)
    {
      fastacl_match_t match;
      fastacl_action_t action;

      int rv = fastacl_api_rule_decode (&mp->rules[i].match, &mp->rules[i].action, &match, &action);
      if (rv)
	return rv;
      if (fastacl_rule_check (&match, &action))
	return VNET_API_ERROR_INVALID_VALUE;

      vec_add1 (*orders, mp->rules[i].order);
      vec_add1 (*matches, match);
      vec_add1 (*actions, action);
    }

  return 0;
}

static int
fastacl_api_batch_count_fits (vl_api_fastacl_rule_add_batch_t *mp, u32 count)
{
  u32 msg_len = vl_msg_api_get_msg_length (mp);

  if (msg_len < sizeof (*mp))
    return 0;
  return count <= (msg_len - sizeof (*mp)) / sizeof (mp->rules[0]);
}

static void
vl_api_fastacl_rule_add_batch_t_handler (vl_api_fastacl_rule_add_batch_t *mp)
{
  vl_api_fastacl_rule_add_batch_reply_t *rmp;
  u32 count = mp->count;
  u32 n_added = 0;
  u32 *orders = 0;
  fastacl_match_t *matches = 0;
  fastacl_action_t *actions = 0;

  int rv = fastacl_api_batch_count_fits (mp, count) ?
	     fastacl_api_batch_decode (mp, count, &orders, &matches, &actions) :
	     VNET_API_ERROR_INVALID_VALUE;

  if (!rv)
    rv = fastacl_rule_add_batch (orders, matches, actions, count, &n_added);

  vec_free (orders);
  vec_free (matches);
  vec_free (actions);

  REPLY_MACRO2_END (VL_API_FASTACL_RULE_ADD_BATCH_REPLY, ({ rmp->n_added = n_added; }));
}

static void
vl_api_fastacl_rule_del_t_handler (vl_api_fastacl_rule_del_t *mp)
{
  vl_api_fastacl_rule_del_reply_t *rmp;
  int rv;

  rv = fastacl_rule_del (mp->rule_index);

  REPLY_MACRO_END (VL_API_FASTACL_RULE_DEL_REPLY);
}

/* Queued for a socket client beyond this, a batch waits for it to read. */
#define FASTACL_API_MAX_QUEUED_BYTES (1 << 20)

/* Queue space a dump leaves behind when it stops, for the small replies that
 * follow: VPP grows the queue for those without asking. */
#define FASTACL_API_QUEUE_SLACK_BYTES (64 << 10)

/* Replies a socket client has not read yet collect in its output vector, in the
 * main heap; vl_api_can_send_msg does not look at it.  The vector is empty for
 * a shared memory client, whose queue has a fixed size. */
static int
fastacl_api_queue_reserve (vl_api_registration_t *reg, uword msg_bytes)
{
  return reg->registration_type <= REGISTRATION_TYPE_SHMEM ||
	 fastacl_heap_vec_reserve (&reg->output_vector, sizeof (msgbuf_t) + msg_bytes);
}

static int
fastacl_api_rule_details_fit (vl_api_registration_t *reg)
{
  return fastacl_api_queue_reserve (reg, sizeof (vl_api_fastacl_rule_details_t) +
					   FASTACL_API_QUEUE_SLACK_BYTES);
}

static void
fastacl_api_send_rule_details (vl_api_registration_t *reg, u32 context, fastacl_rule_t *rule)
{
  fastacl_main_t *fsm = &fastacl_main;
  vl_api_fastacl_rule_details_t *rmp;
  f64 ttl = rule->expires_at - vlib_time_now (fsm->vlib_main);

  REPLY_MACRO_DETAILS4_END (
    VL_API_FASTACL_RULE_DETAILS, reg, context, ({
      rmp->rule_index = rule->index;
      rmp->order = rule->order;
      rmp->packet_count = rule->packet_count;
      rmp->byte_count = rule->byte_count;
      rmp->pps = rule->rate_snap.pps;
      rmp->l3_bps = rule->rate_snap.l3_bps;
      rmp->l1_bps = rule->rate_snap.l1_bps;

      fastacl_api_match_encode (&rule->match, &rmp->match);
      fastacl_api_action_encode (&rule->action, &rmp->action);

      u64 sampled, missed;
      fastacl_per_worker_rule_sample_sum (fsm, rule->index, &sampled, &missed);
      rmp->sample_count = sampled;
      rmp->sample_missed = missed;

      rmp->generation = fastacl_rule_gen_get (fsm, rule->index);
      rmp->remaining_ttl_sec = rule->expires_at > 0.0 && ttl > 0.0 ? clib_max (1u, (u32) ttl) : 0;
    }));
}

static void
vl_api_fastacl_rule_dump_t_handler (vl_api_fastacl_rule_dump_t *mp)
{
  fastacl_main_t *fsm = &fastacl_main;
  vl_api_registration_t *reg;
  fastacl_rule_t *rule;
  u32 n_sent = 0;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  fastacl_update_rates (fsm->vlib_main);

  pool_foreach (rule, fsm->rules)
    {
      if (!fastacl_api_rule_details_fit (reg))
	{
	  vlib_log_warn (fsm->log_class,
			 "rule dump cut short at %u of %u rules: no heap for more replies; "
			 "use fastacl_rule_get",
			 n_sent, pool_elts (fsm->rules));
	  break;
	}
      fastacl_api_send_rule_details (reg, mp->context, rule);
      n_sent++;
    }
}

static void
vl_api_fastacl_rule_get_t_handler (vl_api_fastacl_rule_get_t *mp)
{
  fastacl_main_t *fsm = &fastacl_main;
  vl_api_fastacl_rule_get_reply_t *rmp;
  vl_api_registration_t *reg;
  int rv = 0;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  /* The macro below ends a batch after 1 ms, but not for a socket client that
   * sends requests without reading the replies. */
  if (pool_elts (fsm->rules) && (vec_len (reg->output_vector) > FASTACL_API_MAX_QUEUED_BYTES ||
				 !fastacl_api_rule_details_fit (reg)))
    {
      /* A client this far behind reads no reply anyway. */
      if (!fastacl_api_queue_reserve (reg, sizeof (*rmp)))
	{
	  vlib_log_warn (fsm->log_class, "rule get dropped: no heap for the reply");
	  return;
	}
      rv = VNET_API_ERROR_EAGAIN;
      REPLY_MACRO2_END (VL_API_FASTACL_RULE_GET_REPLY, ({ rmp->cursor = mp->cursor; }));
      return;
    }

  if (mp->cursor == 0)
    fastacl_update_rates (fsm->vlib_main);

  REPLY_AND_DETAILS_MACRO_END (
    VL_API_FASTACL_RULE_GET_REPLY, fsm->rules,
    ({ fastacl_api_send_rule_details (rp, mp->context, pool_elt_at_index (fsm->rules, cursor)); }));
}

static void
vl_api_fastacl_counters_clear_t_handler (vl_api_fastacl_counters_clear_t *mp)
{
  vl_api_fastacl_counters_clear_reply_t *rmp;
  int rv = 0;

  fastacl_clear_counters ();

  REPLY_MACRO_END (VL_API_FASTACL_COUNTERS_CLEAR_REPLY);
}

static void
vl_api_fastacl_counters_get_t_handler (vl_api_fastacl_counters_get_t *mp)
{
  vl_api_fastacl_counters_get_reply_t *rmp;
  fastacl_main_t *fsm = &fastacl_main;
  int rv = 0;

  fastacl_update_rates (fsm->vlib_main);

  u32 n_hit_rules = 0;
  fastacl_rule_t *rule;
  pool_foreach (rule, fsm->rules)
    {
      if (rule->packet_count > 0)
	n_hit_rules++;
    }

  u64 c_pol = 0, c_srl = 0, c_shd = 0, c_red = 0;
  u64 c_ss = 0, c_sp = 0, c_sf = 0, c_dns = 0, c_ud = 0, c_uv = 0;
  fastacl_scrub_counters_sum (fsm, &c_pol, &c_srl, &c_shd, &c_red, &c_ss, &c_sp, &c_sf, &c_dns,
			      &c_ud, &c_uv);

  REPLY_MACRO2_END (VL_API_FASTACL_COUNTERS_GET_REPLY, ({
		      rmp->total_bytes_processed = fsm->counters.total_bytes_processed;
		      rmp->total_bytes_dropped = fsm->counters.total_bytes_dropped;
		      rmp->total_processed = fsm->counters.total_processed;
		      rmp->total_dropped = fsm->counters.total_dropped;
		      rmp->total_pps = fsm->counters.processed_rate.pps;
		      rmp->dropped_pps = fsm->counters.dropped_rate.pps;
		      rmp->total_l3_bps = fsm->counters.processed_rate.l3_bps;
		      rmp->total_l1_bps = fsm->counters.processed_rate.l1_bps;
		      rmp->dropped_l3_bps = fsm->counters.dropped_rate.l3_bps;
		      rmp->dropped_l1_bps = fsm->counters.dropped_rate.l1_bps;
		      rmp->n_hit_rules = n_hit_rules;
		      rmp->total_policed = c_pol;
		      rmp->total_per_src_rl = c_srl;
		      rmp->total_shadow = c_shd;
		      rmp->total_redirected = c_red;
		      rmp->syn_challenges_sent = c_ss;
		      rmp->syn_cookies_passed = c_sp;
		      rmp->syn_cookies_failed = c_sf;
		      rmp->dns_tc_sent = c_dns;
		      rmp->udp_knock_dropped = c_ud;
		      rmp->udp_knock_verified = c_uv;
		    }));
}

static void
vl_api_fastacl_rule_del_all_t_handler (vl_api_fastacl_rule_del_all_t *mp)
{
  vl_api_fastacl_rule_del_all_reply_t *rmp;
  int rv = fastacl_rule_del_all ();

  REPLY_MACRO_END (VL_API_FASTACL_RULE_DEL_ALL_REPLY);
}

static void
vl_api_fastacl_rule_stats_set_t_handler (vl_api_fastacl_rule_stats_set_t *mp)
{
  vl_api_fastacl_rule_stats_set_reply_t *rmp;
  fastacl_main_t *fsm = &fastacl_main;
  int rv = 0;

  if (FASTACL_API_VALID_BOOL (mp, enable))
    fsm->rule_stats_enabled = mp->enable;
  else
    rv = VNET_API_ERROR_INVALID_VALUE;

  REPLY_MACRO_END (VL_API_FASTACL_RULE_STATS_SET_REPLY);
}

static void
vl_api_fastacl_ipset_create_t_handler (vl_api_fastacl_ipset_create_t *mp)
{
  vl_api_fastacl_ipset_create_reply_t *rmp;
  u32 set_id = FASTACL_IPSET_NONE;
  int rv = VNET_API_ERROR_INVALID_VALUE;

  if (FASTACL_API_VALID_BOOL (mp, is_ip6) && memchr (mp->name, 0, sizeof (mp->name)))
    rv = fastacl_ipset_create ((const char *) mp->name, mp->is_ip6, &set_id);

  REPLY_MACRO2_END (VL_API_FASTACL_IPSET_CREATE_REPLY, ({ rmp->set_id = set_id; }));
}

static void
vl_api_fastacl_ipset_del_t_handler (vl_api_fastacl_ipset_del_t *mp)
{
  vl_api_fastacl_ipset_del_reply_t *rmp;
  int rv = fastacl_ipset_delete (mp->set_id);
  REPLY_MACRO_END (VL_API_FASTACL_IPSET_DEL_REPLY);
}

static void
vl_api_fastacl_ipset_clear_t_handler (vl_api_fastacl_ipset_clear_t *mp)
{
  vl_api_fastacl_ipset_clear_reply_t *rmp;
  int rv = fastacl_ipset_clear (mp->set_id);
  REPLY_MACRO_END (VL_API_FASTACL_IPSET_CLEAR_REPLY);
}

static void
vl_api_fastacl_ipset_entry_add_del_t_handler (vl_api_fastacl_ipset_entry_add_del_t *mp)
{
  vl_api_fastacl_ipset_entry_add_del_reply_t *rmp;
  ip46_address_t addr = { 0 };
  int rv = VNET_API_ERROR_INVALID_VALUE;

  if (FASTACL_API_VALID_BOOL (mp, is_add) && fastacl_api_valid_af (mp->prefix.address.af))
    {
      ip_address_decode (&mp->prefix.address, &addr);
      rv = fastacl_ipset_entry_add_del (mp->set_id, mp->is_add, &addr, mp->prefix.len,
					mp->prefix.address.af == ADDRESS_IP6);
    }
  REPLY_MACRO_END (VL_API_FASTACL_IPSET_ENTRY_ADD_DEL_REPLY);
}

static void
vl_api_fastacl_ipset_dump_t_handler (vl_api_fastacl_ipset_dump_t *mp)
{
  vl_api_registration_t *reg;
  fastacl_main_t *fsm = &fastacl_main;
  fastacl_ipset_t *s;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  u32 context = mp->context;

  pool_foreach (s, fsm->ipsets)
    {
      vl_api_fastacl_ipset_details_t *rmp;
      REPLY_MACRO_DETAILS4_END (VL_API_FASTACL_IPSET_DETAILS, reg, context, ({
				  rmp->set_id = s->id;
				  clib_memset (rmp->name, 0, sizeof (rmp->name));
				  clib_memcpy (rmp->name, s->name, sizeof (rmp->name) - 1);
				  rmp->is_ip6 = s->is_ip6;
				  rmp->n_entries = s->n_entries;
				}));
    }
}

static void
vl_api_fastacl_scrub_config_set_t_handler (vl_api_fastacl_scrub_config_set_t *mp)
{
  vl_api_fastacl_scrub_config_set_reply_t *rmp;
  int rv = VNET_API_ERROR_INVALID_VALUE;

  if (FASTACL_API_VALID_BOOL (mp, syn_cookie_enabled) &&
      FASTACL_API_VALID_BOOL (mp, dns_tc_enabled) &&
      FASTACL_API_VALID_BOOL (mp, udp_knock_enabled) &&
      FASTACL_API_VALID_BOOL (mp, tunnel_decap_enabled))
    {
      fastacl_scrub_cfg_t cfg = {
	.syn_cookie_enabled = mp->syn_cookie_enabled,
	.dns_tc_enabled = mp->dns_tc_enabled,
	.udp_knock_enabled = mp->udp_knock_enabled,
	.tunnel_decap_enabled = mp->tunnel_decap_enabled,
	.verified_ttl_sec = mp->verified_ttl_sec,
	.syn_dst_ipset_id = mp->syn_dst_ipset_id,
	.dns_dst_ipset_id = mp->dns_dst_ipset_id,
	.udp_knock_dst_ipset_id = mp->udp_knock_dst_ipset_id,
	.udp_knock_window_ms = mp->udp_knock_window_ms,
      };
      rv = fastacl_scrub_config_set (&cfg);
    }
  REPLY_MACRO_END (VL_API_FASTACL_SCRUB_CONFIG_SET_REPLY);
}

static void
vl_api_fastacl_scrub_config_get_t_handler (vl_api_fastacl_scrub_config_get_t *mp)
{
  vl_api_fastacl_scrub_config_get_reply_t *rmp;
  fastacl_main_t *fsm = &fastacl_main;
  int rv = 0;

  REPLY_MACRO2_END (VL_API_FASTACL_SCRUB_CONFIG_GET_REPLY, ({
		      rmp->syn_cookie_enabled = fsm->scrub.syn_cookie_enabled;
		      rmp->dns_tc_enabled = fsm->scrub.dns_tc_enabled;
		      rmp->udp_knock_enabled = fsm->scrub.udp_knock_enabled;
		      rmp->tunnel_decap_enabled = fsm->scrub.tunnel_decap_enabled;
		      rmp->verified_ttl_sec = fsm->scrub.verified_ttl_sec;
		      rmp->syn_dst_ipset_id = fsm->scrub.syn_dst_ipset_id;
		      rmp->dns_dst_ipset_id = fsm->scrub.dns_dst_ipset_id;
		      rmp->udp_knock_dst_ipset_id = fsm->scrub.udp_knock_dst_ipset_id;
		      rmp->udp_knock_window_ms = fsm->scrub.udp_knock_window_ms;
		    }));
}

#include <vnet/ip/ip_format_fns.h>

#include <fastacl.api.c>

static clib_error_t *
fastacl_api_init (vlib_main_t *vm)
{
  fastacl_main_t *fsm = &fastacl_main;
  fsm->msg_id_base = setup_message_id_table ();
  return 0;
}

VLIB_API_INIT_FUNCTION (fastacl_api_init);
