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

static void
fastacl_api_match_decode (const vl_api_fastacl_match_t *in, fastacl_match_t *out)
{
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
  else
    rv = fastacl_interface_enable_disable (mp->sw_if_index, mp->enable_disable);

  REPLY_MACRO_END (VL_API_FASTACL_INTERFACE_ENABLE_DISABLE_REPLY);
}

static void
vl_api_fastacl_psample_enable_t_handler (vl_api_fastacl_psample_enable_t *mp)
{
  vl_api_fastacl_psample_enable_reply_t *rmp;
  int rv = fastacl_psample_enable_disable (mp->enable);
  REPLY_MACRO_END (VL_API_FASTACL_PSAMPLE_ENABLE_REPLY);
}

static void
vl_api_fastacl_rule_add_t_handler (vl_api_fastacl_rule_add_t *mp)
{
  vl_api_fastacl_rule_add_reply_t *rmp;
  fastacl_match_t match;
  fastacl_action_t action;
  int rv;

  fastacl_api_match_decode (&mp->match, &match);
  fastacl_api_action_decode (&mp->action, &action);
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

      fastacl_api_match_decode (&mp->rules[i].match, &match);
      fastacl_api_action_decode (&mp->rules[i].action, &action);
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
    n_added = fastacl_rule_add_batch (orders, matches, actions, count);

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

static void
vl_api_fastacl_rule_dump_t_handler (vl_api_fastacl_rule_dump_t *mp)
{
  vl_api_registration_t *reg;
  fastacl_main_t *fsm = &fastacl_main;
  fastacl_rule_t *rule;

  reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;

  u32 context = mp->context;
  f64 now = vlib_time_now (fsm->vlib_main);

  fastacl_update_rates (fsm->vlib_main);

  pool_foreach (rule, fsm->rules)
    {
      vl_api_fastacl_rule_details_t *rmp;
      u32 rem_ttl = 0;
      if (rule->expires_at > 0.0)
	{
	  f64 diff = rule->expires_at - now;
	  rem_ttl = (diff > 0.0) ? clib_max (1u, (u32) diff) : 0;
	}
      rmp = vl_msg_api_alloc (sizeof (*rmp));
      REPLY_MACRO_DETAILS4_END (VL_API_FASTACL_RULE_DETAILS, reg, context, ({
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
				  fastacl_per_worker_rule_sample_sum (fsm, rule->index, &sampled,
								      &missed);
				  rmp->sample_count = sampled;
				  rmp->sample_missed = missed;

				  rmp->generation = fastacl_rule_gen_get (fsm, rule->index);
				  rmp->remaining_ttl_sec = rem_ttl;
				}));
    }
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

  fsm->rule_stats_enabled = mp->enable != 0;

  REPLY_MACRO_END (VL_API_FASTACL_RULE_STATS_SET_REPLY);
}

static void
vl_api_fastacl_ipset_create_t_handler (vl_api_fastacl_ipset_create_t *mp)
{
  vl_api_fastacl_ipset_create_reply_t *rmp;
  char name[FASTACL_IPSET_NAME_LEN];
  u32 set_id = FASTACL_IPSET_NONE;

  clib_memset (name, 0, sizeof (name));
  clib_memcpy (name, mp->name, sizeof (name) - 1);
  int rv = fastacl_ipset_create (name, mp->is_ip6 ? 1 : 0, &set_id);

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
  ip46_address_t addr;
  u8 is_ip6 = (mp->prefix.address.af == ADDRESS_IP6) ? 1 : 0;

  clib_memset (&addr, 0, sizeof (addr));
  ip_address_decode (&mp->prefix.address, &addr);
  int rv =
    fastacl_ipset_entry_add_del (mp->set_id, mp->is_add ? 1 : 0, &addr, mp->prefix.len, is_ip6);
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
      rmp = vl_msg_api_alloc (sizeof (*rmp));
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
  fastacl_scrub_cfg_t cfg;

  clib_memset (&cfg, 0, sizeof (cfg));
  cfg.syn_cookie_enabled = mp->syn_cookie_enabled ? 1 : 0;
  cfg.dns_tc_enabled = mp->dns_tc_enabled ? 1 : 0;
  cfg.udp_knock_enabled = mp->udp_knock_enabled ? 1 : 0;
  cfg.tunnel_decap_enabled = mp->tunnel_decap_enabled ? 1 : 0;
  cfg.verified_ttl_sec = mp->verified_ttl_sec;
  cfg.syn_dst_ipset_id = mp->syn_dst_ipset_id;
  cfg.dns_dst_ipset_id = mp->dns_dst_ipset_id;
  cfg.udp_knock_dst_ipset_id = mp->udp_knock_dst_ipset_id;
  cfg.udp_knock_window_ms = mp->udp_knock_window_ms;

  int rv = fastacl_scrub_config_set (&cfg);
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
