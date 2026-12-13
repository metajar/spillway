/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 FastNetMon (fastnetmon.com)
 * Modified for Spillway: validate offsets, IP sets, negation, TTL/IP-ID/VLAN/substr,
 * police/redirect/shadow actions, and rule TTL expiry timestamps.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/api_errno.h>
#include <fastacl/fastacl.h>
#include <fastacl/fastacl_ipset.h>

static int
fastacl_match_valid (const fastacl_match_t *m)
{
  u8 is_ip6 = !!(m->flags & FASTACL_MATCH_IS_IP6);
  u8 max_plen = fastacl_max_prefix_len (is_ip6);

  if (((m->flags & FASTACL_MATCH_DST_PREFIX) && m->dst_prefix_len > max_plen) ||
      ((m->flags & FASTACL_MATCH_SRC_PREFIX) && m->src_prefix_len > max_plen))
    return 0;
  if ((m->flags & FASTACL_MATCH_FRAGMENT) && m->fragment_mask == 0 && m->fragment_flags == 0)
    return 0;
  if (m->flags & FASTACL_MATCH_OFFSET)
    {
      if (m->n_offset_terms == 0 || m->n_offset_terms > FASTACL_MAX_OFFSET_TERMS)
	return 0;
      for (u8 i = 0; i < m->n_offset_terms; i++)
	{
	  const fastacl_offset_term_t *t = &m->offset_terms[i];
	  if (t->base > FASTACL_OFFSET_BASE_PAYLOAD)
	    return 0;
	  if (t->bit_offset > 7)
	    return 0;
	  if (t->bit_len == 0 || t->bit_len > FASTACL_OFFSET_MAX_BITS)
	    return 0;
	}
    }
  else if (m->n_offset_terms != 0)
    return 0;

  u8 dst_set_ip6 = 0, src_set_ip6 = 0;
  if (m->flags & FASTACL_MATCH_DST_IPSET)
    {
      if (!fastacl_ipset_exists (m->dst_ipset_id, &dst_set_ip6))
	return 0;
      if ((m->flags & (FASTACL_MATCH_ADDR_BITS | FASTACL_MATCH_IS_IP6)) && dst_set_ip6 != is_ip6)
	return 0;
    }
  if (m->flags & FASTACL_MATCH_SRC_IPSET)
    {
      if (!fastacl_ipset_exists (m->src_ipset_id, &src_set_ip6))
	return 0;
      if ((m->flags & (FASTACL_MATCH_ADDR_BITS | FASTACL_MATCH_IS_IP6)) && src_set_ip6 != is_ip6)
	return 0;
    }
  if ((m->flags & FASTACL_MATCH_DST_IPSET) && (m->flags & FASTACL_MATCH_SRC_IPSET) &&
      dst_set_ip6 != src_set_ip6)
    return 0;

  if ((m->flags & FASTACL_MATCH_TTL) && m->ttl_min > m->ttl_max)
    return 0;
  if ((m->flags & FASTACL_MATCH_IP_ID) && m->ip_id_min > m->ip_id_max)
    return 0;
  if ((m->flags & FASTACL_MATCH_VLAN) && m->vlan_id > 4095)
    return 0;
  if (m->flags & FASTACL_MATCH_SUBSTR)
    {
      if (m->substr_len == 0 || m->substr_len > FASTACL_SUBSTR_MAX_LEN)
	return 0;
      if (m->substr_max_depth > FASTACL_SUBSTR_MAX_DEPTH)
	return 0;
    }

  return 1;
}

int
fastacl_rule_check (const fastacl_match_t *match, const fastacl_action_t *action)
{
  if (action->type != FASTACL_ACTION_TYPE_DROP && action->type != FASTACL_ACTION_TYPE_POLICE &&
      action->type != FASTACL_ACTION_TYPE_REDIRECT && action->type != FASTACL_ACTION_TYPE_PERMIT)
    return VNET_API_ERROR_INVALID_VALUE;

  if (action->set_dscp_valid && action->set_dscp > 63)
    return VNET_API_ERROR_INVALID_VALUE;

  if (action->type == FASTACL_ACTION_TYPE_POLICE && action->rate_pps == 0 &&
      action->rate_bps == 0 && action->per_src_pps == 0)
    return VNET_API_ERROR_INVALID_VALUE;

  if (action->type == FASTACL_ACTION_TYPE_REDIRECT && action->redirect_sw_if_index != ~0u &&
      !vnet_sw_interface_is_api_valid (vnet_get_main (), action->redirect_sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;

  if (!fastacl_match_valid (match))
    return VNET_API_ERROR_INVALID_VALUE;

  return 0;
}

static u32
fastacl_rule_alloc (fastacl_main_t *fsm, u32 order, const fastacl_match_t *match,
		    const fastacl_action_t *action)
{
  fastacl_rule_t *rule;
  f64 now = vlib_time_now (fsm->vlib_main);

  pool_get_zero (fsm->rules, rule);
  rule->index = rule - fsm->rules;
  rule->order = order;
  rule->match = *match;
  rule->action = *action;
  rule->created_at = now;
  rule->expires_at = action->ttl_sec ? (now + (f64) action->ttl_sec) : 0.0;

  /* Auto-align IS_IP6 if an IPv6 IP set is referenced without explicit address */
  if (rule->match.flags & FASTACL_MATCH_DST_IPSET)
    {
      u8 set_ip6 = 0;
      if (fastacl_ipset_exists (rule->match.dst_ipset_id, &set_ip6) && set_ip6)
	rule->match.flags |= FASTACL_MATCH_IS_IP6;
    }
  if (rule->match.flags & FASTACL_MATCH_SRC_IPSET)
    {
      u8 set_ip6 = 0;
      if (fastacl_ipset_exists (rule->match.src_ipset_id, &set_ip6) && set_ip6)
	rule->match.flags |= FASTACL_MATCH_IS_IP6;
    }

  fastacl_per_worker_rule_vecs_validate (fsm, rule->index);
  fastacl_rule_gen_bump (fsm, rule->index);

  if (rule->action.sample_ratio)
    fsm->n_sample_rules++;

  return rule->index;
}

int
fastacl_rule_add (u32 order, const fastacl_match_t *match, const fastacl_action_t *action,
		  u32 *rule_index_out)
{
  fastacl_main_t *fsm = &fastacl_main;
  u32 rule_index;
  int rv;

  if ((rv = fastacl_rule_check (match, action)))
    return rv;

  fastacl_match_t norm = *match;
  if (norm.flags & FASTACL_MATCH_DST_IPSET)
    {
      u8 set_ip6 = 0;
      if (fastacl_ipset_exists (norm.dst_ipset_id, &set_ip6) && set_ip6)
	norm.flags |= FASTACL_MATCH_IS_IP6;
    }
  if (norm.flags & FASTACL_MATCH_SRC_IPSET)
    {
      u8 set_ip6 = 0;
      if (fastacl_ipset_exists (norm.src_ipset_id, &set_ip6) && set_ip6)
	norm.flags |= FASTACL_MATCH_IS_IP6;
    }

  if (fastacl_tss_rule_exists (fsm, order, &norm))
    return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;

  rule_index = fastacl_rule_alloc (fsm, order, &norm, action);
  fastacl_tss_insert_rule (fsm, rule_index);

  if (rule_index_out)
    *rule_index_out = rule_index;

  vlib_log_info (fsm->log_class, "rule add: index=%u order=%u", rule_index, order);

  return 0;
}

u32
fastacl_rule_add_batch (const u32 *orders, const fastacl_match_t *matches,
			const fastacl_action_t *actions, u32 count)
{
  fastacl_main_t *fsm = &fastacl_main;
  u32 n_added = 0;

  fsm->tss_bulk_mode = 1;

  for (u32 i = 0; i < count; i++)
    if (fastacl_rule_add (orders[i], &matches[i], &actions[i], 0) == 0)
      n_added++;

  fsm->tss_bulk_mode = 0;
  fastacl_tss_finalize (fsm);

  vlib_log_info (fsm->log_class, "rule add batch: %u of %u added", n_added, count);

  return n_added;
}

int
fastacl_rule_del (u32 rule_index)
{
  fastacl_main_t *fsm = &fastacl_main;
  fastacl_rule_t *rule;

  if (pool_is_free_index (fsm->rules, rule_index))
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  rule = pool_elt_at_index (fsm->rules, rule_index);

  if (rule->action.sample_ratio && fsm->n_sample_rules)
    fsm->n_sample_rules--;

  fastacl_tss_remove_rule (fsm, rule_index);
  pool_put (fsm->rules, rule);

  fastacl_per_worker_rule_reset (fsm, rule_index);
  fastacl_rule_gen_bump (fsm, rule_index);

  vlib_log_info (fsm->log_class, "rule del: index=%u", rule_index);

  return 0;
}

int
fastacl_rule_del_all (void)
{
  fastacl_main_t *fsm = &fastacl_main;
  fastacl_rule_t *rule;

  pool_foreach (rule, fsm->rules)
    {
      fastacl_per_worker_rule_reset (fsm, rule->index);
      fastacl_rule_gen_bump (fsm, rule->index);
    }

  pool_free (fsm->rules);
  fsm->n_sample_rules = 0;
  fastacl_tss_clear (fsm);

  vlib_log_info (fsm->log_class, "rule del all: all rules removed");

  return 0;
}
