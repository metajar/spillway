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

/* Only the main thread changes the rule pool. */
static u32 n_ttl_rules;

/* Per-source rate-limit buckets are keyed by a hash of (source address, rule
 * index); the entries owned by a deleted rule cannot be located individually,
 * so the whole table is flushed.  Token state is soft and rules change only on
 * the control plane. */
static void
fastacl_rule_src_rl_flush (fastacl_main_t *fsm)
{
  foreach_fastacl_per_worker (pw, fsm)
  {
    if (pw->src_rl_table)
      vec_zero (pw->src_rl_table);
  }
}

/* A rule referencing an IPv6-only IP set without an explicit address family
 * is pinned to IPv6: without the flag the rule would be checked, deduplicated
 * and budgeted against the IPv4 tuples while being stored in the IPv6 ones. */
static void
fastacl_rule_normalize_match (fastacl_match_t *match)
{
  if (match->flags & FASTACL_MATCH_DST_IPSET)
    {
      u8 set_ip6 = 0;
      if (fastacl_ipset_exists (match->dst_ipset_id, &set_ip6) && set_ip6)
	match->flags |= FASTACL_MATCH_IS_IP6;
    }
  if (match->flags & FASTACL_MATCH_SRC_IPSET)
    {
      u8 set_ip6 = 0;
      if (fastacl_ipset_exists (match->src_ipset_id, &set_ip6) && set_ip6)
	match->flags |= FASTACL_MATCH_IS_IP6;
    }
}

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
  if (rule->expires_at > 0.0)
    n_ttl_rules++;

  fastacl_per_worker_rule_vecs_validate (fsm, rule->index);
  fastacl_rule_gen_bump (fsm, rule->index);

  if (rule->action.sample_ratio)
    fsm->n_sample_rules++;

  return rule->index;
}

/* Called with the worker barrier held: mutates the rule pool, the tuple tables
 * and the per-worker rule vectors, all of which workers read lock-free. */
static int
fastacl_rule_add_locked (u32 order, const fastacl_match_t *norm, const fastacl_action_t *action,
			 u32 *rule_index_out)
{
  fastacl_main_t *fsm = &fastacl_main;
  u32 rule_index;

  if (fastacl_tss_rule_exists (fsm, order, norm))
    return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;

  if (pool_elts (fsm->rules) >= fsm->max_rules || !fastacl_tss_rule_fits (fsm, norm))
    return VNET_API_ERROR_TABLE_TOO_BIG;

  rule_index = fastacl_rule_alloc (fsm, order, norm, action);
  fastacl_tss_insert_rule (fsm, rule_index);

  if (rule_index_out)
    *rule_index_out = rule_index;

  return 0;
}

int
fastacl_rule_add (u32 order, const fastacl_match_t *match, const fastacl_action_t *action,
		  u32 *rule_index_out)
{
  fastacl_main_t *fsm = &fastacl_main;
  u32 rule_index = ~0u;
  int rv;

  if ((rv = fastacl_rule_check (match, action)))
    return rv;

  fastacl_match_t norm = *match;
  fastacl_rule_normalize_match (&norm);

  vlib_worker_thread_barrier_sync (fsm->vlib_main);
  rv = fastacl_rule_add_locked (order, &norm, action, &rule_index);
  vlib_worker_thread_barrier_release (fsm->vlib_main);

  if (rule_index_out)
    *rule_index_out = rule_index;

  if (rv == 0)
    vlib_log_info (fsm->log_class, "rule add: index=%u order=%u", rule_index, order);

  return rv;
}

/* Entries that are invalid or duplicates are skipped; *n_added_out counts the
 * rest.  Returns TABLE_TOO_BIG if at least one entry was refused for lack of room. */
int
fastacl_rule_add_batch (const u32 *orders, const fastacl_match_t *matches,
			const fastacl_action_t *actions, u32 count, u32 *n_added_out)
{
  fastacl_main_t *fsm = &fastacl_main;
  u32 n_added = 0;
  int rv = 0;
  u32 *ok_orders = 0;
  fastacl_match_t *ok_matches = 0;
  fastacl_action_t *ok_actions = 0;

  /* Same per-entry validation and normalization as fastacl_rule_add, before
   * the barrier: an entry a single add would reject is not added at all. */
  for (u32 i = 0; i < count; i++)
    {
      if (fastacl_rule_check (&matches[i], &actions[i]))
	continue;

      fastacl_match_t norm = matches[i];
      fastacl_rule_normalize_match (&norm);
      vec_add1 (ok_orders, orders[i]);
      vec_add1 (ok_matches, norm);
      vec_add1 (ok_actions, actions[i]);
    }

  fsm->tss_bulk_mode = 1;

  /* One barrier for the whole batch instead of one per rule. */
  vlib_worker_thread_barrier_sync (fsm->vlib_main);
  for (u32 i = 0; i < vec_len (ok_orders); i++)
    {
      int entry_rv = fastacl_rule_add_locked (ok_orders[i], &ok_matches[i], &ok_actions[i], 0);
      if (entry_rv == 0)
	n_added++;
      else if (entry_rv == VNET_API_ERROR_TABLE_TOO_BIG)
	rv = entry_rv;
    }

  fsm->tss_bulk_mode = 0;
  fastacl_tss_finalize (fsm);
  vlib_worker_thread_barrier_release (fsm->vlib_main);

  vec_free (ok_orders);
  vec_free (ok_matches);
  vec_free (ok_actions);

  vlib_log_info (fsm->log_class, "rule add batch: %u of %u added", n_added, count);

  *n_added_out = n_added;
  return rv;
}

/* Called with the worker barrier held.  Returns nonzero if the rule owned
 * per-source buckets: the caller must flush them before releasing the barrier,
 * so that the freed index does not inherit them. */
static int
fastacl_rule_del_locked (u32 rule_index)
{
  fastacl_main_t *fsm = &fastacl_main;
  fastacl_rule_t *rule = pool_elt_at_index (fsm->rules, rule_index);
  int had_src_rl = rule->action.per_src_pps != 0;

  if (rule->action.sample_ratio && fsm->n_sample_rules)
    fsm->n_sample_rules--;
  if (rule->expires_at > 0.0)
    n_ttl_rules--;

  fastacl_tss_remove_rule (fsm, rule_index);
  pool_put (fsm->rules, rule);

  fastacl_per_worker_rule_reset (fsm, rule_index);
  fastacl_rule_gen_bump (fsm, rule_index);

  return had_src_rl;
}

int
fastacl_rule_del (u32 rule_index)
{
  fastacl_main_t *fsm = &fastacl_main;

  if (pool_is_free_index (fsm->rules, rule_index))
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  vlib_worker_thread_barrier_sync (fsm->vlib_main);
  if (fastacl_rule_del_locked (rule_index))
    fastacl_rule_src_rl_flush (fsm);
  vlib_worker_thread_barrier_release (fsm->vlib_main);

  vlib_log_info (fsm->log_class, "rule del: index=%u", rule_index);

  return 0;
}

int
fastacl_rule_del_all (void)
{
  fastacl_main_t *fsm = &fastacl_main;
  fastacl_rule_t *rule;

  vlib_worker_thread_barrier_sync (fsm->vlib_main);
  pool_foreach (rule, fsm->rules)
    fastacl_rule_gen_bump (fsm, rule->index);
  fastacl_per_worker_rule_reset_all (fsm);
  fastacl_rule_src_rl_flush (fsm);

  pool_free (fsm->rules);
  fsm->n_sample_rules = 0;
  n_ttl_rules = 0;
  fastacl_tss_clear (fsm);
  vlib_worker_thread_barrier_release (fsm->vlib_main);

  vlib_log_info (fsm->log_class, "rule del all: all rules removed");

  return 0;
}

static uword
fastacl_rule_reaper_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  fastacl_main_t *fsm = &fastacl_main;

  while (1)
    {
      vlib_process_suspend (vm, 1.0);
      /* Not in a process of its own: with two in the plugin, ASan loses track of the
       * stack switches and VPP exits. */
      fastacl_update_ring_loss (vm);
      if (n_ttl_rules == 0)
	continue;

      fastacl_rule_t *rule;
      u32 *expired = 0;
      f64 now = vlib_time_now (vm);

      pool_foreach (rule, fsm->rules)
	{
	  if (rule->expires_at > 0.0 && now >= rule->expires_at)
	    vec_add1 (expired, rule->index);
	}
      if (!expired)
	continue;

      /* Stop the workers once for the whole sweep, and flush the per-source
       * buckets once. */
      int flush_src_rl = 0;
      vlib_worker_thread_barrier_sync (vm);
      for (u32 i = 0; i < vec_len (expired); i++)
	flush_src_rl |= fastacl_rule_del_locked (expired[i]);
      if (flush_src_rl)
	fastacl_rule_src_rl_flush (fsm);
      vlib_worker_thread_barrier_release (vm);

      for (u32 i = 0; i < vec_len (expired); i++)
	vlib_log_info (fsm->log_class, "rule expired: index=%u", expired[i]);
      vec_free (expired);
    }

  return 0;
}

VLIB_REGISTER_NODE (fastacl_rule_reaper_node, static) = {
  .function = fastacl_rule_reaper_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "fastacl-rule-reaper",
};
