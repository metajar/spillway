/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 FastNetMon (fastnetmon.com)
 * Modified for Spillway: initialize IP sets and active scrubbing tables per worker.
 */

#include <fastacl/fastacl.h>
#include <vlib/stats/stats.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>

extern int vnet_l2_feature_enable_disable (const char *arc_name, const char *node_name,
					   u32 sw_if_index, int enable_disable,
					   void *feature_config, u32 n_feature_config_bytes);

fastacl_main_t fastacl_main;

static clib_error_t *
fastacl_config (vlib_main_t *vm, unformat_input_t *input)
{
  fastacl_main_t *fsm = &fastacl_main;
  u32 buckets_val;
  u32 memory_mb_val;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "tss-bihash-buckets %u", &buckets_val))
	{
	  if (buckets_val > FASTACL_TSS_BUCKETS_MAX)
	    return clib_error_return (0, "tss-bihash-buckets exceeds %u", FASTACL_TSS_BUCKETS_MAX);
	  fsm->tss_buckets = clib_max (buckets_val, FASTACL_TSS_BUCKETS_MIN);
	}
      else if (unformat (input, "max-rules %u", &fsm->max_rules))
	{
	  if (!fsm->max_rules)
	    return clib_error_return (0, "max-rules must be positive");
	}
      else if (unformat (input, "max-tuples %u", &fsm->max_tuples))
	{
	  if (!fsm->max_tuples)
	    return clib_error_return (0, "max-tuples must be positive");
	}
      else if (unformat (input, "max-ipset-entries %u", &fsm->max_ipset_entries))
	{
	  if (!fsm->max_ipset_entries)
	    return clib_error_return (0, "max-ipset-entries must be positive");
	}
      else if (unformat (input, "tuple-memory %U", unformat_memory_size, &fsm->tuple_memory))
	{
	  if (!fsm->tuple_memory)
	    return clib_error_return (0, "tuple-memory must be positive");
	}
      else if (unformat (input, "tuple-merge on"))
	fsm->tuple_merge = 1;
      else if (unformat (input, "tuple-merge off"))
	fsm->tuple_merge = 0;
      else if (unformat (input, "tss-bihash-memory-mb %u", &memory_mb_val))
	vlib_log_warn (fsm->log_class, "tss-bihash-memory-mb is accepted for configuration "
				       "compatibility and has no effect: tuple-memory limits the "
				       "classifier tables");
      else if (unformat_skip_white_space (input) &&
	       unformat_check_input (input) == UNFORMAT_END_OF_INPUT)
	break;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  return 0;
}

VLIB_CONFIG_FUNCTION (fastacl_config, "fastacl");

static clib_error_t *
fastacl_init (vlib_main_t *vm)
{
  fastacl_main_t *fsm = &fastacl_main;
  fsm->vlib_main = vm;
  fsm->vnet_main = vnet_get_main ();

  fsm->tuple_by_mask = hash_create_mem (0, sizeof (fastacl_tuple_mask_t), sizeof (uword));

  fsm->tss_buckets = FASTACL_TSS_BUCKETS_DEFAULT;
  fsm->max_rules = 1024 * 1024;
  fsm->max_tuples = 256;
  fsm->max_ipset_entries = 1024 * 1024;
  fsm->tuple_merge = FASTACL_TUPLE_MERGE_DEFAULT;
  fsm->rule_stats_enabled = 1;

  vec_validate (fsm->per_worker, vlib_num_workers ());
  foreach_fastacl_per_worker (pw, fsm) { fastacl_scrub_worker_init (pw); }

  fastacl_ipset_init (fsm);
  fastacl_scrub_init (fsm);

  fsm->log_class = vlib_log_register_class ("fastacl", 0);

  fsm->rule_counters.stat_segment_name = "/fastacl/rule";

  fsm->rule_gen_stat_index = ~0u;

  return 0;
}

static clib_error_t *
fastacl_counters_main_loop_enter (vlib_main_t *vm)
{
  fastacl_main_t *fsm = &fastacl_main;

  vlib_validate_combined_counter (&fsm->rule_counters, 0);
  if (fsm->rule_counter_len == 0)
    fsm->rule_counter_len = 1;

  fsm->rule_gen_stat_index = vlib_stats_add_counter_vector ("/fastacl/rule/gen");
  if (fsm->rule_gen_stat_index != ~0u)
    {
      vlib_stats_validate (fsm->rule_gen_stat_index, 0, 0);
      fsm->rule_gen_len = 1;
    }

  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (fastacl_counters_main_loop_enter);

static void
fastacl_psample_close_all (fastacl_main_t *fsm)
{
  fsm->psample_enabled = 0;
  /* A worker may be mid-send on a per-worker socket: quiesce before closing. */
  vlib_worker_thread_barrier_sync (fsm->vlib_main);
  foreach_fastacl_per_worker (pw, fsm) { fastacl_psample_worker_close (&pw->psample); }
  vlib_worker_thread_barrier_release (fsm->vlib_main);
}

static int
fastacl_psample_open_all (fastacl_main_t *fsm)
{
  foreach_fastacl_per_worker (pw, fsm)
  {
    if (fastacl_psample_worker_open (&pw->psample) < 0)
      {
	fastacl_psample_close_all (fsm);
	return VNET_API_ERROR_SYSCALL_ERROR_1;
      }
  }

  fsm->psample_enabled = 1;
  return 0;
}

int
fastacl_psample_enable_disable (int enable)
{
  fastacl_main_t *fsm = &fastacl_main;

  if (!enable)
    {
      fastacl_psample_close_all (fsm);
      return 0;
    }

  if (fastacl_psample_init () < 0)
    return VNET_API_ERROR_FEATURE_DISABLED;

  return fastacl_psample_open_all (fsm);
}

VLIB_INIT_FUNCTION (fastacl_init);

VNET_FEATURE_INIT (fastacl_filter_ip4, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "fastacl-filter",
  .runs_before = VNET_FEATURES ("ip4-lookup"),
};
VNET_FEATURE_INIT (fastacl_filter_ip6, static) = {
  .arc_name = "ip6-unicast",
  .node_name = "fastacl-filter",
  .runs_before = VNET_FEATURES ("ip6-lookup"),
};
VNET_FEATURE_INIT (fastacl_filter_l2_ip4, static) = {
  .arc_name = "l2-input-ip4",
  .node_name = "fastacl-filter-l2",
};
VNET_FEATURE_INIT (fastacl_filter_l2_ip6, static) = {
  .arc_name = "l2-input-ip6",
  .node_name = "fastacl-filter-l2",
};

static const struct
{
  const char *arc_name;
  const char *node_name;
  u8 is_l2;
} fastacl_filter_arcs[] = {
  { "ip4-unicast", "fastacl-filter", 0 },
  { "ip6-unicast", "fastacl-filter", 0 },
  { "l2-input-ip4", "fastacl-filter-l2", 1 },
  { "l2-input-ip6", "fastacl-filter-l2", 1 },
};

static int
fastacl_arc_enable_disable (u32 i, u32 sw_if_index, int enable_disable)
{
  if (fastacl_filter_arcs[i].is_l2)
    return vnet_l2_feature_enable_disable (fastacl_filter_arcs[i].arc_name,
					   fastacl_filter_arcs[i].node_name, sw_if_index,
					   enable_disable, 0, 0);
  return vnet_feature_enable_disable (fastacl_filter_arcs[i].arc_name,
				      fastacl_filter_arcs[i].node_name, sw_if_index, enable_disable,
				      0, 0);
}

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "FastACL DDoS Filter",
};

static int
fastacl_interface_apply_arcs (fastacl_main_t *fsm, u32 sw_if_index, int enable_disable)
{
  u32 i;
  int rv = 0;

  for (i = 0; i < ARRAY_LEN (fastacl_filter_arcs); i++)
    if ((rv = fastacl_arc_enable_disable (i, sw_if_index, enable_disable)))
      break;

  if (rv)
    {
      while (i--)
	fastacl_arc_enable_disable (i, sw_if_index, !enable_disable);
      return rv;
    }

  fsm->enabled_interfaces = clib_bitmap_set (fsm->enabled_interfaces, sw_if_index, enable_disable);

  return 0;
}

int
fastacl_interface_enable_disable (u32 sw_if_index, int enable_disable)
{
  fastacl_main_t *fsm = &fastacl_main;

  if (!!clib_bitmap_get (fsm->enabled_interfaces, sw_if_index) == !!enable_disable)
    return 0;

  return fastacl_interface_apply_arcs (fsm, sw_if_index, enable_disable);
}

static void
fastacl_interface_scrub_set_locked (u32 sw_if_index, int scrub_enable)
{
  fastacl_main_t *fsm = &fastacl_main;

  if (clib_bitmap_get (fsm->scrub_disabled_interfaces, sw_if_index) != !scrub_enable)
    fsm->scrub_disabled_interfaces =
      clib_bitmap_set (fsm->scrub_disabled_interfaces, sw_if_index, !scrub_enable);
}

void
fastacl_interface_scrub_set (u32 sw_if_index, int scrub_enable)
{
  fastacl_main_t *fsm = &fastacl_main;

  /* Workers read this bitmap from the packet path: a set can reallocate it. */
  vlib_worker_thread_barrier_sync (fsm->vlib_main);
  fastacl_interface_scrub_set_locked (sw_if_index, scrub_enable);
  vlib_worker_thread_barrier_release (fsm->vlib_main);
}

static clib_error_t *
fastacl_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  fastacl_main_t *fsm = &fastacl_main;

  if (!is_add)
    {
      vlib_main_t *vm = vlib_get_main ();
      fastacl_rule_t *rule;
      vlib_worker_thread_barrier_sync (vm);
      fsm->enabled_interfaces = clib_bitmap_set (fsm->enabled_interfaces, sw_if_index, 0);
      fastacl_interface_scrub_set_locked (sw_if_index, 1);

      /* A redirect must not follow a reused interface index or fall back to routing.
       * Reinsert to refresh the action cached in singleton classifier entries. */
      pool_foreach (rule, fsm->rules)
	{
	  if (rule->action.type != FASTACL_ACTION_TYPE_REDIRECT ||
	      rule->action.redirect_sw_if_index != sw_if_index)
	    continue;
	  fastacl_tss_remove_rule (fsm, rule->index);
	  rule->action.type = FASTACL_ACTION_TYPE_DROP;
	  rule->action.redirect_sw_if_index = ~0u;
	  fastacl_tss_insert_rule (fsm, rule->index);
	}
      vlib_worker_thread_barrier_release (vm);
    }

  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (fastacl_sw_interface_add_del);
