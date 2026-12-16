/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 FastNetMon (fastnetmon.com)
 * Modified for Spillway: format byte/bit offsets, IP sets, negation, TTL/IP-ID/VLAN/substr,
 * police/redirect/shadow actions, and rule TTL.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <fastacl/fastacl.h>
#include <fastacl/fastacl_format.h>

static u8 *
format_si_scaled (u8 *s, f64 v, const char *unit, int *scaled)
{
  *scaled = 1;
  if (v >= 1e9)
    return format (s, "%.2f G%s", v / 1e9, unit);
  if (v >= 1e6)
    return format (s, "%.2f M%s", v / 1e6, unit);
  if (v >= 1e3)
    return format (s, "%.1f K%s", v / 1e3, unit);
  *scaled = 0;
  return s;
}

u8 *
format_fastacl_pps (u8 *s, va_list *args)
{
  f64 v = va_arg (*args, f64);
  int scaled;
  u8 *r = format_si_scaled (s, v, "pps", &scaled);
  return scaled ? r : format (s, "%.1f pps", v);
}

u8 *
format_fastacl_bps (u8 *s, va_list *args)
{
  f64 v = va_arg (*args, f64);
  int scaled;
  u8 *r = format_si_scaled (s, v, "bps", &scaled);
  return scaled ? r : format (s, "%.1f bps", v);
}

u8 *
format_fastacl_count_si (u8 *s, va_list *args)
{
  u64 v = va_arg (*args, u64);
  int scaled;
  u8 *r = format_si_scaled (s, (f64) v, "", &scaled);
  return scaled ? r : format (s, "%llu", v);
}

u8 *
format_fastacl_bytes_si (u8 *s, va_list *args)
{
  u64 v = va_arg (*args, u64);
  int scaled;
  u8 *r = format_si_scaled (s, (f64) v, "B", &scaled);
  return scaled ? r : format (s, "%llu B", v);
}

static u8 *
format_fastacl_rates (u8 *s, va_list *args)
{
  fastacl_rate_snapshot_t *snap = va_arg (*args, fastacl_rate_snapshot_t *);
  u8 *pps = format (0, "%U", format_fastacl_pps, snap->pps);
  u8 *l3 = format (0, "%U", format_fastacl_bps, snap->l3_bps);
  u8 *l1 = format (0, "%U", format_fastacl_bps, snap->l1_bps);

  s = format (s, "%-*v %-*v %-*v", clib_max (12, (u32) vec_len (pps)), pps,
	      clib_max (14, (u32) vec_len (l3)), l3, clib_max (14, (u32) vec_len (l1)), l1);

  vec_free (pps);
  vec_free (l3);
  vec_free (l1);
  return s;
}

const char *
fastacl_action_type_name (u8 type)
{
  switch (type)
    {
    case FASTACL_ACTION_TYPE_DROP:
      return "drop";
    case FASTACL_ACTION_TYPE_POLICE:
      return "police";
    case FASTACL_ACTION_TYPE_REDIRECT:
      return "redirect";
    case FASTACL_ACTION_TYPE_PERMIT:
      return "permit";
    default:
      return "unknown";
    }
}

/* VPP's field width can truncate; use it only to pad short columns. */
static u8 *
fastacl_format_col (u8 *s, u8 *value, u32 width)
{
  s = format (s, "%-*v", clib_max (width, (u32) vec_len (value)), value);
  vec_free (value);
  return s;
}

static u8 *
format_fastacl_prefix_value (u8 *s, fastacl_match_t *m, u32 flag)
{
  int is_dst = flag == FASTACL_MATCH_DST_PREFIX;
  u32 ipset_flag = is_dst ? FASTACL_MATCH_DST_IPSET : FASTACL_MATCH_SRC_IPSET;
  u32 ipset_id = is_dst ? m->dst_ipset_id : m->src_ipset_id;
  ip46_address_t *a = is_dst ? &m->dst_addr : &m->src_addr;
  u8 plen = is_dst ? m->dst_prefix_len : m->src_prefix_len;
  ip46_type_t type = (m->flags & FASTACL_MATCH_IS_IP6) ? IP46_TYPE_IP6 : IP46_TYPE_IP4;

  if (m->flags & flag)
    s = format (s, "%s%U/%u", (m->negate_flags & flag) ? "!" : "", format_ip46_address, a, type,
		plen);
  if (m->flags & ipset_flag)
    {
      fastacl_main_t *fsm = &fastacl_main;
      const char *sep = (m->flags & flag) ? "," : "";
      const char *neg = (m->negate_flags & ipset_flag) ? "!" : "";
      if (!pool_is_free_index (fsm->ipsets, ipset_id))
	return format (s, "%s%s@%s", sep, neg, pool_elt_at_index (fsm->ipsets, ipset_id)->name);
      return format (s, "%s%s@set:%u", sep, neg, ipset_id);
    }
  return (m->flags & flag) ? s : format (s, "*");
}

static u8 *
format_fastacl_prefix (u8 *s, va_list *args)
{
  fastacl_match_t *m = va_arg (*args, fastacl_match_t *);
  return fastacl_format_col (s, format_fastacl_prefix_value (0, m, va_arg (*args, u32)), 20);
}

static u8 *
format_fastacl_proto (u8 *s, va_list *args)
{
  fastacl_match_t *m = va_arg (*args, fastacl_match_t *);

  if (!(m->flags & FASTACL_MATCH_PROTO))
    return format (s, "*");
  return format (s, "%s%u", (m->negate_flags & FASTACL_MATCH_PROTO) ? "!" : "", m->proto);
}

static u8 *
format_fastacl_range (u8 *s, const char *neg, const char *label, u32 lo, u32 hi)
{
  if (lo == hi)
    return format (s, "%s%s=%u ", neg, label, lo);
  return format (s, "%s%s=%u-%u ", neg, label, lo, hi);
}

static u8 *
format_fastacl_fragment (u8 *s, fastacl_match_t *m)
{
  const char *neg = (m->negate_flags & FASTACL_MATCH_FRAGMENT) ? "!" : "";
  if (m->fragment_mask && m->fragment_mask != m->fragment_flags)
    return format (s, "%sfrag=0x%02x/0x%02x ", neg, m->fragment_flags, m->fragment_mask);
  return format (s, "%sfrag=0x%02x ", neg, m->fragment_flags);
}

static const char *
fastacl_offset_base_name (u8 base)
{
  switch (base)
    {
    case FASTACL_OFFSET_BASE_L3:
      return "l3";
    case FASTACL_OFFSET_BASE_L4:
      return "l4";
    case FASTACL_OFFSET_BASE_PAYLOAD:
      return "payload";
    default:
      return "?";
    }
}

static u8 *
format_fastacl_offsets (u8 *s, fastacl_match_t *m)
{
  u8 n = clib_min (m->n_offset_terms, (u8) FASTACL_MAX_OFFSET_TERMS);
  const char *neg = (m->negate_flags & FASTACL_MATCH_OFFSET) ? "!" : "";
  for (u8 i = 0; i < n; i++)
    {
      const fastacl_offset_term_t *t = &m->offset_terms[i];
      if (t->bit_offset == 0 && (t->bit_len % 8) == 0)
	s = format (s, "%soff=%s+%u/%uB=0x%llx", neg, fastacl_offset_base_name (t->base),
		    t->byte_offset, t->bit_len / 8, t->value);
      else
	s = format (s, "%soff=%s+%u.%u/%ub=0x%llx", neg, fastacl_offset_base_name (t->base),
		    t->byte_offset, t->bit_offset, t->bit_len, t->value);
      if (t->mask)
	s = format (s, "/0x%llx", t->mask);
      s = format (s, " ");
    }
  return s;
}

static u8 *
format_fastacl_match_extra_value (u8 *s, fastacl_match_t *m)
{
  u32 len0 = vec_len (s);

  if (m->flags & FASTACL_MATCH_DST_PORT)
    s = format_fastacl_range (s, (m->negate_flags & FASTACL_MATCH_DST_PORT) ? "!" : "", "dp",
			      m->dst_port_min, m->dst_port_max);
  if (m->flags & FASTACL_MATCH_SRC_PORT)
    s = format_fastacl_range (s, (m->negate_flags & FASTACL_MATCH_SRC_PORT) ? "!" : "", "sp",
			      m->src_port_min, m->src_port_max);
  if (m->flags & FASTACL_MATCH_EITHER_PORT)
    s = format_fastacl_range (s, (m->negate_flags & FASTACL_MATCH_EITHER_PORT) ? "!" : "", "ep",
			      m->either_port_min, m->either_port_max);
  if (m->flags & FASTACL_MATCH_ICMP_TYPE)
    s = format (s, "%sicmp-t=%u ", (m->negate_flags & FASTACL_MATCH_ICMP_TYPE) ? "!" : "",
		m->icmp_type);
  if (m->flags & FASTACL_MATCH_ICMP_CODE)
    s = format (s, "%sicmp-c=%u ", (m->negate_flags & FASTACL_MATCH_ICMP_CODE) ? "!" : "",
		m->icmp_code);
  if (m->flags & FASTACL_MATCH_TCP_FLAGS)
    s = format (s, "%sfl=0x%02x/0x%02x ", (m->negate_flags & FASTACL_MATCH_TCP_FLAGS) ? "!" : "",
		m->tcp_flags_value, m->tcp_flags_mask);
  if (m->flags & FASTACL_MATCH_PKT_LEN)
    s = format_fastacl_range (s, (m->negate_flags & FASTACL_MATCH_PKT_LEN) ? "!" : "", "len",
			      m->pkt_len_min, m->pkt_len_max);
  if (m->flags & FASTACL_MATCH_DSCP)
    s = format (s, "%sdscp=%u ", (m->negate_flags & FASTACL_MATCH_DSCP) ? "!" : "", m->dscp);
  if (m->flags & FASTACL_MATCH_FRAGMENT)
    s = format_fastacl_fragment (s, m);
  if (m->flags & FASTACL_MATCH_TTL)
    s = format_fastacl_range (s, (m->negate_flags & FASTACL_MATCH_TTL) ? "!" : "", "ttl",
			      m->ttl_min, m->ttl_max);
  if (m->flags & FASTACL_MATCH_IP_ID)
    s = format_fastacl_range (s, (m->negate_flags & FASTACL_MATCH_IP_ID) ? "!" : "", "ipid",
			      m->ip_id_min, m->ip_id_max);
  if (m->flags & FASTACL_MATCH_VLAN)
    s = format (s, "%svlan=%u ", (m->negate_flags & FASTACL_MATCH_VLAN) ? "!" : "", m->vlan_id);
  if (m->flags & FASTACL_MATCH_OFFSET)
    s = format_fastacl_offsets (s, m);
  if (m->flags & FASTACL_MATCH_SUBSTR)
    s = format (s, "%ssubstr=%uB ", (m->negate_flags & FASTACL_MATCH_SUBSTR) ? "!" : "",
		m->substr_len);
  if (vec_len (s) == len0)
    s = format (s, "*");
  return s;
}

static u8 *
format_fastacl_match_extra (u8 *s, va_list *args)
{
  return fastacl_format_col (
    s, format_fastacl_match_extra_value (0, va_arg (*args, fastacl_match_t *)), 32);
}

static u8 *
format_fastacl_order_col (u8 *s, va_list *args)
{
  u32 v = va_arg (*args, u32);
  return fastacl_format_col (s, format (0, "%u", v), 8);
}

static u8 *
format_fastacl_count_col (u8 *s, va_list *args)
{
  u64 v = va_arg (*args, u64);
  return fastacl_format_col (s, format (0, "%llu", v), 12);
}

static u8 *
format_fastacl_action_col (u8 *s, va_list *args)
{
  const fastacl_action_t *a = va_arg (*args, const fastacl_action_t *);
  u8 *value = format (0, "%s", fastacl_action_type_name (a->type));
  if (a->shadow)
    value = format (value, "(S)");
  if (a->set_dscp_valid)
    value = format (value, "/d%u", a->set_dscp);
  return fastacl_format_col (s, value, 12);
}

void
fastacl_show_one_rule (vlib_main_t *vm, fastacl_rule_t *rule)
{
  fastacl_match_t *m = &rule->match;

  vlib_cli_output (vm, "%-8u %U %U %U %-8U %U %U %U %U %U", rule->index, format_fastacl_order_col,
		   rule->order, format_fastacl_prefix, m, FASTACL_MATCH_DST_PREFIX,
		   format_fastacl_prefix, m, FASTACL_MATCH_SRC_PREFIX, format_fastacl_proto, m,
		   format_fastacl_match_extra, m, format_fastacl_action_col, &rule->action,
		   format_fastacl_count_col, rule->packet_count, format_fastacl_count_col,
		   rule->byte_count, format_fastacl_rates, &rule->rate_snap);
}
