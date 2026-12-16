/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 FastNetMon (fastnetmon.com)
 * Modified for Spillway: threaded linear L3 byte length into field matching for offset rules.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vlib/stats/stats.h>
#include <fastacl/fastacl.h>

#include <vppinfra/bihash_24_8.h>
#include <vppinfra/bihash_template.h>
#include <vppinfra/bihash_template.c>

#include <vppinfra/bihash_40_8.h>
#include <vppinfra/bihash_template.h>
#include <vppinfra/bihash_template.c>

/* Every tuple's bihash has a heap of its own, in a region of address space that
 * only takes memory as it is written.  In a heap the tables share with anything,
 * a table needs one free block of its size: tables of several sizes come and go,
 * and dlmalloc cannot even reuse the hole of an equal table, as an aligned
 * request needs slack.  Bytes enough were free and VPP still panicked.
 * Regions are equally sized and kept for reuse, linked through their first
 * word, so a rule moved between tuples under the barrier cannot run out.
 *
 * Workers search these tables without a lock.  A region is freed or reused only
 * with the worker barrier held, and after its tuple has left the index vectors
 * workers walk (tuple_index_v4, tuple_index_v6). */
#define TUPLE_REGION_ALIGN (2ULL << 20) /* a huge page */
static void *tuple_region_free_list;
static uword tuple_region_size;
static u8 tuple_region_huge;

static u32 n_tuple_regions;

/* Bytes charged to live tuples' tables, at most fsm->tuple_memory. */
static uword tuple_memory_used;

/* Main-heap bytes rules and IP sets may take; measured at startup. */
static uword heap_budget;

static_always_inline u32 **
tuple_family_vec (fastacl_main_t *fsm, int is_ip6)
{
  return is_ip6 ? &fsm->tuple_index_v6 : &fsm->tuple_index_v4;
}

static_always_inline void
tuple_chain_free (fastacl_main_t *fsm, fastacl_tuple_t *t, u32 chain_index)
{
  fastacl_chain_free_resources (pool_elt_at_index (fsm->chains, chain_index));
  pool_put_index (fsm->chains, chain_index);
  fastacl_u32_vec_remove_value (&t->chain_indices, chain_index);
}

static int
tuple_regions_reserve (u32 n)
{
  for (void **r = &tuple_region_free_list; n; r = *r, n--)
    if (*r == 0)
      {
	void *map = mmap (0, tuple_region_size + TUPLE_REGION_ALIGN, PROT_READ | PROT_WRITE,
			  MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
	if (map == MAP_FAILED)
	  return 0;

	void *base =
	  uword_to_pointer (round_pow2 (pointer_to_uword (map), TUPLE_REGION_ALIGN), void *);
	if (base != map)
	  munmap (map, base - map);
	munmap (base + tuple_region_size, map + TUPLE_REGION_ALIGN - base);
	if (tuple_region_huge)
	  madvise (base, tuple_region_size, MADV_HUGEPAGE);
	*r = base;
	n_tuple_regions++;
      }
  return 1;
}

static clib_mem_heap_t *
tuple_heap_create (void)
{
  void *base = tuple_region_free_list;

  tuple_region_free_list = *(void **) base;
  return clib_mem_create_heap (base, tuple_region_size, 0 /* is_locked */, "fastacl tuple");
}

static void
tuple_heap_destroy (clib_mem_heap_t *heap)
{
  void *base = clib_mem_get_heap_base (heap);

  ASSERT (vlib_worker_thread_barrier_held ());
  clib_mem_destroy_heap (heap);
  madvise (base, tuple_region_size, MADV_DONTNEED);
  *(void **) base = tuple_region_free_list;
  tuple_region_free_list = base;
}

static void
tuple_free_resources (fastacl_tuple_t *t)
{
  if (t->hash_initialized)
    {
      clib_mem_heap_t *old_heap = clib_mem_set_heap (t->heap);
      switch (t->width)
	{
#define _(sz, bytes, field)                                                                        \
  case FASTACL_TSS_W_##sz:                                                                         \
    clib_bihash_free_##sz (&t->field);                                                             \
    break;
	  foreach_fastacl_tss_width
#undef _
	}
      clib_mem_set_heap (old_heap);
      tuple_heap_destroy (t->heap);
      t->hash_initialized = 0;
      tuple_memory_used -= t->memory_bytes;
    }
  vec_free (t->hash_name);
  vec_free (t->chain_indices);
}

static_always_inline u32
masked_ip4 (u32 flags, u32 want_flag, u32 addr, u8 plen)
{
  return (flags & want_flag) ? (addr & fastacl_ip4_mask (plen)) : 0;
}

static_always_inline int
rule_is_family_agnostic (const fastacl_match_t *m)
{
  return (m->flags & (FASTACL_MATCH_ADDR_BITS | FASTACL_MATCH_DST_IPSET | FASTACL_MATCH_SRC_IPSET |
		      FASTACL_MATCH_IS_IP6)) == 0;
}

static_always_inline int
rule_family (const fastacl_match_t *m)
{
  return !!(m->flags & FASTACL_MATCH_IS_IP6);
}

static_always_inline u8
mask_prefix_set (fastacl_tuple_mask_t *mask, u32 flag, u8 plen)
{
  if (plen)
    mask->flags |= flag;
  else
    mask->flags &= ~flag;
  return plen;
}

static_always_inline u8
match_prefix_len (const fastacl_match_t *m, u32 flag, u8 plen)
{
  return (m->flags & flag) ? plen : 0;
}

static_always_inline void
mask_from_rule (const fastacl_match_t *m, int is_ip6, fastacl_tuple_mask_t *out)
{
  u32 pos_flags = m->flags & ~m->negate_flags;
  clib_memset (out, 0, sizeof (*out));
  out->flags = pos_flags & FASTACL_MATCH_PROTO;
  out->dst_plen = mask_prefix_set (out, FASTACL_MATCH_DST_PREFIX,
				   (pos_flags & FASTACL_MATCH_DST_PREFIX) ? m->dst_prefix_len : 0);
  out->src_plen = mask_prefix_set (out, FASTACL_MATCH_SRC_PREFIX,
				   (pos_flags & FASTACL_MATCH_SRC_PREFIX) ? m->src_prefix_len : 0);
  out->is_ip6 = is_ip6;
}

static_always_inline int
mask_eq (const fastacl_tuple_mask_t *a, const fastacl_tuple_mask_t *b)
{
  return clib_memcmp (a, b, sizeof (*a)) == 0;
}

static_always_inline int
mask_covers (const fastacl_tuple_mask_t *t, const fastacl_tuple_mask_t *r)
{
  return t->is_ip6 == r->is_ip6 && !(t->flags & ~r->flags) && t->dst_plen <= r->dst_plen &&
	 t->src_plen <= r->src_plen;
}

static_always_inline u32
mask_specificity (const fastacl_tuple_mask_t *m)
{
  return 2 * (m->dst_plen + m->src_plen) + !!(m->flags & FASTACL_MATCH_PROTO);
}

static_always_inline u8
plen_relax_ip4 (u8 plen, int gentle)
{
  if (plen == 32)
    return gentle ? 29 : 26;
  if (plen > 24)
    return plen - (gentle ? 2 : 5);
  if (plen > 16)
    return plen - (gentle ? 1 : 4);
  if (plen > 8)
    return plen - (gentle ? 1 : 2);
  return plen;
}

static_always_inline u8
plen_relax_ip6 (u8 plen)
{
  if (plen == 128)
    return 64;
  return plen >= 64 ? 56 : plen - plen % 8;
}

static_always_inline u8
plen_relax (u8 plen, int is_ip6, int gentle)
{
  return is_ip6 ? plen_relax_ip6 (plen) : plen_relax_ip4 (plen, gentle);
}

static_always_inline void
mask_drop_weaker_addr (fastacl_tuple_mask_t *m)
{
  if (!m->dst_plen || !m->src_plen)
    return;
  if (m->src_plen + FASTACL_TM_ADDR_DELTA < m->dst_plen)
    m->src_plen = mask_prefix_set (m, FASTACL_MATCH_SRC_PREFIX, 0);
  else if (m->dst_plen + FASTACL_TM_ADDR_DELTA < m->src_plen)
    m->dst_plen = mask_prefix_set (m, FASTACL_MATCH_DST_PREFIX, 0);
}

static_always_inline void
mask_relax (fastacl_tuple_mask_t *m, int gentle)
{
  mask_drop_weaker_addr (m);
  m->dst_plen =
    mask_prefix_set (m, FASTACL_MATCH_DST_PREFIX, plen_relax (m->dst_plen, m->is_ip6, gentle));
  m->src_plen =
    mask_prefix_set (m, FASTACL_MATCH_SRC_PREFIX, plen_relax (m->src_plen, m->is_ip6, gentle));
}

static_always_inline u8
mask_field_plen (const fastacl_tuple_mask_t *m, int is_src)
{
  return is_src ? m->src_plen : m->dst_plen;
}

static_always_inline void
mask_field_set (fastacl_tuple_mask_t *m, int is_src, u8 plen)
{
  if (is_src)
    m->src_plen = mask_prefix_set (m, FASTACL_MATCH_SRC_PREFIX, plen);
  else
    m->dst_plen = mask_prefix_set (m, FASTACL_MATCH_DST_PREFIX, plen);
}

static_always_inline void
tss_key_pack (clib_bihash_kv_24_8_t *kv, u32 src, u32 dst, u8 proto, u64 key2)
{
  kv->key[0] = ((u64) src << 32) | dst;
  kv->key[1] = proto;
  kv->key[2] = key2;
}

static_always_inline void
key_from_fields_ip4 (u32 flags, u32 dst, u8 dst_plen, u32 src, u8 src_plen, u8 proto,
		     clib_bihash_kv_24_8_t *kv)
{
  tss_key_pack (kv, masked_ip4 (flags, FASTACL_MATCH_SRC_PREFIX, src, src_plen),
		masked_ip4 (flags, FASTACL_MATCH_DST_PREFIX, dst, dst_plen),
		(flags & FASTACL_MATCH_PROTO) ? proto : 0, 0);
}

static_always_inline void
key_from_rule_ip4 (const fastacl_tuple_mask_t *mask, const fastacl_match_t *m,
		   clib_bihash_kv_24_8_t *kv)
{
  key_from_fields_ip4 (mask->flags, m->dst_addr.ip4.as_u32, mask->dst_plen, m->src_addr.ip4.as_u32,
		       mask->src_plen, m->proto, kv);
}

static_always_inline void
key_from_packet_ip4 (const fastacl_tuple_mask_t *mask, ip4_header_t *ip, u8 pkt_proto,
		     clib_bihash_kv_24_8_t *kv)
{
  key_from_fields_ip4 (mask->flags, ip->dst_address.as_u32, mask->dst_plen, ip->src_address.as_u32,
		       mask->src_plen, pkt_proto, kv);
}

static_always_inline void
tss6_key_pack (clib_bihash_kv_40_8_t *kv, u64 da0, u64 da1, u64 sa0, u64 sa1, u64 proto)
{
  kv->key[0] = da0;
  kv->key[1] = da1;
  kv->key[2] = sa0;
  kv->key[3] = sa1;
  kv->key[4] = proto;
}

static_always_inline void
key_from_fields_ip6 (u32 flags, const ip6_address_t *dst, u8 dst_plen, const ip6_address_t *src,
		     u8 src_plen, u8 proto, clib_bihash_kv_40_8_t *kv)
{
  u64 da0 = 0, da1 = 0, sa0 = 0, sa1 = 0;

  if (flags & FASTACL_MATCH_DST_PREFIX)
    fastacl_ip6_apply_mask (dst, dst_plen, &da0, &da1);
  if (flags & FASTACL_MATCH_SRC_PREFIX)
    fastacl_ip6_apply_mask (src, src_plen, &sa0, &sa1);

  tss6_key_pack (kv, da0, da1, sa0, sa1, (flags & FASTACL_MATCH_PROTO) ? proto : 0);
}

static_always_inline void
key_from_rule_ip6 (const fastacl_tuple_mask_t *mask, const fastacl_match_t *m,
		   clib_bihash_kv_40_8_t *kv)
{
  key_from_fields_ip6 (mask->flags, &m->dst_addr.ip6, mask->dst_plen, &m->src_addr.ip6,
		       mask->src_plen, m->proto, kv);
}

static_always_inline void
key_from_packet_ip6 (const fastacl_tuple_mask_t *mask, ip6_header_t *ip6, u8 pkt_proto,
		     clib_bihash_kv_40_8_t *kv)
{
  key_from_fields_ip6 (mask->flags, &ip6->dst_address, mask->dst_plen, &ip6->src_address,
		       mask->src_plen, pkt_proto, kv);
}

static_always_inline int
tss_full_rule_match_ip6 (const fastacl_main_t *fsm, const fastacl_match_t *m,
			 const fastacl_parsed_t *p)
{
  const ip6_header_t *ip6 = (const ip6_header_t *) p->ip0;

  if (!(m->flags & FASTACL_MATCH_IS_IP6) &&
      (m->flags & (FASTACL_MATCH_ADDR_BITS | FASTACL_MATCH_DST_IPSET | FASTACL_MATCH_SRC_IPSET)))
    return 0;
  if (!fastacl_ip6_prefix_match (m->flags, m->negate_flags, FASTACL_MATCH_DST_PREFIX,
				 &ip6->dst_address, &m->dst_addr.ip6, m->dst_prefix_len))
    return 0;
  if (!fastacl_ip6_prefix_match (m->flags, m->negate_flags, FASTACL_MATCH_SRC_PREFIX,
				 &ip6->src_address, &m->src_addr.ip6, m->src_prefix_len))
    return 0;
  return fastacl_match_fields (fsm, m, p);
}

static_always_inline int
mask_is_compact (const fastacl_tuple_mask_t *mask)
{
  if (mask->is_ip6)
    return !(mask->flags & (FASTACL_MATCH_SRC_PREFIX | FASTACL_MATCH_PROTO));

  return !(mask->flags & FASTACL_MATCH_SRC_PREFIX) || !(mask->flags & FASTACL_MATCH_PROTO);
}

static_always_inline u8
tuple_width (const fastacl_tuple_mask_t *mask)
{
  if (mask->is_ip6)
    return mask_is_compact (mask) ? FASTACL_TSS_W_16_8 : FASTACL_TSS_W_40_8;

  return mask_is_compact (mask) ? FASTACL_TSS_W_8_8 : FASTACL_TSS_W_24_8;
}

static_always_inline clib_bihash_kv_8_8_t
tss4_compact_kv (const clib_bihash_kv_24_8_t *kv, u64 value)
{
  clib_bihash_kv_8_8_t k = { .key = kv->key[0] | (kv->key[1] << 32), .value = value };
  return k;
}

static_always_inline clib_bihash_kv_16_8_t
tss6_compact_kv (const clib_bihash_kv_40_8_t *kv, u64 value)
{
  clib_bihash_kv_16_8_t k = { .key = { kv->key[0], kv->key[1] }, .value = value };
  return k;
}

static_always_inline int
rule_key_complete (const fastacl_rule_t *rule)
{
  const fastacl_match_t *m = &rule->match;
  const u32 keyed = FASTACL_MATCH_DST_PREFIX | FASTACL_MATCH_SRC_PREFIX | FASTACL_MATCH_PROTO |
		    FASTACL_MATCH_IS_IP6;
  return (m->flags & ~keyed) == 0 && m->negate_flags == 0 && rule->expires_at == 0.0;
}

#define _(sz, bytes, field) fastacl_tss_bihash_ops (sz)
foreach_fastacl_tss_width;
#undef _

#define _(f, csz, wsz, cfield, wfield, conv)                                                       \
  fastacl_tss_family_ops (f, csz, wsz, cfield, wfield, conv)
foreach_fastacl_tss_family;
#undef _

void
fastacl_tss_clear (fastacl_main_t *fsm)
{
  fastacl_tuple_t *t;
  fastacl_chain_t *c;

  vec_free (fsm->tuple_index_v4);
  vec_free (fsm->tuple_index_v6);
  pool_foreach (t, fsm->tuples)
    {
      hash_unset_mem_free (&fsm->tuple_by_mask, &t->mask);
      tuple_free_resources (t);
    }
  pool_free (fsm->tuples);

  pool_foreach (c, fsm->chains)
    fastacl_chain_free_resources (c);
  pool_free (fsm->chains);

  hash_free (fsm->tuple_by_mask);
  fsm->tuple_by_mask = hash_create_mem (0, sizeof (fastacl_tuple_mask_t), sizeof (uword));
}

/* Bytes one tuple's bihash takes: the bucket array plus the first
 * chunk of value pages, derived from the bucket count and the variant's layout
 * (the FASTACL_TSS_*_KVP_* enums).  clib_bihash_init2 rounds the bucket count
 * up to a power of two; a bucket is sizeof (u64) (static-asserted in
 * bihash_template.h) and both allocations come from the tuple's heap.  The
 * variants without bucket-level KVPs instantiate lazily and pay on the first
 * rule insert instead; the others take the value chunk on first overflow. */
static uword
tuple_bihash_bucket_bytes (u32 nbuckets, u8 width)
{
  uword n = (uword) 1 << max_log2 (nbuckets);
  uword kvp = 0, page = 0;

  switch (width)
    {
#define _(sz, bytes, field)                                                                        \
  case FASTACL_TSS_W_##sz:                                                                         \
    page = FASTACL_TSS_##sz##_KVP_PER_PAGE * sizeof (clib_bihash_kv_##sz##_t);                     \
    kvp = FASTACL_TSS_##sz##_KVP_AT_BUCKET_LEVEL * page;                                           \
    break;
      foreach_fastacl_tss_width
#undef _
    }
  return n * (sizeof (u64) + kvp) + FASTACL_TSS_VALUE_CHUNK_PAGES * page;
}

/* Most bytes of value pages one more rule takes in a tuple's bihash. */
static uword
tuple_rule_bytes (u8 width)
{
  switch (width)
    {
#define _(sz, bytes, field)                                                                        \
  case FASTACL_TSS_W_##sz:                                                                         \
    return FASTACL_TSS_SLOTS_PER_RULE * sizeof (clib_bihash_kv_##sz##_t);
      foreach_fastacl_tss_width
#undef _
    }
  return 0;
}

static int
tuple_memory_has_room (const fastacl_main_t *fsm, uword needed_bytes)
{
  return tuple_memory_used + needed_bytes <= fsm->tuple_memory;
}

/* A failed allocation in a pool, a vector or a hash kills the dataplane instead
 * of failing the add.  So rules and IP sets are admitted against one byte budget
 * (see fastacl_tss_heap_budget_init); tuple tables have tuple-memory instead.
 * Asking the allocator here for the space actually left would walk the whole
 * heap under the worker barrier, which can spin forever.  The floor has
 * to hold what is not counted here.
 *
 * Deleting single rules keeps the rule pool and the per-worker vectors at
 * their high-water mark, so a free pool slot stays charged the retained size
 * until delete-all releases them. */
static uword
heap_budget_used (const fastacl_main_t *fsm, u32 n_new_rules, uword ipset_entry_bytes)
{
  uword n_rules = pool_elts (fsm->rules) + n_new_rules;
  uword n_slots = clib_max (vec_len (fsm->rules), n_rules);
  uword per_worker = (vlib_num_workers () + 1) * FASTACL_RULE_WORKER_HEAP_BYTES;

  return n_rules * (FASTACL_RULE_HEAP_BYTES + per_worker) +
	 (n_slots - n_rules) * (FASTACL_RULE_HEAP_RETAINED_BYTES + per_worker) +
	 (uword) fsm->n_ipset_entries * ipset_entry_bytes +
	 (uword) fsm->n_ipset_tables * FASTACL_IPSET_TABLE_HEAP_BYTES +
	 (uword) vec_len (fsm->tuples) * FASTACL_TUPLE_HEAP_BYTES;
}

u8 *
format_fastacl_memory (u8 *s, va_list *args)
{
  const fastacl_main_t *fsm = va_arg (*args, const fastacl_main_t *);

  s = format (s, "tuple memory: %wu of %wu bytes used, %u tuples, %u mappings\n", tuple_memory_used,
	      fsm->tuple_memory, pool_elts (fsm->tuples), n_tuple_regions);
  return format (s, "main-heap budget: %wu of %wu bytes used, %u rules, %u IP set entries",
		 heap_budget_used (fsm, 0, FASTACL_IPSET_ENTRY_HEAP_BYTES), heap_budget,
		 pool_elts (fsm->rules), fsm->n_ipset_entries);
}

/* Not a second budget: the budget says how many bytes may be used, and this only
 * whether a growing vector or hash finds the one block it needs among them, or
 * in the stats segment, which has no budget.  It keeps no count, so there is
 * nothing to disagree with the budget.  Take the blocks an add is about to ask for, all at once,
 * linked through their first word; if that works they are given back and the add finds them.  This
 * costs a few allocator calls, not a heap walk. */
static int
heap_hold (void *heap, uword bytes, void **held)
{
  void **block = clib_mem_heap_alloc_aligned_or_null (heap, bytes + CLIB_CACHE_LINE_BYTES,
						      CLIB_CACHE_LINE_BYTES);

  if (!block)
    return 0;
  *block = *held;
  *held = block;
  return 1;
}

static void
heap_held_free (void *heap, void *held)
{
  while (held)
    {
      void *next = *(void **) held;
      clib_mem_heap_free (heap, held);
      held = next;
    }
}

/* What vec_validate (v, index) allocates if v has to grow: half as much again. */
#define heap_hold_vec(heap, v, index, held)                                                        \
  ((index) < vec_max_len (v) ||                                                                    \
   heap_hold (heap, ((uword) (index) + 1) * sizeof ((v)[0]) * 3 / 2 + FASTACL_VEC_OVERHEAD_BYTES,  \
	      held))

/* Vector or pool header, and rounding. */
#define FASTACL_VEC_OVERHEAD_BYTES 256
/* Small allocations of one add: chain vectors and pool, the copy of a chain
 * being split and the rule pool's free list, all u32 per rule at most. */
#define FASTACL_RULE_OP_HEAP_BYTES	(256ULL << 10)
#define FASTACL_RULE_OP_HEAP_SLOT_BYTES 64

/* Room for the storage of one more rule: the rule pool and per-worker vectors
 * in the main heap, and the per-rule counters in the stats segment, whose size
 * is configured separately and not part of the budget. */
static int
rule_storage_has_room (fastacl_main_t *fsm)
{
  void *main_heap = clib_mem_get_heap (), *stats_heap = vlib_stats_get_segment ()->heap;
  void *main_held = 0, *stats_held = 0;
  u32 index = vec_len (fsm->rules);
  int ok = heap_hold (main_heap,
		      FASTACL_RULE_OP_HEAP_BYTES + (uword) index * FASTACL_RULE_OP_HEAP_SLOT_BYTES,
		      &main_held);

  /* Without a freed slot to recycle (pool_free_elts counts spare capacity too). */
  if (ok && pool_elts (fsm->rules) == index)
    {
      ok = heap_hold_vec (main_heap, fsm->rules, index, &main_held);
      foreach_fastacl_per_worker (pw, fsm)
      {
#define _(v) ok = ok && heap_hold_vec (main_heap, pw->v, index, &main_held);
	foreach_fastacl_per_worker_rule_vec
#undef _
      }
      for (u32 i = 0; i < vec_len (fsm->rule_counters.counters); i++)
	ok = ok && heap_hold_vec (stats_heap, fsm->rule_counters.counters[i], index, &stats_held);
      if (fsm->rule_gen_stat_index != ~0u)
	{
	  counter_t **rows = vlib_stats_get_entry_data_pointer (fsm->rule_gen_stat_index);
	  ok = ok && heap_hold_vec (stats_heap, rows[0], index, &stats_held);
	}
    }

  heap_held_free (main_heap, main_held);
  heap_held_free (stats_heap, stats_held);
  return ok;
}

/* Room for n more tuples: their regions, the tuple pool and its mask index. */
static int
tuple_storage_reserve (fastacl_main_t *fsm, u32 n)
{
  void *heap = clib_mem_get_heap (), *held = 0;
  uword n_tuples = vec_len (fsm->tuples) + n;
  int ok;

  if (n == 0)
    return 1;
  ok =
    heap_hold (heap, n_tuples * 2 * sizeof (fastacl_tuple_t) + FASTACL_RULE_OP_HEAP_BYTES, &held);
  heap_held_free (heap, held);
  return ok && tuple_regions_reserve (n);
}

/* Make room for n_bytes more in a main-heap byte vector.  If that takes a new
 * block, the block has to fit with FASTACL_REPLY_HEAP_RESERVE to spare. */
int
fastacl_heap_vec_reserve (u8 **v, uword n_bytes)
{
  void *heap = clib_mem_get_heap (), *held = 0;
  uword last = vec_len (*v) + n_bytes - 1;
  int ok;

  if (last < vec_max_len (*v))
    return 1;
  ok = heap_hold_vec (heap, *v, last, &held) && heap_hold (heap, FASTACL_REPLY_HEAP_RESERVE, &held);
  heap_held_free (heap, held);
  if (ok)
    vec_alloc (*v, n_bytes);
  return ok;
}

/* Bytes of a hash with this many slots: a key and a value each, the bitmap. */
static uword
ipset_table_bytes (uword n_slots)
{
  return n_slots * 2 * sizeof (uword) + n_slots / BITS (u8) + 2 * FASTACL_VEC_OVERHEAD_BYTES;
}

static int
ipset_table_hold (uword *table, uword new_table_bytes)
{
  void *heap = clib_mem_get_heap (), *held = 0;
  /* Colliding entries go to side vectors: at most two 16-byte slots each. */
  uword side_bytes = (hash_elts (table) + 1) * 4 * sizeof (uword);
  int ok = heap_hold (heap, new_table_bytes + side_bytes + FASTACL_RULE_OP_HEAP_BYTES, &held);

  heap_held_free (heap, held);
  return ok;
}

/* Room for one more entry in this hash of an IP set (0: not created yet).
 * _hash_set3 doubles a hash that is three quarters full, with the old table
 * still live while it fills the new one. */
int
fastacl_ipset_entry_fits (fastacl_main_t *fsm, uword *table)
{
  uword n_slots = hash_capacity (table);
  uword new_table_bytes = 0;

  if (!table)
    new_table_bytes = FASTACL_IPSET_TABLE_HEAP_BYTES;
  else if (4 * (hash_elts (table) + 2) > 3 * n_slots)
    new_table_bytes = ipset_table_bytes (2 * n_slots);

  return heap_budget_used (fsm, 0, FASTACL_IPSET_ENTRY_LIVE_BYTES) +
	     FASTACL_IPSET_ENTRY_LIVE_BYTES + new_table_bytes <=
	   heap_budget &&
	 ipset_table_hold (table, new_table_bytes);
}

/* Before an entry delete: _hash_unset halves a hash that is a quarter full,
 * which allocates too.  A delete cannot be refused, so skip that when there is
 * no room; a later delete tries again. */
void
fastacl_ipset_shrink_prepare (uword *table)
{
  uword n_slots = hash_capacity (table);

  if (4 * hash_elts (table) >= n_slots + 4)
    return;
  if (ipset_table_hold (table, ipset_table_bytes (n_slots / 2)))
    hash_header (table)->flags &= ~HASH_FLAG_NO_AUTO_SHRINK;
  else
    hash_set_flags (table, HASH_FLAG_NO_AUTO_SHRINK);
}

/* Whether the main heap is on huge pages (memory { main-heap-page-size }). */
static int
main_heap_is_huge (uword heap_base)
{
  clib_mem_vm_map_hdr_t *hdr = 0;
  int huge = 0;

  while ((hdr = clib_mem_vm_get_next_map_hdr (hdr)))
    if (heap_base >= hdr->base_addr &&
	heap_base < hdr->base_addr + (hdr->num_pages << hdr->log2_page_sz))
      huge = hdr->log2_page_sz > clib_mem_get_log2_page_size ();
  return huge;
}

/* The budget is the heap size minus what VPP already uses, which depends on the
 * loaded plugins and the worker count, minus room for it to grow and a floor.
 * This is the plugin's only heap walk: it runs once, before the main loop, with
 * no barrier held and no rule installed yet. */
static clib_error_t *
fastacl_tss_heap_budget_init (vlib_main_t *vm)
{
  clib_mem_heap_t *heap = clib_mem_get_heap ();
  uword size = clib_mem_get_heap_size (heap);
  uword baseline = size - clib_mem_get_heap_free_space (heap);
  uword floor = clib_max (FASTACL_TUPLE_HEAP_FLOOR_MIN, size / 8);
  uword reserve = baseline + FASTACL_TUPLE_HEAP_GROWTH_SLACK + floor;
  fastacl_main_t *fsm = &fastacl_main;
  uword table_bytes = 0, rule_bytes = 0;

  heap_budget = size > reserve ? size - reserve : 0;

  /* By default the tables may take as much again as the budget: as many tuples
   * fit as when they shared the main heap, and it scales with the heap size. */
  if (!fsm->tuple_memory)
    fsm->tuple_memory = heap_budget;

  /* A region fits the largest table and twice the most value pages one tuple can
   * be charged for.  Only address space: tuple-memory limits what is used. */
  for (u8 width = 0; width <= FASTACL_TSS_W_40_8; width++)
    {
      table_bytes = clib_max (table_bytes, tuple_bihash_bucket_bytes (fsm->tss_buckets, width));
      rule_bytes = clib_max (rule_bytes, tuple_rule_bytes (width));
    }
  rule_bytes = clib_min (rule_bytes * fsm->max_rules, fsm->tuple_memory);
  tuple_region_size = round_pow2 (table_bytes + 2 * rule_bytes + (1 << 20), TUPLE_REGION_ALIGN);
  tuple_region_huge = main_heap_is_huge (pointer_to_uword (clib_mem_get_heap_base (heap)));

  vlib_log_notice (fsm->log_class,
		   "heap budget %wu MiB (heap %wu, baseline %wu), tuple memory %wu MiB",
		   heap_budget >> 20, size >> 20, baseline >> 20, fsm->tuple_memory >> 20);
  return 0;
}

VLIB_MAIN_LOOP_ENTER_FUNCTION (fastacl_tss_heap_budget_init) = {
  .runs_after = VLIB_INITS ("start_workers"),
};

static fastacl_tuple_t *
tuple_get_or_create (fastacl_main_t *fsm, const fastacl_tuple_mask_t *mask)
{
  uword *p = hash_get_mem (fsm->tuple_by_mask, mask);
  fastacl_tuple_t *t;

  if (p)
    return pool_elt_at_index (fsm->tuples, p[0]);

  pool_get_zero (fsm->tuples, t);
  t->mask = *mask;
  t->bound.index = ~0u;
  hash_set_mem_alloc (&fsm->tuple_by_mask, mask, t - fsm->tuples);

  t->hash_name = format (0, "fastacl-tss-%u%c", t - fsm->tuples, 0);
  char *name = (char *) t->hash_name;
  t->width = tuple_width (&t->mask);

  t->heap = tuple_heap_create ();
  clib_mem_heap_t *old_heap = clib_mem_set_heap (t->heap);
  switch (t->width)
    {
#define _(sz, bytes, field)                                                                        \
  case FASTACL_TSS_W_##sz:                                                                         \
    fastacl_tss_bihash_init (sz, &t->field, name, fsm->tss_buckets);                               \
    break;
      foreach_fastacl_tss_width
#undef _
    }
  clib_mem_set_heap (old_heap);
  t->hash_initialized = 1;
  t->memory_bytes = tuple_bihash_bucket_bytes (fsm->tss_buckets, t->width);
  tuple_memory_used += t->memory_bytes;

  vec_add1 (*tuple_family_vec (fsm, mask->is_ip6), t - fsm->tuples);

  return t;
}

static void
sorted_vec_insert (fastacl_main_t *fsm, u32 **pv, u32 rule_index)
{
  if (fsm->tss_bulk_mode)
    {
      vec_add1 (*pv, rule_index);
      return;
    }
  u32 *v = *pv;
  u32 i, n = vec_len (v);

  fastacl_rule_t *r = pool_elt_at_index (fsm->rules, rule_index);
  for (i = 0; i < n; i++)
    {
      fastacl_rule_t *cur = pool_elt_at_index (fsm->rules, v[i]);
      if (fastacl_rule_precedence_cmp (r, rule_index, cur, v[i]) < 0)
	break;
    }
  vec_insert_elts (v, &rule_index, 1, i);
  *pv = v;
}

static fastacl_chain_t *
tss_chain_for_insert (fastacl_main_t *fsm, fastacl_tuple_t *t, u64 value, u32 *new_chain_index)
{
  fastacl_chain_t *chain;

  *new_chain_index = ~0u;

  if (fastacl_val_is_chain (value))
    return pool_elt_at_index (fsm->chains, fastacl_val_chain_index (value));

  pool_get_zero (fsm->chains, chain);
  *new_chain_index = chain - fsm->chains;
  vec_add1 (t->chain_indices, *new_chain_index);
  sorted_vec_insert (fsm, &chain->rule_indices, fastacl_val_rule_index (value));
  return chain;
}

static u64
tss_rule_value (fastacl_main_t *fsm, const fastacl_tuple_t *t, u32 rule_index)
{
  fastacl_rule_t *rule = pool_elt_at_index (fsm->rules, rule_index);
  fastacl_tuple_mask_t own;

  mask_from_rule (&rule->match, t->mask.is_ip6, &own);
  return fastacl_val_make_rule (rule_index, rule_key_complete (rule) && mask_eq (&own, &t->mask),
				rule->action.type);
}

static fastacl_chain_outcome_t
tss_chain_left (fastacl_main_t *fsm, fastacl_tuple_t *t, u64 value, u32 rule_index,
		u64 *replacement)
{
  u32 chain_index = fastacl_val_chain_index (value);
  fastacl_chain_t *chain = pool_elt_at_index (fsm->chains, chain_index);

  fastacl_u32_vec_remove_value (&chain->rule_indices, rule_index);

  u32 remaining = vec_len (chain->rule_indices);

  if (remaining == 0)
    {
      tuple_chain_free (fsm, t, chain_index);
      return FASTACL_CHAIN_EMPTY;
    }

  if (remaining == 1)
    {
      u32 last_ri = chain->rule_indices[0];

      tuple_chain_free (fsm, t, chain_index);
      *replacement = tss_rule_value (fsm, t, last_ri);
      return FASTACL_CHAIN_COLLAPSED;
    }

  return FASTACL_CHAIN_KEPT;
}

static_always_inline void
tss_key_from_rule (const fastacl_tuple_t *t, const fastacl_match_t *m, fastacl_tss_key_t *key)
{
  if (t->mask.is_ip6)
    key_from_rule_ip6 (&t->mask, m, &key->kv6);
  else
    key_from_rule_ip4 (&t->mask, m, &key->kv4);
}

static_always_inline int
tss_search (fastacl_tuple_t *t, fastacl_tss_key_t *key, u64 *value_out)
{
  if (t->mask.is_ip6)
    return tss6_search (t, &key->kv6, value_out);
  return tss4_search (t, &key->kv4, value_out);
}

static_always_inline void
tss_store (fastacl_tuple_t *t, fastacl_tss_key_t *key, u64 value)
{
  clib_mem_heap_t *old_heap = clib_mem_set_heap (t->heap);

  if (t->mask.is_ip6)
    tss6_store (t, &key->kv6, value);
  else
    tss4_store (t, &key->kv4, value);
  clib_mem_set_heap (old_heap);
}

static_always_inline void
tss_del (fastacl_tuple_t *t, fastacl_tss_key_t *key)
{
  clib_mem_heap_t *old_heap = clib_mem_set_heap (t->heap);

  if (t->mask.is_ip6)
    tss6_del (t, &key->kv6);
  else
    tss4_del (t, &key->kv4);
  clib_mem_set_heap (old_heap);
}

static u32
tss_bihash_insert (fastacl_main_t *fsm, fastacl_tuple_t *t, u32 rule_index)
{
  fastacl_rule_t *rule = pool_elt_at_index (fsm->rules, rule_index);
  fastacl_tss_key_t key;
  u32 new_chain_index;
  u64 value;

  tss_key_from_rule (t, &rule->match, &key);

  if (tss_search (t, &key, &value) != 0)
    {
      tss_store (t, &key, tss_rule_value (fsm, t, rule_index));
      return ~0u;
    }

  fastacl_chain_t *chain = tss_chain_for_insert (fsm, t, value, &new_chain_index);
  if (new_chain_index != ~0u)
    tss_store (t, &key, fastacl_val_make_chain (new_chain_index));

  sorted_vec_insert (fsm, &chain->rule_indices, rule_index);
  return chain - fsm->chains;
}

static int
tss_bihash_remove (fastacl_main_t *fsm, fastacl_tuple_t *t, u32 rule_index)
{
  fastacl_rule_t *rule = pool_elt_at_index (fsm->rules, rule_index);
  fastacl_tss_key_t key;
  u64 value, replacement;

  tss_key_from_rule (t, &rule->match, &key);

  if (tss_search (t, &key, &value) != 0)
    return 0;

  if (!fastacl_val_is_chain (value))
    {
      tss_del (t, &key);
      return 1;
    }

  switch (tss_chain_left (fsm, t, value, rule_index, &replacement))
    {
    case FASTACL_CHAIN_EMPTY:
      tss_del (t, &key);
      break;
    case FASTACL_CHAIN_COLLAPSED:
      tss_store (t, &key, replacement);
      break;
    case FASTACL_CHAIN_KEPT:
      break;
    }
  return 1;
}

static int
tss_value_holds_duplicate (fastacl_main_t *fsm, u64 value, u32 order, const fastacl_match_t *match)
{
  u32 lone_rule_index = fastacl_val_rule_index (value);
  const u32 *candidates = &lone_rule_index;
  u32 n_candidates = 1;

  if (fastacl_val_is_chain (value))
    {
      fastacl_chain_t *chain = pool_elt_at_index (fsm->chains, fastacl_val_chain_index (value));

      candidates = chain->rule_indices;
      n_candidates = vec_len (chain->rule_indices);
    }

  for (u32 i = 0; i < n_candidates; i++)
    {
      fastacl_rule_t *rule = pool_elt_at_index (fsm->rules, candidates[i]);

      if (rule->order == order && clib_memcmp (&rule->match, match, sizeof (*match)) == 0)
	return 1;
    }

  return 0;
}

static int
tuple_holds_duplicate (fastacl_main_t *fsm, fastacl_tuple_t *t, const fastacl_tuple_mask_t *mask,
		       u32 order, const fastacl_match_t *match)
{
  fastacl_tss_key_t key;
  u64 value;

  if (!mask_covers (&t->mask, mask))
    return 0;

  tss_key_from_rule (t, match, &key);
  if (tss_search (t, &key, &value) != 0)
    return 0;

  return tss_value_holds_duplicate (fsm, value, order, match);
}

int
fastacl_tss_rule_exists (fastacl_main_t *fsm, u32 order, const fastacl_match_t *match)
{
  fastacl_tuple_mask_t mask;
  u32 *ti;

  mask_from_rule (match, rule_family (match), &mask);

  vec_foreach (ti, *tuple_family_vec (fsm, mask.is_ip6))
    if (tuple_holds_duplicate (fsm, pool_elt_at_index (fsm->tuples, *ti), &mask, order, match))
      return 1;

  return 0;
}

static void
tuple_order_place (fastacl_main_t *fsm, fastacl_tuple_t *t)
{
  u32 **pv = tuple_family_vec (fsm, t->mask.is_ip6);
  u32 tuple_index = t - fsm->tuples;
  u32 i;

  fastacl_u32_vec_remove_value (pv, tuple_index);
  for (i = 0; i < vec_len (*pv); i++)
    {
      fastacl_tuple_t *other = pool_elt_at_index (fsm->tuples, (*pv)[i]);

      if (fastacl_rule_outranks (&t->bound, t->bound.index, &other->bound, other->bound.index))
	break;
    }
  vec_insert_elts (*pv, &tuple_index, 1, i);
}

static void
tuple_bound_raise (fastacl_main_t *fsm, fastacl_tuple_t *t, const fastacl_rule_t *rule)
{
  if (!fastacl_rule_outranks (rule, rule->index, &t->bound, t->bound.index))
    return;

  t->bound = *rule;
  tuple_order_place (fsm, t);
}

static u32
tuple_select (fastacl_main_t *fsm, const fastacl_tuple_mask_t *mask)
{
  u32 best = ~0u, best_score = 0;
  uword *p;
  u32 *ti;

  if (!fsm->tuple_merge)
    {
      p = hash_get_mem (fsm->tuple_by_mask, mask);
      return p ? p[0] : ~0u;
    }

  vec_foreach (ti, *tuple_family_vec (fsm, mask->is_ip6))
    {
      fastacl_tuple_t *t = pool_elt_at_index (fsm->tuples, *ti);
      u32 score = mask_specificity (&t->mask) + 1;

      if (mask_covers (&t->mask, mask) && score > best_score)
	{
	  best = *ti;
	  best_score = score;
	}
    }
  return best;
}

int
fastacl_tss_rule_fits (fastacl_main_t *fsm, const fastacl_match_t *match)
{
  u32 remaining = fsm->max_tuples - pool_elts (fsm->tuples);
  u32 first = rule_family (match);
  u32 last = first || rule_is_family_agnostic (match);
  u32 needed = 0;
  uword table_bytes = 0;

  for (u32 is_ip6 = first; is_ip6 <= last; is_ip6++)
    {
      fastacl_tuple_mask_t mask;
      mask_from_rule (match, is_ip6, &mask);
      u32 tuple_index = tuple_select (fsm, &mask);
      if (tuple_index != ~0u)
	{
	  fastacl_tuple_t *t = pool_elt_at_index (fsm->tuples, tuple_index);
	  if (t->n_rules == t->peak_rules)
	    table_bytes += tuple_rule_bytes (t->width);
	}
      else
	{
	  needed++;
	  /* Size the mask that will be created; relaxing can change its width. */
	  if (fsm->tuple_merge)
	    mask_relax (&mask, 0);
	  table_bytes += tuple_bihash_bucket_bytes (fsm->tss_buckets, tuple_width (&mask)) +
			 tuple_rule_bytes (tuple_width (&mask));
	}
    }

  if (needed && needed > remaining)
    return 0;
  return tuple_memory_has_room (fsm, table_bytes) &&
	 heap_budget_used (fsm, 1, FASTACL_IPSET_ENTRY_HEAP_BYTES) +
	     needed * FASTACL_TUPLE_HEAP_BYTES <=
	   heap_budget &&
	 rule_storage_has_room (fsm) && tuple_storage_reserve (fsm, needed);
}

static u32
tuple_add_rule (fastacl_main_t *fsm, u32 tuple_index, u32 rule_index)
{
  fastacl_tuple_t *t = pool_elt_at_index (fsm->tuples, tuple_index);
  fastacl_rule_t *rule = pool_elt_at_index (fsm->rules, rule_index);

  if (t->n_rules++ == t->peak_rules)
    {
      uword bytes = tuple_rule_bytes (t->width);

      t->peak_rules++;
      t->memory_bytes += bytes;
      tuple_memory_used += bytes;
    }
  rule->tuple_index[t->mask.is_ip6] = tuple_index;
  tuple_bound_raise (fsm, t, rule);
  return tss_bihash_insert (fsm, t, rule_index);
}

static void
tuple_remove_rule (fastacl_main_t *fsm, u32 tuple_index, u32 rule_index)
{
  fastacl_tuple_t *t = pool_elt_at_index (fsm->tuples, tuple_index);

  if (!tss_bihash_remove (fsm, t, rule_index))
    return;

  if (--t->n_rules != 0)
    return;

  fastacl_u32_vec_remove_value (tuple_family_vec (fsm, t->mask.is_ip6), tuple_index);
  hash_unset_mem_free (&fsm->tuple_by_mask, &t->mask);
  tuple_free_resources (t);
  pool_put (fsm->tuples, t);
}

static_always_inline void
rule_own_mask (fastacl_main_t *fsm, u32 rule_index, int is_ip6, fastacl_tuple_mask_t *m)
{
  mask_from_rule (&pool_elt_at_index (fsm->rules, rule_index)->match, is_ip6, m);
}

static int
chain_split_mask (fastacl_main_t *fsm, const fastacl_tuple_t *t, const u32 *rule_indices,
		  fastacl_tuple_mask_t *target)
{
  u8 hi[2] = { 0, 0 };
  int f, best = -1, best_delta = 0;
  fastacl_tuple_mask_t m;
  const u32 *ri;

  vec_foreach (ri, rule_indices)
    {
      rule_own_mask (fsm, *ri, t->mask.is_ip6, &m);
      if (ri == rule_indices)
	*target = m;
      if (!(m.flags & FASTACL_MATCH_PROTO))
	target->flags &= ~FASTACL_MATCH_PROTO;
      for (f = 0; f < 2; f++)
	{
	  u8 plen = mask_field_plen (&m, f);

	  hi[f] = clib_max (hi[f], plen);
	  if (plen < mask_field_plen (target, f))
	    mask_field_set (target, f, plen);
	}
    }

  for (f = 0; f < 2; f++)
    if (hi[f] - mask_field_plen (target, f) > best_delta)
      {
	best = f;
	best_delta = hi[f] - mask_field_plen (target, f);
      }

  if (best < 0)
    mask_relax (target, 1);
  else
    mask_field_set (target, best, hi[best] - best_delta / 2);

  return mask_covers (&t->mask, target) && !mask_eq (&t->mask, target);
}

static_always_inline u32
chain_len (fastacl_main_t *fsm, u32 chain_index)
{
  return chain_index == ~0u ? 0 :
			      vec_len (pool_elt_at_index (fsm->chains, chain_index)->rule_indices);
}

static_always_inline int
chain_over_threshold (fastacl_main_t *fsm, u32 chain_index)
{
  return fsm->tuple_merge && chain_len (fsm, chain_index) > FASTACL_TM_SPLIT_THRESHOLD;
}

static_always_inline int
chain_needs_split (fastacl_main_t *fsm, u32 chain_index)
{
  return chain_over_threshold (fsm, chain_index) &&
	 is_pow2 (chain_len (fsm, chain_index) - FASTACL_TM_SPLIT_THRESHOLD);
}

static u32
tuple_move_rules (fastacl_main_t *fsm, u32 from, u32 to, const u32 *rule_indices)
{
  fastacl_tuple_mask_t target = pool_elt_at_index (fsm->tuples, to)->mask, own;
  u32 deepest = ~0u;
  const u32 *ri;

  vec_foreach (ri, rule_indices)
    {
      rule_own_mask (fsm, *ri, target.is_ip6, &own);
      if (!mask_covers (&target, &own))
	continue;
      tuple_remove_rule (fsm, from, *ri);
      u32 chain_index = tuple_add_rule (fsm, to, *ri);
      if (chain_len (fsm, chain_index) > chain_len (fsm, deepest))
	deepest = chain_index;
    }
  return deepest;
}

static void
tuple_split_chain (fastacl_main_t *fsm, u32 tuple_index, u32 chain_index)
{
  u32 *moved = vec_dup (pool_elt_at_index (fsm->chains, chain_index)->rule_indices);
  fastacl_tuple_mask_t target;
  u32 to, deepest;

  if (chain_split_mask (fsm, pool_elt_at_index (fsm->tuples, tuple_index), moved, &target))
    {
      uword *existing = hash_get_mem (fsm->tuple_by_mask, &target);
      u8 width = tuple_width (&target);
      uword rule_bytes = vec_len (moved) * tuple_rule_bytes (width);

      if (existing ? tuple_memory_has_room (fsm, rule_bytes) :
		     pool_elts (fsm->tuples) < fsm->max_tuples &&
		       tuple_memory_has_room (
			 fsm, tuple_bihash_bucket_bytes (fsm->tss_buckets, width) + rule_bytes) &&
		       heap_budget_used (fsm, 0, FASTACL_IPSET_ENTRY_HEAP_BYTES) +
			   FASTACL_TUPLE_HEAP_BYTES <=
			 heap_budget &&
		       tuple_storage_reserve (fsm, 1))
	{
	  fastacl_tuple_t *t = tuple_get_or_create (fsm, &target);
	  to = t - fsm->tuples;
	  deepest = tuple_move_rules (fsm, tuple_index, to, moved);
	  if (chain_over_threshold (fsm, deepest))
	    tuple_split_chain (fsm, to, deepest);
	}
    }
  vec_free (moved);
}

static u32
tss_insert_one (fastacl_main_t *fsm, u32 rule_index, int is_ip6)
{
  fastacl_tuple_mask_t mask;
  u32 tuple_index;

  mask_from_rule (&pool_elt_at_index (fsm->rules, rule_index)->match, is_ip6, &mask);
  tuple_index = tuple_select (fsm, &mask);
  if (tuple_index == ~0u)
    {
      if (fsm->tuple_merge)
	mask_relax (&mask, 0);
      fastacl_tuple_t *t = tuple_get_or_create (fsm, &mask);
      tuple_index = t - fsm->tuples;
    }

  return tuple_add_rule (fsm, tuple_index, rule_index);
}

void
fastacl_tss_insert_rule (fastacl_main_t *fsm, u32 rule_index)
{
  fastacl_rule_t *rule = pool_elt_at_index (fsm->rules, rule_index);
  int is_ip6 = rule_family (&rule->match);
  int agnostic = rule_is_family_agnostic (&rule->match);

  u32 first_chain = tss_insert_one (fsm, rule_index, is_ip6);
  u32 second_chain = agnostic ? tss_insert_one (fsm, rule_index, 1) : ~0u;

  /* Commit both mandatory tuple placements before optional splitting. */
  if (chain_needs_split (fsm, first_chain))
    tuple_split_chain (fsm, rule->tuple_index[is_ip6], first_chain);
  if (chain_needs_split (fsm, second_chain))
    tuple_split_chain (fsm, rule->tuple_index[1], second_chain);
}

void
fastacl_tuple_chain_stats (fastacl_main_t *fsm, const fastacl_tuple_t *t, u32 *n_chains,
			   u32 *max_depth, u32 *n_chained_rules)
{
  u32 chains = 0, deepest = 0, chained = 0;
  const u32 *ci;

  vec_foreach (ci, t->chain_indices)
    {
      fastacl_chain_t *c = pool_elt_at_index (fsm->chains, *ci);
      u32 depth = vec_len (c->rule_indices);

      chains++;
      chained += depth;
      if (depth > deepest)
	deepest = depth;
    }

  *n_chains = chains;
  *max_depth = deepest;
  *n_chained_rules = chained;
}

void
fastacl_tss_finalize (fastacl_main_t *fsm)
{
  fastacl_tuple_t *t;
  fastacl_chain_t *c;
  pool_foreach (t, fsm->tuples)
    {
      u32 *ci;
      vec_foreach (ci, t->chain_indices)
	{
	  c = pool_elt_at_index (fsm->chains, *ci);
	  vec_sort_with_function (c->rule_indices, fastacl_rule_order_cmp);
	}
    }
}

void
fastacl_tss_remove_rule (fastacl_main_t *fsm, u32 rule_index)
{
  fastacl_rule_t *rule = pool_elt_at_index (fsm->rules, rule_index);
  u32 v4_tuple = rule->tuple_index[0], v6_tuple = rule->tuple_index[1];
  int agnostic = rule_is_family_agnostic (&rule->match);

  tuple_remove_rule (fsm, rule_family (&rule->match) ? v6_tuple : v4_tuple, rule_index);
  if (agnostic)
    tuple_remove_rule (fsm, v6_tuple, rule_index);
}

static_always_inline int
tuple_outranked (const fastacl_tuple_t *t, const fastacl_tss_best_t *best)
{
  return !fastacl_rule_outranks (&t->bound, t->bound.index, best->rule, best->ri);
}

static_always_inline int
tss_full_rule_match_ip4 (const fastacl_main_t *fsm, const fastacl_match_t *m,
			 const fastacl_parsed_t *p)
{
  if (m->flags & FASTACL_MATCH_IS_IP6)
    return 0;
  if (!fastacl_ip4_prefix_match (m->flags, m->negate_flags, FASTACL_MATCH_DST_PREFIX,
				 &p->ip0->dst_address, &m->dst_addr.ip4, m->dst_prefix_len))
    return 0;
  if (!fastacl_ip4_prefix_match (m->flags, m->negate_flags, FASTACL_MATCH_SRC_PREFIX,
				 &p->ip0->src_address, &m->src_addr.ip4, m->src_prefix_len))
    return 0;
  return fastacl_match_fields (fsm, m, p);
}

static_always_inline int
tss_candidate_matches (const fastacl_main_t *fsm, int is_ip6, const fastacl_match_t *m,
		       const fastacl_parsed_t *p)
{
  if (is_ip6)
    return tss_full_rule_match_ip6 (fsm, m, p);
  return tss_full_rule_match_ip4 (fsm, m, p);
}

static_always_inline int
tss_rule_expired (const fastacl_rule_t *rule, f64 now)
{
  return PREDICT_FALSE (rule->expires_at > 0.0 && now >= rule->expires_at);
}

static_always_inline void
tss_consider (fastacl_main_t *fsm, u64 result_value, fastacl_tss_best_t *best, int is_ip6,
	      const fastacl_parsed_t *p, f64 now)
{
  if (PREDICT_TRUE (!fastacl_val_is_chain (result_value)))
    {
      u32 ri = fastacl_val_rule_index (result_value);
      fastacl_rule_t *rule = pool_elt_at_index (fsm->rules, ri);

      if (tss_rule_expired (rule, now))
	return;
      if (!fastacl_rule_outranks (rule, ri, best->rule, best->ri))
	return;

      if (fastacl_val_is_exact (result_value) ||
	  tss_candidate_matches (fsm, is_ip6, &rule->match, p))
	fastacl_tss_best_take (best, ri, rule, fastacl_val_action (result_value));
      return;
    }

  fastacl_chain_t *chain = pool_elt_at_index (fsm->chains, fastacl_val_chain_index (result_value));
  u32 n = vec_len (chain->rule_indices);

  for (u32 i = 0; i < n; i++)
    {
      u32 ri = chain->rule_indices[i];
      fastacl_rule_t *rule = pool_elt_at_index (fsm->rules, ri);
      if (tss_rule_expired (rule, now))
	continue;
      if (!fastacl_rule_outranks (rule, ri, best->rule, best->ri))
	break;
      if (tss_candidate_matches (fsm, is_ip6, &rule->match, p))
	{
	  fastacl_tss_best_take (best, ri, rule, rule->action.type);
	  break;
	}
    }
}

u32
fastacl_tss_lookup_ip4 (fastacl_main_t *fsm, const fastacl_parsed_t *p, f64 now, u8 *action_out)
{
  fastacl_tss_best_t best = { .ri = ~0u, .rule = 0, .action = 0 };
  u32 *ti;

  vec_foreach (ti, fsm->tuple_index_v4)
    {
      fastacl_tuple_t *t = pool_elt_at_index (fsm->tuples, *ti);
      clib_bihash_kv_24_8_t kv;
      u64 result_value;

      if (tuple_outranked (t, &best))
	break;
      key_from_packet_ip4 (&t->mask, p->ip0, p->pkt_proto, &kv);
      if (tss4_search (t, &kv, &result_value) != 0)
	continue;

      tss_consider (fsm, result_value, &best, 0, p, now);
    }
  *action_out = best.action;
  return best.ri;
}

void
fastacl_tss_prefetch_ip4 (fastacl_main_t *fsm, ip4_header_t *ip, u8 pkt_proto, u16 pkt_len)
{
  u32 *ti;

  vec_foreach (ti, fsm->tuple_index_v4)
    {
      fastacl_tuple_t *t = pool_elt_at_index (fsm->tuples, *ti);
      clib_bihash_kv_24_8_t kv;

      key_from_packet_ip4 (&t->mask, ip, pkt_proto, &kv);
      tss4_prefetch (t, &kv);
    }
}

void
fastacl_tss_prefetch_ip6 (fastacl_main_t *fsm, ip6_header_t *ip6, u8 pkt_proto)
{
  u32 *ti;

  vec_foreach (ti, fsm->tuple_index_v6)
    {
      fastacl_tuple_t *t = pool_elt_at_index (fsm->tuples, *ti);
      clib_bihash_kv_40_8_t kv;

      key_from_packet_ip6 (&t->mask, ip6, pkt_proto, &kv);
      tss6_prefetch (t, &kv);
    }
}

u32
fastacl_tss_lookup_ip6 (fastacl_main_t *fsm, const fastacl_parsed_t *p, f64 now, u8 *action_out)
{
  fastacl_tss_best_t best = { .ri = ~0u, .rule = 0, .action = 0 };
  ip6_header_t *ip6 = (ip6_header_t *) p->ip0;
  u32 *ti;

  vec_foreach (ti, fsm->tuple_index_v6)
    {
      fastacl_tuple_t *t = pool_elt_at_index (fsm->tuples, *ti);
      clib_bihash_kv_40_8_t kv;
      u64 result_value;

      if (tuple_outranked (t, &best))
	break;
      key_from_packet_ip6 (&t->mask, ip6, p->pkt_proto, &kv);
      if (tss6_search (t, &kv, &result_value) != 0)
	continue;

      tss_consider (fsm, result_value, &best, 1, p, now);
    }
  *action_out = best.action;
  return best.ri;
}
