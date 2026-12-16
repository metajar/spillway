/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Spillway contributors
 * Named IPv4/IPv6 prefix sets (IP sets) for O(distinct prefix lengths) membership matching.
 */

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/api_errno.h>
#include <fastacl/fastacl.h>
#include <fastacl/fastacl_ipset.h>

void
fastacl_ipset_init (fastacl_main_t *fsm)
{
  fsm->ipset_by_name = hash_create_string (0, sizeof (uword));
}

int
fastacl_ipset_find_by_name (const char *name, u32 *set_id_out)
{
  fastacl_main_t *fsm = &fastacl_main;
  if (!name || !name[0] || !fsm->ipset_by_name)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  uword *p = hash_get_mem (fsm->ipset_by_name, (void *) name);
  if (!p)
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  if (set_id_out)
    *set_id_out = (u32) p[0];
  return 0;
}

int
fastacl_ipset_exists (u32 set_id, u8 *is_ip6_out)
{
  fastacl_main_t *fsm = &fastacl_main;
  if (set_id == FASTACL_IPSET_NONE || pool_is_free_index (fsm->ipsets, set_id))
    return 0;
  fastacl_ipset_t *s = pool_elt_at_index (fsm->ipsets, set_id);
  if (is_ip6_out)
    *is_ip6_out = s->is_ip6;
  return 1;
}

static void
ipset_free_tables (fastacl_main_t *fsm, fastacl_ipset_t *s)
{
  for (u32 plen = 0; plen <= 32; plen++)
    {
      if (s->v4_by_plen[plen])
	{
	  hash_free (s->v4_by_plen[plen]);
	  fsm->n_ipset_tables--;
	  s->v4_by_plen[plen] = 0;
	}
    }
  s->v4_plen_mask = 0;

  for (u32 plen = 0; plen <= 128; plen++)
    {
      if (s->v6_by_plen[plen])
	{
	  hash_pair_t *hp;
	  hash_foreach_pair (hp, s->v6_by_plen[plen], ({ clib_mem_free ((void *) hp->key); }));
	  hash_free (s->v6_by_plen[plen]);
	  fsm->n_ipset_tables--;
	  s->v6_by_plen[plen] = 0;
	}
    }
  s->v6_plen_mask[0] = 0;
  s->v6_plen_mask[1] = 0;
  s->v6_plen_mask[2] = 0;
  fsm->n_ipset_entries -= s->n_entries;
  s->n_entries = 0;
}

int
fastacl_ipset_create (const char *name, u8 is_ip6, u32 *set_id_out)
{
  fastacl_main_t *fsm = &fastacl_main;
  if (!name || !name[0] || strnlen (name, FASTACL_IPSET_NAME_LEN) >= FASTACL_IPSET_NAME_LEN)
    return VNET_API_ERROR_INVALID_VALUE;

  if (pool_elts (fsm->ipsets) >= FASTACL_MAX_IPSETS)
    return VNET_API_ERROR_TABLE_TOO_BIG;

  if (hash_get_mem (fsm->ipset_by_name, (void *) name))
    return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;

  /* Workers walk the ipset pool from the packet path: guard the pool growth. */
  vlib_worker_thread_barrier_sync (fsm->vlib_main);
  fastacl_ipset_t *s;
  pool_get_zero (fsm->ipsets, s);
  s->id = (u32) (s - fsm->ipsets);
  s->is_ip6 = is_ip6 ? 1 : 0;
  clib_strncpy (s->name, name, FASTACL_IPSET_NAME_LEN - 1);

  u8 *key = format (0, "%s%c", s->name, 0);
  hash_set_mem (fsm->ipset_by_name, key, s->id);
  vlib_worker_thread_barrier_release (fsm->vlib_main);

  if (set_id_out)
    *set_id_out = s->id;
  return 0;
}

int
fastacl_ipset_delete (u32 set_id)
{
  fastacl_main_t *fsm = &fastacl_main;
  if (set_id == FASTACL_IPSET_NONE || pool_is_free_index (fsm->ipsets, set_id))
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  /* Scrub scopes are retained even when their corresponding feature is disabled. */
  if (fsm->scrub.syn_dst_ipset_id == set_id || fsm->scrub.dns_dst_ipset_id == set_id ||
      fsm->scrub.udp_knock_dst_ipset_id == set_id)
    return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;

  /* Refuse to delete an IP set still referenced by any installed rule */
  fastacl_rule_t *r;
  pool_foreach (r, fsm->rules)
    {
      if (((r->match.flags & FASTACL_MATCH_DST_IPSET) && r->match.dst_ipset_id == set_id) ||
	  ((r->match.flags & FASTACL_MATCH_SRC_IPSET) && r->match.src_ipset_id == set_id))
	return VNET_API_ERROR_ENTRY_ALREADY_EXISTS;
    }

  fastacl_ipset_t *s = pool_elt_at_index (fsm->ipsets, set_id);

  /* Workers read these hashes and the pool lock-free while matching. */
  vlib_worker_thread_barrier_sync (fsm->vlib_main);
  hash_pair_t *hp = hash_get_pair_mem (fsm->ipset_by_name, s->name);
  if (hp)
    {
      void *key = (void *) hp->key;
      hash_unset_mem (fsm->ipset_by_name, key);
      vec_free (key);
    }

  ipset_free_tables (fsm, s);
  pool_put (fsm->ipsets, s);
  vlib_worker_thread_barrier_release (fsm->vlib_main);
  return 0;
}

int
fastacl_ipset_clear (u32 set_id)
{
  fastacl_main_t *fsm = &fastacl_main;
  if (set_id == FASTACL_IPSET_NONE || pool_is_free_index (fsm->ipsets, set_id))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  fastacl_ipset_t *s = pool_elt_at_index (fsm->ipsets, set_id);

  /* Workers read these hashes lock-free while matching. */
  vlib_worker_thread_barrier_sync (fsm->vlib_main);
  ipset_free_tables (fsm, s);
  vlib_worker_thread_barrier_release (fsm->vlib_main);
  return 0;
}

static_always_inline void
v6_mask_set (fastacl_ipset_t *s, u8 plen)
{
  s->v6_plen_mask[plen >> 6] |= (1ull << (plen & 63));
}

static_always_inline void
v6_mask_clear (fastacl_ipset_t *s, u8 plen)
{
  s->v6_plen_mask[plen >> 6] &= ~(1ull << (plen & 63));
}

int
fastacl_ipset_entry_add_del (u32 set_id, int is_add, const ip46_address_t *addr, u8 plen, u8 is_ip6)
{
  fastacl_main_t *fsm = &fastacl_main;
  int rv = 0;

  if (set_id == FASTACL_IPSET_NONE || pool_is_free_index (fsm->ipsets, set_id))
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  fastacl_ipset_t *s = pool_elt_at_index (fsm->ipsets, set_id);
  if (s->is_ip6 != (is_ip6 ? 1 : 0))
    return VNET_API_ERROR_INVALID_VALUE;

  /* hash_set/hash_unset can resize or free pair storage that workers are
   * reading from the packet path: hold the worker barrier while mutating. */
  vlib_worker_thread_barrier_sync (fsm->vlib_main);

  if (!s->is_ip6)
    {
      if (plen > 32)
	{
	  rv = VNET_API_ERROR_INVALID_VALUE;
	  goto done;
	}
      u32 key = addr->ip4.as_u32 & ip4_main.fib_masks[plen];
      if (is_add)
	{
	  if (hash_get (s->v4_by_plen[plen], key))
	    goto done; /* idempotent duplicate */
	  if (fsm->n_ipset_entries >= fsm->max_ipset_entries ||
	      !fastacl_ipset_entry_fits (fsm, s->v4_by_plen[plen]))
	    {
	      rv = VNET_API_ERROR_TABLE_TOO_BIG;
	      goto done;
	    }
	  if (!s->v4_by_plen[plen])
	    {
	      s->v4_by_plen[plen] = hash_create (0, sizeof (uword));
	      fsm->n_ipset_tables++;
	    }
	  hash_set (s->v4_by_plen[plen], key, 1);
	  s->v4_plen_mask |= (1ull << plen);
	  s->n_entries++;
	  fsm->n_ipset_entries++;
	}
      else
	{
	  if (s->v4_by_plen[plen] && hash_get (s->v4_by_plen[plen], key))
	    {
	      fastacl_ipset_shrink_prepare (s->v4_by_plen[plen]);
	      hash_unset (s->v4_by_plen[plen], key);
	      s->n_entries--;
	      fsm->n_ipset_entries--;
	      if (hash_elts (s->v4_by_plen[plen]) == 0)
		s->v4_plen_mask &= ~(1ull << plen);
	    }
	}
      goto done;
    }

  if (plen > 128)
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      goto done;
    }

  ip6_address_t norm = addr->ip6;
  ip6_address_normalize (&norm, plen);

  if (is_add)
    {
      if (hash_get_mem (s->v6_by_plen[plen], &norm))
	goto done; /* idempotent duplicate */
      if (fsm->n_ipset_entries >= fsm->max_ipset_entries ||
	  !fastacl_ipset_entry_fits (fsm, s->v6_by_plen[plen]))
	{
	  rv = VNET_API_ERROR_TABLE_TOO_BIG;
	  goto done;
	}
      if (!s->v6_by_plen[plen])
	{
	  s->v6_by_plen[plen] = hash_create_mem (0, sizeof (ip6_address_t), sizeof (uword));
	  fsm->n_ipset_tables++;
	}
      ip6_address_t *k = clib_mem_alloc (sizeof (ip6_address_t));
      *k = norm;
      hash_set_mem (s->v6_by_plen[plen], k, 1);
      v6_mask_set (s, plen);
      s->n_entries++;
      fsm->n_ipset_entries++;
    }
  else
    {
      if (s->v6_by_plen[plen])
	{
	  hash_pair_t *hp = hash_get_pair_mem (s->v6_by_plen[plen], &norm);
	  if (hp)
	    {
	      void *k = (void *) hp->key;
	      fastacl_ipset_shrink_prepare (s->v6_by_plen[plen]);
	      hash_unset_mem (s->v6_by_plen[plen], k);
	      clib_mem_free (k);
	      s->n_entries--;
	      fsm->n_ipset_entries--;
	      if (hash_elts (s->v6_by_plen[plen]) == 0)
		v6_mask_clear (s, plen);
	    }
	}
    }

done:
  vlib_worker_thread_barrier_release (fsm->vlib_main);
  return rv;
}

int
fastacl_ipset_match_ip4 (const fastacl_main_t *fsm, u32 set_id, const ip4_address_t *addr)
{
  if (set_id == FASTACL_IPSET_NONE || pool_is_free_index (fsm->ipsets, set_id))
    return 0;
  const fastacl_ipset_t *s = pool_elt_at_index (fsm->ipsets, set_id);
  if (s->is_ip6 || s->v4_plen_mask == 0)
    return 0;

  u64 m = s->v4_plen_mask;
  while (m)
    {
      u32 plen = (u32) __builtin_ctzll (m);
      m &= m - 1;
      u32 key = addr->as_u32 & ip4_main.fib_masks[plen];
      if (s->v4_by_plen[plen] && hash_get (s->v4_by_plen[plen], key))
	return 1;
    }
  return 0;
}

int
fastacl_ipset_match_ip6 (const fastacl_main_t *fsm, u32 set_id, const ip6_address_t *addr)
{
  if (set_id == FASTACL_IPSET_NONE || pool_is_free_index (fsm->ipsets, set_id))
    return 0;
  const fastacl_ipset_t *s = pool_elt_at_index (fsm->ipsets, set_id);
  if (!s->is_ip6)
    return 0;

  for (u32 word = 0; word < 3; word++)
    {
      u64 m = s->v6_plen_mask[word];
      while (m)
	{
	  u32 bit = (u32) __builtin_ctzll (m);
	  m &= m - 1;
	  u32 plen = (word << 6) + bit;
	  if (plen > 128 || !s->v6_by_plen[plen])
	    continue;
	  ip6_address_t norm = *addr;
	  ip6_address_normalize (&norm, (u8) plen);
	  if (hash_get_mem (s->v6_by_plen[plen], &norm))
	    return 1;
	}
    }
  return 0;
}
