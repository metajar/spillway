/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Spillway contributors
 * Named IPv4/IPv6 prefix sets (IP sets) for O(distinct prefix lengths) membership matching.
 */

#ifndef __included_fastacl_ipset_h__
#define __included_fastacl_ipset_h__

#include <vppinfra/hash.h>
#include <fastacl/fastacl_types.h>

typedef struct
{
  u32 id;
  char name[FASTACL_IPSET_NAME_LEN];
  u8 is_ip6;
  u32 n_entries;
  /* IPv4: hash per prefix len 0..32 (key = masked u32 in network byte order) */
  uword *v4_by_plen[33];
  u64 v4_plen_mask;
  /* IPv6: hash_create_mem per prefix len 0..128 (key = normalized ip6_address_t) */
  uword *v6_by_plen[129];
  u64 v6_plen_mask[3]; /* bits 0..63, 64..127, 128 */
} fastacl_ipset_t;

void fastacl_ipset_init (fastacl_main_t *fsm);
int fastacl_ipset_create (const char *name, u8 is_ip6, u32 *set_id_out);
int fastacl_ipset_delete (u32 set_id);
int fastacl_ipset_find_by_name (const char *name, u32 *set_id_out);
int fastacl_ipset_entry_add_del (u32 set_id, int is_add, const ip46_address_t *addr, u8 plen,
				 u8 is_ip6);
int fastacl_ipset_clear (u32 set_id);
int fastacl_ipset_exists (u32 set_id, u8 *is_ip6_out);
int fastacl_ipset_match_ip4 (const fastacl_main_t *fsm, u32 set_id, const ip4_address_t *addr);
int fastacl_ipset_match_ip6 (const fastacl_main_t *fsm, u32 set_id, const ip6_address_t *addr);

#endif
