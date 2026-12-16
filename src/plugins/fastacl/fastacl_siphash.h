/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Spillway contributors
 * SipHash-2-4 (Aumasson, Bernstein) of whole 64-bit words: a keyed hash for short
 * input whose output tells nothing about the key.
 */

#ifndef __included_fastacl_siphash_h__
#define __included_fastacl_siphash_h__

#include <vppinfra/clib.h>
#include <vppinfra/byte_order.h>

#define FASTACL_SIPHASH_KEY_WORDS 2

static_always_inline void
fastacl_siphash_rounds (u64 v[4], u32 n_rounds)
{
  while (n_rounds--)
    {
      v[0] += v[1];
      v[2] += v[3];
      v[1] = (v[1] << 13 | v[1] >> 51) ^ v[0];
      v[3] = (v[3] << 16 | v[3] >> 48) ^ v[2];
      v[0] = v[0] << 32 | v[0] >> 32;
      v[2] += v[1];
      v[0] += v[3];
      v[1] = (v[1] << 17 | v[1] >> 47) ^ v[2];
      v[3] = (v[3] << 21 | v[3] >> 43) ^ v[0];
      v[2] = v[2] << 32 | v[2] >> 32;
    }
}

static_always_inline void
fastacl_siphash_word (u64 v[4], u64 word)
{
  v[3] ^= word;
  fastacl_siphash_rounds (v, 2);
  v[0] ^= word;
}

/* The words are read as they lie in memory. */
static_always_inline u64
fastacl_siphash24 (const u64 key[FASTACL_SIPHASH_KEY_WORDS], const u64 *words, u32 n_words)
{
  u64 k0 = clib_little_to_host_u64 (key[0]), k1 = clib_little_to_host_u64 (key[1]);
  u64 v[4] = { k0 ^ 0x736f6d6570736575ULL, k1 ^ 0x646f72616e646f6dULL, k0 ^ 0x6c7967656e657261ULL,
	       k1 ^ 0x7465646279746573ULL };

  for (u32 i = 0; i < n_words; i++)
    fastacl_siphash_word (v, clib_little_to_host_u64 (words[i]));
  fastacl_siphash_word (v, (u64) (n_words * sizeof (u64)) << 56);

  v[2] ^= 0xff;
  fastacl_siphash_rounds (v, 4);
  return v[0] ^ v[1] ^ v[2] ^ v[3];
}

#endif
