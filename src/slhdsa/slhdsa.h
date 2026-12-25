/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Security.
 *
 * Ghoti.io Security is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io Security is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * SLH-DSA (FIPS 205) inside the library: the parameter sets, the six hash
 * functions of section 4.1 as section 11 instantiates them, and the internal
 * functions of section 9. None of this is exported; the tests and the oracle
 * helper reach it through the static archive.
 */

#ifndef GHOTI_IO_GSEC_SLHDSA_INTERNAL_H
#define GHOTI_IO_GSEC_SLHDSA_INTERNAL_H

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/core.h>
#include <ghoti.io/security/slhdsa.h>

#include "../core/internal_names.h"

#include <stddef.h>
#include <stdint.h>

/** Largest n, in bytes. */
#define SLHDSA_N_MAX 32u
/** Largest number of WOTS+ chains, 2n + 3. */
#define SLHDSA_LEN_MAX (2u * SLHDSA_N_MAX + 3u)
/** Largest digest of H_msg, m. */
#define SLHDSA_M_MAX 49u
/** Largest number of FORS trees, k. */
#define SLHDSA_K_MAX 35u
/** Tallest tree: a FORS tree of height a, or an XMSS tree of height h'. */
#define SLHDSA_HEIGHT_MAX 14u

/** The address types of section 4.2. */
#define SLHDSA_WOTS_HASH 0u
#define SLHDSA_WOTS_PK 1u
#define SLHDSA_TREE 2u
#define SLHDSA_FORS_TREE 3u
#define SLHDSA_FORS_ROOTS 4u
#define SLHDSA_WOTS_PRF 5u
#define SLHDSA_FORS_PRF 6u

/** One row of table 2. hp is h' = h/d; m is the digest length of H_msg. */
typedef struct SlhdsaParams {
  unsigned n;
  unsigned h;
  unsigned d;
  unsigned hp;
  unsigned a;
  unsigned k;
  unsigned m;
  unsigned sha2; /**< 1 for the SHA2 sets, 0 for the SHAKE sets. */
} SlhdsaParams;

/** Table 2, indexed by the public set id less one. */
extern const SlhdsaParams slhdsa_params[GSEC_SLHDSA_SET_COUNT];

/** The parameters of a public set id, or NULL. */
const SlhdsaParams * slhdsa_lookup(uint32_t set);

/** 2n + 3, the number of WOTS+ chains. */
static inline unsigned slhdsa_len(const SlhdsaParams * p) {
  return 2u * p->n + 3u;
}

static inline size_t slhdsa_sig_bytes(const SlhdsaParams * p) {
  return (size_t)p->n * (1u + p->k * (1u + p->a) + p->h +
      p->d * slhdsa_len(p));
}

/** One piece of a message: M' is given as pieces, so it is never copied. */
typedef struct SlhdsaPart {
  const unsigned char * data;
  size_t n;
} SlhdsaPart;

/**
 * The state the keyed functions share: the parameters, PK.seed, the chaining
 * values after PK.seed's padded block for the SHA2 sets, and the scratch a
 * hash leaves secrets in. ::slhdsa_hash_wipe clears it.
 */
typedef struct SlhdsaHash {
  const SlhdsaParams * p;
  const unsigned char * pk_seed;
  uint32_t mid256[8];
  uint64_t mid512[8];
  uint32_t state256[8];
  uint64_t state512[8];
  uint32_t w256[64];
  uint64_t w512[80];
  uint32_t s256[8];
  uint64_t s512[8];
  unsigned char block[128];
  uint64_t a[25];
} SlhdsaHash;

/** Point the state at @p pk_seed, which must outlive it. */
void slhdsa_hash_init(SlhdsaHash * h, const SlhdsaParams * p,
    const unsigned char * pk_seed);
void slhdsa_hash_wipe(SlhdsaHash * h);

/* Every output is n bytes and may be one of the inputs. adrs is the 32-byte
 * address; the SHA2 sets compress it. */
void slhdsa_prf(SlhdsaHash * h, const unsigned char adrs[32],
    const unsigned char * sk_seed, unsigned char * out);
void slhdsa_f(SlhdsaHash * h, const unsigned char adrs[32],
    const unsigned char * m1, unsigned char * out);
void slhdsa_h(SlhdsaHash * h, const unsigned char adrs[32],
    const unsigned char * left, const unsigned char * right,
    unsigned char * out);
void slhdsa_t(SlhdsaHash * h, const unsigned char adrs[32],
    const unsigned char * m, size_t len, unsigned char * out);
/** PRF_msg over the pieces of the message. */
GSEC_Result slhdsa_prf_msg(const SlhdsaParams * p,
    const unsigned char * sk_prf, const unsigned char * opt_rand,
    const SlhdsaPart * parts, size_t count, unsigned char * out);
/** H_msg over the pieces of the message: @p out receives p->m bytes. */
GSEC_Result slhdsa_h_msg(const SlhdsaParams * p, const unsigned char * r,
    const unsigned char * pk_seed, const unsigned char * pk_root,
    const SlhdsaPart * parts, size_t count, unsigned char * out);

/** slh_keygen_internal (algorithm 18). @p sk receives 4n bytes and @p pk
 *  2n. @p seeds holds SK.seed, SK.prf and PK.seed, 3n bytes. */
void slhdsa_keygen_internal(const SlhdsaParams * p,
    const unsigned char * seeds, unsigned char * pk, unsigned char * sk);

/**
 * slh_sign_internal (algorithm 19). @p addrnd is n bytes, or NULL for the
 * deterministic variant. Returns ::GSEC_ERR_CORRUPT, having wiped @p sig,
 * when the root the key's seeds give is not the key's PK.root.
 */
GSEC_Result slhdsa_sign_internal(const SlhdsaParams * p,
    const unsigned char * sk, const SlhdsaPart * parts, size_t count,
    const unsigned char * addrnd, unsigned char * sig);

/** slh_verify_internal (algorithm 20), with @p sig of the set's length:
 *  ::GSEC_OK or ::GSEC_ERR_MISMATCH. */
GSEC_Result slhdsa_verify_internal(const SlhdsaParams * p,
    const unsigned char * pk, const SlhdsaPart * parts, size_t count,
    const unsigned char * sig);

#endif /* GHOTI_IO_GSEC_SLHDSA_INTERNAL_H */
