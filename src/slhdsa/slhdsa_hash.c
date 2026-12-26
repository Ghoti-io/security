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
 * The functions of FIPS 205 section 4.1, instantiated as section 11 says.
 *
 * The SHAKE sets call SHAKE256 for all six. PRF, F and H take at most 128
 * bytes, one block, so their state is built lane by lane and permuted once;
 * n is a multiple of 8, so every input starts on a lane.
 *
 * The SHA2 sets use SHA-256 for all six when n is 16, and SHA-512 for H, T,
 * PRF_msg and H_msg when n is 24 or 32. PRF, F, H and T start with PK.seed
 * padded to a block, so the chaining value after that block is computed once
 * and every call starts from it. PRF and F then take one compression, and so
 * does H.
 *
 * Which block or lane a byte goes to depends only on lengths. No byte of a
 * seed or of a value selects a branch or an address.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha512.h>

#include "../core/unwrapped.h"

#include "../sha256/sha256_rounds.h"
#include "../sha3/sha3.h"
#include "../sha512/sha512_rounds.h"
#include "slhdsa.h"

#include <string.h>

/* The compressed address of section 11.2. */
#define ADRSC_LEN 22u

static uint64_t load_le64(const unsigned char * p) {
  uint64_t v = 0;
  unsigned i;

  for (i = 0; i < 8; i++) {
    v |= (uint64_t)p[i] << (8u * i);
  }
  return v;
}

static void store_le64(unsigned char * p, uint64_t v) {
  unsigned i;

  for (i = 0; i < 8; i++) {
    p[i] = (unsigned char)(v >> (8u * i));
  }
}

static void store_be32(unsigned char * p, uint32_t v) {
  unsigned i;

  for (i = 0; i < 4; i++) {
    p[i] = (unsigned char)(v >> (24u - 8u * i));
  }
}

static void store_be64(unsigned char * p, uint64_t v) {
  unsigned i;

  for (i = 0; i < 8; i++) {
    p[i] = (unsigned char)(v >> (56u - 8u * i));
  }
}

static void compress_address(const unsigned char adrs[32],
    unsigned char out[ADRSC_LEN]) {
  out[0] = adrs[3];
  memcpy(out + 1, adrs + 8, 8);
  out[9] = adrs[19];
  memcpy(out + 10, adrs + 20, 12);
}

void slhdsa_hash_init(SlhdsaHash * h, const SlhdsaParams * p,
    const unsigned char * pk_seed) {
  unsigned i;

  memset(h, 0, sizeof *h);
  h->p = p;
  h->pk_seed = pk_seed;
  if (!p->sha2) {
    return;
  }
  /* PK.seed and zeros to the end of the block. PK.seed is public, and so are
   * these chaining values. */
  {
    static const uint32_t iv256[8] = {
      0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    static const uint64_t iv512[8] = {
      UINT64_C(0x6a09e667f3bcc908), UINT64_C(0xbb67ae8584caa73b),
      UINT64_C(0x3c6ef372fe94f82b), UINT64_C(0xa54ff53a5f1d36f1),
      UINT64_C(0x510e527fade682d1), UINT64_C(0x9b05688c2b3e6c1f),
      UINT64_C(0x1f83d9abfb41bd6b), UINT64_C(0x5be0cd19137e2179),
    };

    for (i = 0; i < 8; i++) {
      h->mid256[i] = iv256[i];
      h->mid512[i] = iv512[i];
    }
    memcpy(h->block, pk_seed, p->n);
    sha256_rounds(h->mid256, h->block, h->w256, h->s256);
    if (p->n > 16) {
      sha512_rounds(h->mid512, h->block, h->w512, h->s512);
    }
  }
}

void slhdsa_hash_wipe(SlhdsaHash * h) {
  gsec_wipe(h, sizeof *h);
}

/* Trunc_n(SHA-256(PK.seed || pad || ADRSc || a || b)), from the saved
 * chaining value. */
static void sha256_keyed(SlhdsaHash * h, const unsigned char adrs[32],
    const unsigned char * a, size_t an, const unsigned char * b, size_t bn,
    unsigned char * out) {
  unsigned char digest[32];
  size_t used = ADRSC_LEN;
  size_t total = 64u + ADRSC_LEN + an + bn;
  const unsigned char * data = a;
  size_t left = an;
  int piece;
  unsigned i;

  memcpy(h->state256, h->mid256, sizeof h->state256);
  compress_address(adrs, h->block);
  for (piece = 0; piece < 2; piece++) {
    while (left > 0) {
      size_t take = 64u - used < left ? 64u - used : left;

      memcpy(h->block + used, data, take);
      used += take;
      data += take;
      left -= take;
      if (used == 64u) {
        sha256_rounds(h->state256, h->block, h->w256, h->s256);
        used = 0;
      }
    }
    data = b;
    left = bn;
  }
  h->block[used++] = 0x80u;
  if (used > 56u) {
    memset(h->block + used, 0, 64u - used);
    sha256_rounds(h->state256, h->block, h->w256, h->s256);
    used = 0;
  }
  memset(h->block + used, 0, 56u - used);
  store_be64(h->block + 56, (uint64_t)total * 8u);
  sha256_rounds(h->state256, h->block, h->w256, h->s256);
  for (i = 0; i < 8; i++) {
    store_be32(digest + 4u * i, h->state256[i]);
  }
  memcpy(out, digest, h->p->n);
  gsec_wipe(digest, sizeof digest);
}

/* The same with SHA-512, whose block is 128 bytes and length field 16. */
static void sha512_keyed(SlhdsaHash * h, const unsigned char adrs[32],
    const unsigned char * a, size_t an, const unsigned char * b, size_t bn,
    unsigned char * out) {
  unsigned char digest[64];
  size_t used = ADRSC_LEN;
  size_t total = 128u + ADRSC_LEN + an + bn;
  const unsigned char * data = a;
  size_t left = an;
  int piece;
  unsigned i;

  memcpy(h->state512, h->mid512, sizeof h->state512);
  compress_address(adrs, h->block);
  for (piece = 0; piece < 2; piece++) {
    while (left > 0) {
      size_t take = 128u - used < left ? 128u - used : left;

      memcpy(h->block + used, data, take);
      used += take;
      data += take;
      left -= take;
      if (used == 128u) {
        sha512_rounds(h->state512, h->block, h->w512, h->s512);
        used = 0;
      }
    }
    data = b;
    left = bn;
  }
  h->block[used++] = 0x80u;
  if (used > 112u) {
    memset(h->block + used, 0, 128u - used);
    sha512_rounds(h->state512, h->block, h->w512, h->s512);
    used = 0;
  }
  memset(h->block + used, 0, 120u - used);
  store_be64(h->block + 120, (uint64_t)total * 8u);
  sha512_rounds(h->state512, h->block, h->w512, h->s512);
  for (i = 0; i < 8; i++) {
    store_be64(digest + 8u * i, h->state512[i]);
  }
  memcpy(out, digest, h->p->n);
  gsec_wipe(digest, sizeof digest);
}

/* SHAKE256(PK.seed || ADRS || a || b, 8n) for inputs under one block: a and b
 * are n bytes each, and b may be NULL. */
static void shake_keyed(SlhdsaHash * h, const unsigned char adrs[32],
    const unsigned char * a, const unsigned char * b, unsigned char * out) {
  unsigned words = h->p->n / 8u;
  unsigned at = 0;
  unsigned i;

  for (i = 0; i < words; i++) {
    h->a[at++] = load_le64(h->pk_seed + 8u * i);
  }
  for (i = 0; i < 4; i++) {
    h->a[at++] = load_le64(adrs + 8u * i);
  }
  for (i = 0; i < words; i++) {
    h->a[at++] = load_le64(a + 8u * i);
  }
  if (b != NULL) {
    for (i = 0; i < words; i++) {
      h->a[at++] = load_le64(b + 8u * i);
    }
  }
  /* The SHAKE suffix after the message, and pad10*1's last bit at the top of
   * the block. */
  h->a[at] = SHAKE_DOMAIN;
  for (i = at + 1u; i < 25u; i++) {
    h->a[i] = 0;
  }
  h->a[SHAKE256_RATE / 8u - 1u] ^= UINT64_C(1) << 63;
  keccak_f1600(h->a);
  for (i = 0; i < words; i++) {
    store_le64(out + 8u * i, h->a[i]);
  }
}

void slhdsa_prf(SlhdsaHash * h, const unsigned char adrs[32],
    const unsigned char * sk_seed, unsigned char * out) {
  if (h->p->sha2) {
    sha256_keyed(h, adrs, sk_seed, h->p->n, NULL, 0, out);
  }
  else {
    shake_keyed(h, adrs, sk_seed, NULL, out);
  }
}

void slhdsa_f(SlhdsaHash * h, const unsigned char adrs[32],
    const unsigned char * m1, unsigned char * out) {
  if (h->p->sha2) {
    sha256_keyed(h, adrs, m1, h->p->n, NULL, 0, out);
  }
  else {
    shake_keyed(h, adrs, m1, NULL, out);
  }
}

void slhdsa_h(SlhdsaHash * h, const unsigned char adrs[32],
    const unsigned char * left, const unsigned char * right,
    unsigned char * out) {
  size_t n = h->p->n;

  if (!h->p->sha2) {
    shake_keyed(h, adrs, left, right, out);
  }
  else if (n == 16) {
    sha256_keyed(h, adrs, left, n, right, n, out);
  }
  else {
    sha512_keyed(h, adrs, left, n, right, n, out);
  }
}

void slhdsa_t(SlhdsaHash * h, const unsigned char adrs[32],
    const unsigned char * m, size_t len, unsigned char * out) {
  if (!h->p->sha2) {
    Sha3 s;

    sha3_init(&s, SHAKE256_RATE, SHAKE_DOMAIN);
    sha3_absorb(&s, h->pk_seed, h->p->n);
    sha3_absorb(&s, adrs, 32);
    sha3_absorb(&s, m, len);
    sha3_finish(&s);
    sha3_squeeze(&s, out, h->p->n);
    sha3_wipe(&s);
  }
  else if (h->p->n == 16) {
    sha256_keyed(h, adrs, m, len, NULL, 0, out);
  }
  else {
    sha512_keyed(h, adrs, m, len, NULL, 0, out);
  }
}

GSEC_Result slhdsa_prf_msg(const SlhdsaParams * p,
    const unsigned char * sk_prf, const unsigned char * opt_rand,
    const SlhdsaPart * parts, size_t count, unsigned char * out) {
  size_t i;

  if (!p->sha2) {
    Sha3 s;

    sha3_init(&s, SHAKE256_RATE, SHAKE_DOMAIN);
    sha3_absorb(&s, sk_prf, p->n);
    sha3_absorb(&s, opt_rand, p->n);
    for (i = 0; i < count; i++) {
      sha3_absorb(&s, parts[i].data, parts[i].n);
    }
    sha3_finish(&s);
    sha3_squeeze(&s, out, p->n);
    sha3_wipe(&s);
    return GSEC_OK;
  }
  {
    GSEC_Hmac hmac;
    unsigned char mac[64];
    GSEC_Result result = hmac_init_body(&hmac,
        p->n == 16 ? GSEC_HMAC_SHA256 : GSEC_HMAC_SHA512, sk_prf, p->n);

    if (result == GSEC_OK) {
      result = hmac_update_body(&hmac, opt_rand, p->n);
    }
    for (i = 0; i < count && result == GSEC_OK; i++) {
      result = hmac_update_body(&hmac, parts[i].data, parts[i].n);
    }
    if (result == GSEC_OK) {
      result = hmac_final_body(&hmac, mac);
    }
    if (result == GSEC_OK) {
      memcpy(out, mac, p->n);
    }
    gsec_wipe(mac, sizeof mac);
    gsec_wipe(&hmac, sizeof hmac);
    return result;
  }
}

/* Hash the pieces, one after another, with SHA-256 or SHA-512, by wide. */
static GSEC_Result sha2_all(int wide, const SlhdsaPart * parts, size_t count,
    unsigned char * out) {
  GSEC_Sha256 narrow_ctx;
  GSEC_Sha512 wide_ctx;
  GSEC_Result result;
  size_t i;

  result = wide ? gsec_sha512_init(&wide_ctx) : gsec_sha256_init(&narrow_ctx);
  for (i = 0; i < count && result == GSEC_OK; i++) {
    result = wide
        ? sha512_update_body(&wide_ctx, parts[i].data, parts[i].n)
        : sha256_update_body(&narrow_ctx, parts[i].data, parts[i].n);
  }
  if (result == GSEC_OK) {
    result = wide ? sha512_final_body(&wide_ctx, out)
        : sha256_final_body(&narrow_ctx, out);
  }
  if (wide) {
    gsec_wipe(&wide_ctx, sizeof wide_ctx);
  }
  else {
    gsec_wipe(&narrow_ctx, sizeof narrow_ctx);
  }
  return result;
}

GSEC_Result slhdsa_h_msg(const SlhdsaParams * p, const unsigned char * r,
    const unsigned char * pk_seed, const unsigned char * pk_root,
    const SlhdsaPart * parts, size_t count, unsigned char * out) {
  size_t i;

  if (!p->sha2) {
    Sha3 s;

    sha3_init(&s, SHAKE256_RATE, SHAKE_DOMAIN);
    sha3_absorb(&s, r, p->n);
    sha3_absorb(&s, pk_seed, p->n);
    sha3_absorb(&s, pk_root, p->n);
    for (i = 0; i < count; i++) {
      sha3_absorb(&s, parts[i].data, parts[i].n);
    }
    sha3_finish(&s);
    sha3_squeeze(&s, out, p->m);
    sha3_wipe(&s);
    return GSEC_OK;
  }
  {
    /* MGF1(R || PK.seed || Hash(R || PK.seed || PK.root || M), m). */
    int wide = p->n > 16;
    size_t digest_len = wide ? GSEC_SHA512_DIGEST_LEN
        : GSEC_SHA256_DIGEST_LEN;
    unsigned char seed[2u * SLHDSA_N_MAX + GSEC_SHA512_DIGEST_LEN + 4u];
    unsigned char inner[2u * SLHDSA_N_MAX];
    unsigned char block[GSEC_SHA512_DIGEST_LEN];
    /* R, PK.seed || PK.root, and the message's pieces, of which M' has at
     * most two. */
    SlhdsaPart all[4] = {{r, p->n}, {inner, 2u * p->n}};
    size_t seed_len = 2u * p->n + digest_len + 4u;
    size_t done = 0;
    uint32_t counter = 0;
    GSEC_Result result;

    if (count > 2u) {
      return GSEC_ERR_INTERNAL;
    }
    for (i = 0; i < count; i++) {
      all[2u + i] = parts[i];
    }
    memcpy(inner, pk_seed, p->n);
    memcpy(inner + p->n, pk_root, p->n);
    result = sha2_all(wide, all, 2u + count, seed + 2u * p->n);
    memcpy(seed, r, p->n);
    memcpy(seed + p->n, pk_seed, p->n);
    while (done < p->m && result == GSEC_OK) {
      size_t take = p->m - done < digest_len ? p->m - done : digest_len;

      SlhdsaPart whole = {seed, seed_len};

      store_be32(seed + seed_len - 4u, counter++);
      result = sha2_all(wide, &whole, 1, block);
      if (result == GSEC_OK) {
        memcpy(out + done, block, take);
        done += take;
      }
    }
    return result;
  }
}
