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
 * AES-KW and AES-KWP (RFC 3394, RFC 5649). The wrapping function W of
 * SP 800-38F over AES, with the two initial values. Unwrapping computes the
 * whole integrity check with arithmetic and decides once.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/aes.h>
#include <ghoti.io/security/aes_kw.h>
#include <ghoti.io/security/secret.h>

#include "../core/mask.h"
#include "../core/registers.h"
#include "../core/stack_clear.h"
#include "../core/unwrapped.h"

#include "aes_batch.h"
#include "aes_impl.h"

#include <string.h>

#if defined(GSEC_CT_TEST)
#include <valgrind/memcheck.h>
#endif

#define SEMI 8u

static const unsigned char kw_iv[SEMI] = {
  0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6
};

static const unsigned char kwp_iv[4] = {0xa6, 0x59, 0x59, 0xa6};

/* The verdict of an integrity check, and a length it vouches for, are the
 * answer the caller is given. */
static void mark_public(void * p, size_t n) {
#if defined(GSEC_CT_TEST)
  VALGRIND_MAKE_MEM_DEFINED(p, n);
#else
  (void)p;
  (void)n;
#endif
}

/* 1 when x is not zero. */
static uint32_t nonzero32(uint32_t x) {
  return (uint32_t)((x | (0u - x)) >> 31);
}

static void xor_counter(unsigned char a[SEMI], uint64_t t) {
  unsigned i;

  for (i = 0; i < SEMI; i++) {
    a[i] = (unsigned char)(a[i] ^ (unsigned char)(t >> (56u - 8u * i)));
  }
}

/* W over n >= 2 semiblocks at r, with the integrity register a. */
static void wrap_rounds(const GSEC_Aes * ctx, unsigned char a[SEMI],
    unsigned char * r, size_t n) {
  unsigned char block[GSEC_AES_BLOCK_LEN];
  uint64_t t = 1;
  unsigned j;
  size_t i;

  for (j = 0; j < 6u; j++) {
    for (i = 0; i < n; i++) {
      memcpy(block, a, SEMI);
      memcpy(block + SEMI, r + i * SEMI, SEMI);
      aes_encrypt_blocks(ctx, block, block, 1);
      memcpy(a, block, SEMI);
      xor_counter(a, t);
      t++;
      memcpy(r + i * SEMI, block + SEMI, SEMI);
    }
  }
  gsec_wipe(block, sizeof block);
}

static void unwrap_rounds(const GSEC_Aes * ctx, unsigned char a[SEMI],
    unsigned char * r, size_t n) {
  unsigned char block[GSEC_AES_BLOCK_LEN];
  uint64_t t = 6u * (uint64_t)n;
  unsigned j;
  size_t i;

  for (j = 0; j < 6u; j++) {
    for (i = n; i > 0; i--) {
      xor_counter(a, t);
      t--;
      memcpy(block, a, SEMI);
      memcpy(block + SEMI, r + (i - 1u) * SEMI, SEMI);
      aes_decrypt_blocks(ctx, block, block, 1);
      memcpy(a, block, SEMI);
      memcpy(r + (i - 1u) * SEMI, block + SEMI, SEMI);
    }
  }
  gsec_wipe(block, sizeof block);
}

/* RFC 5649 carries the length in 32 bits. A 32-bit size_t cannot exceed it,
 * and a compiler is entitled to refuse the comparison there. */
#if SIZE_MAX > UINT32_MAX
#define TOO_LONG_FOR_MLI(len) ((len) > UINT32_MAX)
#else
#define TOO_LONG_FOR_MLI(len) 0
#endif

GSEC_OUT_OF_LINE static GSEC_Result kw_wrap_body(const void * kek,
    size_t kek_len, const void * in, size_t in_len, void * out,
    size_t out_len) {
  GSEC_Aes ctx;
  unsigned char a[SEMI];
  unsigned char * dst = (unsigned char *)out;
  GSEC_Result result;

  if (kek == NULL || in == NULL || out == NULL ||
      in_len < GSEC_AES_KW_MIN_LEN || in_len % SEMI != 0 ||
      in_len > SIZE_MAX - SEMI || out_len != in_len + SEMI) {
    return GSEC_ERR_INVALID;
  }
  result = aes_encrypt_init_body(&ctx, kek, kek_len);
  if (result != GSEC_OK) {
    return result;
  }
  memmove(dst + SEMI, in, in_len);
  memcpy(a, kw_iv, SEMI);
  wrap_rounds(&ctx, a, dst + SEMI, in_len / SEMI);
  memcpy(dst, a, SEMI);
  gsec_wipe(&ctx, sizeof ctx);
  gsec_wipe(a, sizeof a);
  return GSEC_OK;
}

GSEC_OUT_OF_LINE static GSEC_Result kw_unwrap_body(const void * kek,
    size_t kek_len, const void * in, size_t in_len, void * out,
    size_t out_len) {
  GSEC_Aes ctx;
  unsigned char a[SEMI];
  uint32_t bad = 0;
  unsigned i;
  GSEC_Result result;

  if (kek == NULL || in == NULL || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  result = aes_encrypt_init_body(&ctx, kek, kek_len);
  if (result != GSEC_OK) {
    return result;
  }
  if (in_len < GSEC_AES_KW_MIN_LEN + SEMI || in_len % SEMI != 0) {
    result = GSEC_ERR_MISMATCH;
  } else if (out_len != in_len - SEMI) {
    result = GSEC_ERR_INVALID;
  }
  if (result != GSEC_OK) {
    gsec_wipe(&ctx, sizeof ctx);
    return result;
  }
  memcpy(a, in, SEMI);
  memmove(out, (const unsigned char *)in + SEMI, out_len);
  unwrap_rounds(&ctx, a, (unsigned char *)out, out_len / SEMI);
  for (i = 0; i < SEMI; i++) {
    bad |= (uint32_t)(a[i] ^ kw_iv[i]);
  }
  bad = nonzero32(bad);
  mark_public(&bad, sizeof bad);
  gsec_wipe(&ctx, sizeof ctx);
  gsec_wipe(a, sizeof a);
  if (bad != 0) {
    gsec_wipe(out, out_len);
    return GSEC_ERR_MISMATCH;
  }
  return GSEC_OK;
}

GSEC_OUT_OF_LINE static GSEC_Result kwp_wrap_body(const void * kek,
    size_t kek_len, const void * in, size_t in_len, void * out,
    size_t out_len) {
  GSEC_Aes ctx;
  unsigned char a[SEMI];
  unsigned char * dst = (unsigned char *)out;
  size_t padded;
  uint32_t mli;
  GSEC_Result result;

  if (kek == NULL || in == NULL || out == NULL || in_len == 0 ||
      TOO_LONG_FOR_MLI(in_len) || in_len > SIZE_MAX - 15u ||
      out_len != GSEC_AES_KWP_WRAPPED_LEN(in_len)) {
    return GSEC_ERR_INVALID;
  }
  result = aes_encrypt_init_body(&ctx, kek, kek_len);
  if (result != GSEC_OK) {
    return result;
  }
  padded = out_len - SEMI;
  mli = (uint32_t)in_len;
  memmove(dst + SEMI, in, in_len);
  memset(dst + SEMI + in_len, 0, padded - in_len);
  memcpy(a, kwp_iv, sizeof kwp_iv);
  a[4] = (unsigned char)(mli >> 24);
  a[5] = (unsigned char)(mli >> 16);
  a[6] = (unsigned char)(mli >> 8);
  a[7] = (unsigned char)mli;
  if (padded == SEMI) {
    /* One semiblock of data is a single encryption, not W. */
    memcpy(dst, a, SEMI);
    aes_encrypt_blocks(&ctx, dst, dst, 1);
  } else {
    wrap_rounds(&ctx, a, dst + SEMI, padded / SEMI);
    memcpy(dst, a, SEMI);
  }
  gsec_wipe(&ctx, sizeof ctx);
  gsec_wipe(a, sizeof a);
  return GSEC_OK;
}

GSEC_OUT_OF_LINE static GSEC_Result kwp_unwrap_body(const void * kek,
    size_t kek_len, const void * in, size_t in_len, void * out, size_t out_cap,
    size_t * out_len) {
  GSEC_Aes ctx;
  unsigned char a[SEMI];
  unsigned char block[GSEC_AES_BLOCK_LEN];
  unsigned char * dst = (unsigned char *)out;
  size_t padded;
  uint64_t mli;
  uint32_t bad = 0;
  size_t i;
  GSEC_Result result;

  if (kek == NULL || in == NULL || out == NULL || out_len == NULL) {
    return GSEC_ERR_INVALID;
  }
  result = aes_encrypt_init_body(&ctx, kek, kek_len);
  if (result != GSEC_OK) {
    return result;
  }
  if (in_len < 2u * SEMI || in_len % SEMI != 0 ||
      TOO_LONG_FOR_MLI(in_len - SEMI - 1u)) {
    result = GSEC_ERR_MISMATCH;
  } else if (out_cap < in_len - SEMI) {
    result = GSEC_ERR_LIMIT;
  }
  if (result != GSEC_OK) {
    gsec_wipe(&ctx, sizeof ctx);
    return result;
  }
  padded = in_len - SEMI;
  if (padded == SEMI) {
    aes_decrypt_blocks(&ctx, (const unsigned char *)in, block, 1);
    memcpy(a, block, SEMI);
    memcpy(dst, block + SEMI, SEMI);
    gsec_wipe(block, sizeof block);
  } else {
    memcpy(a, in, SEMI);
    memmove(dst, (const unsigned char *)in + SEMI, padded);
    unwrap_rounds(&ctx, a, dst, padded / SEMI);
  }

  for (i = 0; i < sizeof kwp_iv; i++) {
    bad |= (uint32_t)(a[i] ^ kwp_iv[i]);
  }
  bad = nonzero32(bad);
  mli = ((uint64_t)a[4] << 24) | ((uint64_t)a[5] << 16) |
      ((uint64_t)a[6] << 8) | a[7];
  /* padded - 8 < mli <= padded: both differences are non-negative exactly
   * then, and both lengths are under 2^33, so the sign bit says. */
  bad |= (uint32_t)(((uint64_t)padded - mli) >> 63);
  bad |= (uint32_t)((mli - ((uint64_t)padded - 7u)) >> 63);
  /* Every byte at or past mli is zero. Only the last block can have one. */
  for (i = padded - SEMI; i < padded; i++) {
    /* Hidden, so the compiler cannot count the loop in i - mli, which would
     * make its condition and the address secret. */
    uint32_t past =
        (uint32_t)(1u ^ (((uint64_t)i - gsec_hide64(mli)) >> 63));

    bad |= (uint32_t)dst[i] & gsec_mask32(past);
  }
  bad = nonzero32(bad);
  mark_public(&bad, sizeof bad);
  gsec_wipe(&ctx, sizeof ctx);
  gsec_wipe(a, sizeof a);
  if (bad != 0) {
    gsec_wipe(dst, padded);
    gsec_wipe(&mli, sizeof mli);
    return GSEC_ERR_MISMATCH;
  }
  mark_public(&mli, sizeof mli);
  *out_len = (size_t)mli;
  return GSEC_OK;
}

GSEC_Result gsec_aes_kw_wrap(const void * kek, size_t kek_len, const void * in,
    size_t in_len, void * out, size_t out_len) {
  return registers_clear_then(
      stack_clear_aes_then(
          kw_wrap_body(kek, kek_len, in, in_len, out, out_len)));
}

GSEC_Result gsec_aes_kw_unwrap(const void * kek, size_t kek_len,
    const void * in, size_t in_len, void * out, size_t out_len) {
  return registers_clear_then(
      stack_clear_aes_then(
          kw_unwrap_body(kek, kek_len, in, in_len, out, out_len)));
}

GSEC_Result gsec_aes_kwp_wrap(const void * kek, size_t kek_len,
    const void * in, size_t in_len, void * out, size_t out_len) {
  return registers_clear_then(
      stack_clear_aes_then(
          kwp_wrap_body(kek, kek_len, in, in_len, out, out_len)));
}

GSEC_Result gsec_aes_kwp_unwrap(const void * kek, size_t kek_len,
    const void * in, size_t in_len, void * out, size_t out_cap,
    size_t * out_len) {
  return registers_clear_then(
      stack_clear_aes_then(
          kwp_unwrap_body(kek, kek_len, in, in_len, out, out_cap, out_len)));
}
