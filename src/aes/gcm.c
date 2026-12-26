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
 * AES-GCM. The hash subkey is the encryption of the zero block. The counter
 * for plaintext is inc32 of J0, which is not the CTR primitive in ctr.c: that
 * one increments all 16 bytes, and GCM must not. Opening computes the tag over
 * the ciphertext and compares it before any plaintext is produced.
 *
 * The block cipher and GHASH are the implementation the key was initialized
 * with (aes_impl.h): whole blocks go through aes_ctr32 and ghash_absorb, which
 * run it, and a partial last block through one more counter block.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/aes_gcm.h>
#include <ghoti.io/security/secret.h>

#include "../core/unwrapped.h"
#include "../core/overlap.h"
#include "../core/registers.h"
#include "../core/stack_clear.h"
#include "aes_batch.h"
#include "aes_impl.h"
#include "ghash.h"

#include <stdint.h>
#include <string.h>

#define GSEC_AES_GCM_MAGIC 0x4147434du

_Static_assert(GHASH_KEY_WORDS == GSEC_AES_GCM_H_WORDS,
    "the prepared subkey in GSEC_Aes_Gcm holds what ghash_key writes");

/* SP 800-38D approves 4 and 8 as well, but only for applications that cap
 * the number of forgery attempts and the message count, which a library
 * cannot check for its caller: a 4-byte tag is one guess in 2^32. Refused
 * here, so a caller has to reach past this library to get one. */
static int tag_len_ok(size_t n) {
  return n >= 12u && n <= 16u;
}

static int bit_len_ok(size_t n) {
#if SIZE_MAX <= (UINT64_MAX >> 3)
  (void)n;
  return 1;
#else
  return n <= (size_t)(UINT64_MAX >> 3);
#endif
}

static int pt_len_ok(size_t n) {
#if SIZE_MAX <= ((UINT64_C(1) << 36) - 32u)
  (void)n;
  return 1;
#else
  return n <= (size_t)((UINT64_C(1) << 36) - 32u);
#endif
}

static int live(const GSEC_Aes_Gcm * ctx) {
  return ctx->magic == GSEC_AES_GCM_MAGIC && aes_live(&ctx->aes);
}

/* J0, from the nonce: SP 800-38D algorithm 4, step 2. */
static void initial_counter(unsigned char j0[16], const GSEC_Aes_Gcm * ctx,
    const unsigned char * iv, size_t iv_len) {
  if (iv_len == 12u) {
    memcpy(j0, iv, 12);
    j0[12] = 0;
    j0[13] = 0;
    j0[14] = 0;
    j0[15] = 1;
  } else {
    Ghash y = { 0, 0 };

    ghash_absorb(&y, ctx->h, ctx->aes.impl, iv, iv_len);
    ghash_lengths(&y, ctx->h, ctx->aes.impl, 0, iv_len);
    ghash_store(j0, &y);
    gsec_wipe(&y, sizeof y);
  }
}

/* GCTR from inc32(J0), and the tag's mask, which is the encryption of J0.
 * counter holds J0 on entry. */
static void gctr(const GSEC_Aes_Gcm * ctx, unsigned char counter[16],
    unsigned char mask[16], const unsigned char * in, unsigned char * out,
    size_t n) {
  unsigned char zero[16];
  unsigned char last[16];
  size_t whole = n / 16u;
  size_t tail = n - whole * 16u;

  memset(zero, 0, sizeof zero);
  aes_ctr32(&ctx->aes, counter, zero, mask, 1);
  if (whole > 0) {
    aes_ctr32(&ctx->aes, counter, in, out, whole);
  }
  if (tail > 0) {
    memset(last, 0, sizeof last);
    memcpy(last, in + whole * 16u, tail);
    aes_ctr32(&ctx->aes, counter, last, last, 1);
    memcpy(out + whole * 16u, last, tail);
    gsec_wipe(last, sizeof last);
  }
}

static void make_tag(unsigned char tag[16], const GSEC_Aes_Gcm * ctx,
    const unsigned char mask[16], const unsigned char * aad, size_t aad_len,
    const unsigned char * ct, size_t ct_len) {
  Ghash y = { 0, 0 };
  unsigned i;

  if (aad_len != 0) {
    ghash_absorb(&y, ctx->h, ctx->aes.impl, aad, aad_len);
  }
  if (ct_len != 0) {
    ghash_absorb(&y, ctx->h, ctx->aes.impl, ct, ct_len);
  }
  ghash_lengths(&y, ctx->h, ctx->aes.impl, aad_len, ct_len);
  ghash_store(tag, &y);
  for (i = 0; i < 16u; i++) {
    tag[i] = (unsigned char)(tag[i] ^ mask[i]);
  }
  gsec_wipe(&y, sizeof y);
}

static GSEC_Result check(const void * iv, size_t iv_len, const void * aad,
    size_t aad_len, const void * in, const void * out, size_t n,
    const void * tag, size_t tag_len) {
  if (!bit_len_ok(iv_len) || !bit_len_ok(aad_len) || !pt_len_ok(n)) {
    return GSEC_ERR_LIMIT;
  }
  if (iv == NULL || iv_len == 0 || (aad == NULL && aad_len != 0) ||
      ((in == NULL || out == NULL) && n != 0) || tag == NULL ||
      !tag_len_ok(tag_len) || gsec_partial_overlap(in, out, n)) {
    return GSEC_ERR_INVALID;
  }
  return GSEC_OK;
}

GSEC_OUT_OF_LINE static GSEC_Result aes_gcm_init_body(
    GSEC_Aes_Gcm * ctx, const void * key, size_t key_len) {
  unsigned char h[16];
  GSEC_Result result;

  if (ctx == NULL) {
    return GSEC_ERR_INVALID;
  }
  gsec_wipe(ctx, sizeof *ctx);
  result = aes_encrypt_init_body(&ctx->aes, key, key_len);
  if (result == GSEC_OK) {
    memset(h, 0, sizeof h);
    result = aes_encrypt_block_body(&ctx->aes, h, h);
  }
  if (result != GSEC_OK) {
    gsec_wipe(ctx, sizeof *ctx);
    return result;
  }
  ghash_key(ctx->h, h, ctx->aes.impl);
  gsec_wipe(h, sizeof h);
  ctx->magic = GSEC_AES_GCM_MAGIC;
  return GSEC_OK;
}

GSEC_Result gsec_aes_gcm_init(
    GSEC_Aes_Gcm * ctx, const void * key, size_t key_len) {
  return registers_clear_then(
      stack_clear_aes_then(aes_gcm_init_body(ctx, key, key_len)));
}

GSEC_OUT_OF_LINE static GSEC_Result aes_gcm_seal_body(const GSEC_Aes_Gcm * ctx,
    const void * iv, size_t iv_len, const void * aad, size_t aad_len,
    const void * pt, size_t pt_len, void * ct, void * tag, size_t tag_len) {
  unsigned char counter[16];
  unsigned char mask[16];
  unsigned char full[16];
  GSEC_Result result;

  if (ctx == NULL || !live(ctx)) {
    return GSEC_ERR_INVALID;
  }
  result = check(iv, iv_len, aad, aad_len, pt, ct, pt_len, tag, tag_len);
  if (result != GSEC_OK) {
    return result;
  }
  if (gsec_ranges_overlap(tag, tag_len, pt, pt_len) ||
      gsec_ranges_overlap(tag, tag_len, ct, pt_len)) {
    return GSEC_ERR_INVALID;
  }
  initial_counter(counter, ctx, (const unsigned char *)iv, iv_len);
  gctr(ctx, counter, mask, (const unsigned char *)pt, (unsigned char *)ct,
      pt_len);
  make_tag(full, ctx, mask, (const unsigned char *)aad, aad_len,
      (const unsigned char *)ct, pt_len);
  memcpy(tag, full, tag_len);
  gsec_wipe(counter, sizeof counter);
  gsec_wipe(mask, sizeof mask);
  gsec_wipe(full, sizeof full);
  return GSEC_OK;
}

GSEC_Result gsec_aes_gcm_seal(const GSEC_Aes_Gcm * ctx, const void * iv,
    size_t iv_len, const void * aad, size_t aad_len, const void * pt,
    size_t pt_len, void * ct, void * tag, size_t tag_len) {
  return registers_clear_then(
      stack_clear_aes_then(aes_gcm_seal_body(
          ctx, iv, iv_len, aad, aad_len, pt, pt_len, ct, tag, tag_len)));
}

GSEC_OUT_OF_LINE static GSEC_Result aes_gcm_open_body(const GSEC_Aes_Gcm * ctx,
    const void * iv, size_t iv_len, const void * aad, size_t aad_len,
    const void * ct, size_t ct_len, void * pt, const void * tag,
    size_t tag_len) {
  unsigned char counter[16];
  unsigned char j0[16];
  unsigned char mask[16];
  unsigned char full[16];
  unsigned char zero[16];
  GSEC_Result result;

  if (ctx == NULL || !live(ctx)) {
    return GSEC_ERR_INVALID;
  }
  result = check(iv, iv_len, aad, aad_len, ct, pt, ct_len, tag, tag_len);
  if (result != GSEC_OK) {
    return result;
  }
  /* The mask first, alone, so nothing is decrypted before the tag is
   * compared. */
  initial_counter(j0, ctx, (const unsigned char *)iv, iv_len);
  memcpy(counter, j0, sizeof counter);
  memset(zero, 0, sizeof zero);
  aes_ctr32(&ctx->aes, counter, zero, mask, 1);
  make_tag(full, ctx, mask, (const unsigned char *)aad, aad_len,
      (const unsigned char *)ct, ct_len);
  result = gsec_equal(tag, full, tag_len);
  if (result == GSEC_OK) {
    gctr(ctx, j0, mask, (const unsigned char *)ct, (unsigned char *)pt,
        ct_len);
  } else if (ct_len != 0) {
    gsec_wipe(pt, ct_len);
  }
  gsec_wipe(counter, sizeof counter);
  gsec_wipe(j0, sizeof j0);
  gsec_wipe(mask, sizeof mask);
  gsec_wipe(full, sizeof full);
  return result;
}

GSEC_Result gsec_aes_gcm_open(const GSEC_Aes_Gcm * ctx, const void * iv,
    size_t iv_len, const void * aad, size_t aad_len, const void * ct,
    size_t ct_len, void * pt, const void * tag, size_t tag_len) {
  return registers_clear_then(
      stack_clear_aes_then(aes_gcm_open_body(
          ctx, iv, iv_len, aad, aad_len, ct, ct_len, pt, tag, tag_len)));
}

GSEC_Result gsec_aes_gcm_wipe(GSEC_Aes_Gcm * ctx) {
  if (ctx == NULL) {
    return GSEC_ERR_INVALID;
  }
  return gsec_wipe(ctx, sizeof *ctx);
}

GSEC_OUT_OF_LINE static GSEC_Result aes_gcm_encrypt_body(const void * key,
    size_t key_len, const void * iv, size_t iv_len, const void * aad,
    size_t aad_len, const void * pt, size_t pt_len, void * ct, void * tag,
    size_t tag_len) {
  GSEC_Aes_Gcm ctx;
  GSEC_Result result;

  result = aes_gcm_init_body(&ctx, key, key_len);
  if (result == GSEC_OK) {
    result = aes_gcm_seal_body(&ctx, iv, iv_len, aad, aad_len, pt, pt_len, ct,
        tag, tag_len);
  }
  gsec_wipe(&ctx, sizeof ctx);
  return result;
}

GSEC_Result gsec_aes_gcm_encrypt(const void * key, size_t key_len,
    const void * iv, size_t iv_len, const void * aad, size_t aad_len,
    const void * pt, size_t pt_len, void * ct, void * tag, size_t tag_len) {
  return registers_clear_then(
      stack_clear_aes_then(aes_gcm_encrypt_body(
          key, key_len, iv, iv_len, aad, aad_len, pt, pt_len, ct, tag,
          tag_len)));
}

GSEC_OUT_OF_LINE static GSEC_Result aes_gcm_decrypt_body(const void * key,
    size_t key_len, const void * iv, size_t iv_len, const void * aad,
    size_t aad_len, const void * ct, size_t ct_len, void * pt, const void * tag,
    size_t tag_len) {
  GSEC_Aes_Gcm ctx;
  GSEC_Result result;

  result = aes_gcm_init_body(&ctx, key, key_len);
  if (result == GSEC_OK) {
    result = aes_gcm_open_body(&ctx, iv, iv_len, aad, aad_len, ct, ct_len, pt,
        tag, tag_len);
  }
  gsec_wipe(&ctx, sizeof ctx);
  return result;
}

GSEC_Result gsec_aes_gcm_decrypt(const void * key, size_t key_len,
    const void * iv, size_t iv_len, const void * aad, size_t aad_len,
    const void * ct, size_t ct_len, void * pt, const void * tag,
    size_t tag_len) {
  return registers_clear_then(
      stack_clear_aes_then(aes_gcm_decrypt_body(
          key, key_len, iv, iv_len, aad, aad_len, ct, ct_len, pt, tag,
          tag_len)));
}
