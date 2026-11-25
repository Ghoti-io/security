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
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/aes_gcm.h>
#include <ghoti.io/security/secret.h>

#include "../core/overlap.h"
#include "aes_batch.h"
#include "ghash.h"

#include <stdint.h>
#include <string.h>

#define GSEC_AES_GCM_MAGIC 0x4147434du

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

static void inc32(unsigned char block[16]) {
  unsigned carry = 1u;
  unsigned i;

  for (i = 0; i < 4u; i++) {
    unsigned index = 15u - i;
    unsigned sum = (unsigned)block[index] + carry;

    block[index] = (unsigned char)sum;
    carry = sum >> 8;
  }
}

/* The keystream, four blocks at a time. The first block of it encrypts J0,
 * which is the tag's mask and is never used on data. */
struct stream {
  const GSEC_Aes * aes;
  unsigned char counter[16];
  unsigned char block[AES_BATCH_LEN];
  size_t used;
};

static void stream_fill(struct stream * s) {
  unsigned i;

  for (i = 0; i < AES_BATCH_LEN; i += 16u) {
    memcpy(s->block + i, s->counter, 16);
    inc32(s->counter);
  }
  aes_encrypt_batch(s->aes, s->block, s->block);
  s->used = 0;
}

static void stream_open(struct stream * s, const GSEC_Aes_Gcm * ctx,
    const unsigned char * iv, size_t iv_len) {
  s->aes = &ctx->aes;
  if (iv_len == 12u) {
    memcpy(s->counter, iv, 12);
    s->counter[12] = 0;
    s->counter[13] = 0;
    s->counter[14] = 0;
    s->counter[15] = 1;
  } else {
    Ghash y = { 0, 0 };

    ghash_absorb(&y, ctx->h, iv, iv_len);
    ghash_lengths(&y, ctx->h, 0, iv_len);
    ghash_store(s->counter, &y);
    gsec_wipe(&y, sizeof y);
  }
  stream_fill(s);
}

static void stream_mask(struct stream * s, unsigned char mask[16]) {
  memcpy(mask, s->block, 16);
  s->used = 16;
}

static void stream_xor(struct stream * s, const unsigned char * in,
    unsigned char * out, size_t n) {
  while (n > 0) {
    size_t take = AES_BATCH_LEN - s->used;
    size_t i;

    if (take == 0) {
      stream_fill(s);
      take = AES_BATCH_LEN;
    }
    if (take > n) {
      take = n;
    }
    for (i = 0; i < take; i++) {
      out[i] = (unsigned char)(in[i] ^ s->block[s->used + i]);
    }
    s->used += take;
    in += take;
    out += take;
    n -= take;
  }
}

static void make_tag(unsigned char tag[16], const GSEC_Aes_Gcm * ctx,
    const unsigned char mask[16], const unsigned char * aad, size_t aad_len,
    const unsigned char * ct, size_t ct_len) {
  Ghash y = { 0, 0 };
  unsigned i;

  if (aad_len != 0) {
    ghash_absorb(&y, ctx->h, aad, aad_len);
  }
  if (ct_len != 0) {
    ghash_absorb(&y, ctx->h, ct, ct_len);
  }
  ghash_lengths(&y, ctx->h, aad_len, ct_len);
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

GSEC_Result gsec_aes_gcm_init(GSEC_Aes_Gcm * ctx, const void * key,
    size_t key_len) {
  unsigned char h[16];
  GSEC_Result result;

  if (ctx == NULL) {
    return GSEC_ERR_INVALID;
  }
  gsec_wipe(ctx, sizeof *ctx);
  result = gsec_aes_encrypt_init(&ctx->aes, key, key_len);
  if (result == GSEC_OK) {
    memset(h, 0, sizeof h);
    result = gsec_aes_encrypt_block(&ctx->aes, h, h);
  }
  if (result != GSEC_OK) {
    gsec_wipe(ctx, sizeof *ctx);
    return result;
  }
  ghash_key(ctx->h, h);
  gsec_wipe(h, sizeof h);
  ctx->magic = GSEC_AES_GCM_MAGIC;
  return GSEC_OK;
}

GSEC_Result gsec_aes_gcm_seal(const GSEC_Aes_Gcm * ctx, const void * iv,
    size_t iv_len, const void * aad, size_t aad_len, const void * pt,
    size_t pt_len, void * ct, void * tag, size_t tag_len) {
  struct stream s;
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
  stream_open(&s, ctx, (const unsigned char *)iv, iv_len);
  stream_mask(&s, mask);
  stream_xor(&s, (const unsigned char *)pt, (unsigned char *)ct, pt_len);
  make_tag(full, ctx, mask, (const unsigned char *)aad, aad_len,
      (const unsigned char *)ct, pt_len);
  memcpy(tag, full, tag_len);
  gsec_wipe(&s, sizeof s);
  gsec_wipe(mask, sizeof mask);
  gsec_wipe(full, sizeof full);
  return GSEC_OK;
}

GSEC_Result gsec_aes_gcm_open(const GSEC_Aes_Gcm * ctx, const void * iv,
    size_t iv_len, const void * aad, size_t aad_len, const void * ct,
    size_t ct_len, void * pt, const void * tag, size_t tag_len) {
  struct stream s;
  unsigned char mask[16];
  unsigned char full[16];
  GSEC_Result result;

  if (ctx == NULL || !live(ctx)) {
    return GSEC_ERR_INVALID;
  }
  result = check(iv, iv_len, aad, aad_len, ct, pt, ct_len, tag, tag_len);
  if (result != GSEC_OK) {
    return result;
  }
  stream_open(&s, ctx, (const unsigned char *)iv, iv_len);
  stream_mask(&s, mask);
  make_tag(full, ctx, mask, (const unsigned char *)aad, aad_len,
      (const unsigned char *)ct, ct_len);
  result = gsec_equal(tag, full, tag_len);
  if (result == GSEC_OK) {
    stream_xor(&s, (const unsigned char *)ct, (unsigned char *)pt, ct_len);
  } else if (ct_len != 0) {
    gsec_wipe(pt, ct_len);
  }
  gsec_wipe(&s, sizeof s);
  gsec_wipe(mask, sizeof mask);
  gsec_wipe(full, sizeof full);
  return result;
}

GSEC_Result gsec_aes_gcm_wipe(GSEC_Aes_Gcm * ctx) {
  if (ctx == NULL) {
    return GSEC_ERR_INVALID;
  }
  return gsec_wipe(ctx, sizeof *ctx);
}

GSEC_Result gsec_aes_gcm_encrypt(const void * key, size_t key_len,
    const void * iv, size_t iv_len, const void * aad, size_t aad_len,
    const void * pt, size_t pt_len, void * ct, void * tag, size_t tag_len) {
  GSEC_Aes_Gcm ctx;
  GSEC_Result result;

  result = gsec_aes_gcm_init(&ctx, key, key_len);
  if (result == GSEC_OK) {
    result = gsec_aes_gcm_seal(&ctx, iv, iv_len, aad, aad_len, pt, pt_len, ct,
        tag, tag_len);
  }
  gsec_wipe(&ctx, sizeof ctx);
  return result;
}

GSEC_Result gsec_aes_gcm_decrypt(const void * key, size_t key_len,
    const void * iv, size_t iv_len, const void * aad, size_t aad_len,
    const void * ct, size_t ct_len, void * pt, const void * tag,
    size_t tag_len) {
  GSEC_Aes_Gcm ctx;
  GSEC_Result result;

  result = gsec_aes_gcm_init(&ctx, key, key_len);
  if (result == GSEC_OK) {
    result = gsec_aes_gcm_open(&ctx, iv, iv_len, aad, aad_len, ct, ct_len, pt,
        tag, tag_len);
  }
  gsec_wipe(&ctx, sizeof ctx);
  return result;
}
