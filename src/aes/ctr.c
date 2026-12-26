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
 * AES-CTR. The counter block is incremented as an integer in the
 * direction the caller named. That direction is public. The keystream
 * is the encryption of the counter, and a plaintext byte is not a branch
 * condition.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/aes_ctr.h>
#include <ghoti.io/security/secret.h>

#include "../core/unwrapped.h"
#include "../core/overlap.h"
#include "../core/registers.h"
#include "../core/stack_clear.h"
#include "aes_batch.h"
#include "aes_impl.h"

#define GSEC_AES_CTR_MAGIC 0x41435452u

static int live(const GSEC_Aes_Ctr * ctx) {
  return ctx->magic == GSEC_AES_CTR_MAGIC &&
      (ctx->direction == GSEC_AES_CTR_BE || ctx->direction == GSEC_AES_CTR_LE);
}

static void copy_bytes(unsigned char * dst, const unsigned char * src, size_t n) {
  size_t i;

  for (i = 0; i < n; i++) {
    dst[i] = src[i];
  }
}

static void increment(unsigned char counter[GSEC_AES_BLOCK_LEN], uint32_t direction) {
  unsigned carry = 1u;
  unsigned i;

  for (i = 0; i < GSEC_AES_BLOCK_LEN; i++) {
    unsigned index = direction == GSEC_AES_CTR_LE ? i : (GSEC_AES_BLOCK_LEN - 1u - i);
    unsigned sum = (unsigned)counter[index] + carry;

    counter[index] = (unsigned char)sum;
    carry = sum >> 8;
  }
}

static GSEC_Result refill(GSEC_Aes_Ctr * ctx) {
  size_t i;

  if (!aes_live(&ctx->aes)) {
    gsec_wipe(ctx, sizeof *ctx);
    return GSEC_ERR_INVALID;
  }
  for (i = 0; i < sizeof ctx->stream; i += GSEC_AES_BLOCK_LEN) {
    copy_bytes(ctx->stream + i, ctx->counter, GSEC_AES_BLOCK_LEN);
    increment(ctx->counter, ctx->direction);
  }
  aes_encrypt_batch(&ctx->aes, ctx->stream, ctx->stream);
  ctx->offset = 0;
  return GSEC_OK;
}

/* Blocks of keystream taken at once when the stream is empty and the input
 * is long: the eight an instruction path encrypts together. The keystream is
 * the same either way, because it is the counter sequence encrypted. */
#define RUN_BLOCKS 8u

static GSEC_Result run(GSEC_Aes_Ctr * ctx, const unsigned char * src,
    unsigned char * dst) {
  unsigned char ks[RUN_BLOCKS * GSEC_AES_BLOCK_LEN];
  size_t i;

  if (!aes_live(&ctx->aes)) {
    gsec_wipe(ctx, sizeof *ctx);
    return GSEC_ERR_INVALID;
  }
  for (i = 0; i < sizeof ks; i += GSEC_AES_BLOCK_LEN) {
    copy_bytes(ks + i, ctx->counter, GSEC_AES_BLOCK_LEN);
    increment(ctx->counter, ctx->direction);
  }
  aes_encrypt_blocks(&ctx->aes, ks, ks, RUN_BLOCKS);
  for (i = 0; i < sizeof ks; i++) {
    dst[i] = (unsigned char)(src[i] ^ ks[i]);
  }
  gsec_wipe(ks, sizeof ks);
  return GSEC_OK;
}

GSEC_OUT_OF_LINE static GSEC_Result aes_ctr_init_body(GSEC_Aes_Ctr * ctx,
    const void * key, size_t key_len, const void * counter,
    uint32_t direction) {
  GSEC_Result result;

  if (ctx == NULL) {
    return GSEC_ERR_INVALID;
  }
  gsec_wipe(ctx, sizeof *ctx);
  if (counter == NULL ||
      (direction != GSEC_AES_CTR_BE && direction != GSEC_AES_CTR_LE)) {
    return GSEC_ERR_INVALID;
  }
  result = aes_encrypt_init_body(&ctx->aes, key, key_len);
  if (result != GSEC_OK) {
    gsec_wipe(ctx, sizeof *ctx);
    return result;
  }
  copy_bytes(ctx->counter, (const unsigned char *)counter, GSEC_AES_BLOCK_LEN);
  ctx->direction = direction;
  ctx->offset = sizeof ctx->stream;
  ctx->magic = GSEC_AES_CTR_MAGIC;
  return GSEC_OK;
}

GSEC_Result gsec_aes_ctr_init(GSEC_Aes_Ctr * ctx, const void * key,
    size_t key_len, const void * counter, uint32_t direction) {
  return registers_clear_then(
      stack_clear_aes_then(
          aes_ctr_init_body(ctx, key, key_len, counter, direction)));
}

GSEC_OUT_OF_LINE static GSEC_Result aes_ctr_update_body(
    GSEC_Aes_Ctr * ctx, const void * in, void * out, size_t n) {
  const unsigned char * src;
  unsigned char * dst;

  if (ctx == NULL || !live(ctx)) {
    return GSEC_ERR_INVALID;
  }
  if (n == 0) {
    return GSEC_OK;
  }
  if (in == NULL || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  src = (const unsigned char *)in;
  dst = (unsigned char *)out;
  if (gsec_partial_overlap(src, dst, n)) {
    return GSEC_ERR_INVALID;
  }
  while (n > 0) {
    size_t room;
    size_t take;
    size_t i;
    GSEC_Result result;

    if (ctx->offset == sizeof ctx->stream &&
        n >= RUN_BLOCKS * GSEC_AES_BLOCK_LEN) {
      result = run(ctx, src, dst);
      if (result != GSEC_OK) {
        return result;
      }
      src += RUN_BLOCKS * GSEC_AES_BLOCK_LEN;
      dst += RUN_BLOCKS * GSEC_AES_BLOCK_LEN;
      n -= RUN_BLOCKS * GSEC_AES_BLOCK_LEN;
      continue;
    }
    if (ctx->offset == sizeof ctx->stream) {
      result = refill(ctx);
      if (result != GSEC_OK) {
        return result;
      }
    }
    room = sizeof ctx->stream - ctx->offset;
    take = n < room ? n : room;
    for (i = 0; i < take; i++) {
      dst[i] = (unsigned char)(src[i] ^ ctx->stream[ctx->offset + i]);
    }
    ctx->offset += take;
    src += take;
    dst += take;
    n -= take;
  }
  return GSEC_OK;
}

GSEC_Result gsec_aes_ctr_update(
    GSEC_Aes_Ctr * ctx, const void * in, void * out, size_t n) {
  return registers_clear_then(
      stack_clear_aes_then(aes_ctr_update_body(ctx, in, out, n)));
}

GSEC_OUT_OF_LINE static GSEC_Result aes_ctr_body(const void * key,
    size_t key_len, const void * counter, uint32_t direction, const void * in,
    void * out, size_t n) {
  GSEC_Aes_Ctr ctx;
  GSEC_Result result;

  result = aes_ctr_init_body(&ctx, key, key_len, counter, direction);
  if (result != GSEC_OK) {
    return result;
  }
  result = aes_ctr_update_body(&ctx, in, out, n);
  gsec_wipe(&ctx, sizeof ctx);
  return result;
}

GSEC_Result gsec_aes_ctr(const void * key, size_t key_len, const void * counter,
    uint32_t direction, const void * in, void * out, size_t n) {
  return registers_clear_then(
      stack_clear_aes_then(
          aes_ctr_body(key, key_len, counter, direction, in, out, n)));
}

GSEC_Result gsec_aes_ctr_wipe(GSEC_Aes_Ctr * ctx) {
  if (ctx == NULL) {
    return GSEC_ERR_INVALID;
  }
  gsec_wipe(ctx, sizeof *ctx);
  return GSEC_OK;
}
