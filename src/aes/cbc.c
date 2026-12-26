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
 * AES-CBC. Each block is combined with the previous ciphertext block, or
 * with the initialization vector for the first block. The block count is
 * public. A plaintext byte is not a branch condition.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/aes_cbc.h>
#include <ghoti.io/security/secret.h>

#include "../core/unwrapped.h"
#include "../core/overlap.h"
#include "../core/registers.h"
#include "../core/stack_clear.h"
#include "aes_batch.h"
#include "aes_impl.h"

static int key_ok(size_t key_len) {
  return key_len == GSEC_AES128_KEY_LEN || key_len == GSEC_AES192_KEY_LEN ||
      key_len == GSEC_AES256_KEY_LEN;
}

static void xor_block(unsigned char out[GSEC_AES_BLOCK_LEN],
    const unsigned char * a, const unsigned char * b) {
  unsigned i;

  for (i = 0; i < GSEC_AES_BLOCK_LEN; i++) {
    out[i] = (unsigned char)(a[i] ^ b[i]);
  }
}

static GSEC_Result check(const void * key, size_t key_len, const void * iv,
    const void * in, size_t len, void * out) {
  if (key == NULL || !key_ok(key_len) || iv == NULL) {
    return GSEC_ERR_INVALID;
  }
  if ((len % GSEC_AES_BLOCK_LEN) != 0) {
    return GSEC_ERR_INVALID;
  }
  if (len == 0) {
    return GSEC_OK;
  }
  if (in == NULL || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  if (gsec_partial_overlap(in, out, len)) {
    return GSEC_ERR_INVALID;
  }
  return GSEC_OK;
}

GSEC_OUT_OF_LINE static GSEC_Result aes_cbc_encrypt_body(const void * key,
    size_t key_len, const void * iv, const void * in, size_t len, void * out) {
  GSEC_Aes ctx;
  const unsigned char * src;
  unsigned char * dst;
  unsigned char prev[GSEC_AES_BLOCK_LEN];
  unsigned char block[GSEC_AES_BLOCK_LEN];
  GSEC_Result result;
  size_t off;
  unsigned i;

  result = check(key, key_len, iv, in, len, out);
  if (result != GSEC_OK || len == 0) {
    return result;
  }
  result = aes_encrypt_init_body(&ctx, key, key_len);
  if (result != GSEC_OK) {
    return result;
  }
  src = (const unsigned char *)in;
  dst = (unsigned char *)out;
  for (off = 0; off < GSEC_AES_BLOCK_LEN; off++) {
    prev[off] = ((const unsigned char *)iv)[off];
  }
  for (off = 0; off < len; off += GSEC_AES_BLOCK_LEN) {
    xor_block(block, src + off, prev);
    aes_encrypt_blocks(&ctx, block, dst + off, 1);
    for (i = 0; i < GSEC_AES_BLOCK_LEN; i++) {
      prev[i] = dst[off + i];
    }
  }
  gsec_wipe(&ctx, sizeof ctx);
  gsec_wipe(prev, sizeof prev);
  gsec_wipe(block, sizeof block);
  return GSEC_OK;
}

GSEC_Result gsec_aes_cbc_encrypt(const void * key, size_t key_len,
    const void * iv, const void * in, size_t len, void * out) {
  return registers_clear_then(
      stack_clear_aes_then(
          aes_cbc_encrypt_body(key, key_len, iv, in, len, out)));
}

GSEC_OUT_OF_LINE static GSEC_Result aes_cbc_decrypt_body(const void * key,
    size_t key_len, const void * iv, const void * in, size_t len, void * out) {
  GSEC_Aes ctx;
  const unsigned char * src;
  unsigned char * dst;
  unsigned char prev[GSEC_AES_BLOCK_LEN];
  unsigned char cipher[AES_BATCH_LEN];
  unsigned char plain[AES_BATCH_LEN];
  GSEC_Result result;
  size_t off;
  size_t i;

  result = check(key, key_len, iv, in, len, out);
  if (result != GSEC_OK || len == 0) {
    return result;
  }
  result = aes_encrypt_init_body(&ctx, key, key_len);
  if (result != GSEC_OK) {
    return result;
  }
  src = (const unsigned char *)in;
  dst = (unsigned char *)out;
  for (i = 0; i < GSEC_AES_BLOCK_LEN; i++) {
    prev[i] = ((const unsigned char *)iv)[i];
  }
  for (off = 0; off < len; ) {
    size_t take = len - off;

    if (take > AES_BATCH_LEN) {
      take = AES_BATCH_LEN;
    }
    for (i = 0; i < take; i++) {
      cipher[i] = src[off + i];
    }
    for (; i < AES_BATCH_LEN; i++) {
      cipher[i] = 0;
    }
    aes_decrypt_blocks(&ctx, cipher, plain, take / GSEC_AES_BLOCK_LEN);
    /* Each block is combined with the one before it, from the copy: the
     * output may be the input. */
    xor_block(dst + off, plain, prev);
    for (i = GSEC_AES_BLOCK_LEN; i < take; i += GSEC_AES_BLOCK_LEN) {
      xor_block(dst + off + i, plain + i, cipher + i - GSEC_AES_BLOCK_LEN);
    }
    for (i = 0; i < GSEC_AES_BLOCK_LEN; i++) {
      prev[i] = cipher[take - GSEC_AES_BLOCK_LEN + i];
    }
    off += take;
  }
  gsec_wipe(&ctx, sizeof ctx);
  gsec_wipe(prev, sizeof prev);
  gsec_wipe(cipher, sizeof cipher);
  gsec_wipe(plain, sizeof plain);
  return GSEC_OK;
}

GSEC_Result gsec_aes_cbc_decrypt(const void * key, size_t key_len,
    const void * iv, const void * in, size_t len, void * out) {
  return registers_clear_then(
      stack_clear_aes_then(
          aes_cbc_decrypt_body(key, key_len, iv, in, len, out)));
}
