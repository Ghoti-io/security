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
 * AES as FIPS 197, on bit planes. Four blocks are sixty-four bytes, and they
 * become eight words: q[i] holds bit i of every byte. The S-box is then a
 * fixed sequence of AND and XOR on the words, so a key byte or a block byte
 * selects neither a branch nor a table entry. The round number and the key
 * length are public.
 *
 * Where a byte lands: word m of the input is bytes 8m to 8m+7, which is half
 * h = m & 1 of block m >> 1. Transposing the eight words puts bit i of byte k
 * of word m at bit 8k + m of q[i]. So byte k of a plane is row k & 3, column
 * k >> 2 or (k >> 2) + 2 by half, and the rows ShiftRows rotates are whole
 * bytes of a plane.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/aes.h>
#include <ghoti.io/security/secret.h>

#include "aes_batch.h"
#include "aes_sbox.h"

#include <stdint.h>

#define GSEC_AES_MAGIC 0x41455331u

static const unsigned char RCON[11] = {
  0x00u,
  0x01u, 0x02u, 0x04u, 0x08u, 0x10u, 0x20u, 0x40u, 0x80u, 0x1bu, 0x36u
};

static uint64_t load_le64(const unsigned char * p) {
  /* Written out, because this is the shape a compiler turns into one load. */
  return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
      ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) |
      ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static void store_le64(unsigned char * p, uint64_t v) {
  p[0] = (unsigned char)v;
  p[1] = (unsigned char)(v >> 8);
  p[2] = (unsigned char)(v >> 16);
  p[3] = (unsigned char)(v >> 24);
  p[4] = (unsigned char)(v >> 32);
  p[5] = (unsigned char)(v >> 40);
  p[6] = (unsigned char)(v >> 48);
  p[7] = (unsigned char)(v >> 56);
}

/* Exchange the high bits of each group in a with the low bits in b. */
static inline void exchange(uint64_t * a, uint64_t * b, unsigned shift,
    uint64_t low) {
  uint64_t t = ((*a >> shift) ^ *b) & low;

  *b ^= t;
  *a ^= t << shift;
}

/* Bit i of word m becomes bit m of word i, in each of the eight byte lanes.
 * It is its own inverse. */
static void transpose(uint64_t q[8]) {
  static const uint64_t L1 = UINT64_C(0x5555555555555555);
  static const uint64_t L2 = UINT64_C(0x3333333333333333);
  static const uint64_t L4 = UINT64_C(0x0f0f0f0f0f0f0f0f);

  exchange(&q[0], &q[1], 1, L1);
  exchange(&q[2], &q[3], 1, L1);
  exchange(&q[4], &q[5], 1, L1);
  exchange(&q[6], &q[7], 1, L1);
  exchange(&q[0], &q[2], 2, L2);
  exchange(&q[1], &q[3], 2, L2);
  exchange(&q[4], &q[6], 2, L2);
  exchange(&q[5], &q[7], 2, L2);
  exchange(&q[0], &q[4], 4, L4);
  exchange(&q[1], &q[5], 4, L4);
  exchange(&q[2], &q[6], 4, L4);
  exchange(&q[3], &q[7], 4, L4);
}

/* Columns c and c + 2 are adjacent bits, so exchanging them is this. */
static inline uint64_t halves(uint64_t x) {
  return ((x & UINT64_C(0x5555555555555555)) << 1) |
      ((x >> 1) & UINT64_C(0x5555555555555555));
}

/* Row r moves left by r columns. Bytes 0 and 4 are row 0, 1 and 5 row 1. */
static void shift_rows(uint64_t q[8]) {
  unsigned i;

  for (i = 0; i < 8u; i++) {
    uint64_t x = q[i];
    uint64_t s = halves(x);

    q[i] = (x & UINT64_C(0x000000ff000000ff)) |
        (s & UINT64_C(0x00ff000000ff0000)) |
        ((x >> 32) & UINT64_C(0x000000000000ff00)) |
        ((s << 32) & UINT64_C(0x0000ff0000000000)) |
        ((x << 32) & UINT64_C(0xff00000000000000)) |
        ((s >> 32) & UINT64_C(0x00000000ff000000));
  }
}

static void inv_shift_rows(uint64_t q[8]) {
  unsigned i;

  for (i = 0; i < 8u; i++) {
    uint64_t x = q[i];
    uint64_t s = halves(x);

    q[i] = (x & UINT64_C(0x000000ff000000ff)) |
        (s & UINT64_C(0x00ff000000ff0000)) |
        ((x << 32) & UINT64_C(0x0000ff0000000000)) |
        ((s >> 32) & UINT64_C(0x000000000000ff00)) |
        ((x >> 32) & UINT64_C(0x00000000ff000000)) |
        ((s << 32) & UINT64_C(0xff00000000000000));
  }
}

/* The next row of the same column, and the row after that. */
static inline uint64_t next_row(uint64_t x) {
  return ((x >> 8) & UINT64_C(0x00ffffff00ffffff)) |
      ((x & UINT64_C(0x000000ff000000ff)) << 24);
}

static inline uint64_t row_after(uint64_t x) {
  return ((x >> 16) & UINT64_C(0x0000ffff0000ffff)) |
      ((x & UINT64_C(0x0000ffff0000ffff)) << 16);
}

/* 2a + 3b + c + d is 2(a + b) + b + (c + d), and c + d is a + b two rows on. */
static void mix_columns(uint64_t q[8]) {
  uint64_t n[8];
  uint64_t t[8];
  unsigned i;

  for (i = 0; i < 8u; i++) {
    n[i] = next_row(q[i]);
    t[i] = q[i] ^ n[i];
  }
  q[0] = t[7] ^ n[0] ^ row_after(t[0]);
  q[1] = t[0] ^ t[7] ^ n[1] ^ row_after(t[1]);
  q[2] = t[1] ^ n[2] ^ row_after(t[2]);
  q[3] = t[2] ^ t[7] ^ n[3] ^ row_after(t[3]);
  q[4] = t[3] ^ t[7] ^ n[4] ^ row_after(t[4]);
  q[5] = t[4] ^ n[5] ^ row_after(t[5]);
  q[6] = t[5] ^ n[6] ^ row_after(t[6]);
  q[7] = t[6] ^ n[7] ^ row_after(t[7]);
}

/* InvMixColumns is MixColumns after a += 4(a + c), where c is two rows on. */
static void inv_mix_columns(uint64_t q[8]) {
  uint64_t t[8];
  unsigned i;

  for (i = 0; i < 8u; i++) {
    t[i] = q[i] ^ row_after(q[i]);
  }
  /* Times four: doubled twice, modulo x^8 + x^4 + x^3 + x + 1. */
  q[0] ^= t[6];
  q[1] ^= t[6] ^ t[7];
  q[2] ^= t[0] ^ t[7];
  q[3] ^= t[1] ^ t[6];
  q[4] ^= t[2] ^ t[6] ^ t[7];
  q[5] ^= t[3] ^ t[7];
  q[6] ^= t[4];
  q[7] ^= t[5];
  mix_columns(q);
}

/* A round key is one block, so each plane of it has two meaningful bits in a
 * byte. The schedule stores four planes to a word, and the multiply copies the
 * two bits to all four blocks: 0x55 is 1 + 4 + 16 + 64, and the copies do not
 * meet. */
static void add_round_key(uint64_t q[8], const uint64_t rk[2]) {
  static const uint64_t PAIR = UINT64_C(0x0303030303030303);
  unsigned i;

  for (i = 0; i < 4u; i++) {
    q[i] ^= ((rk[0] >> (2u * i)) & PAIR) * 0x55u;
    q[4u + i] ^= ((rk[1] >> (2u * i)) & PAIR) * 0x55u;
  }
}

static void pack_round_key(uint64_t rk[2], const unsigned char key[16]) {
  uint64_t q[8];
  unsigned i;

  for (i = 0; i < 8u; i++) {
    q[i] = 0;
  }
  q[0] = load_le64(key);
  q[1] = load_le64(key + 8);
  transpose(q);
  rk[0] = 0;
  rk[1] = 0;
  for (i = 0; i < 4u; i++) {
    rk[0] |= q[i] << (2u * i);
    rk[1] |= q[4u + i] << (2u * i);
  }
  gsec_wipe(q, sizeof q);
}

static void sub_word(unsigned char w[4]) {
  uint64_t q[8];
  unsigned i;

  for (i = 0; i < 8u; i++) {
    q[i] = 0;
  }
  q[0] = (uint64_t)w[0] | ((uint64_t)w[1] << 8) | ((uint64_t)w[2] << 16) |
      ((uint64_t)w[3] << 24);
  transpose(q);
  aes_sbox(q);
  transpose(q);
  for (i = 0; i < 4u; i++) {
    w[i] = (unsigned char)(q[0] >> (8u * i));
  }
  gsec_wipe(q, sizeof q);
}

static void load_state(uint64_t q[8], const unsigned char in[AES_BATCH_LEN]) {
  unsigned i;

  for (i = 0; i < 8u; i++) {
    q[i] = load_le64(in + 8u * i);
  }
  transpose(q);
}

static void store_state(unsigned char out[AES_BATCH_LEN], uint64_t q[8]) {
  unsigned i;

  transpose(q);
  for (i = 0; i < 8u; i++) {
    store_le64(out + 8u * i, q[i]);
  }
}

int aes_live(const GSEC_Aes * ctx) {
  return ctx->magic == GSEC_AES_MAGIC &&
      (ctx->nrounds == 10u || ctx->nrounds == 12u || ctx->nrounds == 14u);
}

void aes_encrypt_batch(const GSEC_Aes * ctx,
    const unsigned char in[AES_BATCH_LEN], unsigned char out[AES_BATCH_LEN]) {
  uint64_t q[8];
  unsigned round;

  load_state(q, in);
  add_round_key(q, ctx->round_key);
  for (round = 1; round < ctx->nrounds; round++) {
    aes_sbox(q);
    shift_rows(q);
    mix_columns(q);
    add_round_key(q, ctx->round_key + 2u * round);
  }
  aes_sbox(q);
  shift_rows(q);
  add_round_key(q, ctx->round_key + 2u * ctx->nrounds);
  store_state(out, q);
  gsec_wipe(q, sizeof q);
}

void aes_decrypt_batch(const GSEC_Aes * ctx,
    const unsigned char in[AES_BATCH_LEN], unsigned char out[AES_BATCH_LEN]) {
  uint64_t q[8];
  unsigned round;

  load_state(q, in);
  add_round_key(q, ctx->round_key + 2u * ctx->nrounds);
  for (round = ctx->nrounds - 1u; round > 0; round--) {
    inv_shift_rows(q);
    aes_inv_sbox(q);
    add_round_key(q, ctx->round_key + 2u * round);
    inv_mix_columns(q);
  }
  inv_shift_rows(q);
  aes_inv_sbox(q);
  add_round_key(q, ctx->round_key);
  store_state(out, q);
  gsec_wipe(q, sizeof q);
}

static void copy_bytes(unsigned char * dst, const unsigned char * src, size_t n) {
  size_t i;

  for (i = 0; i < n; i++) {
    dst[i] = src[i];
  }
}

static void expand(GSEC_Aes * ctx, const unsigned char * key, unsigned nk,
    unsigned nrounds) {
  unsigned char bytes[GSEC_AES_SCHEDULE_LEN];
  unsigned char temp[4];
  unsigned total = 4u * (nrounds + 1u);
  unsigned i;
  unsigned b;

  copy_bytes(bytes, key, (size_t)nk * 4u);
  for (i = nk; i < total; i++) {
    copy_bytes(temp, bytes + (i - 1u) * 4u, 4u);
    if (i % nk == 0u) {
      unsigned char first = temp[0];

      temp[0] = temp[1];
      temp[1] = temp[2];
      temp[2] = temp[3];
      temp[3] = first;
      sub_word(temp);
      temp[0] = (unsigned char)(temp[0] ^ RCON[i / nk]);
    } else if (nk > 6u && i % nk == 4u) {
      sub_word(temp);
    }
    for (b = 0; b < 4u; b++) {
      bytes[i * 4u + b] = (unsigned char)(bytes[(i - nk) * 4u + b] ^ temp[b]);
    }
  }
  for (i = 0; i <= nrounds; i++) {
    pack_round_key(ctx->round_key + 2u * i, bytes + 16u * i);
  }
  gsec_wipe(temp, sizeof temp);
  gsec_wipe(bytes, sizeof bytes);
  ctx->nrounds = nrounds;
  ctx->magic = GSEC_AES_MAGIC;
}

static int key_shape(size_t key_len, unsigned * nk, unsigned * nrounds) {
  if (key_len == GSEC_AES128_KEY_LEN) {
    *nk = 4u;
    *nrounds = 10u;
    return 1;
  }
  if (key_len == GSEC_AES192_KEY_LEN) {
    *nk = 6u;
    *nrounds = 12u;
    return 1;
  }
  if (key_len == GSEC_AES256_KEY_LEN) {
    *nk = 8u;
    *nrounds = 14u;
    return 1;
  }
  return 0;
}

GSEC_Result gsec_aes_encrypt_init(GSEC_Aes * ctx, const void * key,
    size_t key_len) {
  unsigned nk;
  unsigned nrounds;

  if (ctx == NULL) {
    return GSEC_ERR_INVALID;
  }
  gsec_wipe(ctx, sizeof *ctx);
  if (key == NULL || !key_shape(key_len, &nk, &nrounds)) {
    return GSEC_ERR_INVALID;
  }
  expand(ctx, (const unsigned char *)key, nk, nrounds);
  return GSEC_OK;
}

GSEC_Result gsec_aes_encrypt_block(const GSEC_Aes * ctx, const void * in,
    void * out) {
  unsigned char batch[AES_BATCH_LEN];
  size_t i;

  if (ctx == NULL || !aes_live(ctx) || in == NULL || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  copy_bytes(batch, (const unsigned char *)in, GSEC_AES_BLOCK_LEN);
  for (i = GSEC_AES_BLOCK_LEN; i < sizeof batch; i++) {
    batch[i] = 0;
  }
  aes_encrypt_batch(ctx, batch, batch);
  copy_bytes((unsigned char *)out, batch, GSEC_AES_BLOCK_LEN);
  gsec_wipe(batch, sizeof batch);
  return GSEC_OK;
}

GSEC_Result gsec_aes_decrypt_block(const GSEC_Aes * ctx, const void * in,
    void * out) {
  unsigned char batch[AES_BATCH_LEN];
  size_t i;

  if (ctx == NULL || !aes_live(ctx) || in == NULL || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  copy_bytes(batch, (const unsigned char *)in, GSEC_AES_BLOCK_LEN);
  for (i = GSEC_AES_BLOCK_LEN; i < sizeof batch; i++) {
    batch[i] = 0;
  }
  aes_decrypt_batch(ctx, batch, batch);
  copy_bytes((unsigned char *)out, batch, GSEC_AES_BLOCK_LEN);
  gsec_wipe(batch, sizeof batch);
  return GSEC_OK;
}

GSEC_Result gsec_aes_encrypt(const void * key, size_t key_len, const void * in,
    void * out) {
  GSEC_Aes ctx;
  GSEC_Result result;

  result = gsec_aes_encrypt_init(&ctx, key, key_len);
  if (result != GSEC_OK) {
    return result;
  }
  result = gsec_aes_encrypt_block(&ctx, in, out);
  gsec_wipe(&ctx, sizeof ctx);
  return result;
}

GSEC_Result gsec_aes_decrypt(const void * key, size_t key_len, const void * in,
    void * out) {
  GSEC_Aes ctx;
  GSEC_Result result;

  result = gsec_aes_encrypt_init(&ctx, key, key_len);
  if (result != GSEC_OK) {
    return result;
  }
  result = gsec_aes_decrypt_block(&ctx, in, out);
  gsec_wipe(&ctx, sizeof ctx);
  return result;
}

GSEC_Result gsec_aes_encrypt_wipe(GSEC_Aes * ctx) {
  if (ctx == NULL) {
    return GSEC_ERR_INVALID;
  }
  gsec_wipe(ctx, sizeof *ctx);
  return GSEC_OK;
}
