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
 * Keccak-f[1600] as FIPS 202 section 3 defines its five steps, and the sponge
 * of section 4 with the padding of section 5.1 and the suffixes of section 6.
 * Lane (x, y) is a[x + 5y], and bit z of a lane is bit z of the 64-bit word,
 * which is the byte order section B.1 gives for the state.
 *
 * The public SHA-3 and SHAKE functions are that sponge behind a context with a
 * mark on it, one mark per function, so that no function takes another's
 * context; a SHAKE context's second mark says that it has been squeezed.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha3.h>
#include <ghoti.io/security/shake.h>

#include "../core/registers.h"
#include "../core/stack_clear.h"
#include "../core/unwrapped.h"
#include "sha3.h"

#include <string.h>

/* Algorithm 5, rc(t), gathered into the 64-bit constant of algorithm 6 for
 * each of the 24 rounds. tests/unit/test_sha3.cpp derives them again from
 * the linear-feedback register. */
const uint64_t keccak_round_constants[24] = {
  UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082),
  UINT64_C(0x800000000000808a), UINT64_C(0x8000000080008000),
  UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001),
  UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
  UINT64_C(0x000000000000008a), UINT64_C(0x0000000000000088),
  UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
  UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b),
  UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
  UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
  UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a),
  UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080),
  UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008),
};

/* Algorithm 2's offsets, (t + 1)(t + 2)/2 mod 64, at lane x + 5y. */
const unsigned keccak_rho_offsets[25] = {
  0, 1, 62, 28, 27,
  36, 44, 6, 55, 20,
  3, 10, 43, 25, 39,
  41, 45, 15, 21, 8,
  18, 2, 61, 56, 14,
};

/* The steps below are loops over the lanes, as the standard writes them. Each
 * has a fixed count, and unrolling them lets the compiler fold the offsets and
 * the reductions modulo 5 into the code. */
#if defined(__GNUC__) || defined(__clang__)
#define UNROLL _Pragma("GCC unroll 25")
#else
#define UNROLL
#endif

static uint64_t rotl(uint64_t v, unsigned n) {
  /* n is a constant from the table, and 0 must not shift by 64. */
  return (v << n) | (v >> ((64u - n) & 63u));
}

void keccak_f1600(uint64_t a[25]) {
  uint64_t b[25];
  uint64_t c[5];
  uint64_t d[5];
  unsigned round;
  unsigned x;
  unsigned y;

  for (round = 0; round < 24; round++) {
    /* theta */
    UNROLL
    for (x = 0; x < 5; x++) {
      c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    }
    UNROLL
    for (x = 0; x < 5; x++) {
      d[x] = c[(x + 4u) % 5u] ^ rotl(c[(x + 1u) % 5u], 1);
    }
    UNROLL
    for (y = 0; y < 25; y += 5) {
      UNROLL
      for (x = 0; x < 5; x++) {
        a[y + x] ^= d[x];
      }
    }
    /* rho, then pi: A'[x, y] = A[(x + 3y) mod 5, x]. */
    UNROLL
    for (y = 0; y < 5; y++) {
      UNROLL
      for (x = 0; x < 5; x++) {
        unsigned from = (x + 3u * y) % 5u + 5u * x;

        b[x + 5u * y] = rotl(a[from], keccak_rho_offsets[from]);
      }
    }
    /* chi */
    UNROLL
    for (y = 0; y < 25; y += 5) {
      UNROLL
      for (x = 0; x < 5; x++) {
        a[y + x] = b[y + x] ^ (~b[y + (x + 1u) % 5u] & b[y + (x + 2u) % 5u]);
      }
    }
    /* iota */
    a[0] ^= keccak_round_constants[round];
  }
  gsec_wipe(b, sizeof b);
  gsec_wipe(c, sizeof c);
  gsec_wipe(d, sizeof d);
}

static void xor_byte(uint64_t a[25], size_t i, unsigned char v) {
  a[i >> 3] ^= (uint64_t)v << (8u * (unsigned)(i & 7u));
}

static uint64_t load_le64(const unsigned char * p) {
  uint64_t v = 0;
  unsigned i;

  for (i = 0; i < 8; i++) {
    v |= (uint64_t)p[i] << (8u * i);
  }
  return v;
}

void sha3_init(Sha3 * s, size_t rate, unsigned char domain) {
  memset(s->a, 0, sizeof s->a);
  s->rate = rate;
  s->pos = 0;
  s->domain = domain;
}

void sha3_absorb(Sha3 * s, const unsigned char * in, size_t n) {
  while (n > 0) {
    if (s->pos == 0 && n >= s->rate) {
      size_t i;

      for (i = 0; i < s->rate / 8u; i++) {
        s->a[i] ^= load_le64(in + 8u * i);
      }
      keccak_f1600(s->a);
      in += s->rate;
      n -= s->rate;
      continue;
    }
    xor_byte(s->a, s->pos, *in);
    s->pos++;
    in++;
    n--;
    if (s->pos == s->rate) {
      keccak_f1600(s->a);
      s->pos = 0;
    }
  }
}

void sha3_finish(Sha3 * s) {
  /* The suffix and the first 1 of pad10*1 share the byte after the message;
   * the last 1 is the top bit of the block. When they are the same byte,
   * both land in it. */
  xor_byte(s->a, s->pos, s->domain);
  xor_byte(s->a, s->rate - 1u, 0x80u);
  keccak_f1600(s->a);
  s->pos = 0;
}

void sha3_squeeze(Sha3 * s, unsigned char * out, size_t n) {
  while (n > 0) {
    if (s->pos == s->rate) {
      keccak_f1600(s->a);
      s->pos = 0;
    }
    *out = (unsigned char)(s->a[s->pos >> 3] >> (8u * (unsigned)(s->pos & 7u)));
    s->pos++;
    out++;
    n--;
  }
}

void sha3_wipe(Sha3 * s) {
  gsec_wipe(s, sizeof *s);
}

static void one_shot(size_t rate, unsigned char domain,
    const unsigned char * in, size_t n, unsigned char * out, size_t out_len) {
  Sha3 s;

  sha3_init(&s, rate, domain);
  sha3_absorb(&s, in, n);
  sha3_finish(&s);
  sha3_squeeze(&s, out, out_len);
  sha3_wipe(&s);
}

void sha3_256(const unsigned char * in, size_t n, unsigned char out[32]) {
  one_shot(SHA3_256_RATE, SHA3_DOMAIN, in, n, out, 32);
}

void sha3_512(const unsigned char * in, size_t n, unsigned char out[64]) {
  one_shot(SHA3_512_RATE, SHA3_DOMAIN, in, n, out, 64);
}

void shake128(const unsigned char * in, size_t n, unsigned char * out,
    size_t out_len) {
  one_shot(SHAKE128_RATE, SHAKE_DOMAIN, in, n, out, out_len);
}

void shake256(const unsigned char * in, size_t n, unsigned char * out,
    size_t out_len) {
  one_shot(SHAKE256_RATE, SHAKE_DOMAIN, in, n, out, out_len);
}

/* ---- SHA3-224 ---- */

#define SHA3_224_MAGIC 0x53200001u

static int live_sha3_224(const GSEC_Sha3_224 * ctx) {
  return ctx->magic == SHA3_224_MAGIC;
}

GSEC_Result gsec_sha3_224_init(GSEC_Sha3_224 * ctx) {
  if (ctx == NULL) {
    return GSEC_ERR_INVALID;
  }
  gsec_wipe(ctx, sizeof *ctx);
  sha3_init(&ctx->sponge, GSEC_SHA3_224_BLOCK_LEN, SHA3_DOMAIN);
  ctx->magic = SHA3_224_MAGIC;
  return GSEC_OK;
}

GSEC_OUT_OF_LINE GSEC_Result sha3_224_update_body(
    GSEC_Sha3_224 * ctx, const void * data, size_t n) {
  if (ctx == NULL || !live_sha3_224(ctx) || (data == NULL && n > 0)) {
    return GSEC_ERR_INVALID;
  }
  sha3_absorb(&ctx->sponge, (const unsigned char *)data, n);
  return GSEC_OK;
}

GSEC_Result gsec_sha3_224_update(
    GSEC_Sha3_224 * ctx, const void * data, size_t n) {
  return registers_clear_then(stack_clear_hash_update_then(
      ctx != NULL && live_sha3_224(ctx) &&
          stack_clear_buffers(
              ctx->sponge.pos, GSEC_SHA3_224_BLOCK_LEN, n),
      sha3_224_update_body(ctx, data, n)));
}

GSEC_OUT_OF_LINE GSEC_Result sha3_224_final_body(
    GSEC_Sha3_224 * ctx, unsigned char * out) {
  if (ctx == NULL || !live_sha3_224(ctx) || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  sha3_finish(&ctx->sponge);
  sha3_squeeze(&ctx->sponge, out, GSEC_SHA3_224_DIGEST_LEN);
  gsec_wipe(ctx, sizeof *ctx);
  return GSEC_OK;
}

GSEC_Result gsec_sha3_224_final(GSEC_Sha3_224 * ctx, unsigned char * out) {
  return registers_clear_then(
      stack_clear_hash_then(sha3_224_final_body(ctx, out)));
}

GSEC_OUT_OF_LINE GSEC_Result sha3_224_body(
    const void * data, size_t n, unsigned char * out) {
  GSEC_Sha3_224 ctx;
  GSEC_Result result;

  result = gsec_sha3_224_init(&ctx);
  if (result == GSEC_OK) {
    result = sha3_224_update_body(&ctx, data, n);
  }
  if (result == GSEC_OK) {
    result = sha3_224_final_body(&ctx, out);
  }
  if (result != GSEC_OK) {
    gsec_wipe(&ctx, sizeof ctx);
  }
  return result;
}

GSEC_Result gsec_sha3_224(const void * data, size_t n, unsigned char * out) {
  return registers_clear_then(
      stack_clear_hash_then(sha3_224_body(data, n, out)));
}

/* ---- SHA3-256 ---- */

#define SHA3_256_MAGIC 0x53210001u

static int live_sha3_256(const GSEC_Sha3_256 * ctx) {
  return ctx->magic == SHA3_256_MAGIC;
}

GSEC_Result gsec_sha3_256_init(GSEC_Sha3_256 * ctx) {
  if (ctx == NULL) {
    return GSEC_ERR_INVALID;
  }
  gsec_wipe(ctx, sizeof *ctx);
  sha3_init(&ctx->sponge, GSEC_SHA3_256_BLOCK_LEN, SHA3_DOMAIN);
  ctx->magic = SHA3_256_MAGIC;
  return GSEC_OK;
}

GSEC_OUT_OF_LINE GSEC_Result sha3_256_update_body(
    GSEC_Sha3_256 * ctx, const void * data, size_t n) {
  if (ctx == NULL || !live_sha3_256(ctx) || (data == NULL && n > 0)) {
    return GSEC_ERR_INVALID;
  }
  sha3_absorb(&ctx->sponge, (const unsigned char *)data, n);
  return GSEC_OK;
}

GSEC_Result gsec_sha3_256_update(
    GSEC_Sha3_256 * ctx, const void * data, size_t n) {
  return registers_clear_then(stack_clear_hash_update_then(
      ctx != NULL && live_sha3_256(ctx) &&
          stack_clear_buffers(
              ctx->sponge.pos, GSEC_SHA3_256_BLOCK_LEN, n),
      sha3_256_update_body(ctx, data, n)));
}

GSEC_OUT_OF_LINE GSEC_Result sha3_256_final_body(
    GSEC_Sha3_256 * ctx, unsigned char * out) {
  if (ctx == NULL || !live_sha3_256(ctx) || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  sha3_finish(&ctx->sponge);
  sha3_squeeze(&ctx->sponge, out, GSEC_SHA3_256_DIGEST_LEN);
  gsec_wipe(ctx, sizeof *ctx);
  return GSEC_OK;
}

GSEC_Result gsec_sha3_256_final(GSEC_Sha3_256 * ctx, unsigned char * out) {
  return registers_clear_then(
      stack_clear_hash_then(sha3_256_final_body(ctx, out)));
}

GSEC_OUT_OF_LINE GSEC_Result sha3_256_body(
    const void * data, size_t n, unsigned char * out) {
  GSEC_Sha3_256 ctx;
  GSEC_Result result;

  result = gsec_sha3_256_init(&ctx);
  if (result == GSEC_OK) {
    result = sha3_256_update_body(&ctx, data, n);
  }
  if (result == GSEC_OK) {
    result = sha3_256_final_body(&ctx, out);
  }
  if (result != GSEC_OK) {
    gsec_wipe(&ctx, sizeof ctx);
  }
  return result;
}

GSEC_Result gsec_sha3_256(const void * data, size_t n, unsigned char * out) {
  return registers_clear_then(
      stack_clear_hash_then(sha3_256_body(data, n, out)));
}

/* ---- SHA3-384 ---- */

#define SHA3_384_MAGIC 0x53220001u

static int live_sha3_384(const GSEC_Sha3_384 * ctx) {
  return ctx->magic == SHA3_384_MAGIC;
}

GSEC_Result gsec_sha3_384_init(GSEC_Sha3_384 * ctx) {
  if (ctx == NULL) {
    return GSEC_ERR_INVALID;
  }
  gsec_wipe(ctx, sizeof *ctx);
  sha3_init(&ctx->sponge, GSEC_SHA3_384_BLOCK_LEN, SHA3_DOMAIN);
  ctx->magic = SHA3_384_MAGIC;
  return GSEC_OK;
}

GSEC_OUT_OF_LINE GSEC_Result sha3_384_update_body(
    GSEC_Sha3_384 * ctx, const void * data, size_t n) {
  if (ctx == NULL || !live_sha3_384(ctx) || (data == NULL && n > 0)) {
    return GSEC_ERR_INVALID;
  }
  sha3_absorb(&ctx->sponge, (const unsigned char *)data, n);
  return GSEC_OK;
}

GSEC_Result gsec_sha3_384_update(
    GSEC_Sha3_384 * ctx, const void * data, size_t n) {
  return registers_clear_then(stack_clear_hash_update_then(
      ctx != NULL && live_sha3_384(ctx) &&
          stack_clear_buffers(
              ctx->sponge.pos, GSEC_SHA3_384_BLOCK_LEN, n),
      sha3_384_update_body(ctx, data, n)));
}

GSEC_OUT_OF_LINE GSEC_Result sha3_384_final_body(
    GSEC_Sha3_384 * ctx, unsigned char * out) {
  if (ctx == NULL || !live_sha3_384(ctx) || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  sha3_finish(&ctx->sponge);
  sha3_squeeze(&ctx->sponge, out, GSEC_SHA3_384_DIGEST_LEN);
  gsec_wipe(ctx, sizeof *ctx);
  return GSEC_OK;
}

GSEC_Result gsec_sha3_384_final(GSEC_Sha3_384 * ctx, unsigned char * out) {
  return registers_clear_then(
      stack_clear_hash_then(sha3_384_final_body(ctx, out)));
}

GSEC_OUT_OF_LINE GSEC_Result sha3_384_body(
    const void * data, size_t n, unsigned char * out) {
  GSEC_Sha3_384 ctx;
  GSEC_Result result;

  result = gsec_sha3_384_init(&ctx);
  if (result == GSEC_OK) {
    result = sha3_384_update_body(&ctx, data, n);
  }
  if (result == GSEC_OK) {
    result = sha3_384_final_body(&ctx, out);
  }
  if (result != GSEC_OK) {
    gsec_wipe(&ctx, sizeof ctx);
  }
  return result;
}

GSEC_Result gsec_sha3_384(const void * data, size_t n, unsigned char * out) {
  return registers_clear_then(
      stack_clear_hash_then(sha3_384_body(data, n, out)));
}

/* ---- SHA3-512 ---- */

#define SHA3_512_MAGIC 0x53230001u

static int live_sha3_512(const GSEC_Sha3_512 * ctx) {
  return ctx->magic == SHA3_512_MAGIC;
}

GSEC_Result gsec_sha3_512_init(GSEC_Sha3_512 * ctx) {
  if (ctx == NULL) {
    return GSEC_ERR_INVALID;
  }
  gsec_wipe(ctx, sizeof *ctx);
  sha3_init(&ctx->sponge, GSEC_SHA3_512_BLOCK_LEN, SHA3_DOMAIN);
  ctx->magic = SHA3_512_MAGIC;
  return GSEC_OK;
}

GSEC_OUT_OF_LINE GSEC_Result sha3_512_update_body(
    GSEC_Sha3_512 * ctx, const void * data, size_t n) {
  if (ctx == NULL || !live_sha3_512(ctx) || (data == NULL && n > 0)) {
    return GSEC_ERR_INVALID;
  }
  sha3_absorb(&ctx->sponge, (const unsigned char *)data, n);
  return GSEC_OK;
}

GSEC_Result gsec_sha3_512_update(
    GSEC_Sha3_512 * ctx, const void * data, size_t n) {
  return registers_clear_then(stack_clear_hash_update_then(
      ctx != NULL && live_sha3_512(ctx) &&
          stack_clear_buffers(
              ctx->sponge.pos, GSEC_SHA3_512_BLOCK_LEN, n),
      sha3_512_update_body(ctx, data, n)));
}

GSEC_OUT_OF_LINE GSEC_Result sha3_512_final_body(
    GSEC_Sha3_512 * ctx, unsigned char * out) {
  if (ctx == NULL || !live_sha3_512(ctx) || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  sha3_finish(&ctx->sponge);
  sha3_squeeze(&ctx->sponge, out, GSEC_SHA3_512_DIGEST_LEN);
  gsec_wipe(ctx, sizeof *ctx);
  return GSEC_OK;
}

GSEC_Result gsec_sha3_512_final(GSEC_Sha3_512 * ctx, unsigned char * out) {
  return registers_clear_then(
      stack_clear_hash_then(sha3_512_final_body(ctx, out)));
}

GSEC_OUT_OF_LINE GSEC_Result sha3_512_body(
    const void * data, size_t n, unsigned char * out) {
  GSEC_Sha3_512 ctx;
  GSEC_Result result;

  result = gsec_sha3_512_init(&ctx);
  if (result == GSEC_OK) {
    result = sha3_512_update_body(&ctx, data, n);
  }
  if (result == GSEC_OK) {
    result = sha3_512_final_body(&ctx, out);
  }
  if (result != GSEC_OK) {
    gsec_wipe(&ctx, sizeof ctx);
  }
  return result;
}

GSEC_Result gsec_sha3_512(const void * data, size_t n, unsigned char * out) {
  return registers_clear_then(
      stack_clear_hash_then(sha3_512_body(data, n, out)));
}

/* ---- SHAKE128 ---- */

#define SHAKE128_ABSORBING 0x53300002u
#define SHAKE128_SQUEEZING 0x53300003u

static int live_shake128(const GSEC_Shake128 * ctx) {
  return ctx->magic == SHAKE128_ABSORBING ||
      ctx->magic == SHAKE128_SQUEEZING;
}

GSEC_Result gsec_shake128_init(GSEC_Shake128 * ctx) {
  if (ctx == NULL) {
    return GSEC_ERR_INVALID;
  }
  gsec_wipe(ctx, sizeof *ctx);
  sha3_init(&ctx->sponge, GSEC_SHAKE128_BLOCK_LEN, SHAKE_DOMAIN);
  ctx->magic = SHAKE128_ABSORBING;
  return GSEC_OK;
}

GSEC_OUT_OF_LINE GSEC_Result shake128_update_body(
    GSEC_Shake128 * ctx, const void * data, size_t n) {
  if (ctx == NULL || ctx->magic != SHAKE128_ABSORBING ||
      (data == NULL && n > 0)) {
    return GSEC_ERR_INVALID;
  }
  sha3_absorb(&ctx->sponge, (const unsigned char *)data, n);
  return GSEC_OK;
}

GSEC_Result gsec_shake128_update(
    GSEC_Shake128 * ctx, const void * data, size_t n) {
  return registers_clear_then(stack_clear_hash_update_then(
      ctx != NULL && ctx->magic == SHAKE128_ABSORBING &&
          stack_clear_buffers(
              ctx->sponge.pos, GSEC_SHAKE128_BLOCK_LEN, n),
      shake128_update_body(ctx, data, n)));
}

GSEC_OUT_OF_LINE GSEC_Result shake128_squeeze_body(
    GSEC_Shake128 * ctx, unsigned char * out, size_t n) {
  if (ctx == NULL || !live_shake128(ctx) || (out == NULL && n > 0)) {
    return GSEC_ERR_INVALID;
  }
  if (ctx->magic == SHAKE128_ABSORBING) {
    sha3_finish(&ctx->sponge);
    ctx->magic = SHAKE128_SQUEEZING;
  }
  sha3_squeeze(&ctx->sponge, out, n);
  return GSEC_OK;
}

GSEC_Result gsec_shake128_squeeze(
    GSEC_Shake128 * ctx, unsigned char * out, size_t n) {
  return registers_clear_then(
      stack_clear_hash_then(shake128_squeeze_body(ctx, out, n)));
}

GSEC_OUT_OF_LINE GSEC_Result shake128_final_body(
    GSEC_Shake128 * ctx, unsigned char * out, size_t n) {
  GSEC_Result result = shake128_squeeze_body(ctx, out, n);

  if (result == GSEC_OK) {
    gsec_wipe(ctx, sizeof *ctx);
  }
  return result;
}

GSEC_Result gsec_shake128_final(
    GSEC_Shake128 * ctx, unsigned char * out, size_t n) {
  return registers_clear_then(
      stack_clear_hash_then(shake128_final_body(ctx, out, n)));
}

GSEC_OUT_OF_LINE GSEC_Result shake128_body(
    const void * data, size_t n, unsigned char * out, size_t out_len) {
  GSEC_Shake128 ctx;
  GSEC_Result result;

  if (out == NULL && out_len > 0) {
    return GSEC_ERR_INVALID;
  }
  result = gsec_shake128_init(&ctx);
  if (result == GSEC_OK) {
    result = shake128_update_body(&ctx, data, n);
  }
  if (result == GSEC_OK) {
    result = shake128_final_body(&ctx, out, out_len);
  }
  if (result != GSEC_OK) {
    gsec_wipe(&ctx, sizeof ctx);
  }
  return result;
}

GSEC_Result gsec_shake128(
    const void * data, size_t n, unsigned char * out, size_t out_len) {
  return registers_clear_then(
      stack_clear_hash_then(shake128_body(data, n, out, out_len)));
}

/* ---- SHAKE256 ---- */

#define SHAKE256_ABSORBING 0x53310002u
#define SHAKE256_SQUEEZING 0x53310003u

static int live_shake256(const GSEC_Shake256 * ctx) {
  return ctx->magic == SHAKE256_ABSORBING ||
      ctx->magic == SHAKE256_SQUEEZING;
}

GSEC_Result gsec_shake256_init(GSEC_Shake256 * ctx) {
  if (ctx == NULL) {
    return GSEC_ERR_INVALID;
  }
  gsec_wipe(ctx, sizeof *ctx);
  sha3_init(&ctx->sponge, GSEC_SHAKE256_BLOCK_LEN, SHAKE_DOMAIN);
  ctx->magic = SHAKE256_ABSORBING;
  return GSEC_OK;
}

GSEC_OUT_OF_LINE GSEC_Result shake256_update_body(
    GSEC_Shake256 * ctx, const void * data, size_t n) {
  if (ctx == NULL || ctx->magic != SHAKE256_ABSORBING ||
      (data == NULL && n > 0)) {
    return GSEC_ERR_INVALID;
  }
  sha3_absorb(&ctx->sponge, (const unsigned char *)data, n);
  return GSEC_OK;
}

GSEC_Result gsec_shake256_update(
    GSEC_Shake256 * ctx, const void * data, size_t n) {
  return registers_clear_then(stack_clear_hash_update_then(
      ctx != NULL && ctx->magic == SHAKE256_ABSORBING &&
          stack_clear_buffers(
              ctx->sponge.pos, GSEC_SHAKE256_BLOCK_LEN, n),
      shake256_update_body(ctx, data, n)));
}

GSEC_OUT_OF_LINE GSEC_Result shake256_squeeze_body(
    GSEC_Shake256 * ctx, unsigned char * out, size_t n) {
  if (ctx == NULL || !live_shake256(ctx) || (out == NULL && n > 0)) {
    return GSEC_ERR_INVALID;
  }
  if (ctx->magic == SHAKE256_ABSORBING) {
    sha3_finish(&ctx->sponge);
    ctx->magic = SHAKE256_SQUEEZING;
  }
  sha3_squeeze(&ctx->sponge, out, n);
  return GSEC_OK;
}

GSEC_Result gsec_shake256_squeeze(
    GSEC_Shake256 * ctx, unsigned char * out, size_t n) {
  return registers_clear_then(
      stack_clear_hash_then(shake256_squeeze_body(ctx, out, n)));
}

GSEC_OUT_OF_LINE GSEC_Result shake256_final_body(
    GSEC_Shake256 * ctx, unsigned char * out, size_t n) {
  GSEC_Result result = shake256_squeeze_body(ctx, out, n);

  if (result == GSEC_OK) {
    gsec_wipe(ctx, sizeof *ctx);
  }
  return result;
}

GSEC_Result gsec_shake256_final(
    GSEC_Shake256 * ctx, unsigned char * out, size_t n) {
  return registers_clear_then(
      stack_clear_hash_then(shake256_final_body(ctx, out, n)));
}

GSEC_OUT_OF_LINE GSEC_Result shake256_body(
    const void * data, size_t n, unsigned char * out, size_t out_len) {
  GSEC_Shake256 ctx;
  GSEC_Result result;

  if (out == NULL && out_len > 0) {
    return GSEC_ERR_INVALID;
  }
  result = gsec_shake256_init(&ctx);
  if (result == GSEC_OK) {
    result = shake256_update_body(&ctx, data, n);
  }
  if (result == GSEC_OK) {
    result = shake256_final_body(&ctx, out, out_len);
  }
  if (result != GSEC_OK) {
    gsec_wipe(&ctx, sizeof ctx);
  }
  return result;
}

GSEC_Result gsec_shake256(
    const void * data, size_t n, unsigned char * out, size_t out_len) {
  return registers_clear_then(
      stack_clear_hash_then(shake256_body(data, n, out, out_len)));
}
