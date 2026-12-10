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
 * GHASH with integer multiplication and no tables.
 *
 * A product of polynomials over GF(2) is an integer product whose carries are
 * kept out. Each operand is split into four words that hold every fourth bit,
 * so a column of the integer product is a count that fits in the three empty
 * bits above it, and the low bit of the count is the polynomial's coefficient.
 * Only the top column could count to sixteen, and its carry leaves the word.
 * That gives the low 64 bits of a 127-bit product. The high bits are the low
 * bits of the product of the operands reversed.
 *
 * GCM numbers the bits of a block from its first byte's top bit, so a block
 * loaded big-endian is the polynomial reversed. The product of two reversed
 * operands is the reversed product one bit short, which is the shift below.
 *
 * That is the portable multiply. The instruction paths in aes_x86.c and
 * aes_arm.c take whole blocks and the running value in the same two words.
 */

#include "ghash.h"
#include "aes_impl.h"

#include <ghoti.io/security/secret.h>

static uint64_t load_be64(const unsigned char * p) {
  return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
      ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
      ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
      ((uint64_t)p[6] << 8) | (uint64_t)p[7];
}

static void store_be64(unsigned char * p, uint64_t v) {
  p[0] = (unsigned char)(v >> 56);
  p[1] = (unsigned char)(v >> 48);
  p[2] = (unsigned char)(v >> 40);
  p[3] = (unsigned char)(v >> 32);
  p[4] = (unsigned char)(v >> 24);
  p[5] = (unsigned char)(v >> 16);
  p[6] = (unsigned char)(v >> 8);
  p[7] = (unsigned char)v;
}

/* The low 64 bits of the polynomial product. */
static inline uint64_t mul_low(uint64_t x, uint64_t y) {
  const uint64_t M0 = UINT64_C(0x1111111111111111);
  const uint64_t M1 = UINT64_C(0x2222222222222222);
  const uint64_t M2 = UINT64_C(0x4444444444444444);
  const uint64_t M3 = UINT64_C(0x8888888888888888);
  uint64_t x0 = x & M0;
  uint64_t x1 = x & M1;
  uint64_t x2 = x & M2;
  uint64_t x3 = x & M3;
  uint64_t y0 = y & M0;
  uint64_t y1 = y & M1;
  uint64_t y2 = y & M2;
  uint64_t y3 = y & M3;
  uint64_t z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
  uint64_t z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
  uint64_t z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
  uint64_t z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);

  return (z0 & M0) | (z1 & M1) | (z2 & M2) | (z3 & M3);
}

static inline uint64_t swap_bits(uint64_t x, unsigned shift, uint64_t low) {
  return ((x >> shift) & low) | ((x & low) << shift);
}

static inline uint64_t reverse(uint64_t x) {
  x = swap_bits(x, 1, UINT64_C(0x5555555555555555));
  x = swap_bits(x, 2, UINT64_C(0x3333333333333333));
  x = swap_bits(x, 4, UINT64_C(0x0f0f0f0f0f0f0f0f));
  x = swap_bits(x, 8, UINT64_C(0x00ff00ff00ff00ff));
  x = swap_bits(x, 16, UINT64_C(0x0000ffff0000ffff));
  return (x >> 32) | (x << 32);
}

void ghash_key(uint64_t key[GHASH_KEY_WORDS], const unsigned char h[16],
    unsigned impl) {
  uint64_t words[2];

  words[0] = load_be64(h);
  words[1] = load_be64(h + 8);
  switch (impl) {
#ifdef AES_HAVE_X86
  case AES_IMPL_X86:
    aes_x86_ghash_key(key, words);
    break;
#endif
#ifdef AES_HAVE_ARM
  case AES_IMPL_ARM:
    aes_arm_ghash_key(key, words);
    break;
#endif
  default:
    key[0] = words[0];
    key[1] = words[1];
    key[2] = key[0] ^ key[1];
    key[3] = reverse(key[0]);
    key[4] = reverse(key[1]);
    key[5] = key[3] ^ key[4];
    key[6] = 0;
    key[7] = 0;
    break;
  }
  gsec_wipe(words, sizeof words);
}

/* y = (y + block) * h. */
static void step(Ghash * y, const uint64_t key[GHASH_KEY_WORDS],
    const unsigned char block[16]) {
  uint64_t hi = y->hi ^ load_be64(block);
  uint64_t lo = y->lo ^ load_be64(block + 8);
  uint64_t rhi = reverse(hi);
  uint64_t rlo = reverse(lo);
  /* Karatsuba: high by high, low by low, and the sums. */
  uint64_t h0 = mul_low(hi, key[0]);
  uint64_t l0 = mul_low(lo, key[1]);
  uint64_t m0 = mul_low(hi ^ lo, key[2]) ^ h0 ^ l0;
  uint64_t h1 = reverse(mul_low(rhi, key[3]));
  uint64_t l1 = reverse(mul_low(rlo, key[4]));
  uint64_t m1 = reverse(mul_low(rhi ^ rlo, key[5])) ^ h1 ^ l1;
  uint64_t v0 = l0;
  uint64_t v1 = (l1 >> 1) ^ m0;
  uint64_t v2 = h0 ^ (m1 >> 1);
  uint64_t v3 = h1 >> 1;

  v3 = (v3 << 1) | (v2 >> 63);
  v2 = (v2 << 1) | (v1 >> 63);
  v1 = (v1 << 1) | (v0 >> 63);
  v0 <<= 1;
  /* x^128 is x^7 + x^2 + x + 1, and in this order a higher power is a lower
   * bit: the two low words fold into the two above them. */
  v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
  v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
  v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
  v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
  y->hi = v3;
  y->lo = v2;
}

/* Whole blocks. */
static void blocks(Ghash * y, const uint64_t key[GHASH_KEY_WORDS],
    unsigned impl, const unsigned char * data, size_t count) {
  size_t i;

  switch (impl) {
#ifdef AES_HAVE_X86
  case AES_IMPL_X86: {
    uint64_t v[2];

    v[0] = y->hi;
    v[1] = y->lo;
    aes_x86_ghash(v, key, data, count);
    y->hi = v[0];
    y->lo = v[1];
    gsec_wipe(v, sizeof v);
    return;
  }
#endif
#ifdef AES_HAVE_ARM
  case AES_IMPL_ARM: {
    uint64_t v[2];

    v[0] = y->hi;
    v[1] = y->lo;
    aes_arm_ghash(v, key, data, count);
    y->hi = v[0];
    y->lo = v[1];
    gsec_wipe(v, sizeof v);
    return;
  }
#endif
  default:
    break;
  }
  for (i = 0; i < count; i++) {
    step(y, key, data + 16u * i);
  }
}

void ghash_absorb(Ghash * y, const uint64_t key[GHASH_KEY_WORDS],
    unsigned impl, const unsigned char * data, size_t n) {
  size_t whole = n / 16u;
  size_t off = whole * 16u;

  if (whole > 0) {
    blocks(y, key, impl, data, whole);
  }
  if (off < n) {
    unsigned char block[16];
    size_t i;

    for (i = 0; i < 16u; i++) {
      block[i] = i < n - off ? data[off + i] : 0;
    }
    blocks(y, key, impl, block, 1);
    gsec_wipe(block, sizeof block);
  }
}

void ghash_lengths(Ghash * y, const uint64_t key[GHASH_KEY_WORDS],
    unsigned impl, uint64_t aad_len, uint64_t data_len) {
  unsigned char block[16];

  store_be64(block, aad_len << 3);
  store_be64(block + 8, data_len << 3);
  blocks(y, key, impl, block, 1);
}

void ghash_store(unsigned char out[16], const Ghash * y) {
  store_be64(out, y->hi);
  store_be64(out + 8, y->lo);
}
