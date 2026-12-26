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
 * AES with AES-NI and GHASH with PCLMULQDQ, on x86-64. Intel SDM volume 2 is
 * the reference for each instruction.
 *
 * The instructions are not in the x86-64 baseline, so each function here
 * carries a target attribute that widens the instruction set for it alone,
 * and nothing reaches them unless aes_impl.c found the instructions. A
 * command-line -maes would let the compiler use them anywhere in the file.
 *
 * AES. The schedule is FIPS 197's bytes in order, which is the order AESENC
 * reads a round key. AESENC is ShiftRows, SubBytes, MixColumns and the key;
 * AESENCLAST leaves out MixColumns. Decryption is FIPS 197's equivalent
 * inverse cipher: AESDEC is InvShiftRows, InvSubBytes, InvMixColumns and the
 * key, so the middle round keys are the ones with InvMixColumns applied,
 * which init stores beside the encryption schedule. Whether an instruction
 * takes the same time whatever its bytes is the processor's property; this
 * file adds no branch or address that depends on a key or a block.
 *
 * GHASH. SP 800-38D numbers the bits of a block from the top bit of its first
 * byte. Reversing the sixteen bytes makes that bit the top bit of a 128-bit
 * integer, so the integer holds the field element with its coefficients in
 * reverse order. PCLMULQDQ multiplies with bit i as the coefficient of x^i, and
 * the carry-less product of two reversed 128-bit values is the reversed
 * 255-bit product one place short: shifting it left by one gives the 256-bit
 * reversal, whose high half is the low powers. The low half is the powers
 * from 128 up, folded back with x^128 = x^7 + x^2 + x + 1; in reverse order a
 * higher power is a lower bit, so that is a right shift by 0, 1, 2 and 7,
 * and the bits those shifts push out are powers above 127 again, folded once
 * more first. Four blocks are multiplied by H^4, H^3, H^2 and H, summed, and
 * reduced once.
 */

#include "aes_impl.h"

#ifdef AES_HAVE_X86

#include <ghoti.io/security/secret.h>

#include <immintrin.h>
#include <string.h>

/* SSE2 is the baseline; SSSE3 is PSHUFB. */
#define TARGET __attribute__((target("aes,pclmul,ssse3")))

/* The round keys, as the bytes init stored. */
static const unsigned char * enc_key(const GSEC_Aes * ctx) {
  return (const unsigned char *)ctx->round_key;
}

static const unsigned char * dec_key(const GSEC_Aes * ctx) {
  return (const unsigned char *)ctx->inv_round_key;
}

TARGET static inline __m128i key_at(const unsigned char * schedule,
    unsigned round) {
  return _mm_loadu_si128((const __m128i *)(const void *)(schedule +
      16u * round));
}

int aes_x86_vex(void) {
#ifdef __AVX__
  return 1;
#else
  return 0;
#endif
}

/* Up to eight blocks at once, so the latency of one round is spent on the
 * others. Each round key is loaded once per group of blocks. */
TARGET static inline __attribute__((always_inline)) void encrypt_group(
    const GSEC_Aes * ctx, __m128i * s, unsigned n) {
  const unsigned char * rk = enc_key(ctx);
  unsigned nr = ctx->nrounds;
  unsigned round;
  unsigned i;
  __m128i k = key_at(rk, 0);

  for (i = 0; i < n; i++) {
    s[i] = _mm_xor_si128(s[i], k);
  }
  for (round = 1; round < nr; round++) {
    k = key_at(rk, round);
    for (i = 0; i < n; i++) {
      s[i] = _mm_aesenc_si128(s[i], k);
    }
  }
  k = key_at(rk, nr);
  for (i = 0; i < n; i++) {
    s[i] = _mm_aesenclast_si128(s[i], k);
  }
}

TARGET static inline __attribute__((always_inline)) void decrypt_group(
    const GSEC_Aes * ctx, __m128i * s, unsigned n) {
  const unsigned char * rk = enc_key(ctx);
  const unsigned char * ik = dec_key(ctx);
  unsigned nr = ctx->nrounds;
  unsigned round;
  unsigned i;
  __m128i k = key_at(rk, nr);

  for (i = 0; i < n; i++) {
    s[i] = _mm_xor_si128(s[i], k);
  }
  for (round = nr - 1u; round > 0; round--) {
    k = key_at(ik, round);
    for (i = 0; i < n; i++) {
      s[i] = _mm_aesdec_si128(s[i], k);
    }
  }
  k = key_at(rk, 0);
  for (i = 0; i < n; i++) {
    s[i] = _mm_aesdeclast_si128(s[i], k);
  }
}

TARGET void aes_x86_encrypt(const GSEC_Aes * ctx, const unsigned char * in,
    unsigned char * out, size_t blocks) {
  __m128i s[8];

  while (blocks > 0) {
    unsigned n = blocks < 8u ? (unsigned)blocks : 8u;
    unsigned i;

    for (i = 0; i < n; i++) {
      s[i] = _mm_loadu_si128((const __m128i *)(const void *)(in + 16u * i));
    }
    /* A whole group is spelled as a constant, so the compiler can
     * keep all eight blocks in registers through every round. */
    if (n == 8u) {
      encrypt_group(ctx, s, 8u);
    } else {
      encrypt_group(ctx, s, n);
    }
    for (i = 0; i < n; i++) {
      _mm_storeu_si128((__m128i *)(void *)(out + 16u * i), s[i]);
    }
    in += 16u * n;
    out += 16u * n;
    blocks -= n;
  }
  gsec_wipe(s, sizeof s);
}

TARGET void aes_x86_decrypt(const GSEC_Aes * ctx, const unsigned char * in,
    unsigned char * out, size_t blocks) {
  __m128i s[8];

  while (blocks > 0) {
    unsigned n = blocks < 8u ? (unsigned)blocks : 8u;
    unsigned i;

    for (i = 0; i < n; i++) {
      s[i] = _mm_loadu_si128((const __m128i *)(const void *)(in + 16u * i));
    }
    /* A whole group is spelled as a constant, so the compiler can
     * keep all eight blocks in registers through every round. */
    if (n == 8u) {
      decrypt_group(ctx, s, 8u);
    } else {
      decrypt_group(ctx, s, n);
    }
    for (i = 0; i < n; i++) {
      _mm_storeu_si128((__m128i *)(void *)(out + 16u * i), s[i]);
    }
    in += 16u * n;
    out += 16u * n;
    blocks -= n;
  }
  gsec_wipe(s, sizeof s);
}

/* The counter is public: the nonce and a block count. */
static uint32_t load_be32(const unsigned char * p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
      ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store_be32(unsigned char * p, uint32_t v) {
  p[0] = (unsigned char)(v >> 24);
  p[1] = (unsigned char)(v >> 16);
  p[2] = (unsigned char)(v >> 8);
  p[3] = (unsigned char)v;
}

TARGET void aes_x86_ctr32(const GSEC_Aes * ctx, unsigned char counter[16],
    const unsigned char * in, unsigned char * out, size_t blocks) {
  unsigned char ctr[8][16];
  uint32_t c = load_be32(counter + 12);
  __m128i s[8];
  unsigned i;

  for (i = 0; i < 8u; i++) {
    memcpy(ctr[i], counter, 12);
  }
  while (blocks > 0) {
    unsigned n = blocks < 8u ? (unsigned)blocks : 8u;

    /* All eight every time, and written out: c follows J0, which GHASH
     * derives from the key when the nonce is not 96 bits, and a loop here
     * invites a compiler to count it in c. GCC did at -Os, even with a
     * constant bound, which check-ct reports though the number of turns
     * does not depend on c. */
    store_be32(ctr[0] + 12, c);
    store_be32(ctr[1] + 12, c + 1u);
    store_be32(ctr[2] + 12, c + 2u);
    store_be32(ctr[3] + 12, c + 3u);
    store_be32(ctr[4] + 12, c + 4u);
    store_be32(ctr[5] + 12, c + 5u);
    store_be32(ctr[6] + 12, c + 6u);
    store_be32(ctr[7] + 12, c + 7u);
    c += n;
    for (i = 0; i < n; i++) {
      s[i] = _mm_loadu_si128((const __m128i *)(const void *)ctr[i]);
    }
    /* A whole group is spelled as a constant, so the compiler can
     * keep all eight blocks in registers through every round. */
    if (n == 8u) {
      encrypt_group(ctx, s, 8u);
    } else {
      encrypt_group(ctx, s, n);
    }
    for (i = 0; i < n; i++) {
      __m128i m = _mm_loadu_si128((const __m128i *)(const void *)(in +
          16u * i));

      _mm_storeu_si128((__m128i *)(void *)(out + 16u * i),
          _mm_xor_si128(m, s[i]));
    }
    in += 16u * n;
    out += 16u * n;
    blocks -= n;
  }
  store_be32(counter + 12, c);
  /* The counter blocks are J0 onward, and J0 is GHASH of the nonce under H
   * when the nonce is not 96 bits. */
  gsec_wipe(ctr, sizeof ctr);
  gsec_wipe(s, sizeof s);
}

/* 128-bit shifts, as two 64-bit lanes. */
TARGET static inline __m128i shl128(__m128i x, int t) {
  return _mm_or_si128(_mm_slli_epi64(x, t),
      _mm_slli_si128(_mm_srli_epi64(x, 64 - t), 8));
}

TARGET static inline __m128i shr128(__m128i x, int t) {
  return _mm_or_si128(_mm_srli_epi64(x, t),
      _mm_srli_si128(_mm_slli_epi64(x, 64 - t), 8));
}

/* The 256-bit carry-less product, added into (*hi, *lo). */
TARGET static inline void clmul_add(__m128i * hi, __m128i * lo, __m128i a,
    __m128i b) {
  __m128i l = _mm_clmulepi64_si128(a, b, 0x00);
  __m128i h = _mm_clmulepi64_si128(a, b, 0x11);
  __m128i m = _mm_xor_si128(_mm_clmulepi64_si128(a, b, 0x10),
      _mm_clmulepi64_si128(a, b, 0x01));

  *lo = _mm_xor_si128(*lo, _mm_xor_si128(l, _mm_slli_si128(m, 8)));
  *hi = _mm_xor_si128(*hi, _mm_xor_si128(h, _mm_srli_si128(m, 8)));
}

/* The reversed 255-bit product to a reduced reversed field element. */
TARGET static inline __m128i reduce(__m128i hi, __m128i lo) {
  __m128i spill;

  /* Left by one across the 256 bits. */
  hi = _mm_or_si128(shl128(hi, 1), _mm_srli_si128(_mm_srli_epi64(lo, 63), 8));
  lo = shl128(lo, 1);
  /* What a right shift by 1, 2 and 7 pushes out of lo is the bits that
   * would land below bit 0: they are lo shifted left by 127, 126 and 121,
   * which only its low lane reaches. */
  spill = _mm_xor_si128(_mm_xor_si128(_mm_slli_epi64(lo, 63),
      _mm_slli_epi64(lo, 62)), _mm_slli_epi64(lo, 57));
  lo = _mm_xor_si128(lo, _mm_slli_si128(spill, 8));
  return _mm_xor_si128(hi, _mm_xor_si128(_mm_xor_si128(lo, shr128(lo, 1)),
      _mm_xor_si128(shr128(lo, 2), shr128(lo, 7))));
}

TARGET static inline __m128i gf_mul(__m128i a, __m128i b) {
  __m128i hi = _mm_setzero_si128();
  __m128i lo = _mm_setzero_si128();

  clmul_add(&hi, &lo, a, b);
  return reduce(hi, lo);
}

TARGET static inline __m128i load_words(const uint64_t w[2]) {
  return _mm_set_epi64x((long long)w[0], (long long)w[1]);
}

TARGET static inline void store_words(uint64_t w[2], __m128i x) {
  uint64_t lanes[2];

  _mm_storeu_si128((__m128i *)(void *)lanes, x);
  w[0] = lanes[1];
  w[1] = lanes[0];
}

/* A block's bytes in reverse: its first byte becomes the top byte. */
TARGET static inline __m128i load_block(const unsigned char * p) {
  const __m128i rev = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
      13, 14, 15);

  return _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(const void *)p),
      rev);
}

TARGET void aes_x86_ghash_key(uint64_t key[8], const uint64_t h[2]) {
  __m128i h1 = load_words(h);
  __m128i h2 = gf_mul(h1, h1);
  __m128i h3 = gf_mul(h2, h1);
  __m128i h4 = gf_mul(h3, h1);

  store_words(key, h1);
  store_words(key + 2, h2);
  store_words(key + 4, h3);
  store_words(key + 6, h4);
}

TARGET void aes_x86_ghash(uint64_t y[2], const uint64_t key[8],
    const unsigned char * data, size_t blocks) {
  __m128i acc = load_words(y);
  __m128i h1 = load_words(key);

  if (blocks >= 4u) {
    __m128i h2 = load_words(key + 2);
    __m128i h3 = load_words(key + 4);
    __m128i h4 = load_words(key + 6);

    /* (((y + a) H + b) H + c) H + d) H is (y + a) H^4 + b H^3 + c H^2 + d H. */
    while (blocks >= 4u) {
      __m128i hi = _mm_setzero_si128();
      __m128i lo = _mm_setzero_si128();

      clmul_add(&hi, &lo, _mm_xor_si128(acc, load_block(data)), h4);
      clmul_add(&hi, &lo, load_block(data + 16), h3);
      clmul_add(&hi, &lo, load_block(data + 32), h2);
      clmul_add(&hi, &lo, load_block(data + 48), h1);
      acc = reduce(hi, lo);
      data += 64;
      blocks -= 4u;
    }
  }
  while (blocks > 0) {
    acc = gf_mul(_mm_xor_si128(acc, load_block(data)), h1);
    data += 16;
    blocks--;
  }
  store_words(y, acc);
}

#endif /* AES_HAVE_X86 */
