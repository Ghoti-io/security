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
 * AES and GHASH with the ARMv8 Cryptographic Extension, on arm64. Arm's A64
 * instruction descriptions (AESE, AESD, AESMC, AESIMC, PMULL, PMULL2) are the
 * reference, and each of those is a data-independent-time instruction there.
 *
 * The instructions are optional in ARMv8-A, so each function carries a target
 * attribute that enables them for it alone, and nothing reaches them unless
 * the kernel reported HWCAP_AES and HWCAP_PMULL.
 *
 * AES. AESE is AddRoundKey, ShiftRows and SubBytes, in that order, and AESMC
 * is MixColumns, so round r of FIPS 197 is AESE with key r - 1 then AESMC, and
 * the last round is AESE then an XOR with the last key. AESD is AddRoundKey,
 * InvShiftRows and InvSubBytes and AESIMC is InvMixColumns, so decryption is
 * the equivalent inverse cipher, with the InvMixColumns-applied middle keys
 * init stores beside the encryption schedule.
 *
 * GHASH is the same arithmetic as aes_x86.c's, whose comment derives it:
 * blocks byte-reversed into 128-bit integers, a carry-less product shifted
 * left by one, and the reduction by right shifts of 0, 1, 2 and 7.
 */

#include "aes_impl.h"

#ifdef AES_HAVE_ARM

#include <ghoti.io/security/secret.h>

#include <arm_neon.h>
#include <string.h>

#define TARGET __attribute__((target("+aes")))

static const unsigned char * enc_key(const GSEC_Aes * ctx) {
  return (const unsigned char *)ctx->round_key;
}

static const unsigned char * dec_key(const GSEC_Aes * ctx) {
  return (const unsigned char *)ctx->inv_round_key;
}

TARGET static inline uint8x16_t key_at(const unsigned char * schedule,
    unsigned round) {
  return vld1q_u8(schedule + 16u * round);
}

TARGET static inline __attribute__((always_inline)) void encrypt_group(
    const GSEC_Aes * ctx, uint8x16_t * s, unsigned n) {
  const unsigned char * rk = enc_key(ctx);
  unsigned nr = ctx->nrounds;
  unsigned round;
  unsigned i;
  uint8x16_t k;

  for (round = 0; round + 1u < nr; round++) {
    k = key_at(rk, round);
    for (i = 0; i < n; i++) {
      s[i] = vaesmcq_u8(vaeseq_u8(s[i], k));
    }
  }
  k = key_at(rk, nr - 1u);
  for (i = 0; i < n; i++) {
    s[i] = vaeseq_u8(s[i], k);
  }
  k = key_at(rk, nr);
  for (i = 0; i < n; i++) {
    s[i] = veorq_u8(s[i], k);
  }
}

TARGET static inline __attribute__((always_inline)) void decrypt_group(
    const GSEC_Aes * ctx, uint8x16_t * s, unsigned n) {
  const unsigned char * rk = enc_key(ctx);
  const unsigned char * ik = dec_key(ctx);
  unsigned nr = ctx->nrounds;
  unsigned round;
  unsigned i;
  uint8x16_t k = key_at(rk, nr);

  for (i = 0; i < n; i++) {
    s[i] = vaesimcq_u8(vaesdq_u8(s[i], k));
  }
  for (round = nr - 1u; round > 1u; round--) {
    k = key_at(ik, round);
    for (i = 0; i < n; i++) {
      s[i] = vaesimcq_u8(vaesdq_u8(s[i], k));
    }
  }
  k = key_at(ik, 1u);
  for (i = 0; i < n; i++) {
    s[i] = vaesdq_u8(s[i], k);
  }
  k = key_at(rk, 0);
  for (i = 0; i < n; i++) {
    s[i] = veorq_u8(s[i], k);
  }
}

TARGET void aes_arm_encrypt(const GSEC_Aes * ctx, const unsigned char * in,
    unsigned char * out, size_t blocks) {
  uint8x16_t s[8];

  while (blocks > 0) {
    unsigned n = blocks < 8u ? (unsigned)blocks : 8u;
    unsigned i;

    for (i = 0; i < n; i++) {
      s[i] = vld1q_u8(in + 16u * i);
    }
    /* A whole group is spelled as a constant, so the compiler can
     * keep all eight blocks in registers through every round. */
    if (n == 8u) {
      encrypt_group(ctx, s, 8u);
    } else {
      encrypt_group(ctx, s, n);
    }
    for (i = 0; i < n; i++) {
      vst1q_u8(out + 16u * i, s[i]);
    }
    in += 16u * n;
    out += 16u * n;
    blocks -= n;
  }
  gsec_wipe(s, sizeof s);
}

TARGET void aes_arm_decrypt(const GSEC_Aes * ctx, const unsigned char * in,
    unsigned char * out, size_t blocks) {
  uint8x16_t s[8];

  while (blocks > 0) {
    unsigned n = blocks < 8u ? (unsigned)blocks : 8u;
    unsigned i;

    for (i = 0; i < n; i++) {
      s[i] = vld1q_u8(in + 16u * i);
    }
    /* A whole group is spelled as a constant, so the compiler can
     * keep all eight blocks in registers through every round. */
    if (n == 8u) {
      decrypt_group(ctx, s, 8u);
    } else {
      decrypt_group(ctx, s, n);
    }
    for (i = 0; i < n; i++) {
      vst1q_u8(out + 16u * i, s[i]);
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

TARGET void aes_arm_ctr32(const GSEC_Aes * ctx, unsigned char counter[16],
    const unsigned char * in, unsigned char * out, size_t blocks) {
  unsigned char ctr[8][16];
  uint32_t c = load_be32(counter + 12);
  uint8x16_t s[8];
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
      s[i] = vld1q_u8(ctr[i]);
    }
    /* A whole group is spelled as a constant, so the compiler can
     * keep all eight blocks in registers through every round. */
    if (n == 8u) {
      encrypt_group(ctx, s, 8u);
    } else {
      encrypt_group(ctx, s, n);
    }
    for (i = 0; i < n; i++) {
      vst1q_u8(out + 16u * i, veorq_u8(vld1q_u8(in + 16u * i), s[i]));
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

/* A 128-bit value is lane 0 low, lane 1 high. */
TARGET static inline uint64x2_t lanes_up(uint64x2_t x) {
  return vextq_u64(vdupq_n_u64(0), x, 1);
}

TARGET static inline uint64x2_t lanes_down(uint64x2_t x) {
  return vextq_u64(x, vdupq_n_u64(0), 1);
}

#define SHL128(x, t) vorrq_u64(vshlq_n_u64((x), (t)), \
    lanes_up(vshrq_n_u64((x), 64 - (t))))
#define SHR128(x, t) vorrq_u64(vshrq_n_u64((x), (t)), \
    lanes_down(vshlq_n_u64((x), 64 - (t))))

TARGET static inline uint64x2_t pmul(uint64_t a, uint64_t b) {
  return vreinterpretq_u64_p128(vmull_p64((poly64_t)a, (poly64_t)b));
}

TARGET static inline void clmul_add(uint64x2_t * hi, uint64x2_t * lo,
    uint64x2_t a, uint64x2_t b) {
  uint64_t a0 = vgetq_lane_u64(a, 0);
  uint64_t a1 = vgetq_lane_u64(a, 1);
  uint64_t b0 = vgetq_lane_u64(b, 0);
  uint64_t b1 = vgetq_lane_u64(b, 1);
  uint64x2_t l = pmul(a0, b0);
  uint64x2_t h = vreinterpretq_u64_p128(vmull_high_p64(
      vreinterpretq_p64_u64(a), vreinterpretq_p64_u64(b)));
  uint64x2_t m = veorq_u64(pmul(a1, b0), pmul(a0, b1));

  *lo = veorq_u64(*lo, veorq_u64(l, lanes_up(m)));
  *hi = veorq_u64(*hi, veorq_u64(h, lanes_down(m)));
}

TARGET static inline uint64x2_t reduce(uint64x2_t hi, uint64x2_t lo) {
  uint64x2_t spill;

  hi = vorrq_u64(SHL128(hi, 1), lanes_down(vshrq_n_u64(lo, 63)));
  lo = SHL128(lo, 1);
  spill = veorq_u64(veorq_u64(vshlq_n_u64(lo, 63), vshlq_n_u64(lo, 62)),
      vshlq_n_u64(lo, 57));
  lo = veorq_u64(lo, lanes_up(spill));
  return veorq_u64(hi, veorq_u64(veorq_u64(lo, SHR128(lo, 1)),
      veorq_u64(SHR128(lo, 2), SHR128(lo, 7))));
}

TARGET static inline uint64x2_t gf_mul(uint64x2_t a, uint64x2_t b) {
  uint64x2_t hi = vdupq_n_u64(0);
  uint64x2_t lo = vdupq_n_u64(0);

  clmul_add(&hi, &lo, a, b);
  return reduce(hi, lo);
}

TARGET static inline uint64x2_t load_words(const uint64_t w[2]) {
  return vcombine_u64(vcreate_u64(w[1]), vcreate_u64(w[0]));
}

TARGET static inline void store_words(uint64_t w[2], uint64x2_t x) {
  w[0] = vgetq_lane_u64(x, 1);
  w[1] = vgetq_lane_u64(x, 0);
}

/* A block's bytes in reverse: its first byte becomes the top byte. */
TARGET static inline uint64x2_t load_block(const unsigned char * p) {
  uint8x16_t b = vrev64q_u8(vld1q_u8(p));
  uint64x2_t w = vreinterpretq_u64_u8(b);

  return vextq_u64(w, w, 1);
}

TARGET void aes_arm_ghash_key(uint64_t key[8], const uint64_t h[2]) {
  uint64x2_t h1 = load_words(h);
  uint64x2_t h2 = gf_mul(h1, h1);
  uint64x2_t h3 = gf_mul(h2, h1);
  uint64x2_t h4 = gf_mul(h3, h1);

  store_words(key, h1);
  store_words(key + 2, h2);
  store_words(key + 4, h3);
  store_words(key + 6, h4);
}

TARGET void aes_arm_ghash(uint64_t y[2], const uint64_t key[8],
    const unsigned char * data, size_t blocks) {
  uint64x2_t acc = load_words(y);
  uint64x2_t h1 = load_words(key);

  if (blocks >= 4u) {
    uint64x2_t h2 = load_words(key + 2);
    uint64x2_t h3 = load_words(key + 4);
    uint64x2_t h4 = load_words(key + 6);

    while (blocks >= 4u) {
      uint64x2_t hi = vdupq_n_u64(0);
      uint64x2_t lo = vdupq_n_u64(0);

      clmul_add(&hi, &lo, veorq_u64(acc, load_block(data)), h4);
      clmul_add(&hi, &lo, load_block(data + 16), h3);
      clmul_add(&hi, &lo, load_block(data + 32), h2);
      clmul_add(&hi, &lo, load_block(data + 48), h1);
      acc = reduce(hi, lo);
      data += 64;
      blocks -= 4u;
    }
  }
  while (blocks > 0) {
    acc = gf_mul(veorq_u64(acc, load_block(data)), h1);
    data += 16;
    blocks--;
  }
  store_words(y, acc);
}

#endif /* AES_HAVE_ARM */
