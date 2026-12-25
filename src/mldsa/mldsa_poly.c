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
 */

/**
 * @file
 *
 * The arithmetic, sampling and encodings of ML-DSA (FIPS 204 section 7),
 * written from the standard's pseudocode.
 *
 * Coefficients are held in [0, q). Products are reduced by Montgomery
 * multiplication (appendix A) and the divisions of Decompose by one
 * multiplication by a reciprocal, so no value selects a branch, a table entry
 * or a division's running time. The rejection samplers are the exception:
 * each declares, with gsec_unpoison, the one bit that says whether a draw was
 * kept. A kept value never decides a branch or an address.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/secret.h>

#include "../core/mask.h"
#include "../sha3/sha3.h"
#include "mldsa.h"

#include <string.h>

#define Q MLDSA_Q
/* -q^-1 mod 2^32. */
#define QINV_NEG 4236238847u
/* 2^64 mod q. */
#define R_SQUARED 2365951u
/* 256^-1 * 2^32 mod q: the last step of the inverse transform. */
#define INV_N_MONT 16382u

const uint32_t mldsa_zetas[256] = {
  4193792, 25847, 5771523, 7861508, 237124, 7602457, 7504169, 466468,
  1826347, 2353451, 8021166, 6288512, 3119733, 5495562, 3111497, 2680103,
  2725464, 1024112, 7300517, 3585928, 7830929, 7260833, 2619752, 6271868,
  6262231, 4520680, 6980856, 5102745, 1757237, 8360995, 4010497, 280005,
  2706023, 95776, 3077325, 3530437, 6718724, 4788269, 5842901, 3915439,
  4519302, 5336701, 3574422, 5512770, 3539968, 8079950, 2348700, 7841118,
  6681150, 6736599, 3505694, 4558682, 3507263, 6239768, 6779997, 3699596,
  811944, 531354, 954230, 3881043, 3900724, 5823537, 2071892, 5582638,
  4450022, 6851714, 4702672, 5339162, 6927966, 3475950, 2176455, 6795196,
  7122806, 1939314, 4296819, 7380215, 5190273, 5223087, 4747489, 126922,
  3412210, 7396998, 2147896, 2715295, 5412772, 4686924, 7969390, 5903370,
  7709315, 7151892, 8357436, 7072248, 7998430, 1349076, 1852771, 6949987,
  5037034, 264944, 508951, 3097992, 44288, 7280319, 904516, 3958618,
  4656075, 8371839, 1653064, 5130689, 2389356, 8169440, 759969, 7063561,
  189548, 4827145, 3159746, 6529015, 5971092, 8202977, 1315589, 1341330,
  1285669, 6795489, 7567685, 6940675, 5361315, 4499357, 4751448, 3839961,
  2091667, 3407706, 2316500, 3817976, 5037939, 2244091, 5933984, 4817955,
  266997, 2434439, 7144689, 3513181, 4860065, 4621053, 7183191, 5187039,
  900702, 1859098, 909542, 819034, 495491, 6767243, 8337157, 7857917,
  7725090, 5257975, 2031748, 3207046, 4823422, 7855319, 7611795, 4784579,
  342297, 286988, 5942594, 4108315, 3437287, 5038140, 1735879, 203044,
  2842341, 2691481, 5790267, 1265009, 4055324, 1247620, 2486353, 1595974,
  4613401, 1250494, 2635921, 4832145, 5386378, 1869119, 1903435, 7329447,
  7047359, 1237275, 5062207, 6950192, 7929317, 1312455, 3306115, 6417775,
  7100756, 1917081, 5834105, 7005614, 1500165, 777191, 2235880, 3406031,
  7838005, 5548557, 6709241, 6533464, 5796124, 4656147, 594136, 4603424,
  6366809, 2432395, 2454455, 8215696, 1957272, 3369112, 185531, 7173032,
  5196991, 162844, 1616392, 3014001, 810149, 1652634, 4686184, 6581310,
  5341501, 3523897, 3866901, 269760, 2213111, 7404533, 1717735, 472078,
  7953734, 1723600, 6577327, 1910376, 6712985, 7276084, 8119771, 4546524,
  5441381, 6144432, 7959518, 6094090, 183443, 7403526, 1612842, 4834730,
  7826001, 3919660, 8332111, 7018208, 3937738, 1400424, 7534263, 1976782,
};

/* r - q when r >= q, for r < 2q. */
static uint32_t csubq(uint32_t r) {
  r -= Q;
  return r + (Q & gsec_mask32(r >> 31));
}

/* x mod q for a two's complement x in (-q, q). */
static uint32_t caddq(uint32_t x) {
  return x + (Q & gsec_mask32(x >> 31));
}

uint32_t mldsa_mont_reduce(uint64_t x) {
  uint32_t t = (uint32_t)x * QINV_NEG;

  /* x + tq is a multiple of 2^32 below 2q * 2^32. */
  return csubq((uint32_t)((x + (uint64_t)t * Q) >> 32));
}

static uint32_t mont_mul(uint32_t a, uint32_t b) {
  return mldsa_mont_reduce((uint64_t)a * b);
}

void mldsa_ntt(MldsaPoly * w) {
  unsigned m = 0;
  unsigned len;
  unsigned start;
  unsigned j;

  for (len = 128; len >= 1; len >>= 1) {
    for (start = 0; start < MLDSA_N; start += 2u * len) {
      uint32_t zeta = mldsa_zetas[++m];

      for (j = start; j < start + len; j++) {
        uint32_t t = mont_mul(zeta, w->c[j + len]);

        w->c[j + len] = csubq(w->c[j] + Q - t);
        w->c[j] = csubq(w->c[j] + t);
      }
    }
  }
}

void mldsa_invntt(MldsaPoly * w) {
  unsigned m = MLDSA_N;
  unsigned len;
  unsigned start;
  unsigned j;

  for (len = 1; len < MLDSA_N; len <<= 1) {
    for (start = 0; start < MLDSA_N; start += 2u * len) {
      uint32_t zeta = mldsa_zetas[--m];

      for (j = start; j < start + len; j++) {
        uint32_t t = w->c[j];

        w->c[j] = csubq(t + w->c[j + len]);
        /* -zeta (t - w) is zeta (w - t). */
        w->c[j + len] = mont_mul(zeta, w->c[j + len] + Q - t);
      }
    }
  }
  for (j = 0; j < MLDSA_N; j++) {
    w->c[j] = mont_mul(w->c[j], INV_N_MONT);
  }
}

void mldsa_to_mont(MldsaPoly * w) {
  unsigned i;

  for (i = 0; i < MLDSA_N; i++) {
    w->c[i] = mont_mul(w->c[i], R_SQUARED);
  }
}

void mldsa_pointwise_acc(MldsaPoly * r, const MldsaPoly * a,
    const MldsaPoly * b) {
  unsigned i;

  for (i = 0; i < MLDSA_N; i++) {
    r->c[i] = csubq(r->c[i] + mont_mul(a->c[i], b->c[i]));
  }
}

void mldsa_power2round(uint32_t r, uint32_t * r1, uint32_t * r0) {
  uint32_t high = (r + (1u << (MLDSA_D - 1u)) - 1u) >> MLDSA_D;

  *r1 = high;
  *r0 = caddq(r - (high << MLDSA_D));
}

void mldsa_decompose(uint32_t r, uint32_t gamma2, uint32_t * r1,
    uint32_t * r0) {
  uint32_t alpha = 2u * gamma2;
  /* The two values gamma2 takes are (q - 1) / 32 and (q - 1) / 88. The
   * quotients below are constants of them: no division runs on r. */
  uint64_t reciprocal = gamma2 == (Q - 1u) / 32u
      ? (UINT64_C(1) << 40) / ((Q - 1u) / 16u)
      : (UINT64_C(1) << 40) / ((Q - 1u) / 44u);
  uint32_t m = gamma2 == (Q - 1u) / 32u ? 16u : 44u;
  uint32_t n = r + gamma2 - 1u;
  /* floor(n / alpha) or one less, since n < 2^40. */
  uint32_t t = (uint32_t)(((uint64_t)n * reciprocal) >> 40);
  uint32_t low;
  uint32_t top;

  t += 1u ^ ((n - t * alpha - alpha) >> 31);
  low = r - t * alpha;
  /* r - r0 = q - 1 is the case t == m: it wraps to 0, one lower. */
  top = gsec_mask32(((t ^ m) - 1u) >> 31);
  *r1 = t & ~top;
  *r0 = caddq(low - (top & 1u));
}

uint32_t mldsa_use_hint(uint32_t h, uint32_t r, uint32_t gamma2) {
  uint32_t m = (Q - 1u) / (2u * gamma2);
  uint32_t r1;
  uint32_t r0;

  mldsa_decompose(r, gamma2, &r1, &r0);
  if (h == 0) {
    return r1;
  }
  /* r0 is positive when it is in (0, gamma2]. */
  if (r0 != 0 && r0 <= gamma2) {
    return r1 + 1u == m ? 0 : r1 + 1u;
  }
  return r1 == 0 ? m - 1u : r1 - 1u;
}

uint32_t mldsa_exceeds(const MldsaPoly * p, uint32_t bound) {
  uint32_t bad = 0;
  unsigned i;

  for (i = 0; i < MLDSA_N; i++) {
    uint32_t x = p->c[i];
    uint32_t at_least = (bound - 1u - x) >> 31;       /* x >= bound */
    uint32_t above = (Q - bound - x) >> 31;           /* x > q - bound */

    bad |= at_least & (1u ^ above);
  }
  return bad;
}

void mldsa_sample_in_ball(MldsaPoly * c, const unsigned char * seed,
    size_t seed_len, unsigned tau) {
  Sha3 h;
  unsigned char signs[8];
  unsigned char byte;
  unsigned i;

  memset(c, 0, sizeof *c);
  sha3_init(&h, SHAKE256_RATE, SHAKE_DOMAIN);
  sha3_absorb(&h, seed, seed_len);
  sha3_finish(&h);
  sha3_squeeze(&h, signs, sizeof signs);
  for (i = MLDSA_N - tau; i < MLDSA_N; i++) {
    unsigned bit = i + tau - MLDSA_N;
    uint32_t sign = (uint32_t)(signs[bit >> 3] >> (bit & 7u)) & 1u;

    do {
      sha3_squeeze(&h, &byte, 1);
    } while (byte > i);
    c->c[i] = c->c[byte];
    c->c[byte] = 1u + ((Q - 2u) & gsec_mask32(sign));
  }
  sha3_wipe(&h);
}

void mldsa_rej_ntt_poly(MldsaPoly * a, const unsigned char rho[32],
    unsigned char s, unsigned char r) {
  Sha3 g;
  unsigned char block[SHAKE128_RATE];
  unsigned char index[2];
  unsigned pos = SHAKE128_RATE;
  unsigned j = 0;

  index[0] = s;
  index[1] = r;
  sha3_init(&g, SHAKE128_RATE, SHAKE_DOMAIN);
  sha3_absorb(&g, rho, 32);
  sha3_absorb(&g, index, sizeof index);
  sha3_finish(&g);
  while (j < MLDSA_N) {
    uint32_t z;

    /* 168 is a multiple of 3, so three bytes never straddle two blocks. */
    if (pos == SHAKE128_RATE) {
      sha3_squeeze(&g, block, sizeof block);
      pos = 0;
    }
    z = (uint32_t)block[pos] | ((uint32_t)block[pos + 1u] << 8) |
        ((uint32_t)(block[pos + 2u] & 0x7fu) << 16);
    pos += 3u;
    if (z < Q) {
      a->c[j++] = z;
    }
  }
}

/* Algorithm 15's value for a half byte b that was not rejected. */
static uint32_t half_byte_value(uint32_t b, unsigned eta) {
  if (eta == 2) {
    /* 2 - (b mod 5), with b / 5 as a multiplication. */
    return csubq(Q + 2u - (b - 5u * ((b * 205u) >> 10)));
  }
  return csubq(Q + 4u - b);
}

void mldsa_rej_bounded_poly(MldsaPoly * a, const unsigned char rho[64],
    unsigned r, unsigned eta) {
  Sha3 h;
  unsigned char block[SHAKE256_RATE];
  unsigned char index[2];
  uint32_t limit = eta == 2 ? 15u : 9u;
  unsigned pos = SHAKE256_RATE;
  unsigned j = 0;

  index[0] = (unsigned char)r;
  index[1] = (unsigned char)(r >> 8);
  sha3_init(&h, SHAKE256_RATE, SHAKE_DOMAIN);
  sha3_absorb(&h, rho, 64);
  sha3_absorb(&h, index, sizeof index);
  sha3_finish(&h);
  while (j < MLDSA_N) {
    uint32_t b0;
    uint32_t b1;
    uint32_t keep;

    if (pos == SHAKE256_RATE) {
      sha3_squeeze(&h, block, sizeof block);
      pos = 0;
    }
    b0 = block[pos] & 15u;
    b1 = (uint32_t)block[pos] >> 4;
    pos++;
    /* Whether a draw is kept is the one thing the loop shows: rejected draws
     * are thrown away, and the kept ones are independent of them. */
    keep = (b0 - limit) >> 31;
    gsec_unpoison(&keep, sizeof keep);
    if (keep != 0) {
      a->c[j++] = half_byte_value(b0, eta);
    }
    keep = (b1 - limit) >> 31;
    gsec_unpoison(&keep, sizeof keep);
    if (keep != 0 && j < MLDSA_N) {
      a->c[j++] = half_byte_value(b1, eta);
    }
  }
  gsec_wipe(block, sizeof block);
  sha3_wipe(&h);
}

void mldsa_expand_mask_poly(MldsaPoly * y, const unsigned char rho[64],
    unsigned counter, unsigned gamma1_bits) {
  Sha3 h;
  unsigned char v[32u * 20u];
  unsigned char index[2];
  unsigned bits = gamma1_bits + 1u;

  index[0] = (unsigned char)counter;
  index[1] = (unsigned char)(counter >> 8);
  sha3_init(&h, SHAKE256_RATE, SHAKE_DOMAIN);
  sha3_absorb(&h, rho, 64);
  sha3_absorb(&h, index, sizeof index);
  sha3_finish(&h);
  sha3_squeeze(&h, v, 32u * bits);
  mldsa_unpack(y, v, bits, 1u << gamma1_bits);
  gsec_wipe(v, sizeof v);
  sha3_wipe(&h);
}

void mldsa_pack(unsigned char * out, const MldsaPoly * p, unsigned bits,
    uint32_t offset) {
  uint64_t acc = 0;
  unsigned held = 0;
  unsigned i;

  for (i = 0; i < MLDSA_N; i++) {
    uint32_t v = offset == Q ? p->c[i] : csubq(offset + Q - p->c[i]);

    acc |= (uint64_t)v << held;
    held += bits;
    while (held >= 8) {
      *out++ = (unsigned char)acc;
      acc >>= 8;
      held -= 8;
    }
  }
}

void mldsa_unpack(MldsaPoly * p, const unsigned char * in, unsigned bits,
    uint32_t offset) {
  uint64_t acc = 0;
  unsigned held = 0;
  unsigned i;

  for (i = 0; i < MLDSA_N; i++) {
    uint32_t v;

    while (held < bits) {
      acc |= (uint64_t)*in++ << held;
      held += 8;
    }
    v = (uint32_t)acc & ((1u << bits) - 1u);
    acc >>= bits;
    held -= bits;
    p->c[i] = offset == Q ? v : csubq(offset + Q - v);
  }
}

void mldsa_hint_pack(unsigned char * out, const MldsaPoly * h, unsigned k,
    unsigned omega) {
  unsigned index = 0;
  unsigned i;
  unsigned j;

  memset(out, 0, omega + k);
  for (i = 0; i < k; i++) {
    for (j = 0; j < MLDSA_N; j++) {
      if (h[i].c[j] != 0 && index < omega) {
        out[index++] = (unsigned char)j;
      }
    }
    out[omega + i] = (unsigned char)index;
  }
}

int mldsa_hint_unpack(MldsaPoly * h, const unsigned char * in, unsigned k,
    unsigned omega) {
  unsigned index = 0;
  unsigned i;

  memset(h, 0, k * sizeof *h);
  for (i = 0; i < k; i++) {
    unsigned end = in[omega + i];
    unsigned first = index;

    if (end < index || end > omega) {
      return 0;
    }
    for (; index < end; index++) {
      /* Positions within one polynomial are strictly increasing, so there
       * is one encoding of each hint. */
      if (index > first && in[index - 1u] >= in[index]) {
        return 0;
      }
      h[i].c[in[index]] = 1;
    }
  }
  for (; index < omega; index++) {
    if (in[index] != 0) {
      return 0;
    }
  }
  return 1;
}
