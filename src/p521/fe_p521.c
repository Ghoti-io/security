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
 * Arithmetic modulo the Mersenne prime p = 2^521 - 1. 2^521 is 1 modulo p, so
 * a 1042-bit product is reduced by adding the bits above 521 to the bits
 * below, which needs no multiplication. Elements are kept below p, and there
 * is no Montgomery form.
 */

#include "fe_p521.h"

#include <ghoti.io/security/secret.h>

#include "../ec/mont.h"

#include <string.h>

#define N 9u
/* The bits of the top limb that are below 2^521. */
#define TOP UINT64_C(0x1ff)

const fe_p521 FE_P521_B = {{
    UINT64_C(0xef451fd46b503f00), UINT64_C(0x3573df883d2c34f1),
    UINT64_C(0x1652c0bd3bb1bf07), UINT64_C(0x56193951ec7e937b),
    UINT64_C(0xb8b489918ef109e1), UINT64_C(0xa2da725b99b315f3),
    UINT64_C(0x929a21a0b68540ee), UINT64_C(0x953eb9618e1c9a1f),
    UINT64_C(0x0000000000000051)}};

/* o = a + b mod p, for a sum of at most 2 p - 1. a + b + 1 reaches 2^521
 * exactly when a + b reaches p, and then its low 521 bits are a + b - p.
 * Otherwise the 1 is taken back. */
GSEC_INLINE void add_reduce(uint64_t * o, const uint64_t * a,
    const uint64_t * b) {
  uint64_t t[N];
  uint64_t carry = 1;
  uint64_t borrow = 0;
  uint64_t over;
  unsigned i;

  GSEC_UNROLL
  for (i = 0; i < N; i++) {
    t[i] = gsec_adc(a[i], b[i], &carry);
  }
  over = t[N - 1] >> 9;
  t[N - 1] &= TOP;
  GSEC_UNROLL
  for (i = 0; i < N; i++) {
    o[i] = gsec_sbb(t[i], i == 0 ? over ^ 1u : 0u, &borrow);
  }
}

/* o = t mod p, for t the product of two elements, 18 limbs. */
GSEC_INLINE void reduce(uint64_t * o, const uint64_t * t) {
  uint64_t low[N];
  uint64_t high[N];
  unsigned i;

  GSEC_UNROLL
  for (i = 0; i < N; i++) {
    low[i] = t[i];
    high[i] = (t[N - 1 + i] >> 9) | (t[N + i] << 55);
  }
  low[N - 1] &= TOP;
  /* low is at most p and high below p - 1. */
  add_reduce(o, low, high);
}

void fe_p521_add(fe_p521 * o, const fe_p521 * a, const fe_p521 * b) {
  add_reduce(o->v, a->v, b->v);
}

/* A borrow means the 576-bit difference is 2^576 - (b - a), and one less than
 * it has p - (b - a) in its low 521 bits. */
void fe_p521_sub(fe_p521 * o, const fe_p521 * a, const fe_p521 * b) {
  uint64_t d[N];
  uint64_t borrow = 0;
  uint64_t under;
  unsigned i;

  GSEC_UNROLL
  for (i = 0; i < N; i++) {
    d[i] = gsec_sbb(a->v[i], b->v[i], &borrow);
  }
  under = borrow;
  borrow = 0;
  GSEC_UNROLL
  for (i = 0; i < N; i++) {
    o->v[i] = gsec_sbb(d[i], i == 0 ? under : 0u, &borrow);
  }
  o->v[N - 1] &= TOP;
}

void fe_p521_mul(fe_p521 * o, const fe_p521 * a, const fe_p521 * b) {
  uint64_t t[2 * N] = {0};
  unsigned i;
  unsigned j;

  GSEC_UNROLL
  for (i = 0; i < N; i++) {
    uint64_t c = 0;

    GSEC_UNROLL
    for (j = 0; j < N; j++) {
      t[i + j] = gsec_mac(t[i + j], a->v[j], b->v[i], &c);
    }
    t[i + N] = c;
  }
  reduce(o->v, t);
}

void fe_p521_sqr(fe_p521 * o, const fe_p521 * a) {
  uint64_t t[2 * N] = {0};
  uint64_t carry = 0;
  unsigned i;
  unsigned j;

  /* The products of two different limbs, once each, */
  GSEC_UNROLL
  for (i = 0; i + 1 < N; i++) {
    uint64_t c = 0;

    GSEC_UNROLL
    for (j = i + 1; j < N; j++) {
      t[i + j] = gsec_mac(t[i + j], a->v[i], a->v[j], &c);
    }
    t[i + N] = c;
  }
  /* doubled, */
  for (i = 2 * N - 1; i > 0; i--) {
    t[i] = (t[i] << 1) | (t[i - 1] >> 63);
  }
  t[0] <<= 1;
  /* and the squares added. */
  GSEC_UNROLL
  for (i = 0; i < N; i++) {
    uint64_t high = 0;
    uint64_t low = gsec_mac(0, a->v[i], a->v[i], &high);

    t[2 * i] = gsec_adc(t[2 * i], low, &carry);
    t[2 * i + 1] = gsec_adc(t[2 * i + 1], high, &carry);
  }
  reduce(o->v, t);
}

void fe_p521_cmov(fe_p521 * o, const fe_p521 * a, int bit) {
  gsec_limbs_cmov(o->v, a->v, (uint64_t)bit, N);
}

void fe_p521_set_u32(fe_p521 * o, uint32_t x) {
  memset(o, 0, sizeof *o);
  o->v[0] = x;
}

/* o = a^(2^n). o may be a. */
static void sqr_times(fe_p521 * o, const fe_p521 * a, unsigned n) {
  unsigned i;

  fe_p521_sqr(o, a);
  for (i = 1; i < n; i++) {
    fe_p521_sqr(o, o);
  }
}

/* z^(p - 2), so 0 gives 0. p - 2 = 2^521 - 3 is 519 ones, a zero and a one.
 * xK below is z^(2^K - 1). */
void fe_p521_inv(fe_p521 * o, const fe_p521 * z) {
  fe_p521 x2;
  fe_p521 x3;
  fe_p521 x7;
  fe_p521 r;
  fe_p521 t;
  unsigned k;

  sqr_times(&x2, z, 1);
  fe_p521_mul(&x2, &x2, z);
  sqr_times(&x3, &x2, 1);
  fe_p521_mul(&x3, &x3, z);
  sqr_times(&t, &x3, 3);
  fe_p521_mul(&t, &t, &x3); /* x6 */
  sqr_times(&x7, &t, 1);
  fe_p521_mul(&x7, &x7, z);
  sqr_times(&r, &x7, 1);
  fe_p521_mul(&r, &r, z); /* x8 */
  for (k = 8; k < 512; k *= 2) {
    sqr_times(&t, &r, k);
    fe_p521_mul(&r, &t, &r); /* x(2k) */
  }
  sqr_times(&r, &r, 7);
  fe_p521_mul(&r, &r, &x7); /* x519 */
  sqr_times(&r, &r, 2);
  fe_p521_mul(o, &r, z);
  gsec_wipe(&x2, sizeof x2);
  gsec_wipe(&x3, sizeof x3);
  gsec_wipe(&x7, sizeof x7);
  gsec_wipe(&r, sizeof r);
  gsec_wipe(&t, sizeof t);
}

int fe_p521_from_bytes(fe_p521 * o, const unsigned char s[66]) {
  static const uint64_t p[N] = {UINT64_MAX, UINT64_MAX, UINT64_MAX,
      UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, TOP};

  gsec_bytes_load(o->v, s, 66, N);
  return (int)gsec_limbs_below(o->v, p, N);
}

void fe_p521_to_bytes(unsigned char out[66], const fe_p521 * n) {
  gsec_bytes_store(out, n->v, 66);
}
