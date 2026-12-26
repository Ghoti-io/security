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
 * Arithmetic modulo the P-521 group order, by src/ec/mont.h. Values are kept
 * as themselves, so a product takes two Montgomery multiplications: the first
 * leaves a b R^-1, and the second, by R^2, takes the R^-1 away.
 */

#include "sc_p521.h"

#include <ghoti.io/security/secret.h>

#include "../ec/mont.h"

#define N 9u

static const gsec_mont ORDER = {
  {UINT64_C(0xbb6fb71e91386409), UINT64_C(0x3bb5c9b8899c47ae),
   UINT64_C(0x7fcc0148f709a5d0), UINT64_C(0x51868783bf2f966b),
   UINT64_C(0xfffffffffffffffa), UINT64_C(0xffffffffffffffff),
   UINT64_C(0xffffffffffffffff), UINT64_C(0xffffffffffffffff),
   UINT64_C(0x00000000000001ff)},
  UINT64_C(0x1d2f5ccd79a995c7),
  {UINT64_C(0x137cd04dcf15dd04), UINT64_C(0xf707badce5547ea3),
   UINT64_C(0x12a78d38794573ff), UINT64_C(0xd3721ef557f75e06),
   UINT64_C(0xdd6e23d82e49c7db), UINT64_C(0xcff3d142b7756e3e),
   UINT64_C(0x5bcc6d61a8e567bc), UINT64_C(0x2d8e03d1492d0d45),
   UINT64_C(0x000000000000003d)},
  {UINT64_C(0xfb80000000000000), UINT64_C(0x28a2482470b763cd),
   UINT64_C(0x17e2251b23bb31dc), UINT64_C(0xca4019ff5b847b2d),
   UINT64_C(0x02d73cbc3e206834), UINT64_C(0x0000000000000000),
   UINT64_C(0x0000000000000000), UINT64_C(0x0000000000000000),
   UINT64_C(0x0000000000000000)}
};

/* floor(n / 2). Signing replaces s with n - s when s is larger. */
static const uint64_t HALF[N] = {
    UINT64_C(0x5db7db8f489c3204), UINT64_C(0x1ddae4dc44ce23d7),
    UINT64_C(0xbfe600a47b84d2e8), UINT64_C(0x28c343c1df97cb35),
    UINT64_C(0xfffffffffffffffd), UINT64_C(0xffffffffffffffff),
    UINT64_C(0xffffffffffffffff), UINT64_C(0xffffffffffffffff),
    UINT64_C(0x00000000000000ff)};

void sc_p521_set_bytes(sc_p521 * o, const unsigned char s[66]) {
  gsec_bytes_load(o->v, s, 66, N);
}

void sc_p521_to_bytes(unsigned char out[66], const sc_p521 * n) {
  gsec_bytes_store(out, n->v, 66);
}

uint32_t sc_p521_lt_n(const sc_p521 * a) {
  return (uint32_t)gsec_limbs_below(a->v, ORDER.m, N);
}

/* 66 bytes hold values up to about 128 n, so one subtraction is not enough.
 * Into Montgomery form and back is a reduction of any value below R = 2^576. */
void sc_p521_reduce_bytes(sc_p521 * o, const unsigned char s[66]) {
  uint64_t t[N];

  gsec_bytes_load(t, s, 66, N);
  gsec_mont_to(t, t, &ORDER, N);
  gsec_mont_from(o->v, t, &ORDER, N);
  gsec_wipe(t, sizeof t);
}

void sc_p521_add(sc_p521 * o, const sc_p521 * a, const sc_p521 * b) {
  gsec_mont_add(o->v, a->v, b->v, &ORDER, N);
}

void sc_p521_sub(sc_p521 * o, const sc_p521 * a, const sc_p521 * b) {
  gsec_mont_sub(o->v, a->v, b->v, &ORDER, N);
}

void sc_p521_mul(sc_p521 * o, const sc_p521 * a, const sc_p521 * b) {
  uint64_t t[N];

  gsec_mont_mul(t, a->v, b->v, &ORDER, N);
  gsec_mont_to(o->v, t, &ORDER, N);
  gsec_wipe(t, sizeof t);
}

void sc_p521_cmov(sc_p521 * o, const sc_p521 * a, uint32_t bit) {
  gsec_limbs_cmov(o->v, a->v, bit, N);
}

/* z^(n - 2), so 0 gives 0. */
void sc_p521_inv(sc_p521 * o, const sc_p521 * z) {
  uint64_t e[N];
  uint64_t t[N];

  memcpy(e, ORDER.m, sizeof e);
  e[0] -= 2;
  gsec_mont_to(t, z->v, &ORDER, N);
  gsec_mont_pow(t, t, e, &ORDER, N);
  gsec_mont_from(o->v, t, &ORDER, N);
  gsec_wipe(t, sizeof t);
}

uint32_t sc_p521_gt_half(const sc_p521 * a) {
  return (uint32_t)gsec_limbs_below(HALF, a->v, N);
}
