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
 * Arithmetic modulo the P-256 group order, by src/ec/mont.h. Values are kept
 * as themselves, so a product takes two Montgomery multiplications: the first
 * leaves a b R^-1, and the second, by R^2, takes the R^-1 away.
 */

#include "sc_p256.h"

#include <ghoti.io/security/secret.h>

#include "../ec/mont.h"

#define N 4u

static const gsec_mont ORDER = {
  {UINT64_C(0xf3b9cac2fc632551), UINT64_C(0xbce6faada7179e84),
   UINT64_C(0xffffffffffffffff), UINT64_C(0xffffffff00000000)},
  UINT64_C(0xccd1c8aaee00bc4f),
  {UINT64_C(0x83244c95be79eea2), UINT64_C(0x4699799c49bd6fa6),
   UINT64_C(0x2845b2392b6bec59), UINT64_C(0x66e12d94f3d95620)},
  {UINT64_C(0x0c46353d039cdaaf), UINT64_C(0x4319055258e8617b),
   UINT64_C(0x0000000000000000), UINT64_C(0x00000000ffffffff)}
};

/* floor(n / 2). Signing replaces s with n - s when s is larger. */
static const uint64_t HALF[N] = {
    UINT64_C(0x79dce5617e3192a8), UINT64_C(0xde737d56d38bcf42),
    UINT64_C(0x7fffffffffffffff), UINT64_C(0x7fffffff80000000)};

void sc_p256_set_bytes(sc_p256 * o, const unsigned char s[32]) {
  gsec_limbs_load(o->v, s, N);
}

void sc_p256_to_bytes(unsigned char out[32], const sc_p256 * n) {
  gsec_limbs_store(out, n->v, N);
}

uint32_t sc_p256_lt_n(const sc_p256 * a) {
  return (uint32_t)gsec_limbs_below(a->v, ORDER.m, N);
}

/* The input is below 2n, because the order is above half of 2^256, so one
 * subtraction is the whole reduction. */
void sc_p256_reduce_bytes(sc_p256 * o, const unsigned char s[32]) {
  gsec_limbs_load(o->v, s, N);
  gsec_mont_reduce_once(o->v, o->v, 0, ORDER.m, N);
}

void sc_p256_add(sc_p256 * o, const sc_p256 * a, const sc_p256 * b) {
  gsec_mont_add(o->v, a->v, b->v, &ORDER, N);
}

void sc_p256_sub(sc_p256 * o, const sc_p256 * a, const sc_p256 * b) {
  gsec_mont_sub(o->v, a->v, b->v, &ORDER, N);
}

void sc_p256_mul(sc_p256 * o, const sc_p256 * a, const sc_p256 * b) {
  uint64_t t[N];

  gsec_mont_mul(t, a->v, b->v, &ORDER, N);
  gsec_mont_to(o->v, t, &ORDER, N);
  gsec_wipe(t, sizeof t);
}

void sc_p256_cmov(sc_p256 * o, const sc_p256 * a, uint32_t bit) {
  gsec_limbs_cmov(o->v, a->v, bit, N);
}

/* z^(n - 2), so 0 gives 0. */
void sc_p256_inv(sc_p256 * o, const sc_p256 * z) {
  uint64_t e[N];
  uint64_t t[N];

  memcpy(e, ORDER.m, sizeof e);
  e[0] -= 2;
  gsec_mont_to(t, z->v, &ORDER, N);
  gsec_mont_pow(t, t, e, &ORDER, N);
  gsec_mont_from(o->v, t, &ORDER, N);
  gsec_wipe(t, sizeof t);
}

uint32_t sc_p256_gt_half(const sc_p256 * a) {
  return (uint32_t)gsec_limbs_below(HALF, a->v, N);
}
