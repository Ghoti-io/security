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
 * Arithmetic modulo the P-384 group order, by src/ec/mont.h. Values are kept
 * as themselves, so a product takes two Montgomery multiplications: the first
 * leaves a b R^-1, and the second, by R^2, takes the R^-1 away.
 */

#include "sc_p384.h"

#include <ghoti.io/security/secret.h>

#include "../ec/mont.h"

#define N 6u

static const gsec_mont ORDER = {
  {UINT64_C(0xecec196accc52973), UINT64_C(0x581a0db248b0a77a),
   UINT64_C(0xc7634d81f4372ddf), UINT64_C(0xffffffffffffffff),
   UINT64_C(0xffffffffffffffff), UINT64_C(0xffffffffffffffff)},
  UINT64_C(0x6ed46089e88fdc45),
  {UINT64_C(0x2d319b2419b409a9), UINT64_C(0xff3d81e5df1aa419),
   UINT64_C(0xbc3e483afcb82947), UINT64_C(0xd40d49174aab1cc5),
   UINT64_C(0x3fb05b7a28266895), UINT64_C(0x0c84ee012b39bf21)},
  {UINT64_C(0x1313e695333ad68d), UINT64_C(0xa7e5f24db74f5885),
   UINT64_C(0x389cb27e0bc8d220), UINT64_C(0x0000000000000000),
   UINT64_C(0x0000000000000000), UINT64_C(0x0000000000000000)}
};

/* floor(n / 2). Signing replaces s with n - s when s is larger. */
static const uint64_t HALF[N] = {
    UINT64_C(0x76760cb5666294b9), UINT64_C(0xac0d06d9245853bd),
    UINT64_C(0xe3b1a6c0fa1b96ef), UINT64_C(0xffffffffffffffff),
    UINT64_C(0xffffffffffffffff), UINT64_C(0x7fffffffffffffff)};

void sc_p384_set_bytes(sc_p384 * o, const unsigned char s[48]) {
  gsec_limbs_load(o->v, s, N);
}

void sc_p384_to_bytes(unsigned char out[48], const sc_p384 * n) {
  gsec_limbs_store(out, n->v, N);
}

uint32_t sc_p384_lt_n(const sc_p384 * a) {
  return (uint32_t)gsec_limbs_below(a->v, ORDER.m, N);
}

/* The input is below 2n, because the order is above half of 2^384, so one
 * subtraction is the whole reduction. */
void sc_p384_reduce_bytes(sc_p384 * o, const unsigned char s[48]) {
  gsec_limbs_load(o->v, s, N);
  gsec_mont_reduce_once(o->v, o->v, 0, ORDER.m, N);
}

void sc_p384_add(sc_p384 * o, const sc_p384 * a, const sc_p384 * b) {
  gsec_mont_add(o->v, a->v, b->v, &ORDER, N);
}

void sc_p384_sub(sc_p384 * o, const sc_p384 * a, const sc_p384 * b) {
  gsec_mont_sub(o->v, a->v, b->v, &ORDER, N);
}

void sc_p384_mul(sc_p384 * o, const sc_p384 * a, const sc_p384 * b) {
  uint64_t t[N];

  gsec_mont_mul(t, a->v, b->v, &ORDER, N);
  gsec_mont_to(o->v, t, &ORDER, N);
  gsec_wipe(t, sizeof t);
}

void sc_p384_cmov(sc_p384 * o, const sc_p384 * a, uint32_t bit) {
  gsec_limbs_cmov(o->v, a->v, bit, N);
}

/* z^(n - 2), so 0 gives 0. */
void sc_p384_inv(sc_p384 * o, const sc_p384 * z) {
  uint64_t e[N];
  uint64_t t[N];

  memcpy(e, ORDER.m, sizeof e);
  e[0] -= 2;
  gsec_mont_to(t, z->v, &ORDER, N);
  gsec_mont_pow(t, t, e, &ORDER, N);
  gsec_mont_from(o->v, t, &ORDER, N);
  gsec_wipe(t, sizeof t);
}

uint32_t sc_p384_gt_half(const sc_p384 * a) {
  return (uint32_t)gsec_limbs_below(HALF, a->v, N);
}
