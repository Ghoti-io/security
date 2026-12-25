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
 * Arithmetic modulo the NIST P-384 prime. The method is src/ec/mont.h; this
 * file is the modulus and the bytes.
 */

#include "fe_p384.h"

#include <ghoti.io/security/secret.h>

#include "../ec/mont.h"

#define N 6u

static const gsec_mont P = {
  {UINT64_C(0x00000000ffffffff), UINT64_C(0xffffffff00000000),
   UINT64_C(0xfffffffffffffffe), UINT64_C(0xffffffffffffffff),
   UINT64_C(0xffffffffffffffff), UINT64_C(0xffffffffffffffff)},
  UINT64_C(0x100000001),
  {UINT64_C(0xfffffffe00000001), UINT64_C(0x0000000200000000),
   UINT64_C(0xfffffffe00000000), UINT64_C(0x0000000200000000),
   UINT64_C(0x0000000000000001), UINT64_C(0x0000000000000000)},
  {UINT64_C(0xffffffff00000001), UINT64_C(0x00000000ffffffff),
   UINT64_C(0x0000000000000001), UINT64_C(0x0000000000000000),
   UINT64_C(0x0000000000000000), UINT64_C(0x0000000000000000)}
};

const fe_p384 FE_P384_A = {{
    UINT64_C(0x00000003fffffffc), UINT64_C(0xfffffffc00000000),
    UINT64_C(0xfffffffffffffffb), UINT64_C(0xffffffffffffffff),
    UINT64_C(0xffffffffffffffff), UINT64_C(0xffffffffffffffff)}};

const fe_p384 FE_P384_B = {{
    UINT64_C(0x081188719d412dcc), UINT64_C(0xf729add87a4c32ec),
    UINT64_C(0x77f2209b1920022e), UINT64_C(0xe3374bee94938ae2),
    UINT64_C(0xb62b21f41f022094), UINT64_C(0xcd08114b604fbff9)}};

const fe_p384 FE_P384_B3 = {{
    UINT64_C(0x18349952d7c38966), UINT64_C(0xe57d098b6ee498c4),
    UINT64_C(0x67d661d14b60068e), UINT64_C(0xa9a5e3cbbdbaa0a7),
    UINT64_C(0x228165dc5d0661be), UINT64_C(0x671833e220ef3fed)}};

void fe_p384_add(fe_p384 * o, const fe_p384 * a, const fe_p384 * b) {
  gsec_mont_add(o->v, a->v, b->v, &P, N);
}

void fe_p384_sub(fe_p384 * o, const fe_p384 * a, const fe_p384 * b) {
  gsec_mont_sub(o->v, a->v, b->v, &P, N);
}

void fe_p384_mul(fe_p384 * o, const fe_p384 * a, const fe_p384 * b) {
  gsec_mont_mul(o->v, a->v, b->v, &P, N);
}

void fe_p384_sqr(fe_p384 * o, const fe_p384 * a) {
  gsec_mont_sqr(o->v, a->v, &P, N);
}

void fe_p384_cmov(fe_p384 * o, const fe_p384 * a, int bit) {
  gsec_limbs_cmov(o->v, a->v, (uint64_t)bit, N);
}

void fe_p384_set_u32(fe_p384 * o, uint32_t x) {
  uint64_t v[N] = {x};

  gsec_mont_to(o->v, v, &P, N);
}

/* z^(p - 2), so 0 gives 0. */
void fe_p384_inv(fe_p384 * o, const fe_p384 * z) {
  uint64_t e[N];

  memcpy(e, P.m, sizeof e);
  e[0] -= 2;
  gsec_mont_pow(o->v, z->v, e, &P, N);
}

int fe_p384_from_bytes(fe_p384 * o, const unsigned char s[48]) {
  uint64_t v[N];
  int below;

  gsec_limbs_load(v, s, N);
  below = (int)gsec_limbs_below(v, P.m, N);
  gsec_mont_to(o->v, v, &P, N);
  return below;
}

void fe_p384_to_bytes(unsigned char out[48], const fe_p384 * n) {
  uint64_t v[N];

  gsec_mont_from(v, n->v, &P, N);
  gsec_limbs_store(out, v, N);
  gsec_wipe(v, sizeof v);
}
