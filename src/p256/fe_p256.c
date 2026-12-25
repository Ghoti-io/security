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
 * Arithmetic modulo the NIST P-256 prime. The method is src/ec/mont.h; this
 * file is the modulus and the bytes.
 */

#include "fe_p256.h"

#include <ghoti.io/security/secret.h>

#include "../ec/mont.h"

#define N 4u

static const gsec_mont P = {
  {UINT64_C(0xffffffffffffffff), UINT64_C(0x00000000ffffffff),
   UINT64_C(0x0000000000000000), UINT64_C(0xffffffff00000001)},
  UINT64_C(0x1),
  {UINT64_C(0x0000000000000003), UINT64_C(0xfffffffbffffffff),
   UINT64_C(0xfffffffffffffffe), UINT64_C(0x00000004fffffffd)},
  {UINT64_C(0x0000000000000001), UINT64_C(0xffffffff00000000),
   UINT64_C(0xffffffffffffffff), UINT64_C(0x00000000fffffffe)}
};

const fe_p256 FE_P256_A = {{
    UINT64_C(0xfffffffffffffffc), UINT64_C(0x00000003ffffffff),
    UINT64_C(0x0000000000000000), UINT64_C(0xfffffffc00000004)}};

const fe_p256 FE_P256_B = {{
    UINT64_C(0xd89cdf6229c4bddf), UINT64_C(0xacf005cd78843090),
    UINT64_C(0xe5a220abf7212ed6), UINT64_C(0xdc30061d04874834)}};

const fe_p256 FE_P256_B3 = {{
    UINT64_C(0x89d69e267d4e399f), UINT64_C(0x06d01166698c91b2),
    UINT64_C(0xb0e66203e5638c84), UINT64_C(0x949012590d95d89c)}};

void fe_p256_add(fe_p256 * o, const fe_p256 * a, const fe_p256 * b) {
  gsec_mont_add(o->v, a->v, b->v, &P, N);
}

void fe_p256_sub(fe_p256 * o, const fe_p256 * a, const fe_p256 * b) {
  gsec_mont_sub(o->v, a->v, b->v, &P, N);
}

void fe_p256_mul(fe_p256 * o, const fe_p256 * a, const fe_p256 * b) {
  gsec_mont_mul(o->v, a->v, b->v, &P, N);
}

void fe_p256_sqr(fe_p256 * o, const fe_p256 * a) {
  gsec_mont_sqr(o->v, a->v, &P, N);
}

void fe_p256_cmov(fe_p256 * o, const fe_p256 * a, int bit) {
  gsec_limbs_cmov(o->v, a->v, (uint64_t)bit, N);
}

void fe_p256_set_u32(fe_p256 * o, uint32_t x) {
  uint64_t v[N] = {x};

  gsec_mont_to(o->v, v, &P, N);
}

/* z^(p - 2), so 0 gives 0. */
void fe_p256_inv(fe_p256 * o, const fe_p256 * z) {
  uint64_t e[N];

  memcpy(e, P.m, sizeof e);
  e[0] -= 2;
  gsec_mont_pow(o->v, z->v, e, &P, N);
}

int fe_p256_from_bytes(fe_p256 * o, const unsigned char s[32]) {
  uint64_t v[N];
  int below;

  gsec_limbs_load(v, s, N);
  below = (int)gsec_limbs_below(v, P.m, N);
  gsec_mont_to(o->v, v, &P, N);
  return below;
}

void fe_p256_to_bytes(unsigned char out[32], const fe_p256 * n) {
  uint64_t v[N];

  gsec_mont_from(v, n->v, &P, N);
  gsec_limbs_store(out, v, N);
  gsec_wipe(v, sizeof v);
}
