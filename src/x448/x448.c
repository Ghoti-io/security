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
 * X448 (RFC 7748). The shared secret is the Montgomery ladder of section 5,
 * over fe448.h, with a swap made by a mask. A public key is the base point
 * multiplied on edwards448, from its table (../ed448/ge448_base.c), and
 * carried to curve448 by the 4-isogeny of section 4.2, u = y^2 / x^2, which
 * takes edwards448's base point to u = 5. Nothing branches on the scalar.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/random.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/x448.h>

#include "../core/burn_probe.h"
#include "../core/private_stack.h"
#include "../core/registers.h"
#include "../core/unwrapped.h"
#include "../ec/burn.h"
#include "../ed448/fe448.h"

#include <string.h>

/* (A + 2) / 4 is 39082; RFC 7748 writes the step with a24 = (A - 2) / 4. */
#define X448_A24 39081u

static void cswap(uint64_t bit, fe448 * a, fe448 * b) {
  uint64_t mask = gsec_mask64(bit);
  unsigned i;

  for (i = 0; i < CURVE448_N; i++) {
    uint64_t t = mask & (a->v[i] ^ b->v[i]);

    a->v[i] ^= t;
    b->v[i] ^= t;
  }
}

static void ladder(unsigned char out[56], const unsigned char scalar[56],
    const unsigned char point[56]) {
  unsigned char k[56];
  uint64_t small[CURVE448_N] = {X448_A24};
  fe448 a24, x1, x2, z2, x3, z3, a, aa, b, bb, e, c, d, da, cb;
  uint64_t swap = 0;
  int t;

  memcpy(k, scalar, sizeof k);
  k[0] &= 252u;
  k[55] |= 128u;
  gsec_mont_to(a24.v, small, &CURVE448_P, CURVE448_N);
  fe448_from_bytes(&x1, point);
  fe448_one(&x2);
  memset(&z2, 0, sizeof z2);
  x3 = x1;
  fe448_one(&z3);
  for (t = 447; t >= 0; t--) {
    uint64_t bit = (uint64_t)((k[t / 8] >> (t % 8)) & 1u);

    swap ^= bit;
    cswap(swap, &x2, &x3);
    cswap(swap, &z2, &z3);
    swap = bit;
    fe448_add(&a, &x2, &z2);
    fe448_sqr(&aa, &a);
    fe448_sub(&b, &x2, &z2);
    fe448_sqr(&bb, &b);
    fe448_sub(&e, &aa, &bb);
    fe448_add(&c, &x3, &z3);
    fe448_sub(&d, &x3, &z3);
    fe448_mul(&da, &d, &a);
    fe448_mul(&cb, &c, &b);
    fe448_add(&x3, &da, &cb);
    fe448_sqr(&x3, &x3);
    fe448_sub(&z3, &da, &cb);
    fe448_sqr(&z3, &z3);
    fe448_mul(&z3, &z3, &x1);
    fe448_mul(&x2, &aa, &bb);
    fe448_mul(&z2, &a24, &e);
    fe448_add(&z2, &z2, &aa);
    fe448_mul(&z2, &z2, &e);
  }
  cswap(swap, &x2, &x3);
  cswap(swap, &z2, &z3);
  fe448_inv(&z2, &z2);
  fe448_mul(&x2, &x2, &z2);
  fe448_to_bytes(out, &x2);
  gsec_wipe(k, sizeof k);
  gsec_wipe(&x2, sizeof x2);
  gsec_wipe(&z2, sizeof z2);
  gsec_wipe(&x3, sizeof x3);
  gsec_wipe(&z3, sizeof z3);
  gsec_wipe(&a, sizeof a);
  gsec_wipe(&aa, sizeof aa);
  gsec_wipe(&b, sizeof b);
  gsec_wipe(&bb, sizeof bb);
  gsec_wipe(&e, sizeof e);
  gsec_wipe(&c, sizeof c);
  gsec_wipe(&d, sizeof d);
  gsec_wipe(&da, sizeof da);
  gsec_wipe(&cb, sizeof cb);
}

/* The ladder's result for the point u = 5, from the table. */
static void ladder_base(
    unsigned char out[56], const unsigned char scalar[56]) {
  unsigned char k[56];
  ge448 p;
  fe448 inverse;
  fe448 u;

  memcpy(k, scalar, sizeof k);
  k[0] &= 252u;
  k[55] |= 128u;
  curve448_scalarmult_base(&p, k);
  /* y / x is Y / X. The identity has X = 0, whose inverse is 0, so it gives
   * u = 0, as the ladder does. */
  fe448_inv(&inverse, &p.x);
  fe448_mul(&u, &p.y, &inverse);
  fe448_sqr(&u, &u);
  fe448_to_bytes(out, &u);
  gsec_wipe(k, sizeof k);
  gsec_wipe(&p, sizeof p);
  gsec_wipe(&inverse, sizeof inverse);
  gsec_wipe(&u, sizeof u);
}

GSEC_OUT_OF_LINE
static GSEC_Result public_body(const void * scalar, void * out) {
  unsigned char raw[56];

  if (scalar == NULL || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  ladder_base(raw, (const unsigned char *)scalar);
  memcpy(out, raw, sizeof raw);
  gsec_wipe(raw, sizeof raw);
  return GSEC_OK;
}

GSEC_OUT_OF_LINE
static GSEC_Result keygen_body(void * scalar, void * out) {
  unsigned char draw[56];
  GSEC_Result result;

  if (scalar == NULL || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  result = gsec_random_bytes(draw, sizeof draw, NULL);
  if (result == GSEC_OK) {
    result = public_body(draw, out);
  }
  if (result == GSEC_OK) {
    memcpy(scalar, draw, sizeof draw);
  } else {
    gsec_wipe(scalar, GSEC_X448_LEN);
    gsec_wipe(out, GSEC_X448_LEN);
  }
  gsec_wipe(draw, sizeof draw);
  return result;
}

GSEC_OUT_OF_LINE
static GSEC_Result shared_body(
    const void * scalar, const void * point, void * out) {
  static const unsigned char zero[56] = {0};
  unsigned char raw[56];
  GSEC_Result result = GSEC_OK;

  if (scalar == NULL || point == NULL || out == NULL) {
    return GSEC_ERR_INVALID;
  }
  ladder(raw, (const unsigned char *)scalar, (const unsigned char *)point);
  if (gsec_equal(raw, zero, sizeof raw) == GSEC_OK) {
    gsec_wipe(out, GSEC_X448_LEN);
    result = GSEC_ERR_INVALID;
  } else {
    memcpy(out, raw, sizeof raw);
  }
  gsec_wipe(raw, sizeof raw);
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result x448_public_body(
    const void * scalar, void * out) {
  GSEC_Result result = public_body(scalar, out);

  curve448_burn();
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result x448_keygen_body(
    void * scalar, void * out) {
  GSEC_Result result = keygen_body(scalar, out);

  curve448_burn();
  return result;
}

GSEC_OUT_OF_LINE static GSEC_Result x448_body(
    const void * scalar, const void * point, void * out) {
  GSEC_Result result = shared_body(scalar, point, out);

  curve448_burn();
  return result;
}

GSEC_ON_PRIVATE_STACK(x448_public_body, const void *, scalar, void *, out)
GSEC_ON_PRIVATE_STACK(x448_keygen_body, void *, scalar, void *, out)
GSEC_ON_PRIVATE_STACK(
    x448_body, const void *, scalar, const void *, point, void *, out)

GSEC_Result gsec_x448_public(const void * scalar, void * out) {
  return registers_clear_then(x448_public_body_private(scalar, out));
}

GSEC_Result gsec_x448_keygen(void * scalar, void * out) {
  return registers_clear_then(x448_keygen_body_private(scalar, out));
}

GSEC_Result gsec_x448(const void * scalar, const void * point, void * out) {
  return registers_clear_then(x448_body_private(scalar, point, out));
}
