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
 * scalar B on edwards448. The scalar is read in signed windows of five bits,
 * as src/ec/point.h reads one (Booth's recoding), each a digit from -16 to
 * 16. Each window has a table in ED448_COMB, every entry of it is read for
 * every digit, and the sign is applied under a mask, so there is no
 * doubling. The addition of RFC 8032 section 5.2.4 is complete, so a digit of
 * 0 adds the identity and nothing is selected afterwards.
 */

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/secret.h>

#include "../core/mask.h"
#include "fe448.h"

#include <string.h>

#define WINDOW 5u
/* One more bit than the scalar, for the carry of the recoding. */
#define WINDOWS ((448u + WINDOW) / WINDOW)

static const fe448 D = {CURVE448_D_LIMBS};

/* o = p + q. o may be p. */
static void add_affine(ge448 * o, const ge448 * p, const ge448_affine * q) {
  fe448 b, c, d, e, f, g, h, t;

  fe448_sqr(&b, &p->z);
  fe448_mul(&c, &p->x, &q->x);
  fe448_mul(&d, &p->y, &q->y);
  fe448_mul(&e, &c, &d);
  fe448_mul(&e, &e, &D);
  fe448_sub(&f, &b, &e);
  fe448_add(&g, &b, &e);
  fe448_add(&h, &p->x, &p->y);
  fe448_add(&t, &q->x, &q->y);
  fe448_mul(&h, &h, &t);
  fe448_sub(&h, &h, &c);
  fe448_sub(&h, &h, &d);
  fe448_mul(&t, &p->z, &f);
  fe448_mul(&o->x, &t, &h);
  fe448_sub(&h, &d, &c);
  fe448_mul(&t, &p->z, &g);
  fe448_mul(&o->y, &t, &h);
  fe448_mul(&o->z, &f, &g);
  gsec_wipe(&b, sizeof b);
  gsec_wipe(&c, sizeof c);
  gsec_wipe(&d, sizeof d);
  gsec_wipe(&e, sizeof e);
  gsec_wipe(&f, sizeof f);
  gsec_wipe(&g, sizeof g);
  gsec_wipe(&h, sizeof h);
  gsec_wipe(&t, sizeof t);
}

/* The signed digit of window i: its magnitude, and in *negative its sign.
 * i is public. */
static uint32_t window_digit(
    const unsigned char scalar[56], unsigned i, uint32_t * negative) {
  uint32_t w = 0;
  uint32_t sign;
  uint32_t mask;
  int j;

  for (j = (int)WINDOW; j >= 0; j--) {
    int at = (int)(i * WINDOW) + j - 1;
    uint32_t bit = 0;

    if (at >= 0 && at < 448) {
      bit = (uint32_t)(scalar[at / 8] >> (at % 8)) & 1u;
    }
    w = (w << 1) | bit;
  }
  sign = w >> WINDOW;
  mask = gsec_mask32(sign);
  w = (w & ~mask) | (((2u << WINDOW) - 1u - w) & mask);
  *negative = sign;
  return (w + 1u) >> 1;
}

void curve448_scalarmult_base(ge448 * out, const unsigned char scalar[56]) {
  static const fe448 zero;
  ge448 r;
  ge448_affine t;
  fe448 minus;
  unsigned i;
  unsigned j;

  memset(&r, 0, sizeof r);
  fe448_one(&r.y);
  fe448_one(&r.z);
  for (i = 0; i < WINDOWS; i++) {
    uint32_t negative;
    uint32_t digit = window_digit(scalar, i, &negative);

    /* The identity, which a digit of 0 leaves. */
    t.x = zero;
    fe448_one(&t.y);
    for (j = 0; j < 16; j++) {
      uint32_t x = digit ^ (j + 1u);
      uint64_t hit = ((x | (0u - x)) >> 31) ^ 1u;

      gsec_limbs_cmov(t.x.v, ED448_COMB[i][j].x.v, hit, CURVE448_N);
      gsec_limbs_cmov(t.y.v, ED448_COMB[i][j].y.v, hit, CURVE448_N);
    }
    fe448_sub(&minus, &zero, &t.x);
    gsec_limbs_cmov(t.x.v, minus.v, negative, CURVE448_N);
    add_affine(&r, &r, &t);
  }
  *out = r;
  gsec_wipe(&r, sizeof r);
  gsec_wipe(&t, sizeof t);
  gsec_wipe(&minus, sizeof minus);
}
