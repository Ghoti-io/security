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
 * The points of edwards448 and their arithmetic, for ed448.c and for the test
 * that looks for what a multiplication leaves on the stack, which has to
 * compute the same projective coordinates.
 */

#ifndef GHOTI_IO_GSEC_ED448_GE448_H
#define GHOTI_IO_GSEC_ED448_GE448_H

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/secret.h>

#include "fe448.h"

#include <string.h>

typedef struct {
  fe448 x;
  fe448 y;
  fe448 z;
} ge448;

static const fe448 ED_D = {CURVE448_D_LIMBS};
static const fe448 ED_BX = {CURVE448_BX_LIMBS};
static const fe448 ED_BY = {CURVE448_BY_LIMBS};

static void ge_identity(ge448 * p) {
  memset(&p->x, 0, sizeof p->x);
  fe448_one(&p->y);
  fe448_one(&p->z);
}

static void ge_base(ge448 * p) {
  p->x = ED_BX;
  p->y = ED_BY;
  fe448_one(&p->z);
}

/* o may be p or q. */
static void ge_add(ge448 * o, const ge448 * p, const ge448 * q) {
  fe448 a, b, c, d, e, f, g, h, t;

  fe448_mul(&a, &p->z, &q->z);
  fe448_sqr(&b, &a);
  fe448_mul(&c, &p->x, &q->x);
  fe448_mul(&d, &p->y, &q->y);
  fe448_mul(&e, &c, &d);
  fe448_mul(&e, &e, &ED_D);
  fe448_sub(&f, &b, &e);
  fe448_add(&g, &b, &e);
  fe448_add(&h, &p->x, &p->y);
  fe448_add(&t, &q->x, &q->y);
  fe448_mul(&h, &h, &t);
  fe448_sub(&h, &h, &c);
  fe448_sub(&h, &h, &d);
  fe448_mul(&t, &a, &f);
  fe448_mul(&o->x, &t, &h);
  fe448_sub(&h, &d, &c);
  fe448_mul(&t, &a, &g);
  fe448_mul(&o->y, &t, &h);
  fe448_mul(&o->z, &f, &g);
}

/* o may be p. */
static void ge_double(ge448 * o, const ge448 * p) {
  fe448 b, c, d, e, h, j;

  fe448_add(&b, &p->x, &p->y);
  fe448_sqr(&b, &b);
  fe448_sqr(&c, &p->x);
  fe448_sqr(&d, &p->y);
  fe448_add(&e, &c, &d);
  fe448_sqr(&h, &p->z);
  fe448_sub(&j, &e, &h);
  fe448_sub(&j, &j, &h);
  fe448_sub(&b, &b, &e);
  fe448_mul(&o->x, &b, &j);
  fe448_sub(&c, &c, &d);
  fe448_mul(&o->y, &e, &c);
  fe448_mul(&o->z, &e, &j);
}

static void ge_cmov(ge448 * o, const ge448 * p, uint64_t bit) {
  gsec_limbs_cmov(o->x.v, p->x.v, bit, CURVE448_N);
  gsec_limbs_cmov(o->y.v, p->y.v, bit, CURVE448_N);
  gsec_limbs_cmov(o->z.v, p->z.v, bit, CURVE448_N);
}

/* out = scalar p, for a scalar of 56 little-endian bytes. */
static void ge_scalarmult(
    ge448 * out, const unsigned char scalar[56], const ge448 * p) {
  ge448 table[16];
  ge448 pick;
  ge448 r;
  unsigned i;
  int w;

  ge_identity(&table[0]);
  for (i = 1; i < 16; i++) {
    ge_add(&table[i], &table[i - 1], p);
  }
  ge_identity(&r);
  for (w = 111; w >= 0; w--) {
    uint32_t digit = (uint32_t)(scalar[w / 2] >> (4 * (w % 2))) & 15u;

    for (i = 0; i < 4; i++) {
      ge_double(&r, &r);
    }
    pick = table[0];
    for (i = 1; i < 16; i++) {
      ge_cmov(&pick, &table[i], ((uint64_t)(i ^ digit) - 1u) >> 63);
    }
    ge_add(&r, &r, &pick);
  }
  *out = r;
  gsec_wipe(table, sizeof table);
  gsec_wipe(&pick, sizeof pick);
  gsec_wipe(&r, sizeof r);
}

#endif /* GHOTI_IO_GSEC_ED448_GE448_H */
