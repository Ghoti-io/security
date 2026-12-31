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
 * Points of a short Weierstrass curve of prime order with a = -3, and the
 * multiplications by a secret scalar. p256_point.c, p384_point.c and
 * p521_point.c include this once each, after saying which curve it is:
 *
 *   EC(name)      the curve's name in a function: p256_ ## name
 *   EF(name)      the field's: fe_p256_ ## name
 *   EC_UPPER(n)   P256_ ## n
 *   EC_FE, EC_POINT, EC_AFFINE   the types
 *   EC_BYTES      the length of a coordinate and of a scalar
 *   EC_BITS       the length of the order in bits; a scalar is below 2^EC_BITS
 *
 * The formulas are the complete ones of Renes, Costello and Batina
 * ("Complete addition formulas for prime order elliptic curves", EUROCRYPT
 * 2016): algorithm 4 adds, algorithm 5 adds an affine point, and algorithm 6
 * doubles. In a group of prime order they have no exception: the identity,
 * a point added to itself and a point added to its negative all go through
 * the same steps, so there is nothing for a secret to select.
 *
 * A scalar is read in signed windows of five bits (Booth's recoding), each a
 * digit from -16 to 16. A table holds the positive multiples, every entry of
 * it is read for every digit, and the sign is applied under a mask. The
 * multiplication of an arbitrary point builds its table and doubles five
 * times between digits. The multiplication of G has a table for each window
 * in EC_UPPER(COMB), and no doubling.
 */

#ifndef GHOTI_IO_GSEC_EC_POINT_H
#define GHOTI_IO_GSEC_EC_POINT_H

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/secret.h>

#include "../core/mask.h"

#include <string.h>

/* Brainpool's curves have no table of multiples of G: a file that defines
 * EC_GENERATOR, the generator as a point, multiplies it as any other point.
 * EC_LINKAGE is empty unless a file wants its copies to be static. */
#ifndef EC_LINKAGE
#define EC_LINKAGE
#endif

/* (bits + window) / window, so that the recoding's last carry has a window. */
#define EC_WINDOWS ((EC_BITS + EC_WINDOW) / EC_WINDOW)

static void point_set_identity(EC_POINT * p) {
  EF(set_u32)(&p->x, 0);
  EF(set_u32)(&p->y, 1);
  EF(set_u32)(&p->z, 0);
}

static void point_cmov(EC_POINT * o, const EC_POINT * a, int bit) {
  EF(cmov)(&o->x, &a->x, bit);
  EF(cmov)(&o->y, &a->y, bit);
  EF(cmov)(&o->z, &a->z, bit);
}

/* Algorithm 4. o may be p or q. */
static void point_add(EC_POINT * o, const EC_POINT * p, const EC_POINT * q) {
  EC_FE t0;
  EC_FE t1;
  EC_FE t2;
  EC_FE t3;
  EC_FE t4;
  EC_FE x3;
  EC_FE y3;
  EC_FE z3;

  EF(mul)(&t0, &p->x, &q->x);
  EF(mul)(&t1, &p->y, &q->y);
  EF(mul)(&t2, &p->z, &q->z);
  EF(add)(&t3, &p->x, &p->y);
  EF(add)(&t4, &q->x, &q->y);
  EF(mul)(&t3, &t3, &t4);
  EF(add)(&t4, &t0, &t1);
  EF(sub)(&t3, &t3, &t4);
  EF(add)(&t4, &p->y, &p->z);
  EF(add)(&x3, &q->y, &q->z);
  EF(mul)(&t4, &t4, &x3);
  EF(add)(&x3, &t1, &t2);
  EF(sub)(&t4, &t4, &x3);
  EF(add)(&x3, &p->x, &p->z);
  EF(add)(&y3, &q->x, &q->z);
  EF(mul)(&x3, &x3, &y3);
  EF(add)(&y3, &t0, &t2);
  EF(sub)(&y3, &x3, &y3);
  EF(mul)(&z3, &EC_B, &t2);
  EF(sub)(&x3, &y3, &z3);
  EF(add)(&z3, &x3, &x3);
  EF(add)(&x3, &x3, &z3);
  EF(sub)(&z3, &t1, &x3);
  EF(add)(&x3, &t1, &x3);
  EF(mul)(&y3, &EC_B, &y3);
  EF(add)(&t1, &t2, &t2);
  EF(add)(&t2, &t1, &t2);
  EF(sub)(&y3, &y3, &t2);
  EF(sub)(&y3, &y3, &t0);
  EF(add)(&t1, &y3, &y3);
  EF(add)(&y3, &t1, &y3);
  EF(add)(&t1, &t0, &t0);
  EF(add)(&t0, &t1, &t0);
  EF(sub)(&t0, &t0, &t2);
  EF(mul)(&t1, &t4, &y3);
  EF(mul)(&t2, &t0, &y3);
  EF(mul)(&y3, &x3, &z3);
  EF(add)(&y3, &y3, &t2);
  EF(mul)(&x3, &t3, &x3);
  EF(sub)(&x3, &x3, &t1);
  EF(mul)(&z3, &t4, &z3);
  EF(mul)(&t1, &t3, &t0);
  EF(add)(&z3, &z3, &t1);
  o->x = x3;
  o->y = y3;
  o->z = z3;
  gsec_wipe(&t0, sizeof t0);
  gsec_wipe(&t1, sizeof t1);
  gsec_wipe(&t2, sizeof t2);
  gsec_wipe(&t3, sizeof t3);
  gsec_wipe(&t4, sizeof t4);
  gsec_wipe(&x3, sizeof x3);
  gsec_wipe(&y3, sizeof y3);
  gsec_wipe(&z3, sizeof z3);
}

#ifndef EC_GENERATOR
/* Algorithm 5: q is affine, and so is not the identity. o may be p. */
static void point_add_affine(EC_POINT * o, const EC_POINT * p,
    const EC_AFFINE * q) {
  EC_FE t0;
  EC_FE t1;
  EC_FE t2;
  EC_FE t3;
  EC_FE t4;
  EC_FE x3;
  EC_FE y3;
  EC_FE z3;

  EF(mul)(&t0, &p->x, &q->x);
  EF(mul)(&t1, &p->y, &q->y);
  EF(add)(&t3, &q->x, &q->y);
  EF(add)(&t4, &p->x, &p->y);
  EF(mul)(&t3, &t3, &t4);
  EF(add)(&t4, &t0, &t1);
  EF(sub)(&t3, &t3, &t4);
  EF(mul)(&t4, &q->y, &p->z);
  EF(add)(&t4, &t4, &p->y);
  EF(mul)(&y3, &q->x, &p->z);
  EF(add)(&y3, &y3, &p->x);
  EF(mul)(&z3, &EC_B, &p->z);
  EF(sub)(&x3, &y3, &z3);
  EF(add)(&z3, &x3, &x3);
  EF(add)(&x3, &x3, &z3);
  EF(sub)(&z3, &t1, &x3);
  EF(add)(&x3, &t1, &x3);
  EF(mul)(&y3, &EC_B, &y3);
  EF(add)(&t1, &p->z, &p->z);
  EF(add)(&t2, &t1, &p->z);
  EF(sub)(&y3, &y3, &t2);
  EF(sub)(&y3, &y3, &t0);
  EF(add)(&t1, &y3, &y3);
  EF(add)(&y3, &t1, &y3);
  EF(add)(&t1, &t0, &t0);
  EF(add)(&t0, &t1, &t0);
  EF(sub)(&t0, &t0, &t2);
  EF(mul)(&t1, &t4, &y3);
  EF(mul)(&t2, &t0, &y3);
  EF(mul)(&y3, &x3, &z3);
  EF(add)(&y3, &y3, &t2);
  EF(mul)(&x3, &t3, &x3);
  EF(sub)(&x3, &x3, &t1);
  EF(mul)(&z3, &t4, &z3);
  EF(mul)(&t1, &t3, &t0);
  EF(add)(&z3, &z3, &t1);
  o->x = x3;
  o->y = y3;
  o->z = z3;
  gsec_wipe(&t0, sizeof t0);
  gsec_wipe(&t1, sizeof t1);
  gsec_wipe(&t2, sizeof t2);
  gsec_wipe(&t3, sizeof t3);
  gsec_wipe(&t4, sizeof t4);
  gsec_wipe(&x3, sizeof x3);
  gsec_wipe(&y3, sizeof y3);
  gsec_wipe(&z3, sizeof z3);
}

#endif /* EC_GENERATOR */

/* Algorithm 6. o may be p. */
static void point_double(EC_POINT * o, const EC_POINT * p) {
  EC_FE t0;
  EC_FE t1;
  EC_FE t2;
  EC_FE t3;
  EC_FE x3;
  EC_FE y3;
  EC_FE z3;

  EF(sqr)(&t0, &p->x);
  EF(sqr)(&t1, &p->y);
  EF(sqr)(&t2, &p->z);
  EF(mul)(&t3, &p->x, &p->y);
  EF(add)(&t3, &t3, &t3);
  EF(mul)(&z3, &p->x, &p->z);
  EF(add)(&z3, &z3, &z3);
  EF(mul)(&y3, &EC_B, &t2);
  EF(sub)(&y3, &y3, &z3);
  EF(add)(&x3, &y3, &y3);
  EF(add)(&y3, &x3, &y3);
  EF(sub)(&x3, &t1, &y3);
  EF(add)(&y3, &t1, &y3);
  EF(mul)(&y3, &x3, &y3);
  EF(mul)(&x3, &x3, &t3);
  EF(add)(&t3, &t2, &t2);
  EF(add)(&t2, &t2, &t3);
  EF(mul)(&z3, &EC_B, &z3);
  EF(sub)(&z3, &z3, &t2);
  EF(sub)(&z3, &z3, &t0);
  EF(add)(&t3, &z3, &z3);
  EF(add)(&z3, &z3, &t3);
  EF(add)(&t3, &t0, &t0);
  EF(add)(&t0, &t3, &t0);
  EF(sub)(&t0, &t0, &t2);
  EF(mul)(&t0, &t0, &z3);
  EF(add)(&y3, &y3, &t0);
  EF(mul)(&t0, &p->y, &p->z);
  EF(add)(&t0, &t0, &t0);
  EF(mul)(&z3, &t0, &z3);
  EF(sub)(&x3, &x3, &z3);
  EF(mul)(&z3, &t0, &t1);
  EF(add)(&z3, &z3, &z3);
  EF(add)(&z3, &z3, &z3);
  o->x = x3;
  o->y = y3;
  o->z = z3;
  gsec_wipe(&t0, sizeof t0);
  gsec_wipe(&t1, sizeof t1);
  gsec_wipe(&t2, sizeof t2);
  gsec_wipe(&t3, sizeof t3);
  gsec_wipe(&x3, sizeof x3);
  gsec_wipe(&y3, sizeof y3);
  gsec_wipe(&z3, sizeof z3);
}

/* Bit j of a big-endian scalar, and 0 outside it. j is public. */
static uint32_t scalar_bit(const unsigned char scalar[EC_BYTES], int j) {
  if (j < 0 || j >= (int)(8u * EC_BYTES)) {
    return 0;
  }
  return (uint32_t)(scalar[EC_BYTES - 1u - (unsigned)j / 8u] >> (j % 8)) & 1u;
}

/* The signed digit of window i: its magnitude, and in *negative its sign.
 * The digit is the window's five bits as a two's complement number, plus the
 * bit below, which is the carry of the window below. */
static uint32_t window_digit(const unsigned char scalar[EC_BYTES], unsigned i,
    uint32_t * negative) {
  uint32_t w = 0;
  uint32_t sign;
  uint32_t mask;
  int j;

  for (j = (int)EC_WINDOW; j >= 0; j--) {
    w = (w << 1) | scalar_bit(scalar, (int)(i * EC_WINDOW) + j - 1);
  }
  sign = w >> EC_WINDOW;
  mask = gsec_mask32(sign);
  w = (w & ~mask) | (((2u << EC_WINDOW) - 1u - w) & mask);
  *negative = sign;
  return (w + 1u) >> 1;
}

/* 1 when a and b are the same small number. */
static uint32_t same(uint32_t a, uint32_t b) {
  uint32_t x = a ^ b;

  return ((x | (0u - x)) >> 31) ^ 1u;
}

/* y or -y, by negative. */
static void negate_if(EC_FE * y, uint32_t negative) {
  EC_FE minus;

  EF(set_u32)(&minus, 0);
  EF(sub)(&minus, &minus, y);
  EF(cmov)(y, &minus, (int)negative);
  gsec_wipe(&minus, sizeof minus);
}

EC_LINKAGE void EC(scalarmult_proj)(
    EC_POINT * out, const unsigned char scalar[EC_BYTES],
    const EC_POINT * base) {
  EC_POINT table[EC_TABLE];
  EC_POINT r;
  EC_POINT t;
  unsigned i;
  unsigned j;

  table[0] = *base;
  point_double(&table[1], base);
  for (j = 2; j < EC_TABLE; j++) {
    point_add(&table[j], &table[j - 1u], base);
  }
  point_set_identity(&r);
  for (i = EC_WINDOWS; i-- > 0;) {
    uint32_t negative;
    uint32_t digit = window_digit(scalar, i, &negative);

    for (j = 0; j < EC_WINDOW; j++) {
      point_double(&r, &r);
    }
    point_set_identity(&t);
    for (j = 0; j < EC_TABLE; j++) {
      point_cmov(&t, &table[j], (int)same(digit, j + 1u));
    }
    negate_if(&t.y, negative);
    point_add(&r, &r, &t);
  }
  *out = r;
  gsec_wipe(table, sizeof table);
  gsec_wipe(&r, sizeof r);
  gsec_wipe(&t, sizeof t);
}

#ifdef EC_GENERATOR
EC_LINKAGE void EC(scalarmult_base_proj)(EC_POINT * out,
    const unsigned char scalar[EC_BYTES]) {
  EC(scalarmult_proj)(out, scalar, &EC_GENERATOR);
}
#else
EC_LINKAGE void EC(scalarmult_base_proj)(EC_POINT * out,
    const unsigned char scalar[EC_BYTES]) {
  EC_POINT r;
  EC_POINT sum;
  EC_AFFINE t;
  unsigned i;
  unsigned j;

  point_set_identity(&r);
  for (i = 0; i < EC_WINDOWS; i++) {
    uint32_t negative;
    uint32_t digit = window_digit(scalar, i, &negative);

    /* A digit of 0 leaves t as entry 1, and the sum is not kept. */
    t = EC_UPPER(COMB)[i][0];
    for (j = 1; j < EC_TABLE; j++) {
      int hit = (int)same(digit, j + 1u);

      EF(cmov)(&t.x, &EC_UPPER(COMB)[i][j].x, hit);
      EF(cmov)(&t.y, &EC_UPPER(COMB)[i][j].y, hit);
    }
    negate_if(&t.y, negative);
    point_add_affine(&sum, &r, &t);
    point_cmov(&r, &sum, (int)(same(digit, 0) ^ 1u));
  }
  *out = r;
  gsec_wipe(&r, sizeof r);
  gsec_wipe(&sum, sizeof sum);
  gsec_wipe(&t, sizeof t);
}
#endif /* EC_GENERATOR */

/* y^2 = x^3 - 3 x + b. Public. */
static int on_curve(const EC_FE * x, const EC_FE * y) {
  EC_FE y2;
  EC_FE x3;
  EC_FE rhs;
  unsigned char left[EC_BYTES];
  unsigned char right[EC_BYTES];

  EF(sqr)(&y2, y);
  EF(sqr)(&x3, x);
  EF(mul)(&x3, &x3, x);
  EF(sub)(&rhs, &x3, x);
  EF(sub)(&rhs, &rhs, x);
  EF(sub)(&rhs, &rhs, x);
  EF(add)(&rhs, &rhs, &EC_B);
  EF(to_bytes)(left, &y2);
  EF(to_bytes)(right, &rhs);
  return gsec_equal(left, right, EC_BYTES) == GSEC_OK;
}

EC_LINKAGE int EC(point_decode)(
    EC_POINT * p, const unsigned char xy[2 * EC_BYTES]) {
  if (!EF(from_bytes)(&p->x, xy) || !EF(from_bytes)(&p->y, xy + EC_BYTES)) {
    return 0;
  }
  if (!on_curve(&p->x, &p->y)) {
    return 0;
  }
  EF(set_u32)(&p->z, 1);
  return 1;
}

EC_LINKAGE int EC(point_affine)(
    EC_FE * x_out, EC_FE * y_out, const EC_POINT * p) {
  unsigned char zb[EC_BYTES];
  static const unsigned char zero[EC_BYTES] = {0};
  EC_FE inv;
  int infinity;

  EF(to_bytes)(zb, &p->z);
  infinity = gsec_equal(zb, zero, EC_BYTES) == GSEC_OK;
  EF(inv)(&inv, &p->z);
  EF(mul)(x_out, &p->x, &inv);
  EF(mul)(y_out, &p->y, &inv);
  gsec_wipe(&inv, sizeof inv);
  gsec_wipe(zb, sizeof zb);
  if (infinity) {
    gsec_wipe(x_out, sizeof *x_out);
    gsec_wipe(y_out, sizeof *y_out);
    return 0;
  }
  return 1;
}

EC_LINKAGE int EC(scalarmult)(EC_FE * x_out, EC_FE * y_out,
    const unsigned char scalar[EC_BYTES], const EC_POINT * base) {
  EC_POINT r;
  int ok;

  EC(scalarmult_proj)(&r, scalar, base);
  ok = EC(point_affine)(x_out, y_out, &r);
  gsec_wipe(&r, sizeof r);
  return ok;
}

EC_LINKAGE int EC(scalarmult_base)(EC_FE * x_out, EC_FE * y_out,
    const unsigned char scalar[EC_BYTES]) {
  EC_POINT r;
  int ok;

  EC(scalarmult_base_proj)(&r, scalar);
  ok = EC(point_affine)(x_out, y_out, &r);
  gsec_wipe(&r, sizeof r);
  return ok;
}

#endif /* GHOTI_IO_GSEC_EC_POINT_H */
