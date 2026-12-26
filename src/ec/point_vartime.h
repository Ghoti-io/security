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
 * u1 G + u2 Q for signature verification, in variable time. Every input is
 * public: the key, the digest and the signature. Nothing here may be given a
 * secret, and check-secret holds the callers to ECDSA verification.
 *
 * The two scalars are written in non-adjacent form, of width 8 for G, whose
 * odd multiples up to 127 are in EC_UPPER(ODD), and width 5 for Q, and one run
 * of doublings serves both (Straus's method). Points are in Jacobian
 * coordinates: (X, Y, Z) is (X / Z^2, Y / Z^3), and Z = 0 is the identity.
 * The doubling is dbl-2001-b and the additions are add-1998-cmo-2, from
 * Bernstein and Lange's Explicit-Formulas Database. Those additions do not
 * cover the identity, a point added to itself, or a point added to its
 * negative, so each is asked about first. A signature can be made to reach
 * any of them.
 *
 * p256_vartime.c, p384_vartime.c and p521_vartime.c include this once each, with the macros
 * of point.h and ORDER_BYTES, the group order big-endian.
 */

#ifndef GHOTI_IO_GSEC_EC_POINT_VARTIME_H
#define GHOTI_IO_GSEC_EC_POINT_VARTIME_H

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/secret.h>

#include <string.h>

#define EC_LIMBS ((EC_BYTES + 7u) / 8u)
#define EC_NAF_LEN (8u * EC_BYTES + 1u)

/* The limbs of a field element are zero only for zero. */
static int is_zero(const EC_FE * a) {
  uint64_t any = 0;
  unsigned i;

  for (i = 0; i < EC_LIMBS; i++) {
    any |= a->v[i];
  }
  return any == 0;
}

static void negate(EC_FE * o, const EC_FE * a) {
  EC_FE zero;

  EF(set_u32)(&zero, 0);
  EF(sub)(o, &zero, a);
}

/* o may be p. The identity stays the identity: Z3 is 0 when Z is. */
static void jacobian_double(EC_POINT * o, const EC_POINT * p) {
  EC_FE delta;
  EC_FE gamma;
  EC_FE beta;
  EC_FE alpha;
  EC_FE t;
  EC_FE x3;
  EC_FE z3;

  EF(sqr)(&delta, &p->z);
  EF(sqr)(&gamma, &p->y);
  EF(mul)(&beta, &p->x, &gamma);
  EF(sub)(&t, &p->x, &delta);
  EF(add)(&alpha, &p->x, &delta);
  EF(mul)(&alpha, &alpha, &t);
  EF(add)(&t, &alpha, &alpha);
  EF(add)(&alpha, &alpha, &t);
  EF(add)(&z3, &p->y, &p->z);
  EF(sqr)(&z3, &z3);
  EF(sub)(&z3, &z3, &gamma);
  EF(sub)(&z3, &z3, &delta);
  EF(add)(&beta, &beta, &beta);
  EF(add)(&beta, &beta, &beta);
  EF(sqr)(&x3, &alpha);
  EF(sub)(&x3, &x3, &beta);
  EF(sub)(&x3, &x3, &beta);
  EF(sub)(&t, &beta, &x3);
  EF(mul)(&t, &alpha, &t);
  EF(sqr)(&gamma, &gamma);
  EF(add)(&gamma, &gamma, &gamma);
  EF(add)(&gamma, &gamma, &gamma);
  EF(add)(&gamma, &gamma, &gamma);
  EF(sub)(&o->y, &t, &gamma);
  o->x = x3;
  o->z = z3;
}

/* p + (x2, y2, z2), where z2 is NULL for an affine point. o may be p. */
static void jacobian_add(EC_POINT * o, const EC_POINT * p, const EC_FE * x2,
    const EC_FE * y2, const EC_FE * z2) {
  EC_FE z1z1;
  EC_FE z2z2;
  EC_FE u1;
  EC_FE u2;
  EC_FE s1;
  EC_FE s2;
  EC_FE h;
  EC_FE r;
  EC_FE hh;
  EC_FE hhh;
  EC_FE v;
  EC_FE x3;
  EC_FE y3;
  EC_FE z3;

  if (z2 != NULL && is_zero(z2)) {
    *o = *p;
    return;
  }
  if (is_zero(&p->z)) {
    o->x = *x2;
    o->y = *y2;
    if (z2 != NULL) {
      o->z = *z2;
    } else {
      EF(set_u32)(&o->z, 1);
    }
    return;
  }
  EF(sqr)(&z1z1, &p->z);
  EF(mul)(&u2, x2, &z1z1);
  EF(mul)(&s2, y2, &p->z);
  EF(mul)(&s2, &s2, &z1z1);
  if (z2 != NULL) {
    EF(sqr)(&z2z2, z2);
    EF(mul)(&u1, &p->x, &z2z2);
    EF(mul)(&s1, &p->y, z2);
    EF(mul)(&s1, &s1, &z2z2);
  } else {
    u1 = p->x;
    s1 = p->y;
  }
  EF(sub)(&h, &u2, &u1);
  EF(sub)(&r, &s2, &s1);
  if (is_zero(&h)) {
    /* The same x: the same point, or its negative. */
    if (is_zero(&r)) {
      jacobian_double(o, p);
    } else {
      EF(set_u32)(&o->x, 1);
      EF(set_u32)(&o->y, 1);
      EF(set_u32)(&o->z, 0);
    }
    return;
  }
  EF(mul)(&z3, &p->z, &h);
  if (z2 != NULL) {
    EF(mul)(&z3, &z3, z2);
  }
  EF(sqr)(&hh, &h);
  EF(mul)(&hhh, &h, &hh);
  EF(mul)(&v, &u1, &hh);
  EF(sqr)(&x3, &r);
  EF(sub)(&x3, &x3, &hhh);
  EF(sub)(&x3, &x3, &v);
  EF(sub)(&x3, &x3, &v);
  EF(sub)(&y3, &v, &x3);
  EF(mul)(&y3, &r, &y3);
  EF(mul)(&hhh, &s1, &hhh);
  EF(sub)(&o->y, &y3, &hhh);
  o->x = x3;
  o->z = z3;
}

/* The non-adjacent form of a big-endian scalar: digits that are 0 or odd and
 * below 2^(width - 1) either side of it, with width - 1 zeros after each that
 * is not 0. Returns how many digits there are. */
static unsigned naf(signed char out[EC_NAF_LEN],
    const unsigned char scalar[EC_BYTES], unsigned width) {
  uint64_t k[EC_LIMBS + 1u] = {0};
  unsigned len = 0;
  unsigned i;

  for (i = 0; i < EC_BYTES; i++) {
    k[i / 8u] |= (uint64_t)scalar[EC_BYTES - 1u - i] << (8u * (i % 8u));
  }
  for (;;) {
    uint64_t any = 0;
    int digit = 0;

    for (i = 0; i <= EC_LIMBS; i++) {
      any |= k[i];
    }
    if (any == 0) {
      return len;
    }
    if ((k[0] & 1u) != 0) {
      digit = (int)(k[0] & ((1u << width) - 1u));
      if (digit >= (1 << (width - 1u))) {
        digit -= 1 << width;
        /* k - digit is k + |digit|, which may carry to the top. */
        uint64_t add = (uint64_t)-digit;

        for (i = 0; i <= EC_LIMBS && add != 0; i++) {
          uint64_t total = k[i] + add;

          add = total < add ? 1u : 0u;
          k[i] = total;
        }
      } else {
        k[0] -= (uint64_t)digit;
      }
    }
    out[len++] = (signed char)digit;
    for (i = 0; i < EC_LIMBS; i++) {
      k[i] = (k[i] >> 1) | (k[i + 1u] << 63);
    }
    k[EC_LIMBS] >>= 1;
  }
}

/* Whether the x coordinate of p, which is X / Z^2, is value. */
static int has_x(const EC_POINT * p, const unsigned char value[EC_BYTES],
    const EC_FE * zz) {
  EC_FE x;

  if (!EF(from_bytes)(&x, value)) {
    return 0;
  }
  EF(mul)(&x, &x, zz);
  EF(sub)(&x, &x, &p->x);
  return is_zero(&x);
}

int EC(verify_vartime)(const unsigned char u1[EC_BYTES],
    const unsigned char u2[EC_BYTES], const EC_POINT * q,
    const unsigned char r[EC_BYTES]) {
  signed char d1[EC_NAF_LEN];
  signed char d2[EC_NAF_LEN];
  EC_POINT table[8];
  EC_POINT twice;
  EC_POINT sum;
  EC_FE y;
  EC_FE zz;
  unsigned char shifted[EC_BYTES];
  unsigned n1;
  unsigned n2;
  unsigned i;
  unsigned carry;

  n1 = naf(d1, u1, 8);
  n2 = naf(d2, u2, 5);
  /* Q, 3Q, ... 15Q. */
  table[0] = *q;
  jacobian_double(&twice, q);
  for (i = 1; i < 8; i++) {
    jacobian_add(&table[i], &table[i - 1u], &twice.x, &twice.y, &twice.z);
  }
  EF(set_u32)(&sum.x, 1);
  EF(set_u32)(&sum.y, 1);
  EF(set_u32)(&sum.z, 0);
  for (i = n1 > n2 ? n1 : n2; i-- > 0;) {
    jacobian_double(&sum, &sum);
    if (i < n1 && d1[i] != 0) {
      const EC_AFFINE * g = &EC_UPPER(ODD)[(d1[i] < 0 ? -d1[i] : d1[i]) / 2];

      y = g->y;
      if (d1[i] < 0) {
        negate(&y, &y);
      }
      jacobian_add(&sum, &sum, &g->x, &y, NULL);
    }
    if (i < n2 && d2[i] != 0) {
      const EC_POINT * t = &table[(d2[i] < 0 ? -d2[i] : d2[i]) / 2];

      y = t->y;
      if (d2[i] < 0) {
        negate(&y, &y);
      }
      jacobian_add(&sum, &sum, &t->x, &y, &t->z);
    }
  }
  if (is_zero(&sum.z)) {
    return 0;
  }
  /* r is x reduced modulo the order, so x is r, or r + n where that is still
   * below the prime. Comparing r Z^2 with X spares an inversion. */
  EF(sqr)(&zz, &sum.z);
  if (has_x(&sum, r, &zz)) {
    return 1;
  }
  carry = 0;
  for (i = EC_BYTES; i-- > 0;) {
    unsigned s = (unsigned)r[i] + ORDER_BYTES[i] + carry;

    shifted[i] = (unsigned char)s;
    carry = s >> 8;
  }
  return carry == 0 && has_x(&sum, shifted, &zz);
}

#endif /* GHOTI_IO_GSEC_EC_POINT_VARTIME_H */
