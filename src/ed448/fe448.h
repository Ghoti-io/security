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
 * The field of edwards448 and curve448, mod p = 2^448 - 2^224 - 1, as
 * src/ec/mont.h computes it, in seven limbs. An element is in Montgomery form.
 * Bytes are little-endian, as RFC 7748 and RFC 8032 write them.
 */

#ifndef GHOTI_IO_GSEC_ED448_FE448_H
#define GHOTI_IO_GSEC_ED448_FE448_H

#include <ghoti.io/security/macros.h>

#include "curve448_params.h"

#include <string.h>

typedef struct {
  uint64_t v[CURVE448_N];
} fe448;

/** n of up to 56 little-endian bytes as limbs. */
GSEC_INLINE void curve448_load(
    uint64_t v[CURVE448_N], const unsigned char * s, size_t n) {
  size_t i;

  memset(v, 0, CURVE448_N * sizeof v[0]);
  for (i = 0; i < n; i++) {
    v[i / 8] |= (uint64_t)s[i] << (8 * (i % 8));
  }
}

/** The limbs as 56 little-endian bytes. */
GSEC_INLINE void curve448_store(
    unsigned char s[56], const uint64_t v[CURVE448_N]) {
  size_t i;

  for (i = 0; i < 56; i++) {
    s[i] = (unsigned char)(v[i / 8] >> (8 * (i % 8)));
  }
}

/* A value of 448 bits, reduced or not, comes out reduced. */
GSEC_INLINE void fe448_from_bytes(fe448 * o, const unsigned char s[56]) {
  uint64_t v[CURVE448_N];

  curve448_load(v, s, 56);
  gsec_mont_to(o->v, v, &CURVE448_P, CURVE448_N);
  gsec_wipe(v, sizeof v);
}

GSEC_INLINE void fe448_to_bytes(unsigned char s[56], const fe448 * a) {
  uint64_t v[CURVE448_N];

  gsec_mont_from(v, a->v, &CURVE448_P, CURVE448_N);
  curve448_store(s, v);
  gsec_wipe(v, sizeof v);
}

GSEC_INLINE void fe448_add(fe448 * o, const fe448 * a, const fe448 * b) {
  gsec_mont_add(o->v, a->v, b->v, &CURVE448_P, CURVE448_N);
}

GSEC_INLINE void fe448_sub(fe448 * o, const fe448 * a, const fe448 * b) {
  gsec_mont_sub(o->v, a->v, b->v, &CURVE448_P, CURVE448_N);
}

static void fe448_mul(fe448 * o, const fe448 * a, const fe448 * b) {
  gsec_mont_mul(o->v, a->v, b->v, &CURVE448_P, CURVE448_N);
}

static void fe448_sqr(fe448 * o, const fe448 * a) {
  gsec_mont_sqr(o->v, a->v, &CURVE448_P, CURVE448_N);
}

GSEC_INLINE void fe448_one(fe448 * o) {
  memcpy(o->v, CURVE448_P.one, sizeof o->v);
}

/* z^(p - 2), so 0 gives 0. */
static void fe448_inv(fe448 * o, const fe448 * z) {
  uint64_t e[CURVE448_N];

  memcpy(e, CURVE448_P.m, sizeof e);
  e[0] -= 2;
  gsec_mont_pow(o->v, z->v, e, &CURVE448_P, CURVE448_N);
}

#endif /* GHOTI_IO_GSEC_ED448_FE448_H */
