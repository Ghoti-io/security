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
 * The point arithmetic of each Brainpool curve, instantiated as bp_curve.h
 * does it, in the namespaces bp256, bp384 and bp512, for the tests that
 * compute what the library computes.
 */

#ifndef GHOTI_IO_GSEC_TESTS_BP_POINTS_H
#define GHOTI_IO_GSEC_TESTS_BP_POINTS_H

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/secret.h>

#include <cstring>

#include "../src/core/mask.h"
#include "../src/ec/mont.h"
extern "C" {
#include "../src/brainpool/bp_table.h"
}

/* Each curve's point arithmetic, instantiated as bp_curve.h does it. */
#define GSEC_BP_FIELD                                                          \
  typedef struct { fe x; fe y; fe z; } point;                                  \
  static void fe_add(fe * o, const fe * a, const fe * b) {                     \
    gsec_mont_add(o->v, a->v, b->v, &BP_P, BP_N);                              \
  }                                                                            \
  static void fe_sub(fe * o, const fe * a, const fe * b) {                     \
    gsec_mont_sub(o->v, a->v, b->v, &BP_P, BP_N);                              \
  }                                                                            \
  static void fe_mul(fe * o, const fe * a, const fe * b) {                     \
    gsec_mont_mul(o->v, a->v, b->v, &BP_P, BP_N);                              \
  }                                                                            \
  static void fe_sqr(fe * o, const fe * a) {                                   \
    gsec_mont_sqr(o->v, a->v, &BP_P, BP_N);                                    \
  }                                                                            \
  static void fe_cmov(fe * o, const fe * a, int bit) {                         \
    gsec_limbs_cmov(o->v, a->v, (uint64_t)bit, BP_N);                          \
  }                                                                            \
  static void fe_set_u32(fe * o, uint32_t x) {                                 \
    uint64_t v[BP_N] = {x};                                                    \
    gsec_mont_to(o->v, v, &BP_P, BP_N);                                        \
  }                                                                            \
  static void fe_inv(fe * o, const fe * z) {                                   \
    uint64_t e[BP_N];                                                          \
    std::memcpy(e, BP_P.m, sizeof e);                                          \
    e[0] -= 2;                                                                 \
    gsec_mont_pow(o->v, z->v, e, &BP_P, BP_N);                                 \
  }                                                                            \
  static int fe_from_bytes(fe * o, const unsigned char * s) {                  \
    uint64_t v[BP_N];                                                          \
    gsec_limbs_load(v, s, BP_N);                                               \
    gsec_mont_to(o->v, v, &BP_P, BP_N);                                        \
    return (int)gsec_limbs_below(v, BP_P.m, BP_N);                             \
  }                                                                            \
  static void fe_to_bytes(unsigned char * out, const fe * a) {                 \
    uint64_t v[BP_N];                                                          \
    gsec_mont_from(v, a->v, &BP_P, BP_N);                                      \
    gsec_limbs_store(out, v, BP_N);                                            \
  }                                                                            \
  static const fe curve_b = {BP_B_LIMBS};                                      \
  static const fe z2 = {BP_Z2_LIMBS};                                          \
  static const fe z3 = {BP_Z3_LIMBS};

/* The instantiations use only part of point.h. */
#pragma GCC diagnostic ignored "-Wunused-function"

#define EC(name) name
#define EF(name) fe_ ## name
#define EC_UPPER(name) BP_ ## name
#define EC_FE fe
#define EC_POINT point
#define EC_AFFINE affine
#define EC_BYTES (8u * BP_N)
#define EC_BITS (64u * BP_N)
#define EC_B curve_b
#define EC_WINDOW 5u
#define EC_TABLE 16u
#define EC_LINKAGE static

namespace bp256 {
#include "../src/brainpool/bp256_params.h"
#define BP_N 4u
#define BP_COMB BP256_COMB
using fe = ::bp256_fe;
using affine = ::bp256_affine;
GSEC_BP_FIELD
#include "../src/ec/point.h"
#undef BP_COMB
#undef BP_N
}  // namespace bp256

#undef GHOTI_IO_GSEC_EC_POINT_H
#undef BP_B_LIMBS
#undef BP_Z2_LIMBS
#undef BP_Z3_LIMBS
#undef BP_ZI2_LIMBS
#undef BP_ZI3_LIMBS

namespace bp384 {
#include "../src/brainpool/bp384_params.h"
#define BP_N 6u
#define BP_COMB BP384_COMB
using fe = ::bp384_fe;
using affine = ::bp384_affine;
GSEC_BP_FIELD
#include "../src/ec/point.h"
#undef BP_COMB
#undef BP_N
}  // namespace bp384

#undef GHOTI_IO_GSEC_EC_POINT_H
#undef BP_B_LIMBS
#undef BP_Z2_LIMBS
#undef BP_Z3_LIMBS
#undef BP_ZI2_LIMBS
#undef BP_ZI3_LIMBS

namespace bp512 {
#include "../src/brainpool/bp512_params.h"
#define BP_N 8u
#define BP_COMB BP512_COMB
using fe = ::bp512_fe;
using affine = ::bp512_affine;
GSEC_BP_FIELD
#include "../src/ec/point.h"
#undef BP_COMB
#undef BP_N
}  // namespace bp512

#endif /* GHOTI_IO_GSEC_TESTS_BP_POINTS_H */
