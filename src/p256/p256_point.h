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
 * P-256 points in projective coordinates, (X, Y, Z) for (X / Z, Y / Z), with
 * (0, 1, 0) the identity. A secret scalar is safe to give to every function
 * here; src/ec/point.h says why.
 */

#ifndef GHOTI_IO_GSEC_P256_POINT_H
#define GHOTI_IO_GSEC_P256_POINT_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include "fe_p256.h"

typedef struct {
  fe_p256 x;
  fe_p256 y;
  fe_p256 z;
} p256_point;

/** A point that is not the identity, as (x, y). */
typedef struct {
  fe_p256 x;
  fe_p256 y;
} p256_affine;

/** (j + 1) 2^(5 i) G. */
extern const p256_affine P256_COMB[52][16];

/** 0 unless the bytes are x then y of a point on the curve. */
int p256_point_decode(p256_point * p, const unsigned char xy[64]);
void p256_point_add(p256_point * o, const p256_point * a, const p256_point * b);
void p256_scalarmult_proj(p256_point * out, const unsigned char scalar[32],
    const p256_point * base);
void p256_scalarmult_base_proj(p256_point * out,
    const unsigned char scalar[32]);
/** 0, and zeros, for the identity. */
int p256_point_affine(fe_p256 * x_out, fe_p256 * y_out, const p256_point * p);
int p256_scalarmult(fe_p256 * x_out, fe_p256 * y_out,
    const unsigned char scalar[32], const p256_point * base);
int p256_scalarmult_base(fe_p256 * x_out, fe_p256 * y_out,
    const unsigned char scalar[32]);

#endif /* GHOTI_IO_GSEC_P256_POINT_H */
