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
 * P-384 points in projective coordinates, (X, Y, Z) for (X / Z, Y / Z), with
 * (0, 1, 0) the identity. A secret scalar is safe to give to every function
 * here; src/ec/point.h says why.
 */

#ifndef GHOTI_IO_GSEC_P384_POINT_H
#define GHOTI_IO_GSEC_P384_POINT_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include "fe_p384.h"

typedef struct {
  fe_p384 x;
  fe_p384 y;
  fe_p384 z;
} p384_point;

/** A point that is not the identity, as (x, y). */
typedef struct {
  fe_p384 x;
  fe_p384 y;
} p384_affine;

/** (j + 1) 2^(5 i) G. */
extern const p384_affine P384_COMB[77][16];

/** 0 unless the bytes are x then y of a point on the curve. */
int p384_point_decode(p384_point * p, const unsigned char xy[96]);
void p384_point_add(p384_point * o, const p384_point * a, const p384_point * b);
void p384_scalarmult_proj(p384_point * out, const unsigned char scalar[48],
    const p384_point * base);
void p384_scalarmult_base_proj(p384_point * out,
    const unsigned char scalar[48]);
/** 0, and zeros, for the identity. */
int p384_point_affine(fe_p384 * x_out, fe_p384 * y_out, const p384_point * p);
int p384_scalarmult(fe_p384 * x_out, fe_p384 * y_out,
    const unsigned char scalar[48], const p384_point * base);
int p384_scalarmult_base(fe_p384 * x_out, fe_p384 * y_out,
    const unsigned char scalar[48]);

#endif /* GHOTI_IO_GSEC_P384_POINT_H */
