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
 * P-521 points in projective coordinates, (X, Y, Z) for (X / Z, Y / Z), with
 * (0, 1, 0) the identity. A secret scalar is safe to give to every function
 * here; src/ec/point.h says why.
 */

#ifndef GHOTI_IO_GSEC_P521_POINT_H
#define GHOTI_IO_GSEC_P521_POINT_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include "fe_p521.h"

typedef struct {
  fe_p521 x;
  fe_p521 y;
  fe_p521 z;
} p521_point;

/** A point that is not the identity, as (x, y). */
typedef struct {
  fe_p521 x;
  fe_p521 y;
} p521_affine;

/** (j + 1) 2^(5 i) G. Scalars are below 2^521. */
extern const p521_affine P521_COMB[105][16];

/** (2 j + 1) G. */
extern const p521_affine P521_ODD[64];

/** 0 unless the bytes are x then y of a point on the curve. */
int p521_point_decode(p521_point * p, const unsigned char xy[132]);
void p521_scalarmult_proj(p521_point * out, const unsigned char scalar[66],
    const p521_point * base);
void p521_scalarmult_base_proj(p521_point * out,
    const unsigned char scalar[66]);
/** 0, and zeros, for the identity. */
int p521_point_affine(fe_p521 * x_out, fe_p521 * y_out, const p521_point * p);
int p521_scalarmult(fe_p521 * x_out, fe_p521 * y_out,
    const unsigned char scalar[66], const p521_point * base);
int p521_scalarmult_base(fe_p521 * x_out, fe_p521 * y_out,
    const unsigned char scalar[66]);

#endif /* GHOTI_IO_GSEC_P521_POINT_H */
