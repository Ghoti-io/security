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
 * The types of edwards448's field and points, and the multiplication of its
 * base point, which ed448.c and x448.c share. The table is in ed448_table.c,
 * in the Montgomery form of src/ec/mont.h.
 */

#ifndef GHOTI_IO_GSEC_ED448_GE448_BASE_H
#define GHOTI_IO_GSEC_ED448_GE448_BASE_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include <stdint.h>

/** An element of the field, mod p = 2^448 - 2^224 - 1. */
typedef struct {
  uint64_t v[7];
} fe448;

/** A point (X / Z, Y / Z). */
typedef struct {
  fe448 x;
  fe448 y;
  fe448 z;
} ge448;

/** A point (x, y). */
typedef struct {
  fe448 x;
  fe448 y;
} ge448_affine;

/** (j + 1) 2^(5 i) B. */
extern const ge448_affine ED448_COMB[90][16];

/** out = scalar B, for a scalar of 56 little-endian bytes. Safe for a secret
 *  scalar. */
void curve448_scalarmult_base(ge448 * out, const unsigned char scalar[56]);

#endif /* GHOTI_IO_GSEC_ED448_GE448_BASE_H */
