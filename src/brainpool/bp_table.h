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
 * The coordinates of the Brainpool curves and their tables of multiples of G,
 * which bp256_table.c, bp384_table.c and bp512_table.c hold. The points are
 * on the twist, in the Montgomery form of src/ec/mont.h.
 */

#ifndef GHOTI_IO_GSEC_BRAINPOOL_BP_TABLE_H
#define GHOTI_IO_GSEC_BRAINPOOL_BP_TABLE_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include <stdint.h>

typedef struct {
  uint64_t v[4];
} bp256_fe;

/** A point of brainpoolP256t1 that is not the identity, as (x, y). */
typedef struct {
  bp256_fe x;
  bp256_fe y;
} bp256_affine;

/** (j + 1) 2^(5 i) G, G the generator on the twist. */
extern const bp256_affine BP256_COMB[52][16];

typedef struct {
  uint64_t v[6];
} bp384_fe;

/** A point of brainpoolP384t1 that is not the identity, as (x, y). */
typedef struct {
  bp384_fe x;
  bp384_fe y;
} bp384_affine;

/** (j + 1) 2^(5 i) G, G the generator on the twist. */
extern const bp384_affine BP384_COMB[77][16];

typedef struct {
  uint64_t v[8];
} bp512_fe;

/** A point of brainpoolP512t1 that is not the identity, as (x, y). */
typedef struct {
  bp512_fe x;
  bp512_fe y;
} bp512_affine;

/** (j + 1) 2^(5 i) G, G the generator on the twist. */
extern const bp512_affine BP512_COMB[103][16];

#endif /* GHOTI_IO_GSEC_BRAINPOOL_BP_TABLE_H */
