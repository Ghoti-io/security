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
 * Field elements modulo the P-521 prime, 2^521 - 1: 9 64-bit limbs, least
 * significant first, as the integer itself and always below the prime. A
 * limb is not a branch condition and not a table index.
 */

#ifndef GHOTI_IO_GSEC_FE_P521_H
#define GHOTI_IO_GSEC_FE_P521_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include <stdint.h>

typedef struct {
  uint64_t v[9];
} fe_p521;

void fe_p521_add(fe_p521 * o, const fe_p521 * a, const fe_p521 * b);
void fe_p521_sub(fe_p521 * o, const fe_p521 * a, const fe_p521 * b);
void fe_p521_mul(fe_p521 * o, const fe_p521 * a, const fe_p521 * b);
void fe_p521_sqr(fe_p521 * o, const fe_p521 * a);
void fe_p521_cmov(fe_p521 * o, const fe_p521 * a, int bit);
void fe_p521_inv(fe_p521 * o, const fe_p521 * z);
/** 0, and an unusable o, when the 66 bytes are not below the prime. The
 *  answer is a branch, so the input is public. */
int fe_p521_from_bytes(fe_p521 * o, const unsigned char s[66]);
void fe_p521_to_bytes(unsigned char out[66], const fe_p521 * n);
void fe_p521_set_u32(fe_p521 * o, uint32_t x);

extern const fe_p521 FE_P521_B;

#endif /* GHOTI_IO_GSEC_FE_P521_H */
