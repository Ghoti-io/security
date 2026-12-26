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
 * Integers modulo the P-521 group order: 9 64-bit limbs, least significant
 * first, as the integer itself. A limb is not a branch condition and not a
 * table index.
 */

#ifndef GHOTI_IO_GSEC_SC_P521_H
#define GHOTI_IO_GSEC_SC_P521_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include <stdint.h>

/** The length of the order in bits. */
#define SC_P521_BITS 521u

typedef struct {
  uint64_t v[9];
} sc_p521;

/** The integer in 66 big-endian bytes, which may be at or above the order.
 *  The arithmetic below takes only values below it. */
void sc_p521_set_bytes(sc_p521 * o, const unsigned char s[66]);
void sc_p521_to_bytes(unsigned char out[66], const sc_p521 * n);
uint32_t sc_p521_lt_n(const sc_p521 * a);
void sc_p521_reduce_bytes(sc_p521 * o, const unsigned char s[66]);
void sc_p521_add(sc_p521 * o, const sc_p521 * a, const sc_p521 * b);
void sc_p521_sub(sc_p521 * o, const sc_p521 * a, const sc_p521 * b);
void sc_p521_mul(sc_p521 * o, const sc_p521 * a, const sc_p521 * b);
void sc_p521_cmov(sc_p521 * o, const sc_p521 * a, uint32_t bit);
void sc_p521_inv(sc_p521 * o, const sc_p521 * z);
uint32_t sc_p521_gt_half(const sc_p521 * a);

#endif /* GHOTI_IO_GSEC_SC_P521_H */
