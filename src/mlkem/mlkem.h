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
 * The parts of ML-KEM-768 a test reaches and a caller does not.
 *
 * FIPS 203 section 3.3: the deterministic functions of section 6 are for
 * testing, and the module draws the randomness. These are hidden in the
 * shared library and are not declared in any public header; the unit tests,
 * the constant-time gate and the oracle's helper reach them through the static
 * archive, which is how the ACVP key-generation and encapsulation vectors run.
 * None of them checks its input: the public functions in mlkem768.c do.
 */

#ifndef GHOTI_IO_GSEC_MLKEM_H
#define GHOTI_IO_GSEC_MLKEM_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include <stdint.h>

#define MLKEM_Q 3329u

/** zeta^BitRev7(i) mod q, and zeta^(2 BitRev7(i) + 1) mod q, for i from 0 to
 *  127 (FIPS 203 appendix A). Exposed so a test can derive them again. */
extern const uint16_t mlkem_zetas[128];
extern const uint16_t mlkem_gammas[128];

/** x mod q, for any 32-bit x. */
uint32_t mlkem_reduce(uint32_t x);
/** Compress_d and Decompress_d of section 4.2.1, for 1 <= d <= 11. */
uint32_t mlkem_compress(uint32_t x, unsigned d);
uint32_t mlkem_decompress(uint32_t y, unsigned d);
/** Algorithms 9 and 10 on 256 coefficients in [0, q). */
void mlkem_ntt(uint16_t f[256]);
void mlkem_invntt(uint16_t f[256]);

/** Algorithm 16. */
void mlkem768_keygen_internal(const unsigned char d[32],
    const unsigned char z[32], unsigned char ek[1184], unsigned char dk[2400]);
/** Algorithm 17. The outputs may overlap ek, not each other. */
void mlkem768_encaps_internal(const unsigned char ek[1184],
    const unsigned char m[32], unsigned char key[32], unsigned char c[1088]);
/** Algorithm 18. The output may overlap either input. */
void mlkem768_decaps_internal(const unsigned char dk[2400],
    const unsigned char c[1088], unsigned char key[32]);
/** Section 7.2's modulus check: 1 when ek[0:1152] passes. */
int mlkem768_check_ek(const unsigned char ek[1184]);
/** Section 7.3's hash check: 1 when H(dk[1152:2336]) is dk[2336:2368]. */
int mlkem768_check_dk(const unsigned char dk[2400]);

#endif /* GHOTI_IO_GSEC_MLKEM_H */
