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
 * The parts of ML-KEM a test reaches and a caller does not.
 *
 * FIPS 203 section 3.3: the deterministic functions of section 6 are for
 * testing, and the module draws the randomness. These are hidden in the
 * shared library and are not declared in any public header; the unit tests,
 * the constant-time gate and the oracle's helper reach them through the static
 * archive, which is how the ACVP key-generation and encapsulation vectors run.
 * None of them checks its input: the public functions in mlkem.c do.
 */

#ifndef GHOTI_IO_GSEC_MLKEM_H
#define GHOTI_IO_GSEC_MLKEM_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include <stddef.h>
#include <stdint.h>

#define MLKEM_Q 3329u
/** The shared secret's length, the same in every set. */
#define MLKEM_SS_LEN 32u
/** The largest set's k and lengths, which size the arrays. */
#define MLKEM_MAX_K 4u
#define MLKEM_MAX_EK_LEN 1568u
#define MLKEM_MAX_DK_LEN 3168u
#define MLKEM_MAX_CT_LEN 1568u

/** One row of FIPS 203 table 2, with the lengths of table 3. */
typedef struct MlkemParams {
  unsigned k;
  unsigned eta1;   /**< 2 or 3. eta2 is 2 in every set. */
  unsigned du;
  unsigned dv;
  size_t ek_len;   /**< 384k + 32. */
  size_t dk_len;   /**< 768k + 96. */
  size_t ct_len;   /**< 32(du k + dv). */
} MlkemParams;

extern const MlkemParams mlkem512_params;
extern const MlkemParams mlkem768_params;
extern const MlkemParams mlkem1024_params;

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
void mlkem_keygen_internal(const MlkemParams * p, const unsigned char d[32],
    const unsigned char z[32], unsigned char * ek, unsigned char * dk);
/** Algorithm 17. The outputs may overlap ek, not each other. */
void mlkem_encaps_internal(const MlkemParams * p, const unsigned char * ek,
    const unsigned char m[32], unsigned char key[32], unsigned char * c);
/** Algorithm 18. The output may overlap either input. */
void mlkem_decaps_internal(const MlkemParams * p, const unsigned char * dk,
    const unsigned char * c, unsigned char key[32]);
/** Section 7.2's modulus check: 1 when ek[0:384k] passes. */
int mlkem_check_ek(const MlkemParams * p, const unsigned char * ek);
/** Section 7.3's hash check: 1 when H(dk[384k:768k+32]) is
 *  dk[768k+32:768k+64]. */
int mlkem_check_dk(const MlkemParams * p, const unsigned char * dk);

#endif /* GHOTI_IO_GSEC_MLKEM_H */
