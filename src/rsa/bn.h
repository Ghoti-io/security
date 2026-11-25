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
 * Fixed-capacity integers for RSA, and Montgomery arithmetic modulo an odd
 * number of at most 4096 bits. bn_modexp walks a public exponent and branches
 * on its bits. bn_modexp_ct, bn_modinv_ct, and bn_modmul do not: a private
 * exponent and a blinding factor go through those.
 *
 * A limb is 64 bits where the compiler has a 128-bit integer to multiply
 * into, and 32 bits elsewhere or when GSEC_BN_FORCE32 is defined.
 */

#ifndef GHOTI_IO_GSEC_RSA_BN_H
#define GHOTI_IO_GSEC_RSA_BN_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include <stddef.h>
#include <stdint.h>

#if defined(__SIZEOF_INT128__) && !defined(GSEC_BN_FORCE32)
typedef uint64_t bn_limb;
__extension__ typedef unsigned __int128 bn_wide;
#define BN_LIMB_BITS 64
#else
typedef uint32_t bn_limb;
typedef uint64_t bn_wide;
#define BN_LIMB_BITS 32
#endif

#define BN_LIMB_BYTES ((size_t)(BN_LIMB_BITS / 8))
#define BN_LIMBS (4096 / BN_LIMB_BITS)

typedef struct {
  bn_limb v[BN_LIMBS];
  int n;
} bn;

/* Everything about a modulus that its Montgomery products need. Public. */
typedef struct {
  bn mod;
  bn one;       /* R mod m, the Montgomery form of 1. */
  bn rr;        /* R^2 mod m, which puts a value in that form. */
  bn_limb n0i;  /* -1 / m, modulo one limb. */
} bn_mont;

int bn_limbs_for(size_t nbytes);
int bn_from_be(bn * o, const unsigned char * p, size_t n);
void bn_to_be(unsigned char * out, size_t n, const bn * a);
int bn_cmp(const bn * a, const bn * b);

/* 0 when the modulus is even. Branches on the modulus, which is public. */
int bn_mont_init(bn_mont * ctx, const bn * mod);

/* base^exp mod m. base is below m. The exponent is public. */
void bn_modexp(bn * out, const bn * base, const unsigned char * exp,
    size_t exp_len, const bn_mont * ctx);

/* The same with a secret exponent, every bit of the modulus width walked. */
void bn_modexp_ct(bn * out, const bn * base, const bn * exp,
    const bn_mont * ctx);

/* 1 / a mod m. a is below m. Not an inverse when a and m share a factor. */
void bn_modinv_ct(bn * out, const bn * a, const bn_mont * ctx);

/* a * b mod m. Both are below m. */
void bn_modmul(bn * out, const bn * a, const bn * b, const bn_mont * ctx);

/* 1 when any bit is set. No branch. */
uint32_t bn_fold(bn_limb a);

/* 1 when a is strictly below mod. Both are the modulus width. No branch. */
uint32_t bn_below(const bn * a, const bn * mod);

/* 1 when any limb is nonzero. No branch. */
uint32_t bn_nonzero(const bn * a);

/* 1 when the two are equal. Both are the same width. No branch. */
uint32_t bn_same(const bn * a, const bn * b);

#endif /* GHOTI_IO_GSEC_RSA_BN_H */
