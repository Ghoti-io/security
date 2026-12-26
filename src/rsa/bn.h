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
 * Fixed-capacity integers for RSA, and arithmetic modulo an odd number of at
 * most 4096 bits.
 *
 * bn_modexp walks a public exponent and branches on its bits. bn_modexp_ct,
 * bn_modinv_ct, bn_modmul, bn_reduce, bn_rem_ct, bn_modsub, bn_mont_mul and
 * bn_mul_add take the same time for every value of a given width, so secret
 * moduli, exponents, and values go through those. The width of a number (its
 * limb count) is public everywhere.
 *
 * A limb is 64 bits where the compiler has a 128-bit integer to multiply
 * into, and 32 bits elsewhere or when GSEC_BN_FORCE32 (RSA alone) or
 * GSEC_NO_INT128 (the whole library, which check-ct-portable builds) is
 * defined.
 */

#ifndef GHOTI_IO_GSEC_RSA_BN_H
#define GHOTI_IO_GSEC_RSA_BN_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include <stddef.h>
#include <stdint.h>

#if defined(__SIZEOF_INT128__) && !defined(GSEC_BN_FORCE32) && \
    !defined(GSEC_NO_INT128)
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

/*
 * Everything about a modulus that its Montgomery products need. R is 2 to the
 * width of mod in bits. The width may be wider than the number.
 */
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

/*
 * Set up a modulus held in mod->n limbs whose value occupies nbytes bytes,
 * the top one nonzero. nbytes and the width are public; the value may be
 * secret. 0 when the modulus is even, or is 1.
 */
int bn_mont_init(bn_mont * ctx, const bn * mod, size_t nbytes);

/* base^exp mod m. base is below m. The exponent is public. */
void bn_modexp(bn * out, const bn * base, const unsigned char * exp,
    size_t exp_len, const bn_mont * ctx);

/*
 * The same with a secret exponent of the modulus width, every bit of that
 * width walked. base is below m.
 */
void bn_modexp_ct(bn * out, const bn * base, const bn * exp,
    const bn_mont * ctx);

/* 1 / a mod m. a is below m. Not an inverse when a and m share a factor. */
void bn_modinv_ct(bn * out, const bn * a, const bn_mont * ctx);

/* a * b mod m. Both are below m. */
void bn_modmul(bn * out, const bn * a, const bn * b, const bn_mont * ctx);

/* a * b / R mod m. b is below m and a is below R. */
void bn_mont_mul(bn * out, const bn * a, const bn * b, const bn_mont * ctx);

/*
 * a mod m, where a is len limbs long, len at most twice the width, and a is
 * below m * R.
 */
void bn_reduce(bn * out, const bn_limb * a, int len, const bn_mont * ctx);

/*
 * a mod m for any m but zero, even ones included, where a is len limbs long.
 * It takes one bit of a at a time, so it is for checking a key and not for an
 * operation with one.
 */
void bn_rem_ct(bn * out, const bn_limb * a, int len, const bn * mod);

/*
 * a / mod and a mod mod, where a is len limbs long and mod is any number but
 * zero. quot, len limbs, may be NULL. It takes the same time for every value
 * of those widths.
 */
void bn_divrem_ct(bn_limb * quot, bn * rem, const bn_limb * a, int len,
    const bn * mod);

/* The greatest common divisor of a and b, which have one width and are not
 * both zero. */
void bn_gcd_ct(bn * out, const bn * a, const bn * b);

/*
 * One round of the Miller-Rabin test (FIPS 186-5 B.3.1) of the odd number
 * ctx->mod, w, with the base b, 1 < b < w - 1. a is the number of times 2
 * divides w - 1. 1 when the base does not show w to be composite, else 0. No
 * branch on w, b or a, but for whether a is 64 or more, which a random w is
 * with probability 2^-63 and which is declared public.
 */
uint32_t bn_mr_round(const bn * b, const bn_mont * ctx, unsigned a);

/* 1 when a and b, which have one width, are more than 2^bit apart. No branch
 * on them. bit is below that width in bits. */
uint32_t bn_apart(const bn * a, const bn * b, unsigned bit);

/* The number of times 2 divides a, which is not zero. No branch on it. */
unsigned bn_twos(const bn * a);

/* a - b mod m. Both are below m. */
void bn_modsub(bn * out, const bn * a, const bn * b, const bn_mont * ctx);

/*
 * a * b + c, the len limbs of it that are low. a and b have the same width w,
 * c is that wide too, and len is at most 2 * w.
 */
void bn_mul_add(bn_limb * out, int len, const bn * a, const bn * b,
    const bn * c);

/* 1 when any bit is set. No branch. */
uint32_t bn_fold(bn_limb a);

/* 1 when a is strictly below mod. Both are the modulus width. No branch. */
uint32_t bn_below(const bn * a, const bn * mod);

/* 1 when any limb is nonzero. No branch. */
uint32_t bn_nonzero(const bn * a);

/* 1 when the two are equal. Both are the same width. No branch. */
uint32_t bn_same(const bn * a, const bn * b);

#endif /* GHOTI_IO_GSEC_RSA_BN_H */
