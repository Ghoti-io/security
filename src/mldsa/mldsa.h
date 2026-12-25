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
 */

/**
 * @file
 *
 * The parts of ML-DSA a test reaches and a caller does not.
 *
 * FIPS 204 section 5 says the functions of section 6, which take the seed of
 * a key pair, the message representative and the signing randomness from the
 * caller, are for testing. They are hidden in the shared library and declared
 * in no public header. The unit tests, the constant-time gate and the
 * oracle's helper reach them through the static archive, which is how the
 * ACVP internal-interface and external-mu vectors run. None of them checks
 * an argument for NULL: the public functions in mldsa.c do.
 */

#ifndef GHOTI_IO_GSEC_MLDSA_INTERNAL_H
#define GHOTI_IO_GSEC_MLDSA_INTERNAL_H

#include <ghoti.io/security/macros.h>

#include <ghoti.io/security/allocator.h>
#include <ghoti.io/security/core.h>

#include "../core/internal_names.h"

#include <stddef.h>
#include <stdint.h>

#define MLDSA_Q 8380417u
/** Bits of t that are dropped from the public key. */
#define MLDSA_D 13u
#define MLDSA_N 256u
#define MLDSA_TR_LEN 64u
#define MLDSA_MU_LEN 64u
#define MLDSA_RND_LEN 32u
/** Signing attempts before giving up. FIPS 204 appendix C allows a bound of
 *  814 or more; a correct implementation reaches it with a probability below
 *  2^-256. It also keeps kappa, two bytes, from wrapping. */
#define MLDSA_MAX_ATTEMPTS 1000u

/** One row of FIPS 204 table 1, with the lengths of table 2. */
typedef struct MldsaParams {
  unsigned k;
  unsigned l;
  unsigned eta;
  unsigned tau;
  unsigned beta;
  unsigned omega;
  unsigned gamma1_bits;   /**< gamma1 is 2^gamma1_bits. */
  unsigned ctilde_len;    /**< lambda / 4. */
  uint32_t gamma2;
  unsigned max_attempts;  /**< MLDSA_MAX_ATTEMPTS; a test lowers it. */
  size_t pk_len;
  size_t sk_len;
  size_t sig_len;
} MldsaParams;

extern const MldsaParams mldsa44_params;
extern const MldsaParams mldsa65_params;
extern const MldsaParams mldsa87_params;

/** A polynomial, each coefficient in [0, q). */
typedef struct MldsaPoly {
  uint32_t c[MLDSA_N];
} MldsaPoly;

/** zeta^BitRev8(i) * 2^32 mod q for i from 0 to 255 (FIPS 204 appendix B, in
 *  Montgomery form). Exposed so a test can derive them again. */
extern const uint32_t mldsa_zetas[256];

/** x * 2^-32 mod q, in [0, q), for x < q * 2^32. */
uint32_t mldsa_mont_reduce(uint64_t x);
/** Algorithms 41 and 42 on coefficients in [0, q). */
void mldsa_ntt(MldsaPoly * w);
void mldsa_invntt(MldsaPoly * w);
/** w in Montgomery form, which is what the second operand of
 *  mldsa_pointwise_acc takes. */
void mldsa_to_mont(MldsaPoly * w);
/** r += a * b in T_q, with b in Montgomery form. */
void mldsa_pointwise_acc(MldsaPoly * r, const MldsaPoly * a,
    const MldsaPoly * b);

/** Algorithms 35 and 36 on r in [0, q). r0 comes back modulo q. */
void mldsa_power2round(uint32_t r, uint32_t * r1, uint32_t * r0);
void mldsa_decompose(uint32_t r, uint32_t gamma2, uint32_t * r1,
    uint32_t * r0);
/** Algorithm 40. Public values only. */
uint32_t mldsa_use_hint(uint32_t h, uint32_t r, uint32_t gamma2);
/** 1 when some coefficient's centered absolute value is bound or more. */
uint32_t mldsa_exceeds(const MldsaPoly * p, uint32_t bound);

/** Algorithms 29 to 31 and 34. seed_len is lambda / 4 for the ball, 32 for
 *  rho, 64 for rho' and rho''. */
void mldsa_sample_in_ball(MldsaPoly * c, const unsigned char * seed,
    size_t seed_len, unsigned tau);
void mldsa_rej_ntt_poly(MldsaPoly * a, const unsigned char rho[32],
    unsigned char s, unsigned char r);
void mldsa_rej_bounded_poly(MldsaPoly * a, const unsigned char rho[64],
    unsigned r, unsigned eta);
void mldsa_expand_mask_poly(MldsaPoly * y, const unsigned char rho[64],
    unsigned counter, unsigned gamma1_bits);

/** The bit packings of algorithms 16 to 19: each coefficient v is written as
 *  offset - v mod q in bits bits, or as v when offset is MLDSA_Q. */
void mldsa_pack(unsigned char * out, const MldsaPoly * p, unsigned bits,
    uint32_t offset);
void mldsa_unpack(MldsaPoly * p, const unsigned char * in, unsigned bits,
    uint32_t offset);
/** Algorithms 20 and 21. h is k polynomials of zeros and ones, with at most
 *  omega ones. Unpacking returns 0 for bytes that are not a valid encoding. */
void mldsa_hint_pack(unsigned char * out, const MldsaPoly * h, unsigned k,
    unsigned omega);
int mldsa_hint_unpack(MldsaPoly * h, const unsigned char * in, unsigned k,
    unsigned omega);

/** Algorithm 6, from the seed xi. GSEC_ERR_OOM, or GSEC_OK. */
GSEC_Result mldsa_keygen_internal(const MldsaParams * p,
    const GSEC_Allocator * alloc, const unsigned char xi[32],
    unsigned char * pk, unsigned char * sk);
/** The public key of a private key, after checking all of it.
 *  GSEC_ERR_CORRUPT, GSEC_ERR_OOM, or GSEC_OK. */
GSEC_Result mldsa_public_internal(const MldsaParams * p,
    const GSEC_Allocator * alloc, const unsigned char * sk,
    unsigned char * pk);
/** Algorithm 7 from mu on. sig is written only on GSEC_OK. */
GSEC_Result mldsa_sign_mu(const MldsaParams * p, const GSEC_Allocator * alloc,
    const unsigned char * sk, const unsigned char mu[MLDSA_MU_LEN],
    const unsigned char rnd[MLDSA_RND_LEN], unsigned char * sig);
/** Algorithm 7 with M' given as pre followed by msg. */
GSEC_Result mldsa_sign_internal(const MldsaParams * p,
    const GSEC_Allocator * alloc, const unsigned char * sk,
    const unsigned char * pre, size_t pre_len, const unsigned char * msg,
    size_t msg_len, const unsigned char rnd[MLDSA_RND_LEN],
    unsigned char * sig);
/** Algorithm 8 from mu on: GSEC_OK, GSEC_ERR_MISMATCH, GSEC_ERR_CORRUPT for
 *  a hint that is not validly encoded, or GSEC_ERR_OOM. */
GSEC_Result mldsa_verify_mu(const MldsaParams * p,
    const GSEC_Allocator * alloc, const unsigned char * pk,
    const unsigned char mu[MLDSA_MU_LEN], const unsigned char * sig);
GSEC_Result mldsa_verify_internal(const MldsaParams * p,
    const GSEC_Allocator * alloc, const unsigned char * pk,
    const unsigned char * pre, size_t pre_len, const unsigned char * msg,
    size_t msg_len, const unsigned char * sig);

#endif /* GHOTI_IO_GSEC_MLDSA_INTERNAL_H */
