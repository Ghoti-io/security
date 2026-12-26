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
 * What an RSA operation needs from a key, however the key was given: the
 * one-shot functions build these on their stack, and the key objects hold
 * them.
 */

#ifndef GHOTI_IO_GSEC_RSA_KEY_H
#define GHOTI_IO_GSEC_RSA_KEY_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include <ghoti.io/security/allocator.h>
#include <ghoti.io/security/rsa.h>

#include "bn.h"

#include <stddef.h>
#include <stdint.h>

/* The public half: nothing in it is secret. */
typedef struct {
  bn_mont n;
  unsigned char e[GSEC_RSA_EXPONENT_MAX];
  size_t e_len;
  size_t k;          /* modulus length in bytes */
  unsigned char top; /* the modulus's most significant byte */
} rsa_public;

/* What the Chinese remainder theorem needs. All of it is secret. */
typedef struct {
  bn_mont p;
  bn_mont q;
  bn dp;
  bn dq;
  bn qinv; /* 1 / q mod p, in the Montgomery form of p */
} rsa_crt;

/* A private key as an operation sees it. */
typedef struct {
  const rsa_public * pub;
  const bn * d;
  const rsa_crt * crt; /* NULL when only d is known */
} rsa_private;

/* A key object remembers the allocator it came from, which frees it. */
struct GSEC_RsaPublicKey {
  rsa_public pub;
  const GSEC_Allocator * alloc;
};

struct GSEC_RsaPrivateKey {
  rsa_public pub;
  rsa_crt crt;
  bn d;
  size_t p_len; /* the primes' lengths in bytes, which are public */
  size_t q_len;
  const GSEC_Allocator * alloc;
};

/* The public constructors, with the allocator given; they pass
 * gsec_allocator_default. A test passes one that fails or keeps count. */
GSEC_Result rsa_public_key_new_internal(const GSEC_Allocator * alloc,
    const void * n, size_t n_len, const void * e, size_t e_len,
    GSEC_RsaPublicKey ** key);
GSEC_Result rsa_private_key_new_internal(const GSEC_Allocator * alloc,
    const GSEC_RsaPrivateParts * parts, GSEC_RsaPrivateKey ** key);

/* Whether a private key's numbers are one key: what
 * ::gsec_rsa_private_key_new checks. crt.qinv holds qInv itself on the way in
 * and its Montgomery form, which operations use, on the way out. */
int rsa_private_key_check(GSEC_RsaPrivateKey * key);

/* What a key generator asks its random source for: a candidate prime, or a
 * base of the Miller-Rabin test. */
typedef enum { RSA_DRAW_PRIME, RSA_DRAW_BASE } rsa_draw_kind;

/* Fill n bytes. ::GSEC_OK, or the result the generation fails with. */
typedef GSEC_Result (*rsa_draw_fn)(void * ctx, rsa_draw_kind kind, void * out,
    size_t n);

/* ::gsec_rsa_keygen with the allocator and the source given; it passes
 * gsec_allocator_default and the kernel generator. A test passes numbers it
 * chose, and nothing else may: the key is as secret as they are. */
GSEC_Result rsa_keygen_internal(const GSEC_Allocator * alloc, rsa_draw_fn draw,
    void * ctx, size_t bits, const void * e, size_t e_len,
    GSEC_RsaPrivateKey ** key);

/* 1 when bit is set; the answer is declared public to the constant-time
 * gate. */
int rsa_publish(uint32_t bit);

/* mod and exp are what rsa_load_public gave. ::GSEC_ERR_INVALID for a
 * modulus that is 1. */
GSEC_Result rsa_public_init(rsa_public * pub, const bn * mod,
    const unsigned char * exp, size_t e_len, size_t k);

/* 1 when p times q is n, the whole product compared. p and q have one width.
 * No branch on their values. */
uint32_t rsa_is_product(const bn * n, const bn * p, const bn * q);

/*
 * A private call leaves what its callees computed on the stack: spilled
 * registers, and at -O0 the accumulator of every multiplication, which no name
 * reaches. So each public function that handles a private key does its work in
 * a function of its own, marked RSA_BODY so that no frame of it becomes part of
 * the caller's, and then calls rsa_burn, which clears the stack below.
 */
#if defined(__GNUC__) || defined(__clang__)
#define RSA_BODY __attribute__((noinline))
#else
#define RSA_BODY
#endif

void rsa_burn(void);

/* c^d mod n, both n wide. The one operation that knows about the primes. */
void rsa_private_exp(bn * out, const bn * c, const rsa_private * priv);

#endif /* GHOTI_IO_GSEC_RSA_KEY_H */
