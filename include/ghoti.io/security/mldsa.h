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
 * @file mldsa.h
 *
 * ML-DSA-44, ML-DSA-65 and ML-DSA-87, the signature scheme of FIPS 204.
 *
 * The three parameter sets have the same functions, named for the set. This is
 * pure ML-DSA, with the context string of at most ::GSEC_MLDSA_CONTEXT_MAX
 * bytes. HashML-DSA, the pre-hash variant of FIPS 204 section 5.4, is not
 * here: certificates and CRLs must not use it (RFC 9881 section 8.3) and
 * TLS 1.3 does not (draft-ietf-tls-mldsa).
 *
 * The encodings are the standard's byte strings. A public key is what RFC 9881
 * puts, unwrapped, in the subjectPublicKey BIT STRING of a certificate, and a
 * signature is what it puts in signatureValue and what a TLS 1.3
 * CertificateVerify carries (with an empty context). The object identifiers
 * and the DER around them belong to the library that reads certificates.
 *
 * A private key has two forms (RFC 9881 section 6). The 32-byte seed is the
 * one to store: ::gsec_mldsa44_keygen_from_seed and its siblings make the
 * expanded key from it, which is the one signing takes. A key that arrives
 * expanded is checked, and its public key recovered, by ::gsec_mldsa44_public
 * and its siblings. One that arrives in both forms is consistent when the
 * expanded key made from the seed is ::gsec_equal to the other.
 *
 * Signing is hedged by default: fresh randomness is mixed into the secret
 * randomness derived from the key and the message (FIPS 204 section 3.4).
 * The deterministic form uses none, so the same key, message and context give
 * the same signature; section 3.4 says not to use it where side-channel or
 * fault attacks are a concern.
 *
 * Signing runs a loop whose number of turns depends on the key and the
 * message, as the standard defines it. The challenge of a rejected attempt is
 * declassified: it is sampled from in variable time, as the challenge of the
 * signature is. Apart from that loop, that sampling, and the standard's
 * rejection sampling of s1 and s2, which shows how many draws were rejected
 * and not what was kept, no branch or address depends on a secret.
 * Each call uses working memory from the default allocator, up to 112 KiB,
 * which is wiped before it is freed.
 *
 * No output may share a byte with an input or with another output of the same
 * call. A call given such an overlap returns ::GSEC_ERR_INVALID before it
 * writes anything, and then wipes only the outputs that overlap no input. For
 * a length that is wrong, the input is taken to span the longer of the length
 * given and the length the parameter set fixes. Every other failure wipes
 * every output.
 *
 * The seed and the private key are secret; the public key and the signature
 * are not.
 */

#ifndef GHOTI_IO_GSEC_MLDSA_H
#define GHOTI_IO_GSEC_MLDSA_H

#include <ghoti.io/security/core.h>
#include <ghoti.io/security/macros.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Seed length, FIPS 204's xi, for every parameter set. */
#define GSEC_MLDSA_SEED_LEN 32u
/** Longest context string. */
#define GSEC_MLDSA_CONTEXT_MAX 255u

/** ML-DSA-44 public key, private key and signature lengths. */
#define GSEC_MLDSA44_PK_LEN 1312u
#define GSEC_MLDSA44_SK_LEN 2560u
#define GSEC_MLDSA44_SIG_LEN 2420u
/** ML-DSA-65 public key, private key and signature lengths. */
#define GSEC_MLDSA65_PK_LEN 1952u
#define GSEC_MLDSA65_SK_LEN 4032u
#define GSEC_MLDSA65_SIG_LEN 3309u
/** ML-DSA-87 public key, private key and signature lengths. */
#define GSEC_MLDSA87_PK_LEN 2592u
#define GSEC_MLDSA87_SK_LEN 4896u
#define GSEC_MLDSA87_SIG_LEN 4627u

/**
 * @brief Generate an ML-DSA-44 key pair (FIPS 204 algorithm 1).
 *
 * @param seed Receives the seed drawn, ::GSEC_MLDSA_SEED_LEN bytes.
 * @param pk Receives the public key, ::GSEC_MLDSA44_PK_LEN bytes.
 * @param sk Receives the private key, ::GSEC_MLDSA44_SK_LEN bytes. No two of
 *   the three may overlap.
 * @return ::GSEC_OK; ::GSEC_ERR_INVALID for a null or overlapping output;
 *   ::GSEC_ERR_IO when the kernel generator failed; or ::GSEC_ERR_OOM. All
 *   outputs are wiped on failure.
 */
GSEC_API GSEC_Result gsec_mldsa44_keygen(void * seed, void * pk, void * sk);

/**
 * @brief The ML-DSA-44 key pair of a seed (algorithm 6).
 *
 * @param seed ::GSEC_MLDSA_SEED_LEN bytes.
 * @param pk Receives the public key, ::GSEC_MLDSA44_PK_LEN bytes.
 * @param sk Receives the private key, ::GSEC_MLDSA44_SK_LEN bytes.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID for a null argument or an overlap, or
 *   ::GSEC_ERR_OOM.
 */
GSEC_API GSEC_Result gsec_mldsa44_keygen_from_seed(const void * seed,
    void * pk, void * sk);

/**
 * @brief Check an ML-DSA-44 private key and recover its public key.
 *
 * Every part of the key is checked against the others: the coefficients of s1
 * and s2 are in range, and t0 and tr are the ones the rest of the key gives.
 * For a key from a source not trusted to have made it correctly.
 *
 * @param sk The private key.
 * @param sk_len Its length; anything but ::GSEC_MLDSA44_SK_LEN fails.
 * @param pk Receives the public key, ::GSEC_MLDSA44_PK_LEN bytes.
 * @return ::GSEC_OK; ::GSEC_ERR_INVALID for a null argument, an overlap, or a
 *   wrong length; ::GSEC_ERR_CORRUPT for a key that fails a check; or
 *   ::GSEC_ERR_OOM.
 */
GSEC_API GSEC_Result gsec_mldsa44_public(const void * sk, size_t sk_len,
    void * pk);

/**
 * @brief Sign a message with ML-DSA-44, hedged (FIPS 204 algorithm 2).
 *
 * @param sk The private key.
 * @param sk_len Its length; anything but ::GSEC_MLDSA44_SK_LEN fails.
 * @param data Message. NULL with @p n of 0 is the empty message.
 * @param n Message length in bytes. The length is public.
 * @param ctx Context string. NULL with @p ctx_len of 0 is the empty one, which
 *   is what certificates and TLS use.
 * @param ctx_len Its length, at most ::GSEC_MLDSA_CONTEXT_MAX.
 * @param sig Receives the signature, ::GSEC_MLDSA44_SIG_LEN bytes.
 * @return ::GSEC_OK; ::GSEC_ERR_INVALID for a null argument, an overlap, or a
 *   wrong length; ::GSEC_ERR_CORRUPT for a private key with a coefficient of
 *   s1 or s2 out of range (the other checks of ::gsec_mldsa44_public are not
 *   made here); ::GSEC_ERR_IO when the kernel generator failed;
 *   ::GSEC_ERR_OOM; or ::GSEC_ERR_INTERNAL if no attempt of the signing loop
 *   succeeded within its bound. For a key that was generated properly the
 *   probability of that is below 2^-256; a key that
 *   ::gsec_mldsa44_public would refuse for its t0 can reach it.
 */
GSEC_API GSEC_Result gsec_mldsa44_sign(const void * sk, size_t sk_len,
    const void * data, size_t n, const void * ctx, size_t ctx_len,
    void * sig);

/**
 * @brief Sign a message with ML-DSA-44, deterministically.
 *
 * As ::gsec_mldsa44_sign, with no randomness, so it never returns
 * ::GSEC_ERR_IO.
 */
GSEC_API GSEC_Result gsec_mldsa44_sign_deterministic(const void * sk,
    size_t sk_len, const void * data, size_t n, const void * ctx,
    size_t ctx_len, void * sig);

/**
 * @brief Verify an ML-DSA-44 signature (FIPS 204 algorithm 3).
 *
 * @param pk The public key. Every string of the right length is one.
 * @param pk_len Its length; anything but ::GSEC_MLDSA44_PK_LEN fails.
 * @param data Message. NULL with @p n of 0 is the empty message.
 * @param n Message length in bytes.
 * @param sig The signature.
 * @param sig_len Its length; anything but ::GSEC_MLDSA44_SIG_LEN fails.
 * @param ctx Context string. NULL with @p ctx_len of 0 is the empty one.
 * @param ctx_len Its length, at most ::GSEC_MLDSA_CONTEXT_MAX.
 * @return ::GSEC_OK when the signature verifies; ::GSEC_ERR_MISMATCH when it
 *   does not, including when a coefficient of z is out of range;
 *   ::GSEC_ERR_CORRUPT when its hint is not the one encoding of a hint
 *   (algorithm 21); ::GSEC_ERR_INVALID for a null argument or a wrong length;
 *   or ::GSEC_ERR_OOM. Anything but ::GSEC_OK is a refusal.
 */
GSEC_API GSEC_Result gsec_mldsa44_verify(const void * pk, size_t pk_len,
    const void * data, size_t n, const void * sig, size_t sig_len,
    const void * ctx, size_t ctx_len);

/** ML-DSA-65: ::gsec_mldsa44_keygen with this set's lengths. */
GSEC_API GSEC_Result gsec_mldsa65_keygen(void * seed, void * pk, void * sk);

/** ML-DSA-65: ::gsec_mldsa44_keygen_from_seed with this set's lengths. */
GSEC_API GSEC_Result gsec_mldsa65_keygen_from_seed(const void * seed,
    void * pk, void * sk);

/** ML-DSA-65: ::gsec_mldsa44_public with this set's lengths. */
GSEC_API GSEC_Result gsec_mldsa65_public(const void * sk, size_t sk_len,
    void * pk);

/** ML-DSA-65: ::gsec_mldsa44_sign with this set's lengths. */
GSEC_API GSEC_Result gsec_mldsa65_sign(const void * sk, size_t sk_len,
    const void * data, size_t n, const void * ctx, size_t ctx_len,
    void * sig);

/** ML-DSA-65: ::gsec_mldsa44_sign_deterministic with this set's lengths. */
GSEC_API GSEC_Result gsec_mldsa65_sign_deterministic(const void * sk,
    size_t sk_len, const void * data, size_t n, const void * ctx,
    size_t ctx_len, void * sig);

/** ML-DSA-65: ::gsec_mldsa44_verify with this set's lengths. */
GSEC_API GSEC_Result gsec_mldsa65_verify(const void * pk, size_t pk_len,
    const void * data, size_t n, const void * sig, size_t sig_len,
    const void * ctx, size_t ctx_len);

/** ML-DSA-87: ::gsec_mldsa44_keygen with this set's lengths. */
GSEC_API GSEC_Result gsec_mldsa87_keygen(void * seed, void * pk, void * sk);

/** ML-DSA-87: ::gsec_mldsa44_keygen_from_seed with this set's lengths. */
GSEC_API GSEC_Result gsec_mldsa87_keygen_from_seed(const void * seed,
    void * pk, void * sk);

/** ML-DSA-87: ::gsec_mldsa44_public with this set's lengths. */
GSEC_API GSEC_Result gsec_mldsa87_public(const void * sk, size_t sk_len,
    void * pk);

/** ML-DSA-87: ::gsec_mldsa44_sign with this set's lengths. */
GSEC_API GSEC_Result gsec_mldsa87_sign(const void * sk, size_t sk_len,
    const void * data, size_t n, const void * ctx, size_t ctx_len,
    void * sig);

/** ML-DSA-87: ::gsec_mldsa44_sign_deterministic with this set's lengths. */
GSEC_API GSEC_Result gsec_mldsa87_sign_deterministic(const void * sk,
    size_t sk_len, const void * data, size_t n, const void * ctx,
    size_t ctx_len, void * sig);

/** ML-DSA-87: ::gsec_mldsa44_verify with this set's lengths. */
GSEC_API GSEC_Result gsec_mldsa87_verify(const void * pk, size_t pk_len,
    const void * data, size_t n, const void * sig, size_t sig_len,
    const void * ctx, size_t ctx_len);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GSEC_MLDSA_H */
