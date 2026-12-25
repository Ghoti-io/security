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
 * @file slhdsa.h
 *
 * SLH-DSA, the stateless hash-based signature scheme of FIPS 205, with all
 * twelve of its parameter sets.
 *
 * Every function takes the parameter set as its first argument, one of the
 * GSEC_SLHDSA_* ids below. The ids follow the order of the standard's table
 * 2, the SHA2 sets and then the SHAKE sets; that is also the order of the
 * object identifiers (RFC 9909, sigAlgs 20 to 31) and of the TLS 1.3
 * SignatureScheme code points (0x0911 to 0x091C).
 *
 * Both of the standard's forms are here: pure SLH-DSA, which signs the message
 * itself, and HashSLH-DSA, the functions with `prehash` in their names, which
 * sign a digest of it. Use pure SLH-DSA unless the thing being verified says
 * otherwise. RFC 9909 allows both in certificates and CRLs, each under its own
 * object identifier, always with an empty context string, and TLS 1.3
 * (draft-reddy-tls-slhdsa) uses pure SLH-DSA with an empty context string. A
 * signature of one form does not verify as the other.
 *
 * The encodings are the standard's byte strings. A public key is PK.seed then
 * PK.root, 2n bytes, which RFC 9909 puts unwrapped in the subjectPublicKey
 * BIT STRING. A private key is SK.seed, SK.prf, PK.seed and PK.root, 4n
 * bytes, which it puts unwrapped in the privateKey OCTET STRING of PKCS#8. A
 * signature is what goes in signatureValue and in a TLS 1.3
 * CertificateVerify. The object identifiers and the DER around them belong to
 * the library that reads certificates. n is 16, 24 or 32 for the 128, 192 and
 * 256 sets.
 *
 * The `s` sets have smaller signatures and the `f` sets sign many times
 * faster; `f` signatures are larger and slower to verify. On a current x86-64
 * processor signing takes from about 20 milliseconds to about 1.4 seconds,
 * and verification under 4 milliseconds. A key pair may make up to 2^64
 * signatures.
 *
 * Signing is hedged by default: n fresh random bytes go into the randomizer.
 * The deterministic form uses PK.seed in their place, so the same key,
 * message and context give the same signature; FIPS 205 section 9.2 prefers
 * the hedged form where side channels matter.
 *
 * Nothing is allocated. Signing checks that the key's PK.root is the one its
 * seeds give, and returns ::GSEC_ERR_CORRUPT with no signature when it is
 * not, so a damaged key never produces a signature that cannot verify. No
 * branch or address depends on a secret. That check is not a defense against
 * fault attacks: a fault in a lower layer of the hypertree passes it, and
 * neither signing form stops one.
 *
 * No output may share a byte with an input or with another output of the same
 * call. A call given such an overlap returns ::GSEC_ERR_INVALID before it
 * writes anything, and then wipes only the outputs that overlap no input. For
 * a length that is wrong, the input is taken to span the longer of the length
 * given and the length the parameter set fixes. Every output has a length
 * argument, which must be exactly the set's length, and every other failure
 * wipes every output for that length.
 *
 * The seed and the private key are secret; the public key and the signature
 * are not.
 */

#ifndef GHOTI_IO_GSEC_SLHDSA_H
#define GHOTI_IO_GSEC_SLHDSA_H

#include <ghoti.io/security/core.h>
#include <ghoti.io/security/macros.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** SLH-DSA-SHA2-128s. */
#define GSEC_SLHDSA_SHA2_128S 1u
/** SLH-DSA-SHA2-128f. */
#define GSEC_SLHDSA_SHA2_128F 2u
/** SLH-DSA-SHA2-192s. */
#define GSEC_SLHDSA_SHA2_192S 3u
/** SLH-DSA-SHA2-192f. */
#define GSEC_SLHDSA_SHA2_192F 4u
/** SLH-DSA-SHA2-256s. */
#define GSEC_SLHDSA_SHA2_256S 5u
/** SLH-DSA-SHA2-256f. */
#define GSEC_SLHDSA_SHA2_256F 6u
/** SLH-DSA-SHAKE-128s. */
#define GSEC_SLHDSA_SHAKE_128S 7u
/** SLH-DSA-SHAKE-128f. */
#define GSEC_SLHDSA_SHAKE_128F 8u
/** SLH-DSA-SHAKE-192s. */
#define GSEC_SLHDSA_SHAKE_192S 9u
/** SLH-DSA-SHAKE-192f. */
#define GSEC_SLHDSA_SHAKE_192F 10u
/** SLH-DSA-SHAKE-256s. */
#define GSEC_SLHDSA_SHAKE_256S 11u
/** SLH-DSA-SHAKE-256f. */
#define GSEC_SLHDSA_SHAKE_256F 12u
/** The number of parameter sets; the ids are 1 to this. */
#define GSEC_SLHDSA_SET_COUNT 12u

/** HashSLH-DSA with SHA-256. For the 128 sets only. */
#define GSEC_SLHDSA_PREHASH_SHA256 1u
/** HashSLH-DSA with SHA-512. */
#define GSEC_SLHDSA_PREHASH_SHA512 2u
/** HashSLH-DSA with 256 bits of SHAKE128. For the 128 sets only. */
#define GSEC_SLHDSA_PREHASH_SHAKE128 3u
/** HashSLH-DSA with 512 bits of SHAKE256. */
#define GSEC_SLHDSA_PREHASH_SHAKE256 4u
/** The number of pre-hash ids; they are 1 to this. */
#define GSEC_SLHDSA_PREHASH_COUNT 4u

/** Longest context string. */
#define GSEC_SLHDSA_CONTEXT_MAX 255u

/** The longest public key, private key, seed and signature of any set, for a
 *  caller that sizes a buffer before knowing the set. */
#define GSEC_SLHDSA_PUBLIC_KEY_MAX 64u
#define GSEC_SLHDSA_PRIVATE_KEY_MAX 128u
#define GSEC_SLHDSA_SEED_MAX 96u
#define GSEC_SLHDSA_SIGNATURE_MAX 49856u

/** @brief 2n: the public key length of @p set, or 0 for an unknown id. */
GSEC_API size_t gsec_slhdsa_public_key_len(uint32_t set);

/** @brief 4n: the private key length of @p set, or 0 for an unknown id. */
GSEC_API size_t gsec_slhdsa_private_key_len(uint32_t set);

/** @brief 3n: the seed length of @p set, or 0 for an unknown id. */
GSEC_API size_t gsec_slhdsa_seed_len(uint32_t set);

/** @brief The signature length of @p set, or 0 for an unknown id. */
GSEC_API size_t gsec_slhdsa_signature_len(uint32_t set);

/**
 * @brief Generate a key pair (FIPS 205 algorithm 21).
 *
 * @param set A GSEC_SLHDSA_* parameter set.
 * @param pk Receives the public key.
 * @param pk_len Exactly ::gsec_slhdsa_public_key_len of @p set.
 * @param sk Receives the private key.
 * @param sk_len Exactly ::gsec_slhdsa_private_key_len of @p set.
 * @return ::GSEC_OK; ::GSEC_ERR_INVALID for an unknown set, a null or
 *   overlapping output, or a wrong length; or ::GSEC_ERR_IO when the kernel
 *   generator failed.
 */
GSEC_API GSEC_Result gsec_slhdsa_keygen(uint32_t set, void * pk,
    size_t pk_len, void * sk, size_t sk_len);

/**
 * @brief The key pair of a seed (algorithm 18).
 *
 * The seed is SK.seed, SK.prf and PK.seed, which are the first 3n bytes of
 * the private key. It is for tests and for deriving keys; a key is stored as
 * the private key, which is the form RFC 9909 encodes.
 *
 * @param set A GSEC_SLHDSA_* parameter set.
 * @param seed The seed, secret and uniformly random.
 * @param seed_len Exactly ::gsec_slhdsa_seed_len of @p set.
 * @param pk Receives the public key.
 * @param pk_len Exactly ::gsec_slhdsa_public_key_len of @p set.
 * @param sk Receives the private key.
 * @param sk_len Exactly ::gsec_slhdsa_private_key_len of @p set.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_slhdsa_keygen_from_seed(uint32_t set,
    const void * seed, size_t seed_len, void * pk, size_t pk_len, void * sk,
    size_t sk_len);

/**
 * @brief Check a private key and recover its public key.
 *
 * PK.root is computed again from SK.seed and PK.seed and compared with the
 * key's, as FIPS 205 section 3.1 describes for proving possession. It costs
 * what key generation costs. For a key from a source not trusted to have made
 * it correctly.
 *
 * @param set A GSEC_SLHDSA_* parameter set.
 * @param sk The private key.
 * @param sk_len Its length; anything but the set's fails.
 * @param pk Receives the public key.
 * @param pk_len Exactly ::gsec_slhdsa_public_key_len of @p set.
 * @return ::GSEC_OK; ::GSEC_ERR_INVALID for an unknown set, a null argument,
 *   an overlap, or a wrong length; or ::GSEC_ERR_CORRUPT when PK.root is not
 *   the one the seeds give.
 */
GSEC_API GSEC_Result gsec_slhdsa_public(uint32_t set, const void * sk,
    size_t sk_len, void * pk, size_t pk_len);

/**
 * @brief Sign a message, hedged (FIPS 205 algorithm 22).
 *
 * The message is read twice, so it must not change during the call.
 *
 * @param set A GSEC_SLHDSA_* parameter set.
 * @param sk The private key.
 * @param sk_len Its length; anything but the set's fails.
 * @param data Message. NULL with @p n of 0 is the empty message.
 * @param n Message length in bytes. The length is public.
 * @param ctx Context string. NULL with @p ctx_len of 0 is the empty one, which
 *   is what certificates and TLS use.
 * @param ctx_len Its length, at most ::GSEC_SLHDSA_CONTEXT_MAX.
 * @param sig Receives the signature.
 * @param sig_len Exactly ::gsec_slhdsa_signature_len of @p set.
 * @return ::GSEC_OK; ::GSEC_ERR_INVALID for an unknown set, a null argument,
 *   an overlap, or a wrong length; ::GSEC_ERR_CORRUPT for a private key whose
 *   PK.root is not the one its seeds give; ::GSEC_ERR_IO when the kernel
 *   generator failed; or, with ::GSEC_SLHDSA_SHA2_128S and
 *   ::GSEC_SLHDSA_SHA2_128F, whose hash of the message is SHA-256,
 *   ::GSEC_ERR_LIMIT for a message past 2^61 bytes. The other sets have no
 *   limit that a message can reach.
 */
GSEC_API GSEC_Result gsec_slhdsa_sign(uint32_t set, const void * sk,
    size_t sk_len, const void * data, size_t n, const void * ctx,
    size_t ctx_len, void * sig, size_t sig_len);

/**
 * @brief Sign a message, deterministically.
 *
 * As ::gsec_slhdsa_sign, with no randomness, so it never returns
 * ::GSEC_ERR_IO.
 */
GSEC_API GSEC_Result gsec_slhdsa_sign_deterministic(uint32_t set,
    const void * sk, size_t sk_len, const void * data, size_t n,
    const void * ctx, size_t ctx_len, void * sig, size_t sig_len);

/**
 * @brief Verify a signature (FIPS 205 algorithm 24).
 *
 * @param set A GSEC_SLHDSA_* parameter set.
 * @param pk The public key. Every string of the right length is one.
 * @param pk_len Its length; anything but the set's fails.
 * @param data Message. NULL with @p n of 0 is the empty message.
 * @param n Message length in bytes.
 * @param sig The signature.
 * @param sig_len Its length; anything but the set's fails.
 * @param ctx Context string. NULL with @p ctx_len of 0 is the empty one.
 * @param ctx_len Its length, at most ::GSEC_SLHDSA_CONTEXT_MAX.
 * @return ::GSEC_OK when the signature verifies; ::GSEC_ERR_MISMATCH when it
 *   does not; ::GSEC_ERR_INVALID for an unknown set, a null argument, or a
 *   wrong length; or ::GSEC_ERR_LIMIT for a message past 2^61 bytes, with the
 *   SHA2-128 sets only, as for ::gsec_slhdsa_sign. Anything but ::GSEC_OK is
 *   a refusal.
 */
GSEC_API GSEC_Result gsec_slhdsa_verify(uint32_t set, const void * pk,
    size_t pk_len, const void * data, size_t n, const void * sig,
    size_t sig_len, const void * ctx, size_t ctx_len);

/**
 * @brief Sign a message with HashSLH-DSA, hedged (algorithm 23).
 *
 * As ::gsec_slhdsa_sign, but what is signed is the digest of @p data under
 * @p prehash, with its object identifier.
 *
 * @param set A GSEC_SLHDSA_* parameter set.
 * @param prehash A GSEC_SLHDSA_PREHASH_* id. The 192 and 256 sets take only
 *   SHA-512 and SHAKE256 (FIPS 205 section 10.2.2); the other two are
 *   ::GSEC_ERR_INVALID with them.
 *
 * The limit of 2^61 bytes is the pre-hash's here: ::GSEC_ERR_LIMIT with
 * ::GSEC_SLHDSA_PREHASH_SHA256, whatever the set, and with no other.
 */
GSEC_API GSEC_Result gsec_slhdsa_sign_prehash(uint32_t set, uint32_t prehash,
    const void * sk, size_t sk_len, const void * data, size_t n,
    const void * ctx, size_t ctx_len, void * sig, size_t sig_len);

/** ::gsec_slhdsa_sign_prehash with no randomness. */
GSEC_API GSEC_Result gsec_slhdsa_sign_prehash_deterministic(uint32_t set,
    uint32_t prehash, const void * sk, size_t sk_len, const void * data,
    size_t n, const void * ctx, size_t ctx_len, void * sig, size_t sig_len);

/**
 * @brief Verify a HashSLH-DSA signature (algorithm 25).
 *
 * As ::gsec_slhdsa_verify, with @p prehash as
 * ::gsec_slhdsa_sign_prehash takes it, and the length limit that call
 * describes.
 */
GSEC_API GSEC_Result gsec_slhdsa_verify_prehash(uint32_t set,
    uint32_t prehash, const void * pk, size_t pk_len, const void * data,
    size_t n, const void * sig, size_t sig_len, const void * ctx,
    size_t ctx_len);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GSEC_SLHDSA_H */
