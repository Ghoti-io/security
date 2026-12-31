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
 * @file ecdsa_brainpoolp384r1.h
 *
 * ECDSA on brainpoolP384r1 (RFC 5639), with SHA-384 and RFC 6979.
 *
 * The private key, each coordinate, and each half of a signature are 48
 * bytes, big-endian. The public key is x then y, 96 bytes, with no
 * uncompressed-point prefix. The signature is r then s, 96 bytes.
 * Signing hashes the message with SHA-384 and derives the nonce from the
 * private key and that hash, so the same key and message sign the same
 * way. The signature it emits has the low s. Verification accepts a high
 * s. An r or s of zero, or one that is not strictly less than the group
 * order, does not verify.
 */

#ifndef GHOTI_IO_GSEC_ECDSA_BRAINPOOLP384R1_H
#define GHOTI_IO_GSEC_ECDSA_BRAINPOOLP384R1_H

#include <ghoti.io/security/core.h>
#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/macros.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Private-key and coordinate length. */
#define GSEC_ECDSA_BRAINPOOLP384R1_LEN 48u

/** Public key length: x coordinate, then y coordinate. */
#define GSEC_ECDSA_BRAINPOOLP384R1_PUBLIC_LEN 96u

/** Signature length: r, then s. */
#define GSEC_ECDSA_BRAINPOOLP384R1_SIG_LEN 96u

/**
 * @brief Multiply the private key by the base point and write the public key.
 *
 * @param scalar Exactly ::GSEC_ECDSA_BRAINPOOLP384R1_LEN bytes. It must be
 *   in the
 *   range 1 to n - 1, where n is the group order.
 * @param out Exactly ::GSEC_ECDSA_BRAINPOOLP384R1_PUBLIC_LEN bytes. May alias
 *   @p scalar. Wiped when the key is not in range.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_ecdsa_brainpoolp384r1_public(
    const void * scalar, void * out);

/**
 * @brief Draw a private key from the kernel and write both halves.
 *
 * @param scalar Receives the private key, exactly
 *   ::GSEC_ECDSA_BRAINPOOLP384R1_LEN
 *   bytes. Must not overlap @p out.
 * @param out Receives the public key, exactly
 *   ::GSEC_ECDSA_BRAINPOOLP384R1_PUBLIC_LEN
 *   bytes. Both are wiped on failure,
 *   except after a null argument, when the other buffer is left as it was.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID for a null argument, ::GSEC_ERR_IO
 *   when the kernel generator failed, or ::GSEC_ERR_INTERNAL.
 */
GSEC_API GSEC_Result gsec_ecdsa_brainpoolp384r1_keygen(
    void * scalar, void * out);

/**
 * @brief Sign a message.
 *
 * The nonce is RFC 6979. s is replaced with n - s when it is larger than
 * n / 2.
 *
 * @param scalar Exactly ::GSEC_ECDSA_BRAINPOOLP384R1_LEN bytes, in the
 *   range 1 to
 *   n - 1.
 * @param msg Message. NULL only when @p msg_len is 0.
 * @param msg_len Message length in bytes.
 * @param sig Exactly ::GSEC_ECDSA_BRAINPOOLP384R1_SIG_LEN bytes. May alias
 *   @p scalar
 *   or @p msg. Wiped when the key is not in range.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID, ::GSEC_ERR_LIMIT, or
 *   ::GSEC_ERR_INTERNAL.
 */
GSEC_API GSEC_Result gsec_ecdsa_brainpoolp384r1_sign(
    const void * scalar, const void * msg,
    size_t msg_len, void * sig);

/**
 * @brief Verify a signature.
 *
 * A high s is accepted. A bad point, a non-canonical coordinate, an r or
 * s that is zero or not strictly less than the group order, and a
 * signature that does not satisfy the equation are ::GSEC_ERR_MISMATCH.
 *
 * @param pub Exactly ::GSEC_ECDSA_BRAINPOOLP384R1_PUBLIC_LEN bytes, x then y.
 * @param msg Message. NULL only when @p msg_len is 0.
 * @param msg_len Message length in bytes.
 * @param sig Exactly ::GSEC_ECDSA_BRAINPOOLP384R1_SIG_LEN bytes, r then s.
 * @return ::GSEC_OK, ::GSEC_ERR_MISMATCH, ::GSEC_ERR_INVALID, or
 *   ::GSEC_ERR_LIMIT.
 */
GSEC_API GSEC_Result gsec_ecdsa_brainpoolp384r1_verify(
    const void * pub, const void * msg,
    size_t msg_len, const void * sig);

/**
 * @brief Sign a digest.
 *
 * A key signs under one hash in most protocols, and it need not be the hash
 * ::gsec_ecdsa_brainpoolp384r1_sign uses: a certificate may be signed with
 * this curve and
 * any of the three. The digest is cut to the length of the group order, or
 * read as a shorter integer, as FIPS 186 says. The nonce generator is HMAC
 * with the same hash.
 *
 * @param scalar Exactly ::GSEC_ECDSA_BRAINPOOLP384R1_LEN bytes, in the
 *   range 1 to
 *   n - 1.
 * @param hash ::GSEC_HMAC_SHA224, ::GSEC_HMAC_SHA256, ::GSEC_HMAC_SHA384,
 *   ::GSEC_HMAC_SHA512, or one of ::GSEC_HMAC_SHA3_224 to
 *   ::GSEC_HMAC_SHA3_512. Any other value is ::GSEC_ERR_INVALID. There is no
 *   id for SHAKE, over which no nonce generator is specified: to sign a SHAKE
 *   digest of 32 or 64 bytes (RFC 8702), pass ::GSEC_HMAC_SHA256 or
 *   ::GSEC_HMAC_SHA512, which then only derives the nonce.
 * @param digest The digest of the message under @p hash.
 * @param digest_len Its length, which must be that hash's.
 * @param sig Exactly ::GSEC_ECDSA_BRAINPOOLP384R1_SIG_LEN bytes. May alias
 *   @p scalar
 *   or @p digest. Wiped when the key is not in range.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID, or ::GSEC_ERR_INTERNAL.
 */
GSEC_API GSEC_Result gsec_ecdsa_brainpoolp384r1_sign_digest(const void * scalar,
    uint32_t hash, const void * digest, size_t digest_len, void * sig);

/**
 * @brief Verify a signature of a digest.
 *
 * The rules are ::gsec_ecdsa_brainpoolp384r1_verify's. The digest is cut to
 * the length of
 * the group order, or read as a shorter integer. Which hash made it is the
 * caller's to know, and to refuse: a 20-byte digest is accepted so an old
 * SHA-1 signature can be identified before it is rejected.
 *
 * @param pub Exactly ::GSEC_ECDSA_BRAINPOOLP384R1_PUBLIC_LEN bytes, x then y.
 * @param digest The digest of the message.
 * @param digest_len Its length, 20 through 64. Any other is
 *   ::GSEC_ERR_INVALID.
 * @param sig Exactly ::GSEC_ECDSA_BRAINPOOLP384R1_SIG_LEN bytes, r then s.
 * @return ::GSEC_OK, ::GSEC_ERR_MISMATCH, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_ecdsa_brainpoolp384r1_verify_digest(const void * pub,
    const void * digest, size_t digest_len, const void * sig);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GSEC_ECDSA_BRAINPOOLP384R1_H */
