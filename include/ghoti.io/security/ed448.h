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
 * @file ed448.h
 *
 * Ed448 and Ed448ph, as RFC 8032 specifies them.
 *
 * The seed (the private key) and the public key are 57 bytes. The signature is
 * 114. Signing is deterministic. Verification rejects a non-canonical point
 * and a scalar S that is not strictly less than the group order, and checks the
 * equation without multiplying by the cofactor, as ::gsec_ed25519_verify does.
 * ::gsec_ed448_sign is pure Ed448 with the empty context,
 * ::gsec_ed448_ctx_sign binds a context, and ::gsec_ed448_ph_sign signs 64
 * bytes of SHAKE256 of the message.
 */

#ifndef GHOTI_IO_GSEC_ED448_H
#define GHOTI_IO_GSEC_ED448_H

#include <ghoti.io/security/core.h>
#include <ghoti.io/security/macros.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Seed and public-key length. */
#define GSEC_ED448_LEN 57u

/** Signature length. */
#define GSEC_ED448_SIG_LEN 114u

/**
 * @brief Derive the public key from a seed.
 *
 * @param seed Exactly ::GSEC_ED448_LEN bytes.
 * @param out Exactly ::GSEC_ED448_LEN bytes. May alias @p seed.
 * @return ::GSEC_OK or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_ed448_public(const void * seed, void * out);

/**
 * @brief Draw a seed from the kernel and write it and its public key.
 *
 * @param seed Receives the seed, exactly ::GSEC_ED448_LEN bytes. Must not
 *   overlap @p out.
 * @param out Receives the public key, exactly ::GSEC_ED448_LEN bytes.
 *   Both are wiped on failure, except after a null argument, when the other
 *   buffer is left as it was.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID for a null argument, or
 *   ::GSEC_ERR_IO when the kernel generator failed.
 */
GSEC_API GSEC_Result gsec_ed448_keygen(void * seed, void * out);

/**
 * @brief Sign a message with pure Ed448 and the empty context.
 *
 * @param seed Exactly ::GSEC_ED448_LEN bytes.
 * @param data Message. NULL with @p n of 0 is the empty message.
 * @param n Message length in bytes.
 * @param out Exactly ::GSEC_ED448_SIG_LEN bytes. May alias @p seed or
 *   @p data.
 * @return ::GSEC_OK or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_ed448_sign(
    const void * seed, const void * data, size_t n, void * out);

/**
 * @brief Verify a signature.
 *
 * @param public_key Exactly ::GSEC_ED448_LEN bytes.
 * @param data Message. NULL with @p n of 0 is the empty message.
 * @param n Message length in bytes.
 * @param sig Exactly ::GSEC_ED448_SIG_LEN bytes.
 * @return ::GSEC_OK; ::GSEC_ERR_MISMATCH when the signature is well formed
 *   and does not verify; ::GSEC_ERR_INVALID for a null argument and for bytes
 *   that are not a well-formed encoding.
 *
 *   A public key that is the identity point, or another point of small order,
 *   is well formed and is not refused: RFC 8032's cofactorless equation then
 *   accepts a signature anyone can write, for example R the identity and S
 *   zero under the identity key, for every message. A caller that takes keys
 *   from a party it does not trust to hold a private key has to reject such
 *   keys itself.
 */
GSEC_API GSEC_Result gsec_ed448_verify(const void * public_key,
    const void * data, size_t n, const void * sig);

/**
 * @brief Sign a message with a context.
 *
 * @param ctx Context, at most 255 bytes. NULL with @p ctx_len of 0 is the
 *   empty context.
 * @return ::GSEC_OK or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_ed448_ctx_sign(const void * seed, const void * data,
    size_t n, const void * ctx, size_t ctx_len, void * out);

/**
 * @brief Verify a signature made with a context.
 */
GSEC_API GSEC_Result gsec_ed448_ctx_verify(const void * public_key,
    const void * data, size_t n, const void * sig, const void * ctx,
    size_t ctx_len);

/**
 * @brief Sign a message with Ed448ph, whose prehash is SHAKE256, 64 bytes.
 */
GSEC_API GSEC_Result gsec_ed448_ph_sign(const void * seed, const void * data,
    size_t n, const void * ctx, size_t ctx_len, void * out);

/**
 * @brief Verify an Ed448ph signature.
 */
GSEC_API GSEC_Result gsec_ed448_ph_verify(const void * public_key,
    const void * data, size_t n, const void * sig, const void * ctx,
    size_t ctx_len);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GSEC_ED448_H */
