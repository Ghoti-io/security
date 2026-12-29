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
 * @file sha224.h
 *
 * SHA-224, as FIPS 180-4 specifies it.
 *
 * The compression, the padding and the length limit are SHA-256's. The
 * initial value is the one of FIPS 180-4 section 5.3.2, and the digest is the
 * first 28 bytes of the chaining value. Hashing the same bytes with
 * ::gsec_sha256 and keeping 28 bytes is a different function.
 *
 * A context holds the chaining value of what has been hashed so far. When
 * the input is secret, that value is secret. ::gsec_sha224_final wipes the
 * context, including the 4 bytes it did not write to the digest. A length
 * that will not fit in the 64-bit bit counter wipes it and returns
 * ::GSEC_ERR_LIMIT. There is no function that prints a context.
 */

#ifndef GHOTI_IO_GSEC_SHA224_H
#define GHOTI_IO_GSEC_SHA224_H

#include <ghoti.io/security/core.h>
#include <ghoti.io/security/macros.h>
#include <ghoti.io/security/sha256.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Digest length in bytes. */
#define GSEC_SHA224_DIGEST_LEN 28u

/** Compression block length in bytes. Same block as SHA-256. */
#define GSEC_SHA224_BLOCK_LEN 64u

/**
 * @brief Caller-owned SHA-224 context.
 *
 * Allocate it on the stack or in caller-owned memory. Do not read the
 * fields. The SHA-256 functions refuse the context inside it. Final, and an
 * update that hits the length limit, leave every byte zero.
 */
typedef struct GSEC_Sha224 {
  GSEC_Sha256 sha256;  ///< SHA-256's fields, marked as SHA-224's.
} GSEC_Sha224;

/**
 * @brief Begin a hash.
 *
 * Wipes @p ctx first, so a reused object does not keep the previous message.
 *
 * @param ctx Context. NULL is ::GSEC_ERR_INVALID.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha224_init(GSEC_Sha224 * ctx);

/**
 * @brief Absorb the next slice of the message.
 *
 * @param ctx A context ::gsec_sha224_init has prepared and
 *   ::gsec_sha224_final has not yet finished. Any other object is
 *   ::GSEC_ERR_INVALID and is not written.
 * @param data The slice. NULL with @p n of 0 is success and absorbs nothing.
 *   NULL with @p n greater than 0 is ::GSEC_ERR_INVALID.
 * @param n Byte length of @p data. The running total, in bits, must fit in
 *   64 bits. Past that is ::GSEC_ERR_LIMIT and the context is wiped.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID, or ::GSEC_ERR_LIMIT.
 */
GSEC_API GSEC_Result gsec_sha224_update(GSEC_Sha224 * ctx, const void * data,
    size_t n);

/**
 * @brief Finish and wipe the context.
 *
 * @param ctx A live context. It is wiped on success. A context that is not
 *   live is ::GSEC_ERR_INVALID and is not written.
 * @param out Exactly ::GSEC_SHA224_DIGEST_LEN bytes. NULL is
 *   ::GSEC_ERR_INVALID and the context is left live.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha224_final(GSEC_Sha224 * ctx, unsigned char * out);

/**
 * @brief Hash one contiguous message.
 *
 * Equivalent to init, update, final on a context this function allocates
 * on its own stack and wipes before returning.
 *
 * @param data Message. NULL with @p n of 0 hashes the empty message.
 * @param n Message length in bytes.
 * @param out Exactly ::GSEC_SHA224_DIGEST_LEN bytes.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID, or ::GSEC_ERR_LIMIT.
 */
GSEC_API GSEC_Result gsec_sha224(const void * data, size_t n,
    unsigned char * out);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GSEC_SHA224_H */
