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
 * @file shake.h
 *
 * The extendable-output functions SHAKE128 and SHAKE256, as FIPS 202
 * specifies them.
 *
 * The caller chooses the length of the output, and a longer output begins
 * with the shorter one. Where a protocol wants a fixed digest, as CMS does
 * (RFC 8702), it names the length: 32 bytes of SHAKE128 and 64 of SHAKE256.
 *
 * A context absorbs, then squeezes. ::gsec_shake128_squeeze takes the next
 * bytes of the output and may be called again for more; once it has, the
 * context takes no more input. ::gsec_shake128_final takes the next bytes
 * and wipes the context, and is how a context is finished whether or not it
 * was squeezed. A context that is squeezed and never finished keeps state from
 * which the rest of the output follows: finish it, or wipe it with
 * ::gsec_wipe. The SHAKE256 functions are the same.
 *
 * Lengths are public. Message and output bytes are not a branch condition and
 * not a table index. There is no function that prints a context.
 */

#ifndef GHOTI_IO_GSEC_SHAKE_H
#define GHOTI_IO_GSEC_SHAKE_H

#include <ghoti.io/security/core.h>
#include <ghoti.io/security/keccak.h>
#include <ghoti.io/security/macros.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The output length, in bytes, of SHAKE128 used as a fixed digest (RFC
 *  8702), as in an RSA-PSS or ECDSA signature. */
#define GSEC_SHAKE128_DIGEST_LEN 32u

/** Block length (the rate) of SHAKE128 in bytes. */
#define GSEC_SHAKE128_BLOCK_LEN 168u

/**
 * @brief Caller-owned SHAKE128 context. Do not read the fields. Final leaves
 * every byte zero.
 */
typedef struct GSEC_Shake128 {
  GSEC_Keccak sponge; ///< What has been absorbed, or squeezed from.
  uint32_t magic;     ///< Says whether it is absorbing or squeezing.
} GSEC_Shake128;

/**
 * @brief Begin SHAKE128.
 *
 * Wipes @p ctx first.
 *
 * @param ctx Context. NULL is ::GSEC_ERR_INVALID.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_shake128_init(GSEC_Shake128 * ctx);

/**
 * @brief Absorb the next slice of a SHAKE128 message.
 *
 * @param ctx A context ::gsec_shake128_init has prepared that has been
 *   neither squeezed nor finished. Any other object is ::GSEC_ERR_INVALID and
 *   is not written.
 * @param data The slice. NULL with @p n of 0 absorbs nothing. NULL with
 *   @p n greater than 0 is ::GSEC_ERR_INVALID.
 * @param n Byte length of @p data.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_shake128_update(GSEC_Shake128 * ctx,
    const void * data, size_t n);

/**
 * @brief Take the next bytes of the SHAKE128 output, keeping the context.
 *
 * @param ctx A live context, absorbing or squeezing. Any other object is
 *   ::GSEC_ERR_INVALID and is not written.
 * @param out The next @p n bytes of output. NULL only when @p n is 0.
 * @param n How many bytes to write.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID, which leaves the context as it
 *   was.
 */
GSEC_API GSEC_Result gsec_shake128_squeeze(GSEC_Shake128 * ctx,
    unsigned char * out, size_t n);

/**
 * @brief Take the next bytes of the SHAKE128 output and wipe the context.
 *
 * @param ctx A live context, absorbing or squeezing. It is wiped on success.
 *   Any other object is ::GSEC_ERR_INVALID and is not written.
 * @param out The next @p n bytes of output. NULL only when @p n is 0.
 * @param n How many bytes to write.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID, which leaves the context as it
 *   was.
 */
GSEC_API GSEC_Result gsec_shake128_final(GSEC_Shake128 * ctx,
    unsigned char * out, size_t n);

/**
 * @brief SHAKE128 of one contiguous message.
 *
 * @param data Message. NULL with @p n of 0 is the empty message.
 * @param n Message length in bytes.
 * @param out @p out_len bytes of output. NULL only when @p out_len is 0.
 * @param out_len How many bytes to write.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_shake128(const void * data, size_t n,
    unsigned char * out, size_t out_len);

/** The output length, in bytes, of SHAKE256 used as a fixed digest (RFC
 *  8702), as in an RSA-PSS or ECDSA signature. */
#define GSEC_SHAKE256_DIGEST_LEN 64u

/** Block length (the rate) of SHAKE256 in bytes. */
#define GSEC_SHAKE256_BLOCK_LEN 136u

/**
 * @brief Caller-owned SHAKE256 context. Do not read the fields. Final leaves
 * every byte zero.
 */
typedef struct GSEC_Shake256 {
  GSEC_Keccak sponge; ///< What has been absorbed, or squeezed from.
  uint32_t magic;     ///< Says whether it is absorbing or squeezing.
} GSEC_Shake256;

/**
 * @brief Begin SHAKE256.
 *
 * Wipes @p ctx first.
 *
 * @param ctx Context. NULL is ::GSEC_ERR_INVALID.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_shake256_init(GSEC_Shake256 * ctx);

/**
 * @brief Absorb the next slice of a SHAKE256 message.
 *
 * @param ctx A context ::gsec_shake256_init has prepared that has been
 *   neither squeezed nor finished. Any other object is ::GSEC_ERR_INVALID and
 *   is not written.
 * @param data The slice. NULL with @p n of 0 absorbs nothing. NULL with
 *   @p n greater than 0 is ::GSEC_ERR_INVALID.
 * @param n Byte length of @p data.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_shake256_update(GSEC_Shake256 * ctx,
    const void * data, size_t n);

/**
 * @brief Take the next bytes of the SHAKE256 output, keeping the context.
 *
 * @param ctx A live context, absorbing or squeezing. Any other object is
 *   ::GSEC_ERR_INVALID and is not written.
 * @param out The next @p n bytes of output. NULL only when @p n is 0.
 * @param n How many bytes to write.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID, which leaves the context as it
 *   was.
 */
GSEC_API GSEC_Result gsec_shake256_squeeze(GSEC_Shake256 * ctx,
    unsigned char * out, size_t n);

/**
 * @brief Take the next bytes of the SHAKE256 output and wipe the context.
 *
 * @param ctx A live context, absorbing or squeezing. It is wiped on success.
 *   Any other object is ::GSEC_ERR_INVALID and is not written.
 * @param out The next @p n bytes of output. NULL only when @p n is 0.
 * @param n How many bytes to write.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID, which leaves the context as it
 *   was.
 */
GSEC_API GSEC_Result gsec_shake256_final(GSEC_Shake256 * ctx,
    unsigned char * out, size_t n);

/**
 * @brief SHAKE256 of one contiguous message.
 *
 * @param data Message. NULL with @p n of 0 is the empty message.
 * @param n Message length in bytes.
 * @param out @p out_len bytes of output. NULL only when @p out_len is 0.
 * @param out_len How many bytes to write.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_shake256(const void * data, size_t n,
    unsigned char * out, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GSEC_SHAKE_H */
