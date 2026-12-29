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
 * @file sha3.h
 *
 * SHA3-224, SHA3-256, SHA3-384 and SHA3-512, as FIPS 202 specifies them.
 *
 * Each is Keccak-f[1600] used as a sponge, with the capacity twice the digest
 * length. They differ in that rate and in the digest length, and from SHAKE
 * in the suffix bits of the padding. A message is a whole number of bytes,
 * and has no length limit.
 *
 * The message length is public. Message bytes are not a branch condition and
 * not a table index. A context holds what has been absorbed, and when the
 * input is secret that is secret: final wipes the whole context after writing
 * the digest. There is no function that prints a context.
 */

#ifndef GHOTI_IO_GSEC_SHA3_H
#define GHOTI_IO_GSEC_SHA3_H

#include <ghoti.io/security/core.h>
#include <ghoti.io/security/keccak.h>
#include <ghoti.io/security/macros.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Digest length of SHA3-224 in bytes. */
#define GSEC_SHA3_224_DIGEST_LEN 28u

/** Block length (the rate) of SHA3-224 in bytes. */
#define GSEC_SHA3_224_BLOCK_LEN 144u

/**
 * @brief Caller-owned SHA3-224 context. Do not read the fields. Final leaves
 * every byte zero.
 */
typedef struct GSEC_Sha3_224 {
  GSEC_Keccak sponge; ///< What has been absorbed.
  uint32_t magic;     ///< Set by init, cleared by final.
} GSEC_Sha3_224;

/**
 * @brief Begin a SHA3-224 hash.
 *
 * Wipes @p ctx first.
 *
 * @param ctx Context. NULL is ::GSEC_ERR_INVALID.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha3_224_init(GSEC_Sha3_224 * ctx);

/**
 * @brief Absorb the next slice of a SHA3-224 message.
 *
 * @param ctx A context ::gsec_sha3_224_init has prepared and
 *   ::gsec_sha3_224_final has not yet finished. Any other object is
 *   ::GSEC_ERR_INVALID and is not written.
 * @param data The slice. NULL with @p n of 0 absorbs nothing. NULL with
 *   @p n greater than 0 is ::GSEC_ERR_INVALID.
 * @param n Byte length of @p data.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha3_224_update(GSEC_Sha3_224 * ctx,
    const void * data, size_t n);

/**
 * @brief Finish a SHA3-224 hash and wipe the context.
 *
 * @param ctx A live context. It is wiped on success. A context that is not
 *   live is ::GSEC_ERR_INVALID and is not written.
 * @param out Exactly ::GSEC_SHA3_224_DIGEST_LEN bytes. NULL is
 *   ::GSEC_ERR_INVALID and the context is left live.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha3_224_final(GSEC_Sha3_224 * ctx,
    unsigned char * out);

/**
 * @brief SHA3-224 of one contiguous message.
 *
 * @param data Message. NULL with @p n of 0 hashes the empty message.
 * @param n Message length in bytes.
 * @param out Exactly ::GSEC_SHA3_224_DIGEST_LEN bytes.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha3_224(const void * data, size_t n,
    unsigned char * out);

/** Digest length of SHA3-256 in bytes. */
#define GSEC_SHA3_256_DIGEST_LEN 32u

/** Block length (the rate) of SHA3-256 in bytes. */
#define GSEC_SHA3_256_BLOCK_LEN 136u

/**
 * @brief Caller-owned SHA3-256 context. Do not read the fields. Final leaves
 * every byte zero.
 */
typedef struct GSEC_Sha3_256 {
  GSEC_Keccak sponge; ///< What has been absorbed.
  uint32_t magic;     ///< Set by init, cleared by final.
} GSEC_Sha3_256;

/**
 * @brief Begin a SHA3-256 hash.
 *
 * Wipes @p ctx first.
 *
 * @param ctx Context. NULL is ::GSEC_ERR_INVALID.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha3_256_init(GSEC_Sha3_256 * ctx);

/**
 * @brief Absorb the next slice of a SHA3-256 message.
 *
 * @param ctx A context ::gsec_sha3_256_init has prepared and
 *   ::gsec_sha3_256_final has not yet finished. Any other object is
 *   ::GSEC_ERR_INVALID and is not written.
 * @param data The slice. NULL with @p n of 0 absorbs nothing. NULL with
 *   @p n greater than 0 is ::GSEC_ERR_INVALID.
 * @param n Byte length of @p data.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha3_256_update(GSEC_Sha3_256 * ctx,
    const void * data, size_t n);

/**
 * @brief Finish a SHA3-256 hash and wipe the context.
 *
 * @param ctx A live context. It is wiped on success. A context that is not
 *   live is ::GSEC_ERR_INVALID and is not written.
 * @param out Exactly ::GSEC_SHA3_256_DIGEST_LEN bytes. NULL is
 *   ::GSEC_ERR_INVALID and the context is left live.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha3_256_final(GSEC_Sha3_256 * ctx,
    unsigned char * out);

/**
 * @brief SHA3-256 of one contiguous message.
 *
 * @param data Message. NULL with @p n of 0 hashes the empty message.
 * @param n Message length in bytes.
 * @param out Exactly ::GSEC_SHA3_256_DIGEST_LEN bytes.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha3_256(const void * data, size_t n,
    unsigned char * out);

/** Digest length of SHA3-384 in bytes. */
#define GSEC_SHA3_384_DIGEST_LEN 48u

/** Block length (the rate) of SHA3-384 in bytes. */
#define GSEC_SHA3_384_BLOCK_LEN 104u

/**
 * @brief Caller-owned SHA3-384 context. Do not read the fields. Final leaves
 * every byte zero.
 */
typedef struct GSEC_Sha3_384 {
  GSEC_Keccak sponge; ///< What has been absorbed.
  uint32_t magic;     ///< Set by init, cleared by final.
} GSEC_Sha3_384;

/**
 * @brief Begin a SHA3-384 hash.
 *
 * Wipes @p ctx first.
 *
 * @param ctx Context. NULL is ::GSEC_ERR_INVALID.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha3_384_init(GSEC_Sha3_384 * ctx);

/**
 * @brief Absorb the next slice of a SHA3-384 message.
 *
 * @param ctx A context ::gsec_sha3_384_init has prepared and
 *   ::gsec_sha3_384_final has not yet finished. Any other object is
 *   ::GSEC_ERR_INVALID and is not written.
 * @param data The slice. NULL with @p n of 0 absorbs nothing. NULL with
 *   @p n greater than 0 is ::GSEC_ERR_INVALID.
 * @param n Byte length of @p data.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha3_384_update(GSEC_Sha3_384 * ctx,
    const void * data, size_t n);

/**
 * @brief Finish a SHA3-384 hash and wipe the context.
 *
 * @param ctx A live context. It is wiped on success. A context that is not
 *   live is ::GSEC_ERR_INVALID and is not written.
 * @param out Exactly ::GSEC_SHA3_384_DIGEST_LEN bytes. NULL is
 *   ::GSEC_ERR_INVALID and the context is left live.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha3_384_final(GSEC_Sha3_384 * ctx,
    unsigned char * out);

/**
 * @brief SHA3-384 of one contiguous message.
 *
 * @param data Message. NULL with @p n of 0 hashes the empty message.
 * @param n Message length in bytes.
 * @param out Exactly ::GSEC_SHA3_384_DIGEST_LEN bytes.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha3_384(const void * data, size_t n,
    unsigned char * out);

/** Digest length of SHA3-512 in bytes. */
#define GSEC_SHA3_512_DIGEST_LEN 64u

/** Block length (the rate) of SHA3-512 in bytes. */
#define GSEC_SHA3_512_BLOCK_LEN 72u

/**
 * @brief Caller-owned SHA3-512 context. Do not read the fields. Final leaves
 * every byte zero.
 */
typedef struct GSEC_Sha3_512 {
  GSEC_Keccak sponge; ///< What has been absorbed.
  uint32_t magic;     ///< Set by init, cleared by final.
} GSEC_Sha3_512;

/**
 * @brief Begin a SHA3-512 hash.
 *
 * Wipes @p ctx first.
 *
 * @param ctx Context. NULL is ::GSEC_ERR_INVALID.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha3_512_init(GSEC_Sha3_512 * ctx);

/**
 * @brief Absorb the next slice of a SHA3-512 message.
 *
 * @param ctx A context ::gsec_sha3_512_init has prepared and
 *   ::gsec_sha3_512_final has not yet finished. Any other object is
 *   ::GSEC_ERR_INVALID and is not written.
 * @param data The slice. NULL with @p n of 0 absorbs nothing. NULL with
 *   @p n greater than 0 is ::GSEC_ERR_INVALID.
 * @param n Byte length of @p data.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha3_512_update(GSEC_Sha3_512 * ctx,
    const void * data, size_t n);

/**
 * @brief Finish a SHA3-512 hash and wipe the context.
 *
 * @param ctx A live context. It is wiped on success. A context that is not
 *   live is ::GSEC_ERR_INVALID and is not written.
 * @param out Exactly ::GSEC_SHA3_512_DIGEST_LEN bytes. NULL is
 *   ::GSEC_ERR_INVALID and the context is left live.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha3_512_final(GSEC_Sha3_512 * ctx,
    unsigned char * out);

/**
 * @brief SHA3-512 of one contiguous message.
 *
 * @param data Message. NULL with @p n of 0 hashes the empty message.
 * @param n Message length in bytes.
 * @param out Exactly ::GSEC_SHA3_512_DIGEST_LEN bytes.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_sha3_512(const void * data, size_t n,
    unsigned char * out);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GSEC_SHA3_H */
