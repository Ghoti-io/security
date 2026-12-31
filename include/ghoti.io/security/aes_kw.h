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
 * @file aes_kw.h
 *
 * AES key wrap, as RFC 3394 specifies it (KW in NIST SP 800-38F), and AES key
 * wrap with padding, as RFC 5649 specifies it (KWP). CMS key agreement and
 * key encryption key recipients use both.
 *
 * The key encryption key is 16, 24, or 32 bytes. Wrapping is deterministic
 * and has no nonce. It protects a key: the unwrapped bytes are returned only
 * when the integrity check passes. A wrapped key that fails it, whether the
 * key encryption key is wrong or the bytes were changed, is
 * ::GSEC_ERR_MISMATCH, and no time or result says which part of the check
 * failed. Nothing authenticates who wrapped it.
 *
 * KW takes a plaintext of two or more 8-byte blocks. KWP takes any length
 * from 1 to 2^32 - 1 bytes. They are different formats: what one wraps the
 * other refuses.
 */

#ifndef GHOTI_IO_GSEC_AES_KW_H
#define GHOTI_IO_GSEC_AES_KW_H

#include <ghoti.io/security/core.h>
#include <ghoti.io/security/macros.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The unit of both formats, and what wrapping adds, in bytes. */
#define GSEC_AES_KW_BLOCK_LEN 8u

/** The shortest plaintext KW takes, in bytes. */
#define GSEC_AES_KW_MIN_LEN 16u

/** The wrapped length of a KWP plaintext of @p n bytes, for @p n from 1 to
 *  2^32 - 1. */
#define GSEC_AES_KWP_WRAPPED_LEN(n) \
  ((((size_t)(n) + 7u) & ~(size_t)7u) + GSEC_AES_KW_BLOCK_LEN)

/**
 * @brief Wrap a key with AES-KW (RFC 3394).
 *
 * @param kek Key encryption key.
 * @param kek_len 16, 24, or 32.
 * @param in Key data.
 * @param in_len At least ::GSEC_AES_KW_MIN_LEN and a multiple of 8.
 * @param out Wrapped key. May overlap @p in.
 * @param out_len Exactly @p in_len + 8.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_aes_kw_wrap(const void * kek, size_t kek_len,
    const void * in, size_t in_len, void * out, size_t out_len);

/**
 * @brief Unwrap a key with AES-KW (RFC 3394).
 *
 * @param kek Key encryption key.
 * @param kek_len 16, 24, or 32.
 * @param in Wrapped key.
 * @param in_len Its length. A length no wrapped key has (under 24, or not a
 *   multiple of 8) is ::GSEC_ERR_MISMATCH.
 * @param out Key data. May overlap @p in. Wiped when the check fails.
 * @param out_len Exactly @p in_len - 8. When @p in_len is not a wrapped
 *   key's, @p out is not written.
 * @return ::GSEC_OK, ::GSEC_ERR_MISMATCH, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_aes_kw_unwrap(const void * kek, size_t kek_len,
    const void * in, size_t in_len, void * out, size_t out_len);

/**
 * @brief Wrap bytes of any length with AES-KWP (RFC 5649).
 *
 * @param kek Key encryption key.
 * @param kek_len 16, 24, or 32.
 * @param in Key data.
 * @param in_len 1 to 2^32 - 1.
 * @param out Wrapped key. May overlap @p in.
 * @param out_len Exactly ::GSEC_AES_KWP_WRAPPED_LEN of @p in_len.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_aes_kwp_wrap(const void * kek, size_t kek_len,
    const void * in, size_t in_len, void * out, size_t out_len);

/**
 * @brief Unwrap bytes with AES-KWP (RFC 5649).
 *
 * @param kek Key encryption key.
 * @param kek_len 16, 24, or 32.
 * @param in Wrapped key.
 * @param in_len Its length. A length no wrapped key has (under 16, or not a
 *   multiple of 8) is ::GSEC_ERR_MISMATCH.
 * @param out Key data. May overlap @p in. The first @p in_len - 8 bytes are
 *   written: the key data and then zeros. They are wiped when the check
 *   fails.
 * @param out_cap Capacity of @p out. Less than @p in_len - 8 is
 *   ::GSEC_ERR_LIMIT, and nothing is written.
 * @param out_len Receives the length of the key data. Not written on failure.
 * @return ::GSEC_OK, ::GSEC_ERR_MISMATCH, ::GSEC_ERR_INVALID, or
 *   ::GSEC_ERR_LIMIT.
 */
GSEC_API GSEC_Result gsec_aes_kwp_unwrap(const void * kek, size_t kek_len,
    const void * in, size_t in_len, void * out, size_t out_cap,
    size_t * out_len);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GSEC_AES_KW_H */
