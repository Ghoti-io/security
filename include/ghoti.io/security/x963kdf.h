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
 * @file x963kdf.h
 *
 * The key derivation function of ANSI X9.63, which SEC 1 section 3.6.1
 * restates and RFC 5753 uses for the ECDH recipients of CMS:
 * K = Hash(Z || 00000001 || SharedInfo) || Hash(Z || 00000002 || SharedInfo)
 * and so on, cut to the length asked for. Z is the shared secret of an ECDH,
 * which in this library is what ::gsec_ecdh_p256 and its like write.
 *
 * A new protocol uses HKDF. This is for the formats that name it.
 */

#ifndef GHOTI_IO_GSEC_X963KDF_H
#define GHOTI_IO_GSEC_X963KDF_H

#include <ghoti.io/security/core.h>
#include <ghoti.io/security/hmac.h>
#include <ghoti.io/security/macros.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** X9.63 KDF with SHA-1. The same value as ::GSEC_HMAC_SHA1. */
#define GSEC_X963KDF_SHA1 GSEC_HMAC_SHA1

/** X9.63 KDF with SHA-224. The same value as ::GSEC_HMAC_SHA224. */
#define GSEC_X963KDF_SHA224 GSEC_HMAC_SHA224

/** X9.63 KDF with SHA-256. The same value as ::GSEC_HMAC_SHA256. */
#define GSEC_X963KDF_SHA256 GSEC_HMAC_SHA256

/** X9.63 KDF with SHA-384. The same value as ::GSEC_HMAC_SHA384. */
#define GSEC_X963KDF_SHA384 GSEC_HMAC_SHA384

/** X9.63 KDF with SHA-512. The same value as ::GSEC_HMAC_SHA512. */
#define GSEC_X963KDF_SHA512 GSEC_HMAC_SHA512

/**
 * @brief Derive a key with the ANSI X9.63 KDF.
 *
 * @param hash One of the GSEC_X963KDF_ ids above.
 * @param z Shared secret. At least one byte.
 * @param z_len Length of @p z.
 * @param shared_info Shared information. NULL only when
 *   @p shared_info_len is 0. RFC 5753 puts the DER of ECC-CMS-SharedInfo
 *   here.
 * @param shared_info_len Length of @p shared_info.
 * @param out Derived key. NULL only when @p out_len is 0. Must not overlap
 *   @p z or @p shared_info.
 * @param out_len Bytes to derive. Zero is success and writes nothing. More
 *   than 2^32 - 1 digests is ::GSEC_ERR_LIMIT and writes nothing.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID, or ::GSEC_ERR_LIMIT.
 */
GSEC_API GSEC_Result gsec_x963kdf(uint32_t hash, const void * z, size_t z_len,
    const void * shared_info, size_t shared_info_len, unsigned char * out,
    size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GSEC_X963KDF_H */
