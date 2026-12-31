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
 * @file ecdh_brainpoolp512r1.h
 *
 * ECDH on brainpoolP512r1.
 *
 * The scalar, each coordinate, and the shared secret are 64 bytes,
 * big-endian. The peer public key is x then y, 128 bytes, with no
 * uncompressed-point prefix. A coordinate that is not strictly less than
 * the field prime, a point that is not on the curve, and a product that
 * is the point at infinity are rejected and the output is wiped. TLS 1.2
 * and TLS 1.3 both name this curve for key agreement.
 */

#ifndef GHOTI_IO_GSEC_ECDH_BRAINPOOLP512R1_H
#define GHOTI_IO_GSEC_ECDH_BRAINPOOLP512R1_H

#include <ghoti.io/security/core.h>
#include <ghoti.io/security/macros.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Scalar, coordinate, and shared-secret length. */
#define GSEC_BRAINPOOLP512R1_LEN 64u

/** Public key length: x coordinate, then y coordinate. */
#define GSEC_BRAINPOOLP512R1_PUBLIC_LEN 128u

/**
 * @brief Multiply the scalar by the base point and write the public key.
 *
 * @param scalar Exactly ::GSEC_BRAINPOOLP512R1_LEN bytes, big-endian, in
 *   the range 1 to
 *   n - 1, where n is the group order.
 * @param out Exactly ::GSEC_BRAINPOOLP512R1_PUBLIC_LEN bytes. May alias @p
 *   scalar.
 *   Wiped when the scalar is not in range.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID for a null argument or a scalar
 *   that is not in range.
 */
GSEC_API GSEC_Result gsec_ecdh_brainpoolp512r1_public(
    const void * scalar, void * out);

/**
 * @brief Draw a scalar from the kernel and write it and its public key.
 *
 * Random bytes are not in range by themselves: between a third and a half of
 * draws are at or above the order, and are drawn again.
 *
 * @param scalar Receives the scalar, exactly ::GSEC_BRAINPOOLP512R1_LEN
 *   bytes. Must not
 *   overlap @p out.
 * @param out Receives the public key, exactly
 *   ::GSEC_BRAINPOOLP512R1_PUBLIC_LEN bytes.
 *   Both are wiped on failure,
 *   except after a null argument, when the other buffer is left as it was.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID for a null argument, ::GSEC_ERR_IO
 *   when the kernel generator failed, or ::GSEC_ERR_INTERNAL.
 */
GSEC_API GSEC_Result gsec_ecdh_brainpoolp512r1_keygen(
    void * scalar, void * out);

/**
 * @brief Multiply the scalar by the peer point and write the shared x.
 *
 * @param scalar Exactly ::GSEC_BRAINPOOLP512R1_LEN bytes, big-endian, in
 *   the range 1 to
 *   n - 1.
 * @param peer Exactly ::GSEC_BRAINPOOLP512R1_PUBLIC_LEN bytes, x then y.
 * @param out Exactly ::GSEC_BRAINPOOLP512R1_LEN bytes. May alias @p scalar
 *   or @p peer.
 *   Wiped when the scalar is not in range, the peer is not a curve point, or
 *   the product is the point at infinity.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_ecdh_brainpoolp512r1(
    const void * scalar, const void * peer,
    void * out);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GSEC_ECDH_BRAINPOOLP512R1_H */
