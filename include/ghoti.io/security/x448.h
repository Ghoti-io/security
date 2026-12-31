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
 * @file x448.h
 *
 * X448 as RFC 7748 specifies it: Diffie-Hellman on curve448.
 *
 * The scalar and the u-coordinate are each 56 bytes, little-endian. The scalar
 * is clamped inside the function. A u-coordinate at or above the field prime
 * is reduced, as the RFC requires.
 *
 * A shared secret of all zeros is rejected and the output is wiped. RFC 7748
 * section 6.2 allows that check: it is the result of a small-order peer key,
 * and it is not a key.
 */

#ifndef GHOTI_IO_GSEC_X448_H
#define GHOTI_IO_GSEC_X448_H

#include <ghoti.io/security/core.h>
#include <ghoti.io/security/macros.h>

#ifdef __cplusplus
extern "C" {
#endif

/** RFC 7748 scalar, u-coordinate, and shared-secret length. */
#define GSEC_X448_LEN 56u

/**
 * @brief Multiply the scalar by the base point and write the public key.
 *
 * @param scalar Exactly ::GSEC_X448_LEN bytes. Clamped as RFC 7748
 *   specifies.
 * @param out Exactly ::GSEC_X448_LEN bytes. May alias @p scalar.
 * @return ::GSEC_OK or ::GSEC_ERR_INVALID.
 */
GSEC_API GSEC_Result gsec_x448_public(const void * scalar, void * out);

/**
 * @brief Draw a scalar from the kernel and write it and its public key.
 *
 * @param scalar Receives the scalar, exactly ::GSEC_X448_LEN bytes. Must not
 *   overlap @p out.
 * @param out Receives the public key, exactly ::GSEC_X448_LEN bytes.
 *   Both are wiped on failure, except after a null argument, when the other
 *   buffer is left as it was.
 * @return ::GSEC_OK, ::GSEC_ERR_INVALID for a null argument, or
 *   ::GSEC_ERR_IO when the kernel generator failed.
 */
GSEC_API GSEC_Result gsec_x448_keygen(void * scalar, void * out);

/**
 * @brief Multiply the scalar by the peer u-coordinate.
 *
 * @param scalar Exactly ::GSEC_X448_LEN bytes. Clamped as RFC 7748
 *   specifies.
 * @param point Peer u-coordinate, exactly ::GSEC_X448_LEN bytes.
 * @param out Exactly ::GSEC_X448_LEN bytes. May alias @p scalar or
 *   @p point. Wiped when the shared secret is all zeros.
 * @return ::GSEC_OK, or ::GSEC_ERR_INVALID for a null argument or for the
 *   all-zero shared secret.
 */
GSEC_API GSEC_Result gsec_x448(const void * scalar, const void * point,
    void * out);

#ifdef __cplusplus
}
#endif

#endif /* GHOTI_IO_GSEC_X448_H */
