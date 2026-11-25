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
 * @file
 *
 * The nonce generator of RFC 6979 section 3.2, for a group order whose length
 * is a whole number of bytes, and the step that turns a digest into an
 * integer.
 */

#ifndef GHOTI_IO_GSEC_ECDSA_RFC6979_H
#define GHOTI_IO_GSEC_ECDSA_RFC6979_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include <ghoti.io/security/hmac.h>

#include <stddef.h>
#include <stdint.h>

/** The longest order, in bytes. */
#define RFC6979_ORDER_MAX 48u

typedef struct Rfc6979 {
  unsigned char k[GSEC_SHA512_DIGEST_LEN];
  unsigned char v[GSEC_SHA512_DIGEST_LEN];
  uint32_t hash;
  size_t hash_len;
  size_t order_len;
} Rfc6979;

/** The digest length of a hash a signature may use, or 0. */
size_t rfc6979_digest_len(uint32_t hash);

/** The leftmost order_len bytes of a digest, padded on the left when the
 *  digest is shorter. The result may still be at or above the order. */
void rfc6979_bits2int(unsigned char * out, size_t order_len,
    const unsigned char * digest, size_t digest_len);

/** Start from the private key and the digest reduced modulo the order, each
 *  order_len bytes. */
GSEC_Result rfc6979_init(Rfc6979 * g, uint32_t hash, size_t order_len,
    const unsigned char * key, const unsigned char * reduced);

/** The next candidate, order_len bytes. */
GSEC_Result rfc6979_next(Rfc6979 * g, unsigned char * out);

/** Move past a candidate that was not usable. */
GSEC_Result rfc6979_reject(Rfc6979 * g);

#endif /* GHOTI_IO_GSEC_ECDSA_RFC6979_H */
