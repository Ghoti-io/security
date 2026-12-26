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
 * The nonce generator of RFC 6979 section 3.2 and the step that turns a digest
 * into an integer. An order of order_bits bits is held in (order_bits + 7) / 8
 * bytes, which for P-521 leaves 7 bits spare at the top.
 */

#ifndef GHOTI_IO_GSEC_ECDSA_RFC6979_H
#define GHOTI_IO_GSEC_ECDSA_RFC6979_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include <ghoti.io/security/hmac.h>

#include <stddef.h>
#include <stdint.h>

/** The longest order, in bytes. */
#define RFC6979_ORDER_MAX 66u

typedef struct Rfc6979 {
  unsigned char k[GSEC_SHA512_DIGEST_LEN];
  unsigned char v[GSEC_SHA512_DIGEST_LEN];
  uint32_t hash;
  size_t hash_len;
  size_t order_len;
  unsigned excess;  /**< 8 order_len - order_bits. */
} Rfc6979;

/** The digest length of a hash a signature may use, or 0. */
size_t rfc6979_digest_len(uint32_t hash);

/** The leftmost order_bits bits of a digest as an integer, padded on the left
 *  when the digest is shorter, in (order_bits + 7) / 8 bytes. The result may
 *  still be at or above the order. */
void rfc6979_bits2int(unsigned char * out, unsigned order_bits,
    const unsigned char * digest, size_t digest_len);

/** Start from the private key and the digest reduced modulo the order, each
 *  (order_bits + 7) / 8 bytes. */
GSEC_Result rfc6979_init(Rfc6979 * g, uint32_t hash, unsigned order_bits,
    const unsigned char * key, const unsigned char * reduced);

/** The next candidate, below 2^order_bits, in (order_bits + 7) / 8 bytes. */
GSEC_Result rfc6979_next(Rfc6979 * g, unsigned char * out);

/** Move past a candidate that was not usable. */
GSEC_Result rfc6979_reject(Rfc6979 * g);

#endif /* GHOTI_IO_GSEC_ECDSA_RFC6979_H */
