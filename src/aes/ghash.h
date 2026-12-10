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
 * GHASH, SP 800-38D section 6.4.
 */

#ifndef GHOTI_IO_GSEC_AES_GHASH_H
#define GHOTI_IO_GSEC_AES_GHASH_H

#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include <stddef.h>
#include <stdint.h>

/**
 * Words ghash_key fills. The portable code uses six; the instruction paths
 * use eight, H to H^4.
 */
#define GHASH_KEY_WORDS 8u

/** The running value, as the two halves of a block. */
typedef struct Ghash {
  uint64_t hi;
  uint64_t lo;
} Ghash;

/**
 * Prepare a multiplier from the hash subkey, for implementation @p impl
 * (aes_impl.h). The same @p impl reads it.
 */
void ghash_key(uint64_t key[GHASH_KEY_WORDS], const unsigned char h[16],
    unsigned impl);

/** Absorb n bytes, with the last block padded with zeros. */
void ghash_absorb(Ghash * y, const uint64_t key[GHASH_KEY_WORDS],
    unsigned impl, const unsigned char * data, size_t n);

/** Absorb the length block: two byte counts, written as bit counts. */
void ghash_lengths(Ghash * y, const uint64_t key[GHASH_KEY_WORDS],
    unsigned impl, uint64_t aad_len, uint64_t data_len);

/** The value, as a block. */
void ghash_store(unsigned char out[16], const Ghash * y);

#endif /* GHOTI_IO_GSEC_AES_GHASH_H */
