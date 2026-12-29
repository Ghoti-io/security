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
 * Keccak-f[1600], the sponge over it, and the one-call forms of the functions
 * ML-KEM, ML-DSA and SLH-DSA use. Internal: nothing here is exported, the
 * exported calls are the ones in <ghoti.io/security/sha3.h> and
 * <ghoti.io/security/shake.h>, and the tests reach these through this header
 * and the static archive.
 *
 * Inputs and outputs are bytes. A message whose length is not a whole number
 * of bytes is not taken: FIPS 203 section 4.1 calls these functions on byte
 * arrays only. Lanes are read and written a byte at a time, least significant
 * first, so the state is the same on every byte order. No byte of the input
 * selects a branch, a table entry or a loop count; the lengths are public.
 */

#ifndef GHOTI_IO_GSEC_SRC_SHA3_SHA3_H
#define GHOTI_IO_GSEC_SRC_SHA3_SHA3_H

#include <ghoti.io/security/keccak.h>
#include <ghoti.io/security/macros.h>

#include "../core/internal_names.h"

#include <stddef.h>
#include <stdint.h>

/** Rates in bytes: 1600 bits less twice the capacity's security level. */
#define SHA3_256_RATE 136u
#define SHA3_512_RATE 72u
#define SHAKE128_RATE 168u
#define SHAKE256_RATE 136u

/** The suffix bits and the first padding bit, as one byte (FIPS 202 section
 *  6): SHA-3 appends 01 and SHAKE appends 1111, least significant first. */
#define SHA3_DOMAIN 0x06u
#define SHAKE_DOMAIN 0x1fu

/** A sponge. Absorb, finish once, then squeeze. */
typedef GSEC_Keccak Sha3;

/** FIPS 202 algorithm 5's round constants, and the rho offsets of section
 *  3.2.2, indexed by lane x + 5y. Exposed so a test can derive them again. */
extern const uint64_t keccak_round_constants[24];
extern const unsigned keccak_rho_offsets[25];

/** KECCAK-p[1600, 24], in place. */
void keccak_f1600(uint64_t a[25]);

void sha3_init(Sha3 * s, size_t rate, unsigned char domain);
void sha3_absorb(Sha3 * s, const unsigned char * in, size_t n);
/** Appends the domain bits and pad10*1, and permutes. */
void sha3_finish(Sha3 * s);
void sha3_squeeze(Sha3 * s, unsigned char * out, size_t n);
void sha3_wipe(Sha3 * s);

void sha3_256(const unsigned char * in, size_t n, unsigned char out[32]);
void sha3_512(const unsigned char * in, size_t n, unsigned char out[64]);
void shake128(const unsigned char * in, size_t n, unsigned char * out,
    size_t out_len);
void shake256(const unsigned char * in, size_t n, unsigned char * out,
    size_t out_len);

#endif /* GHOTI_IO_GSEC_SRC_SHA3_SHA3_H */
