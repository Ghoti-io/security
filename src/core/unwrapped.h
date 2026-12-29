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
 * The work of a public function without what follows it. A public function
 * that handles a secret is its body, then one clear of the stack, then one of
 * the registers. Code in the library that calls one is itself under such a
 * function, so it calls the body: clearing after each inner call would be
 * paid for at every iteration of a key derivation and would protect nothing
 * the outer clear does not.
 *
 * Each does what the public function of the same name does.
 */

#ifndef GHOTI_IO_GSEC_CORE_UNWRAPPED_H
#define GHOTI_IO_GSEC_CORE_UNWRAPPED_H

#include <ghoti.io/security/macros.h>
#include <ghoti.io/security/security.h>

#include "internal_names.h"

GSEC_Result aes_encrypt_block_body(
    const GSEC_Aes * ctx, const void * in, void * out);
GSEC_Result aes_encrypt_init_body(
    GSEC_Aes * ctx, const void * key, size_t key_len);
GSEC_Result argon2_version_body(
    uint32_t version, uint32_t type, const void * password,
    size_t password_len, const void * salt, size_t salt_len,
    const void * secret, size_t secret_len, const void * ad, size_t ad_len,
    uint32_t memory_kib, uint32_t passes, uint32_t lanes, void * tag,
    size_t tag_len, const GSEC_Limits * limits);
GSEC_Result hmac_body(
    uint32_t hash, const void * key, size_t key_len, const void * data,
    size_t n, unsigned char * out);
GSEC_Result hmac_final_body(GSEC_Hmac * ctx, unsigned char * out);
GSEC_Result hmac_init_body(
    GSEC_Hmac * ctx, uint32_t hash, const void * key, size_t key_len);
GSEC_Result hmac_update_body(GSEC_Hmac * ctx, const void * data, size_t n);
GSEC_Result md5_body(const void * data, size_t n, unsigned char * out);
GSEC_Result pbkdf2_body(
    uint32_t hash, const void * password, size_t password_len,
    const void * salt, size_t salt_len, uint32_t iterations,
    unsigned char * dk, size_t dk_len, const GSEC_Limits * limits);
GSEC_Result sha1_body(const void * data, size_t n, unsigned char * out);
GSEC_Result sha1_final_body(GSEC_Sha1 * ctx, unsigned char * out);
GSEC_Result sha1_update_body(GSEC_Sha1 * ctx, const void * data, size_t n);
GSEC_Result sha224_body(const void * data, size_t n, unsigned char * out);
GSEC_Result sha224_final_body(GSEC_Sha224 * ctx, unsigned char * out);
GSEC_Result sha224_update_body(GSEC_Sha224 * ctx, const void * data, size_t n);
GSEC_Result sha256_body(const void * data, size_t n, unsigned char * out);
GSEC_Result sha256_final_body(GSEC_Sha256 * ctx, unsigned char * out);
GSEC_Result sha256_update_body(GSEC_Sha256 * ctx, const void * data, size_t n);
GSEC_Result sha384_body(const void * data, size_t n, unsigned char * out);
GSEC_Result sha384_final_body(GSEC_Sha384 * ctx, unsigned char * out);
GSEC_Result sha384_update_body(GSEC_Sha384 * ctx, const void * data, size_t n);
GSEC_Result sha3_224_body(const void * data, size_t n, unsigned char * out);
GSEC_Result sha3_224_final_body(GSEC_Sha3_224 * ctx, unsigned char * out);
GSEC_Result sha3_224_update_body(
    GSEC_Sha3_224 * ctx, const void * data, size_t n);
GSEC_Result sha3_256_body(const void * data, size_t n, unsigned char * out);
GSEC_Result sha3_256_final_body(GSEC_Sha3_256 * ctx, unsigned char * out);
GSEC_Result sha3_256_update_body(
    GSEC_Sha3_256 * ctx, const void * data, size_t n);
GSEC_Result sha3_384_body(const void * data, size_t n, unsigned char * out);
GSEC_Result sha3_384_final_body(GSEC_Sha3_384 * ctx, unsigned char * out);
GSEC_Result sha3_384_update_body(
    GSEC_Sha3_384 * ctx, const void * data, size_t n);
GSEC_Result sha3_512_body(const void * data, size_t n, unsigned char * out);
GSEC_Result sha3_512_final_body(GSEC_Sha3_512 * ctx, unsigned char * out);
GSEC_Result sha3_512_update_body(
    GSEC_Sha3_512 * ctx, const void * data, size_t n);
GSEC_Result shake128_body(
    const void * data, size_t n, unsigned char * out, size_t out_len);
GSEC_Result shake128_final_body(
    GSEC_Shake128 * ctx, unsigned char * out, size_t n);
GSEC_Result shake128_squeeze_body(
    GSEC_Shake128 * ctx, unsigned char * out, size_t n);
GSEC_Result shake128_update_body(
    GSEC_Shake128 * ctx, const void * data, size_t n);
GSEC_Result shake256_body(
    const void * data, size_t n, unsigned char * out, size_t out_len);
GSEC_Result shake256_final_body(
    GSEC_Shake256 * ctx, unsigned char * out, size_t n);
GSEC_Result shake256_squeeze_body(
    GSEC_Shake256 * ctx, unsigned char * out, size_t n);
GSEC_Result shake256_update_body(
    GSEC_Shake256 * ctx, const void * data, size_t n);
GSEC_Result sha512_body(const void * data, size_t n, unsigned char * out);
GSEC_Result sha512_final_body(GSEC_Sha512 * ctx, unsigned char * out);
GSEC_Result sha512_update_body(GSEC_Sha512 * ctx, const void * data, size_t n);

#endif /* GHOTI_IO_GSEC_CORE_UNWRAPPED_H */
