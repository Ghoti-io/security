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
 * In a file of its own, so that no caller can see into it: each clear is then
 * a call, made from the public function's frame, whose own frame and array
 * lie where the body's frames were.
 */

#include "burn_probe.h"
#include "stack_clear.h"

/* Each reaches a kilobyte or more past anything the calls of its family have
 * been measured to use, on every target check-cross-build claims and on
 * Windows; check-burn-depth and check-burn-depth-cross hold them to it. Where
 * a target's frames are deeper, its own figures are here. */
#if defined(__sparc__) && defined(__arch64__)
#define HASH_CLEAR_BYTES 4096u
#define MAC_CLEAR_BYTES 6144u
#define CHACHA_CLEAR_BYTES 3072u
#define CIPHER_CLEAR_BYTES 3584u
#elif defined(__s390x__)
#define HASH_CLEAR_BYTES 3584u
#define MAC_CLEAR_BYTES 5888u
#define CHACHA_CLEAR_BYTES 2560u
#define CIPHER_CLEAR_BYTES 3328u
#elif defined(__powerpc64__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define HASH_CLEAR_BYTES 3328u
#define MAC_CLEAR_BYTES 5376u
#define CHACHA_CLEAR_BYTES 2560u
#define CIPHER_CLEAR_BYTES 3072u
#elif defined(__powerpc64__)
#define HASH_CLEAR_BYTES 3328u
#define MAC_CLEAR_BYTES 5120u
#define CHACHA_CLEAR_BYTES 2560u
#define CIPHER_CLEAR_BYTES 2816u
#elif defined(_WIN64)
#define HASH_CLEAR_BYTES 3072u
#define MAC_CLEAR_BYTES 5120u
#define CHACHA_CLEAR_BYTES 2560u
#define CIPHER_CLEAR_BYTES 2304u
#else
#define HASH_CLEAR_BYTES 3072u
#define MAC_CLEAR_BYTES 5120u
#define CHACHA_CLEAR_BYTES 2560u
#define CIPHER_CLEAR_BYTES 2048u
#endif
#define AES_CLEAR_BYTES 5120u
#define KDF_CLEAR_BYTES 13312u
#define BCRYPT_CLEAR_BYTES 7168u
#define RSA_ENCRYPT_CLEAR_BYTES 12288u
#define BUFFERED_CLEAR_BYTES 1536u

GSEC_OUT_OF_LINE GSEC_Result stack_clear_hash_then(GSEC_Result result) {
  GSEC_BURN_STACK(GSEC_CLEAR_SIZE(GSEC_CLEAR_HASH, HASH_CLEAR_BYTES));
  return result;
}

GSEC_OUT_OF_LINE GSEC_Result stack_clear_mac_then(GSEC_Result result) {
  GSEC_BURN_STACK(GSEC_CLEAR_SIZE(GSEC_CLEAR_MAC, MAC_CLEAR_BYTES));
  return result;
}

GSEC_OUT_OF_LINE GSEC_Result stack_clear_aes_then(GSEC_Result result) {
  GSEC_BURN_STACK(GSEC_CLEAR_SIZE(GSEC_CLEAR_AES, AES_CLEAR_BYTES));
  return result;
}

GSEC_OUT_OF_LINE GSEC_Result stack_clear_chacha_then(GSEC_Result result) {
  GSEC_BURN_STACK(GSEC_CLEAR_SIZE(GSEC_CLEAR_CHACHA, CHACHA_CLEAR_BYTES));
  return result;
}

GSEC_OUT_OF_LINE GSEC_Result stack_clear_cipher_then(GSEC_Result result) {
  GSEC_BURN_STACK(GSEC_CLEAR_SIZE(GSEC_CLEAR_CIPHER, CIPHER_CLEAR_BYTES));
  return result;
}

GSEC_OUT_OF_LINE GSEC_Result stack_clear_kdf_then(GSEC_Result result) {
  GSEC_BURN_STACK(GSEC_CLEAR_SIZE(GSEC_CLEAR_KDF, KDF_CLEAR_BYTES));
  return result;
}

GSEC_OUT_OF_LINE GSEC_Result stack_clear_bcrypt_then(GSEC_Result result) {
  GSEC_BURN_STACK(GSEC_CLEAR_SIZE(GSEC_CLEAR_BCRYPT, BCRYPT_CLEAR_BYTES));
  return result;
}

GSEC_OUT_OF_LINE GSEC_Result stack_clear_buffered_then(GSEC_Result result) {
  GSEC_BURN_STACK(GSEC_CLEAR_SIZE(GSEC_CLEAR_BUFFERED, BUFFERED_CLEAR_BYTES));
  return result;
}

GSEC_OUT_OF_LINE GSEC_Result stack_clear_rsa_encrypt_then(GSEC_Result result) {
  GSEC_BURN_STACK(
      GSEC_CLEAR_SIZE(GSEC_CLEAR_RSA_ENCRYPT, RSA_ENCRYPT_CLEAR_BYTES));
  return result;
}
